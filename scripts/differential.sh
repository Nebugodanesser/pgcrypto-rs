#!/usr/bin/env bash
# Differential test: Rust pgcrypto vs contrib pgcrypto.
#
# Prerequisites:
#   * a running PostgreSQL with the Rust extension installed as `pgcrypto`
#     (use `cargo pgrx install`, not a leftover `cargo pgrx test` build)
#   * the contrib alias installed by scripts/contrib-alias.sh
#   * superuser access (defaults to `sudo -u postgres psql`)
#
# Usage:
#   scripts/differential.sh [database]
#
# The script creates a scratch database, installs both implementations, and
# compares digest/HMAC output for a corpus of inputs. Exits non-zero on any
# mismatch.
set -euo pipefail

db=${1:-pgcrypto_differential}
if [[ -n ${PGHOST:-} ]]; then
    psql=(psql -X -v ON_ERROR_STOP=1)
else
    psql=(sudo -u postgres psql -X -v ON_ERROR_STOP=1)
fi
# Honour PGHOST/PGPORT so the script can target a throwaway cluster (for
# example one started with the OpenSSL legacy provider enabled).
[[ -n ${PGPORT:-} ]] && psql+=(-p "$PGPORT")
[[ -n ${PGUSER:-} ]] && psql+=(-U "$PGUSER")

# `cargo pgrx test` installs a build with the `pg_test` feature, which writes the
# test functions into `pgcrypto--2.6.sql`. Creating the extension from such a
# script fails with `schema "tests" does not exist`, so require a clean install.
sharedir=$("${PG_CONFIG:-pg_config}" --sharedir)
if grep -q 'FUNCTION tests\.' "$sharedir/extension/pgcrypto--2.6.sql" 2>/dev/null; then
    echo "error: $sharedir/extension/pgcrypto--2.6.sql is a test build" >&2
    echo "       run 'cargo pgrx install' before this script" >&2
    exit 1
fi

"${psql[@]}" -d postgres -c "DROP DATABASE IF EXISTS \"$db\"" >/dev/null
"${psql[@]}" -d postgres -c "CREATE DATABASE \"$db\"" >/dev/null

"${psql[@]}" -d "$db" <<'SQL'
-- Both libraries define pgcrypto.builtin_crypto_enabled in _PG_init(), so
-- load the contrib alias first: the Rust library then keeps contrib's
-- definition instead of failing with "attempt to redefine parameter".
LOAD 'pgcrypto_contrib';
LOAD 'pgcrypto';
CREATE SCHEMA ref;
CREATE EXTENSION pgcrypto_contrib SCHEMA ref;
CREATE EXTENSION pgcrypto;

-- Deterministic corpus: 0..1024 bytes plus a few larger sizes.
CREATE TEMP TABLE corpus AS
SELECT n, substr(decode(repeat(
           '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
        || '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f'
        || '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f'
        || '606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f'
        || '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f'
        || 'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf'
        || 'c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf'
        || 'e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff',
        ceil(n::numeric / 256)::int), 'hex'), 1, n) AS data
FROM unnest(ARRAY[0,1,2,3,7,8,15,16,31,32,55,56,63,64,65,99,127,128,129,
                  199,255,256,257,511,512,513,1023,1024,4096,65535,
                  1048576]) AS n;

CREATE TEMP TABLE algorithms(name text);
INSERT INTO algorithms VALUES
    ('md5'),('sha1'),('sha224'),('sha256'),('sha384'),('sha512'),
    ('sha512-224'),('sha512-256'),
    ('sha3-224'),('sha3-256'),('sha3-384'),('sha3-512'),
    ('shake128'),('shake256'),
    ('blake2b512'),('blake2s256'),('sm3'),
    ('md5-sha1'),
    ('sha-256'),('sha2-256'),('sha-512/224'),('blake2b-512'),('ssl3-md5');

-- `ripemd160` is intentionally absent: stock OpenSSL needs the legacy provider.

CREATE TEMP TABLE digest_diff AS
SELECT c.n, a.name AS algorithm
FROM corpus c CROSS JOIN algorithms a
WHERE public.digest(c.data, a.name) IS DISTINCT FROM ref.digest(c.data, a.name);

CREATE TEMP TABLE hmac_diff AS
SELECT c.n, a.name AS algorithm, k.key_len
FROM corpus c CROSS JOIN algorithms a
CROSS JOIN (VALUES (0),(1),(16),(63),(64),(65),(127),(128),(129),(200),(1000)) AS k(key_len)
WHERE public.hmac(c.data, substring(c.data FROM 1 FOR k.key_len), a.name)
      IS DISTINCT FROM
      ref.hmac(c.data, substring(c.data FROM 1 FOR k.key_len), a.name);

CREATE TEMP TABLE text_diff AS
SELECT a.name AS algorithm, t.value
FROM algorithms a
CROSS JOIN (VALUES (''), ('a'), ('abc'), ('Привет, мир'), ('日本語'),
                   (repeat('x', 1000)), (E'tab\tand\nnewline')) AS t(value)
WHERE public.digest(t.value, a.name) IS DISTINCT FROM ref.digest(t.value, a.name);

-- gen_random_bytes: compare length behavior, not random output.
CREATE TEMP TABLE length_diff AS
SELECT n
FROM unnest(ARRAY[1,2,16,1024]) AS n
WHERE octet_length(public.gen_random_bytes(n)) <> octet_length(ref.gen_random_bytes(n));

-- Catalog parity: same functions, same attributes, same argument names.
CREATE TEMP TABLE catalog_diff AS
WITH ours AS (
    SELECT proname,
           pg_get_function_identity_arguments(oid) AS args,
           provolatile, proisstrict, proparallel, procost,
           proargnames, proargmodes, proretset, prorettype
    FROM pg_proc
    WHERE pronamespace = 'public'::regnamespace
      AND proname IN ('digest','hmac','gen_random_bytes','gen_random_uuid','fips_mode',
                      'crypt','gen_salt',
                      'encrypt','decrypt','encrypt_iv','decrypt_iv',
                      'armor','dearmor','pgp_armor_headers')
      -- contrib 1.3 (PostgreSQL 15-17) predates fips_mode(); only compare
      -- the function when the reference contrib provides it.
      AND (proname <> 'fips_mode' OR EXISTS (
          SELECT 1 FROM pg_proc fp
          WHERE fp.pronamespace = 'ref'::regnamespace AND fp.proname = 'fips_mode'))
), contrib_catalog AS (
    SELECT proname,
           pg_get_function_identity_arguments(oid) AS args,
           provolatile, proisstrict, proparallel, procost,
           proargnames, proargmodes, proretset, prorettype
    FROM pg_proc
    WHERE pronamespace = 'ref'::regnamespace
      AND proname IN ('digest','hmac','gen_random_bytes','gen_random_uuid','fips_mode',
                      'crypt','gen_salt',
                      'encrypt','decrypt','encrypt_iv','decrypt_iv',
                      'armor','dearmor','pgp_armor_headers')
)
SELECT coalesce(o.proname, c.proname) AS name,
       coalesce(o.args, c.args) AS args,
       o.provolatile AS ours_volatility, c.provolatile AS ref_volatility,
       o.proisstrict AS ours_strict, c.proisstrict AS ref_strict,
       o.proparallel AS ours_parallel, c.proparallel AS ref_parallel,
       o.procost AS ours_cost, c.procost AS ref_cost,
       o.proargnames AS ours_argnames, c.proargnames AS ref_argnames,
       o.proargmodes AS ours_argmodes, c.proargmodes AS ref_argmodes,
       o.proretset AS ours_retset, c.proretset AS ref_retset,
       o.prorettype AS ours_return, c.prorettype AS ref_return
FROM ours o
FULL JOIN contrib_catalog c USING (proname, args)
WHERE o.proname IS NULL OR c.proname IS NULL
   OR o.provolatile IS DISTINCT FROM c.provolatile
   OR o.proisstrict IS DISTINCT FROM c.proisstrict
   OR o.proparallel IS DISTINCT FROM c.proparallel
   OR o.procost IS DISTINCT FROM c.procost
   OR o.proargnames IS DISTINCT FROM c.proargnames
   OR o.proargmodes IS DISTINCT FROM c.proargmodes
   OR o.proretset IS DISTINCT FROM c.proretset
   OR o.prorettype IS DISTINCT FROM c.prorettype;

SELECT 'digest mismatches', count(*) FROM digest_diff
UNION ALL SELECT 'hmac mismatches', count(*) FROM hmac_diff
UNION ALL SELECT 'text mismatches', count(*) FROM text_diff
UNION ALL SELECT 'length mismatches', count(*) FROM length_diff
UNION ALL SELECT 'catalog mismatches', count(*) FROM catalog_diff;

-- Error behavior: same SQLSTATE and message as contrib.
DO $$
DECLARE
    ours_state text; ours_msg text;
    ref_state text; ref_msg text;
BEGIN
    BEGIN
        PERFORM public.digest('abc', 'definitely-not-a-digest');
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS ours_state = RETURNED_SQLSTATE, ours_msg = MESSAGE_TEXT;
    END;
    BEGIN
        PERFORM ref.digest('abc', 'definitely-not-a-digest');
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS ref_state = RETURNED_SQLSTATE, ref_msg = MESSAGE_TEXT;
    END;
    IF ours_state IS DISTINCT FROM ref_state OR ours_msg IS DISTINCT FROM ref_msg THEN
        RAISE EXCEPTION 'unknown-digest error differs: ours=(% %) contrib=(% %)',
            ours_state, ours_msg, ref_state, ref_msg;
    END IF;

    BEGIN
        PERFORM public.gen_random_bytes(0);
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS ours_state = RETURNED_SQLSTATE, ours_msg = MESSAGE_TEXT;
    END;
    BEGIN
        PERFORM ref.gen_random_bytes(0);
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS ref_state = RETURNED_SQLSTATE, ref_msg = MESSAGE_TEXT;
    END;
    IF ours_state IS DISTINCT FROM ref_state OR ours_msg IS DISTINCT FROM ref_msg THEN
        RAISE EXCEPTION 'random-length error differs: ours=(% %) contrib=(% %)',
            ours_state, ours_msg, ref_state, ref_msg;
    END IF;
END
$$;

-- crypt(): identical output for every (password, salt) pair, and identical
-- SQLSTATE/message when a salt is rejected.
-- sha256crypt/sha512crypt were added to contrib after PostgreSQL 17: on
-- PostgreSQL 15-17 contrib treats `$5$`/`$6$` salts as traditional DES.  The
-- Rust implementation provides them on every supported major as a superset,
-- so skip those comparisons when the reference implementation lacks them.
CREATE TEMP TABLE ref_features AS
SELECT (SELECT ref.crypt('x', '$5$CCCCCCCCCCCCCCCC') LIKE '$5$%') AS sha_crypt;

CREATE TEMP TABLE crypt_cases(password text, salt text);
INSERT INTO crypt_cases VALUES
    ('', 'ab'),
    ('a', 'ab'),
    ('password', 'ab'),
    ('password', 'aZ'),
    ('password', '..'),
    ('password', 'a'),
    ('password', '_J9..CCCC'),
    ('password', '_J9..CCC!'),
    ('password', '_J9..CCCCabc'),
    ('password', '_J9..CC'),
    ('password', '_....CCCC'),
    ('password', '$1$J9..CCCC'),
    ('password', '$1$J9..CCCC$ignored'),
    ('password', '$1$'),
    ('password', '$1$ab$cd'),
    ('password', '$1$abcdefghij'),
    ('password', '$2a$04$CCCCCCCCCCCCCCCCCCCCCC'),
    ('password', '$2a$06$CCCCCCCCCCCCCCCCCCCCCC'),
    ('password', '$2a$03$CCCCCCCCCCCCCCCCCCCCCC'),
    ('password', '$2a$06$CCCCCCCCCCCCCCCCCCCCC!'),
    ('password', '$2a$06$CCCCCCCCCCCCCCCCCCCCC0'),
    ('password', '$2x$04$CCCCCCCCCCCCCCCCCCCCCC'),
    ('password', '$2x$06$CCCCCCCCCCCCCCCCCCCCCC'),
    ('password', '$2b$04$CCCCCCCCCCCCCCCCCCCCC'),
    ('password', '$2$06$CCCCCCCCCCCCCCCCCCCCC'),
    ('password', '$2a$06$short'),
    ('password', '$9$x'),
    ('password', '$3$x'),
    ('password', '$5$CCCCCCCCCCCCCCCC'),
    ('password', '$5$rounds=1000$CCCCCCCCCCCCCCCC'),
    ('password', '$5$rounds=999$CCCCCCCCCCCCCCCC'),
    ('password', '$5$rounds=-1$CCCCCCCCCCCCCCCC'),
    ('password', '$5$rounds=5000$CCCCCCCCCCCCCCCC'),
    -- `strtoint()` saturation: the NOTICE reports INT_MAX before the (cheap)
    -- error on the invalid salt character, so the clamp is visible without
    -- hashing 999999999 rounds.
    ('password', '$5$rounds=3000000000$bad!salt'),
    ('password', '$5$rounds=-3000000000$CCCC'),
    ('password', '$5$rounds=1000$CCCCCCCCCCCCCCCC$deadbeef'),
    ('password', '$5$bad!salt'),
    ('password', '$5$CCCCCCCCCCCCCCCC$5$x'),
    ('password', '$5$CCCCCCCCCCCCCCCCrounds=2'),
    ('password', '$5$abcdefghijklmnopq'),
    ('password', '$5$'),
    ('password', '$5$$CCCC'),
    ('password', '$5$rounds=1000$$CCCC'),
    ('password', '$5$$$$CCCC'),
    ('password', '$6$$CCCC'),
    ('password', '$6$rounds=1000$$CCCC'),
    ('password', '$6$CCCCCCCCCCCCCCCC'),
    ('password', '$6$rounds=1000$CCCCCCCCCCCCCCCC'),
    ('password', '$6$rounds=999$CCCCCCCCCCCCCCCC'),
    ('password', '$6$short'),
    ('password', '$6$abcdefghijklmnopq'),
    ('correct horse battery staple', '$2a$05$CCCCCCCCCCCCCCCCCCCCCC'),
    ('correct horse battery staple', '$5$rounds=1000$CCCCCCCCCCCCCCCC'),
    (repeat('x', 7), '_J9..CCCC'),
    (repeat('x', 8), '_J9..CCCC'),
    (repeat('x', 9), '_J9..CCCC'),
    (repeat('x', 16), '_J9..CCCC'),
    (repeat('x', 17), '_J9..CCCC'),
    (repeat('x', 72), '_J9..CCCC'),
    (repeat('x', 73), '_J9..CCCC'),
    (repeat('x', 7), '$1$J9..CCCC'),
    (repeat('x', 8), '$1$J9..CCCC'),
    (repeat('x', 9), '$1$J9..CCCC'),
    (repeat('x', 72), '$2a$05$CCCCCCCCCCCCCCCCCCCCCC'),
    (repeat('x', 73), '$2a$05$CCCCCCCCCCCCCCCCCCCCCC'),
    (repeat('x', 100), '$2x$05$CCCCCCCCCCCCCCCCCCCCCC'),
    (repeat('x', 8), '$5$CCCCCCCCCCCCCCCC'),
    (repeat('x', 9), '$5$CCCCCCCCCCCCCCCC'),
    (repeat('x', 100), '$5$CCCCCCCCCCCCCCCC'),
    (repeat('x', 100), '$6$CCCCCCCCCCCCCCCC'),
    ('пароль', '$1$J9..CCCC'),
    ('пароль', '$2a$05$CCCCCCCCCCCCCCCCCCCCCC'),
    ('пароль', '$2x$05$CCCCCCCCCCCCCCCCCCCCCC'),
    ('пароль', '$5$CCCCCCCCCCCCCCCC'),
    ('ä', 'ab'),
    ('ä', '_J9..CCCC'),
    ('ÿÿ', '$2a$04$CCCCCCCCCCCCCCCCCCCCCC'),
    ('ÿÿ', '$2x$04$CCCCCCCCCCCCCCCCCCCCCC');

DO $$
DECLARE
    r record;
    ours text; theirs text;
    ours_state text; ours_msg text;
    theirs_state text; theirs_msg text;
    bad integer := 0;
BEGIN
    FOR r IN
        SELECT * FROM crypt_cases
        WHERE (SELECT sha_crypt FROM ref_features)
           OR (salt NOT LIKE '$5$%' AND salt NOT LIKE '$6$%')
    LOOP
        ours := NULL; theirs := NULL;
        ours_state := NULL; ours_msg := NULL;
        theirs_state := NULL; theirs_msg := NULL;

        BEGIN
            EXECUTE format('SELECT public.crypt(%L, %L)', r.password, r.salt) INTO ours;
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS ours_state = RETURNED_SQLSTATE, ours_msg = MESSAGE_TEXT;
        END;

        BEGIN
            EXECUTE format('SELECT ref.crypt(%L, %L)', r.password, r.salt) INTO theirs;
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS theirs_state = RETURNED_SQLSTATE, theirs_msg = MESSAGE_TEXT;
        END;

        IF ours IS DISTINCT FROM theirs
           OR ours_state IS DISTINCT FROM theirs_state
           OR ours_msg IS DISTINCT FROM theirs_msg THEN
            bad := bad + 1;
            RAISE WARNING 'crypt mismatch password=%.20s salt=% ours=(% / % / %) contrib=(% / % / %)',
                r.password, r.salt, ours, ours_state, ours_msg,
                theirs, theirs_state, theirs_msg;
        END IF;
    END LOOP;

    IF bad > 0 THEN
        RAISE EXCEPTION '% crypt mismatches', bad;
    END IF;
END
$$;

-- gen_salt(): same accepted types/round counts, the same errors, and salts
-- that both implementations hash identically (interoperability both ways).
CREATE TEMP TABLE gen_salt_cases(kind text, rounds integer);
INSERT INTO gen_salt_cases VALUES
    ('des', NULL), ('des', 0), ('des', 25), ('des', 24),
    ('md5', NULL), ('md5', 0), ('md5', 1000), ('md5', 999),
    ('xdes', NULL), ('xdes', 0), ('xdes', 1), ('xdes', 725), ('xdes', 7250),
    ('xdes', 2), ('xdes', 16777215), ('xdes', 16777214), ('xdes', 16777216),
    ('xdes', -1),
    ('bf', NULL), ('bf', 0), ('bf', 4), ('bf', 31), ('bf', 3), ('bf', 32),
    ('sha256crypt', NULL), ('sha256crypt', 1000), ('sha256crypt', 5000),
    ('sha256crypt', 999), ('sha256crypt', 1000000000),
    ('sha512crypt', NULL), ('sha512crypt', 1000), ('sha512crypt', 999999999),
    ('Sha512Crypt', 1000), ('DES', NULL), ('BF', 4), ('Md5', 1000),
    ('sha256', NULL), ('md5crypt', NULL), ('', NULL), ('bf', NULL);

DO $$
DECLARE
    r record;
    ours text; theirs text;
    ours_state text; ours_msg text;
    theirs_state text; theirs_msg text;
    kind_lower text;
    cheap boolean;
    expected_rounds integer;
    bad integer := 0;
    err text;
BEGIN
    FOR r IN
        SELECT * FROM gen_salt_cases
        WHERE (SELECT sha_crypt FROM ref_features)
           OR lower(kind) NOT IN ('sha256crypt', 'sha512crypt')
    LOOP
        ours := NULL; theirs := NULL;
        ours_state := NULL; ours_msg := NULL;
        theirs_state := NULL; theirs_msg := NULL;
        kind_lower := lower(r.kind);

        BEGIN
            IF r.rounds IS NULL THEN
                EXECUTE format('SELECT public.gen_salt(%L)', r.kind) INTO ours;
            ELSE
                EXECUTE format('SELECT public.gen_salt(%L, %s)', r.kind, r.rounds) INTO ours;
            END IF;
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS ours_state = RETURNED_SQLSTATE, ours_msg = MESSAGE_TEXT;
        END;

        BEGIN
            IF r.rounds IS NULL THEN
                EXECUTE format('SELECT ref.gen_salt(%L)', r.kind) INTO theirs;
            ELSE
                EXECUTE format('SELECT ref.gen_salt(%L, %s)', r.kind, r.rounds) INTO theirs;
            END IF;
        EXCEPTION WHEN OTHERS THEN
            GET STACKED DIAGNOSTICS theirs_state = RETURNED_SQLSTATE, theirs_msg = MESSAGE_TEXT;
        END;

        IF ours_state IS NOT NULL OR theirs_state IS NOT NULL THEN
            IF ours_state IS DISTINCT FROM theirs_state OR ours_msg IS DISTINCT FROM theirs_msg THEN
                bad := bad + 1;
                RAISE WARNING 'gen_salt error mismatch kind=% rounds=% ours=(% / %) contrib=(% / %)',
                    r.kind, r.rounds, ours_state, ours_msg, theirs_state, theirs_msg;
            END IF;
            CONTINUE;
        END IF;

        -- Both succeeded: identical shape.
        err := NULL;
        IF kind_lower = 'des' THEN
            IF ours !~ '^[./0-9A-Za-z]{2}$' THEN err := 'des shape: ' || ours; END IF;
            expected_rounds := NULL;
        ELSIF kind_lower = 'md5' THEN
            IF ours !~ '^\$1\$[./0-9A-Za-z]{8}$' THEN err := 'md5 shape: ' || ours; END IF;
            expected_rounds := NULL;
        ELSIF kind_lower = 'xdes' THEN
            IF ours !~ '^_[./0-9A-Za-z]{8}$' THEN err := 'xdes shape: ' || ours; END IF;
            IF substr(ours, 2, 4) <> 'J9..' AND coalesce(r.rounds, 725) = 725 THEN
                err := 'xdes default rounds: ' || ours;
            END IF;
            expected_rounds := NULL;
        ELSIF kind_lower = 'bf' THEN
            IF ours !~ '^\$2a\$(0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{22}$' THEN
                err := 'bf shape: ' || ours;
            END IF;
            expected_rounds := coalesce(nullif(r.rounds, 0), 6);
            IF substr(ours, 5, 2)::integer <> expected_rounds THEN
                err := format('bf rounds: %s (wanted %s)', ours, expected_rounds);
            END IF;
        ELSE
            IF ours !~ '^\$[56]\$rounds=[0-9]+\$[./0-9A-Za-z]{16}$' THEN
                err := kind_lower || ' shape: ' || ours;
            END IF;
            expected_rounds := coalesce(nullif(r.rounds, 0), 5000);
            IF substring(ours from 'rounds=([0-9]+)')::integer <> expected_rounds THEN
                err := format('%s rounds: %s (wanted %s)', kind_lower, ours, expected_rounds);
            END IF;
        END IF;

        IF err IS NOT NULL THEN
            bad := bad + 1;
            RAISE WARNING 'gen_salt shape mismatch kind=% rounds=% %', r.kind, r.rounds, err;
            CONTINUE;
        END IF;

        -- Interoperability: both sides must hash our salt and contrib's salt
        -- to the same value. Skip the deliberately expensive settings.
        cheap := NOT (kind_lower = 'bf' AND expected_rounds >= 10)
             AND NOT (kind_lower LIKE 'sha%' AND expected_rounds > 100000);

        IF cheap AND public.crypt('correct horse', ours)
                    IS DISTINCT FROM ref.crypt('correct horse', ours) THEN
            bad := bad + 1;
            RAISE WARNING 'gen_salt interoperability (ours) kind=% rounds=% salt=%',
                r.kind, r.rounds, ours;
        END IF;

        IF cheap AND public.crypt('correct horse', theirs)
                    IS DISTINCT FROM ref.crypt('correct horse', theirs) THEN
            bad := bad + 1;
            RAISE WARNING 'gen_salt interoperability (contrib) kind=% rounds=% salt=%',
                r.kind, r.rounds, theirs;
        END IF;
    END LOOP;

    IF bad > 0 THEN
        RAISE EXCEPTION '% gen_salt mismatches', bad;
    END IF;
END
$$;


-- encrypt()/decrypt(): byte-for-byte parity where the local OpenSSL build can
-- initialise the cipher. Blowfish, DES and CAST5 are only available when the
-- OpenSSL legacy provider is loaded, so those specs are skipped (with a
-- notice) on a stock Ubuntu server instead of failing the run.
CREATE TEMP TABLE cipher_specs(spec text);
INSERT INTO cipher_specs VALUES
    ('aes-cbc/pad:pkcs'), ('aes-cbc/pad:none'),
    ('aes-ecb/pad:pkcs'), ('aes-ecb/pad:none'),
    ('aes-cfb/pad:pkcs'), ('aes-cfb/pad:none'),
    ('bf-cbc/pad:pkcs'), ('bf-cbc/pad:none'),
    ('bf-ecb/pad:pkcs'), ('bf-ecb/pad:none'),
    ('bf-cfb/pad:pkcs'), ('bf-cfb/pad:none'),
    ('des-cbc/pad:pkcs'), ('des-cbc/pad:none'),
    ('des-ecb/pad:pkcs'), ('des-ecb/pad:none'),
    ('des3-cbc/pad:pkcs'), ('des3-cbc/pad:none'),
    ('des3-ecb/pad:pkcs'), ('des3-ecb/pad:none'),
    ('cast5-cbc/pad:pkcs'), ('cast5-cbc/pad:none'),
    ('cast5-ecb/pad:pkcs'), ('cast5-ecb/pad:none');

DO $$
DECLARE
    s record;
    key_len integer;
    data_len integer;
    iv_len integer;
    key_b bytea;
    data_b bytea;
    iv_b bytea;
    ours bytea; theirs bytea;
    ours_dec bytea; theirs_dec bytea;
    ours_state text; ours_msg text;
    theirs_state text; theirs_msg text;
    bad integer := 0;
    cases integer := 0;
    supported boolean;
BEGIN
    FOR s IN SELECT spec FROM cipher_specs ORDER BY spec LOOP
        BEGIN
            PERFORM ref.encrypt(decode(repeat('00', 16), 'hex'),
                                decode(repeat('00', 16), 'hex'), s.spec);
            supported := true;
        EXCEPTION WHEN OTHERS THEN
            supported := false;
        END;
        IF NOT supported THEN
            RAISE NOTICE 'cipher differential: skipping % (contrib cannot initialise it)', s.spec;
            CONTINUE;
        END IF;

        FOREACH key_len IN ARRAY ARRAY[0,1,4,5,8,16,17,24,32,40,56,57] LOOP
            key_b := substring(decode(repeat('00112233445566778899aabbccddeeff60718293', 8), 'hex') FROM 1 FOR key_len);
            FOREACH data_len IN ARRAY ARRAY[0,1,7,8,15,16,17,32,43,64,65] LOOP
                data_b := substring(decode(repeat('414243444546474849505152535455565758595a6162636465666768696a6b6c6d6e6f', 8), 'hex') FROM 1 FOR data_len);
                FOREACH iv_len IN ARRAY ARRAY[-1,0,1,3,8,16,20] LOOP
                    iv_b := NULL;
                    IF iv_len >= 0 THEN
                        iv_b := substring(decode(repeat('f0e1d2c3b4a5968778695a4b3c2d1e0f', 4), 'hex') FROM 1 FOR iv_len);
                    END IF;

                    ours := NULL; theirs := NULL;
                    ours_state := NULL; ours_msg := NULL;
                    theirs_state := NULL; theirs_msg := NULL;

                    BEGIN
                        IF iv_b IS NULL THEN
                            ours := public.encrypt(data_b, key_b, s.spec);
                        ELSE
                            ours := public.encrypt_iv(data_b, key_b, iv_b, s.spec);
                        END IF;
                    EXCEPTION WHEN OTHERS THEN
                        GET STACKED DIAGNOSTICS ours_state = RETURNED_SQLSTATE, ours_msg = MESSAGE_TEXT;
                    END;
                    BEGIN
                        IF iv_b IS NULL THEN
                            theirs := ref.encrypt(data_b, key_b, s.spec);
                        ELSE
                            theirs := ref.encrypt_iv(data_b, key_b, iv_b, s.spec);
                        END IF;
                    EXCEPTION WHEN OTHERS THEN
                        GET STACKED DIAGNOSTICS theirs_state = RETURNED_SQLSTATE, theirs_msg = MESSAGE_TEXT;
                    END;

                    cases := cases + 1;
                    IF ours IS DISTINCT FROM theirs
                       OR ours_state IS DISTINCT FROM theirs_state
                       OR ours_msg IS DISTINCT FROM theirs_msg THEN
                        bad := bad + 1;
                        RAISE WARNING 'encrypt mismatch spec=% key_len=% data_len=% iv_len=% ours=(%/%/%) contrib=(%/%/%)',
                            s.spec, key_len, data_len, iv_len,
                            encode(ours, 'hex'), ours_state, ours_msg,
                            encode(theirs, 'hex'), theirs_state, theirs_msg;
                    ELSIF theirs IS NOT NULL THEN
                        -- Both produced the same ciphertext: decrypting it
                        -- must also agree, including padding validation.
                        ours_dec := NULL; theirs_dec := NULL;
                        ours_state := NULL; ours_msg := NULL;
                        theirs_state := NULL; theirs_msg := NULL;
                        BEGIN
                            IF iv_b IS NULL THEN
                                ours_dec := public.decrypt(theirs, key_b, s.spec);
                            ELSE
                                ours_dec := public.decrypt_iv(theirs, key_b, iv_b, s.spec);
                            END IF;
                        EXCEPTION WHEN OTHERS THEN
                            GET STACKED DIAGNOSTICS ours_state = RETURNED_SQLSTATE, ours_msg = MESSAGE_TEXT;
                        END;
                        BEGIN
                            IF iv_b IS NULL THEN
                                theirs_dec := ref.decrypt(theirs, key_b, s.spec);
                            ELSE
                                theirs_dec := ref.decrypt_iv(theirs, key_b, iv_b, s.spec);
                            END IF;
                        EXCEPTION WHEN OTHERS THEN
                            GET STACKED DIAGNOSTICS theirs_state = RETURNED_SQLSTATE, theirs_msg = MESSAGE_TEXT;
                        END;
                        IF ours_dec IS DISTINCT FROM theirs_dec
                           OR ours_state IS DISTINCT FROM theirs_state
                           OR ours_msg IS DISTINCT FROM theirs_msg THEN
                            bad := bad + 1;
                            RAISE WARNING 'decrypt mismatch spec=% key_len=% data_len=% iv_len=% ours=(%/%/%) contrib=(%/%/%)',
                                s.spec, key_len, data_len, iv_len,
                                encode(ours_dec, 'hex'), ours_state, ours_msg,
                                encode(theirs_dec, 'hex'), theirs_state, theirs_msg;
                        END IF;
                    END IF;
                END LOOP;
            END LOOP;
        END LOOP;

        -- Invalid or truncated ciphertexts exercise the padding checks.
        FOREACH data_len IN ARRAY ARRAY[0,1,7,8,9,15,16,17,31,32,33,48] LOOP
            data_b := substring(decode(repeat('00', 64), 'hex') FROM 1 FOR data_len);
            ours := NULL; theirs := NULL;
            ours_state := NULL; ours_msg := NULL;
            theirs_state := NULL; theirs_msg := NULL;
            BEGIN
                ours := public.decrypt(data_b, decode(repeat('4b', 16), 'hex'), s.spec);
            EXCEPTION WHEN OTHERS THEN
                GET STACKED DIAGNOSTICS ours_state = RETURNED_SQLSTATE, ours_msg = MESSAGE_TEXT;
            END;
            BEGIN
                theirs := ref.decrypt(data_b, decode(repeat('4b', 16), 'hex'), s.spec);
            EXCEPTION WHEN OTHERS THEN
                GET STACKED DIAGNOSTICS theirs_state = RETURNED_SQLSTATE, theirs_msg = MESSAGE_TEXT;
            END;
            cases := cases + 1;
            IF ours IS DISTINCT FROM theirs
               OR ours_state IS DISTINCT FROM theirs_state
               OR ours_msg IS DISTINCT FROM theirs_msg THEN
                bad := bad + 1;
                RAISE WARNING 'decrypt-garbage mismatch spec=% data_len=% ours=(%/%/%) contrib=(%/%/%)',
                    s.spec, data_len, encode(ours, 'hex'), ours_state, ours_msg,
                    encode(theirs, 'hex'), theirs_state, theirs_msg;
            END IF;
        END LOOP;
    END LOOP;

    RAISE NOTICE 'cipher differential: % cases, % mismatches', cases, bad;
    IF bad > 0 THEN
        RAISE EXCEPTION '% cipher mismatches', bad;
    END IF;
END
$$;


-- armor()/dearmor()/pgp_armor_headers(): compare full text output, decoded
-- bytes and error messages/state, in both directions.
CREATE OR REPLACE FUNCTION pg_temp.cap(q text) RETURNS text LANGUAGE plpgsql AS $fn$
DECLARE
    r text;
    s text;
    m text;
BEGIN
    EXECUTE q INTO r;
    RETURN 'OK:' || coalesce(r, '<null>');
EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS s = RETURNED_SQLSTATE, m = MESSAGE_TEXT;
    RETURN 'ERR:' || s || ':' || m;
END
$fn$;

DO $$
DECLARE
    i integer;
    data_b bytea;
    data_hex text;
    ours_armor text;
    ref_armor text;
    ours text;
    theirs text;
    bad integer := 0;
    cases integer := 0;
    corrupt text;
    data_after_padding text;
    corrupt_inputs text[] := ARRAY[
        '',
        'junk',
        '-----BEGIN PGP MESSAGE-----',
        '-----BEGIN PGP MESSAGE-----' || chr(10) || chr(10) || '!!!!' || chr(10) ||
            '=AAAA' || chr(10) || '-----END PGP MESSAGE-----' || chr(10),
        replace('-----BEGIN PGP MESSAGE-----' || chr(10) || chr(10) || 'YWJj' || chr(10) ||
                '=uhx7' || chr(10) || '-----END PGP MESSAGE-----' || chr(10), 'uhx7', 'uhx8'),
        replace('-----BEGIN PGP MESSAGE-----' || chr(10) || chr(10) || 'YWJj' || chr(10) ||
                '=uhx7' || chr(10) || '-----END PGP MESSAGE-----' || chr(10),
                chr(10) || chr(10), chr(10))
    ];
BEGIN
    FOR i IN 0..200 LOOP
        data_b := substring(decode(repeat('00112233445566778899aabbccddeeff60718293a4b5c6d7e8f9', 20), 'hex') FROM 1 FOR i);
        data_hex := encode(data_b, 'hex');
        ours_armor := public.armor(data_b);
        ref_armor := ref.armor(data_b);

        cases := cases + 1;
        IF ours_armor IS DISTINCT FROM ref_armor THEN
            bad := bad + 1;
            RAISE WARNING 'armor mismatch len=% ours=% ref=%', i, ours_armor, ref_armor;
        END IF;

        -- Cross-decoding: each implementation must accept the other's output.
        ours := pg_temp.cap(format('SELECT encode(public.dearmor(%L), ''hex'')', ref_armor));
        theirs := pg_temp.cap(format('SELECT encode(ref.dearmor(%L), ''hex'')', ours_armor));
        cases := cases + 1;
        IF ours IS DISTINCT FROM ('OK:' || data_hex) OR theirs IS DISTINCT FROM ('OK:' || data_hex) THEN
            bad := bad + 1;
            RAISE WARNING 'dearmor round-trip len=% ours=% ref=%', i, ours, theirs;
        END IF;

        -- CRLF input and surrounding text.
        ours := pg_temp.cap(format('SELECT encode(public.dearmor(%L), ''hex'')',
            'junk' || chr(10) || replace(ref_armor, chr(10), chr(13) || chr(10)) || 'junk'));
        cases := cases + 1;
        IF ours IS DISTINCT FROM ('OK:' || data_hex) THEN
            bad := bad + 1;
            RAISE WARNING 'dearmor CRLF len=% ours=%', i, ours;
        END IF;

        IF i % 11 = 0 THEN
            ours := pg_temp.cap(format(
                'SELECT public.armor(decode(%L, ''hex''), ARRAY[%L,%L,%L], ARRAY[%L,%L,%L])',
                data_hex, 'Comment', 'Version', 'X-Test', 'hello: world', '1.0', ''));
            theirs := pg_temp.cap(format(
                'SELECT ref.armor(decode(%L, ''hex''), ARRAY[%L,%L,%L], ARRAY[%L,%L,%L])',
                data_hex, 'Comment', 'Version', 'X-Test', 'hello: world', '1.0', ''));
            cases := cases + 1;
            IF ours IS DISTINCT FROM theirs THEN
                bad := bad + 1;
                RAISE WARNING 'armor headers mismatch len=% ours=% ref=%', i, ours, theirs;
            END IF;

            ours_armor := public.armor(data_b, ARRAY['Comment', 'Version']::text[], ARRAY['hello', '1.0']::text[]);
            ours := pg_temp.cap(format(
                'SELECT string_agg(key || ''='' || value, '';'' ORDER BY key) FROM public.pgp_armor_headers(%L)',
                ours_armor));
            theirs := pg_temp.cap(format(
                'SELECT string_agg(key || ''='' || value, '';'' ORDER BY key) FROM ref.pgp_armor_headers(%L)',
                ours_armor));
            cases := cases + 1;
            IF ours IS DISTINCT FROM theirs THEN
                bad := bad + 1;
                RAISE WARNING 'armor_headers mismatch len=% ours=% ref=%', i, ours, theirs;
            END IF;
        END IF;
    END LOOP;

    FOREACH corrupt IN ARRAY corrupt_inputs LOOP
        ours := pg_temp.cap(format('SELECT encode(public.dearmor(%L), ''hex'')', corrupt));
        theirs := pg_temp.cap(format('SELECT encode(ref.dearmor(%L), ''hex'')', corrupt));
        cases := cases + 1;
        IF ours IS DISTINCT FROM theirs THEN
            bad := bad + 1;
            RAISE WARNING 'dearmor corrupt mismatch ours=% ref=%', ours, theirs;
        END IF;

        ours := pg_temp.cap(format('SELECT count(*)::text FROM public.pgp_armor_headers(%L)', corrupt));
        theirs := pg_temp.cap(format('SELECT count(*)::text FROM ref.pgp_armor_headers(%L)', corrupt));
        cases := cases + 1;
        IF ours IS DISTINCT FROM theirs THEN
            bad := bad + 1;
            RAISE WARNING 'armor_headers corrupt mismatch ours=% ref=%', ours, theirs;
        END IF;
    END LOOP;

    -- Data after Base64 padding. PostgreSQL commit 7f81519ec3 turns this into
    -- `Corrupt ascii-armor`, but it was deliberately not backpatched, so
    -- contrib 15-19 still decodes the block. Keep the same behaviour for
    -- drop-in compatibility and lock it down here.
    data_after_padding :=
        '-----BEGIN PGP MESSAGE-----' || chr(10) || chr(10) ||
        'YQ==' || chr(10) || 'AAAA' || chr(10) ||
        '=Pr0b' || chr(10) || '-----END PGP MESSAGE-----' || chr(10);
    ours := pg_temp.cap(format('SELECT encode(public.dearmor(%L), ''hex'')',
        data_after_padding));
    theirs := pg_temp.cap(format('SELECT encode(ref.dearmor(%L), ''hex'')',
        data_after_padding));
    cases := cases + 1;
    IF ours IS DISTINCT FROM theirs THEN
        bad := bad + 1;
        RAISE WARNING 'dearmor data-after-padding mismatch ours=% ref=%', ours, theirs;
    END IF;

    -- Header validation errors.
    ours := pg_temp.cap('SELECT public.armor(''abc'', ARRAY[''ke'' || chr(233)], ARRAY[''v''])');
    theirs := pg_temp.cap('SELECT ref.armor(''abc'', ARRAY[''ke'' || chr(233)], ARRAY[''v''])');
    cases := cases + 1;
    IF ours IS DISTINCT FROM theirs THEN
        bad := bad + 1;
        RAISE WARNING 'armor non-ascii key mismatch ours=% ref=%', ours, theirs;
    END IF;

    ours := pg_temp.cap('SELECT public.armor(''abc'', ARRAY[NULL]::text[], ARRAY[''v''])');
    theirs := pg_temp.cap('SELECT ref.armor(''abc'', ARRAY[NULL]::text[], ARRAY[''v''])');
    cases := cases + 1;
    IF ours IS DISTINCT FROM theirs THEN
        bad := bad + 1;
        RAISE WARNING 'armor null key mismatch ours=% ref=%', ours, theirs;
    END IF;

    ours := pg_temp.cap('SELECT public.armor(''abc'', ARRAY[''a'', ''b''], ARRAY[''v''])');
    theirs := pg_temp.cap('SELECT ref.armor(''abc'', ARRAY[''a'', ''b''], ARRAY[''v''])');
    cases := cases + 1;
    IF ours IS DISTINCT FROM theirs THEN
        bad := bad + 1;
        RAISE WARNING 'armor count mismatch ours=% ref=%', ours, theirs;
    END IF;

    ours := pg_temp.cap('SELECT public.armor(''abc'', ARRAY[[''a'', ''b'']], ARRAY[[''v'', ''w'']])');
    theirs := pg_temp.cap('SELECT ref.armor(''abc'', ARRAY[[''a'', ''b'']], ARRAY[[''v'', ''w'']])');
    cases := cases + 1;
    IF ours IS DISTINCT FROM theirs THEN
        bad := bad + 1;
        RAISE WARNING 'armor ndim mismatch ours=% ref=%', ours, theirs;
    END IF;

    RAISE NOTICE 'armor differential: % cases, % mismatches', cases, bad;
    IF bad > 0 THEN
        RAISE EXCEPTION '% armor mismatches', bad;
    END IF;
END
$$;

DO $$
DECLARE
    bad bigint;
BEGIN
    SELECT count(*) INTO bad FROM digest_diff;
    IF bad <> 0 THEN RAISE EXCEPTION 'digest mismatches: %', bad; END IF;
    SELECT count(*) INTO bad FROM hmac_diff;
    IF bad <> 0 THEN RAISE EXCEPTION 'hmac mismatches: %', bad; END IF;
    SELECT count(*) INTO bad FROM text_diff;
    IF bad <> 0 THEN RAISE EXCEPTION 'text mismatches: %', bad; END IF;
    SELECT count(*) INTO bad FROM length_diff;
    IF bad <> 0 THEN RAISE EXCEPTION 'length mismatches: %', bad; END IF;
    SELECT count(*) INTO bad FROM catalog_diff;
    IF bad <> 0 THEN RAISE EXCEPTION 'catalog mismatches: %', bad; END IF;
END
$$;
SQL

echo "differential test passed"
