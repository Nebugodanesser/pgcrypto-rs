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
psql=(sudo -u postgres psql -X -v ON_ERROR_STOP=1)

# `cargo pgrx test` installs a build with the `pg_test` feature, which writes the
# test functions into `pgcrypto--2.0.sql`. Creating the extension from such a
# script fails with `schema "tests" does not exist`, so require a clean install.
sharedir=$("${PG_CONFIG:-pg_config}" --sharedir)
if grep -q 'FUNCTION tests\.' "$sharedir/extension/pgcrypto--2.0.sql" 2>/dev/null; then
    echo "error: $sharedir/extension/pgcrypto--2.0.sql is a test build" >&2
    echo "       run 'cargo pgrx install' before this script" >&2
    exit 1
fi

"${psql[@]}" -d postgres -c "DROP DATABASE IF EXISTS \"$db\"" >/dev/null
"${psql[@]}" -d postgres -c "CREATE DATABASE \"$db\"" >/dev/null

"${psql[@]}" -d "$db" <<'SQL'
CREATE SCHEMA ref;
CREATE EXTENSION pgcrypto_contrib SCHEMA ref VERSION '1.4';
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
           proargnames, prorettype
    FROM pg_proc
    WHERE pronamespace = 'public'::regnamespace
      AND proname IN ('digest','hmac','gen_random_bytes','gen_random_uuid','fips_mode',
                      'crypt','gen_salt')
), contrib_catalog AS (
    SELECT proname,
           pg_get_function_identity_arguments(oid) AS args,
           provolatile, proisstrict, proparallel, procost,
           proargnames, prorettype
    FROM pg_proc
    WHERE pronamespace = 'ref'::regnamespace
      AND proname IN ('digest','hmac','gen_random_bytes','gen_random_uuid','fips_mode',
                      'crypt','gen_salt')
)
SELECT coalesce(o.proname, c.proname) AS name,
       coalesce(o.args, c.args) AS args,
       o.provolatile AS ours_volatility, c.provolatile AS ref_volatility,
       o.proisstrict AS ours_strict, c.proisstrict AS ref_strict,
       o.proparallel AS ours_parallel, c.proparallel AS ref_parallel,
       o.procost AS ours_cost, c.procost AS ref_cost,
       o.proargnames AS ours_argnames, c.proargnames AS ref_argnames,
       o.prorettype AS ours_return, c.prorettype AS ref_return
FROM ours o
FULL JOIN contrib_catalog c USING (proname, args)
WHERE o.proname IS NULL OR c.proname IS NULL
   OR o.provolatile IS DISTINCT FROM c.provolatile
   OR o.proisstrict IS DISTINCT FROM c.proisstrict
   OR o.proparallel IS DISTINCT FROM c.proparallel
   OR o.procost IS DISTINCT FROM c.procost
   OR o.proargnames IS DISTINCT FROM c.proargnames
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
    FOR r IN SELECT * FROM crypt_cases LOOP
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
    FOR r IN SELECT * FROM gen_salt_cases LOOP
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
