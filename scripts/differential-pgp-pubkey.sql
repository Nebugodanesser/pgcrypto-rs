\set ON_ERROR_STOP on

-- Differential checks for the public-key PGP functions.
--
-- Every case encrypts with one implementation and decrypts with the other, in
-- both directions, and requires the plaintext to come back unchanged. The
-- error block then compares the SQLSTATE and message of both implementations
-- for malformed keys, packets and options.
--
-- Expects `pgcrypto` (Rust) in `public`, `pgcrypto_contrib` in `ref`, and the
-- key material passed in as psql variables by `differential-pgp-pubkey.sh`.

-- Both libraries define pgcrypto.builtin_crypto_enabled in _PG_init(), so
-- load the contrib alias first: the Rust library then keeps contrib's
-- definition instead of failing with "attempt to redefine parameter".
LOAD 'pgcrypto_contrib';
LOAD 'pgcrypto';

CREATE TEMP TABLE keys(name text PRIMARY KEY, pub bytea, sec bytea, psw text);
INSERT INTO keys VALUES
    ('rsa',          decode(:'rsa_pub', 'hex'),          decode(:'rsa_sec', 'hex'),          ''),
    ('rsa-prot',     decode(:'rsa_protected_pub', 'hex'),decode(:'rsa_protected_sec', 'hex'),'secret'),
    ('elgamal',      decode(:'elgamal_pub', 'hex'),      decode(:'elgamal_sec', 'hex'),      ''),
    ('elgamal-prot', decode(:'elgamal_protected_pub', 'hex'), decode(:'elgamal_protected_sec', 'hex'), 'secret');

-- Key IDs from `gpg --list-keys --with-colons`; see tests/keys/README.md.
CREATE TEMP TABLE key_ids(name text PRIMARY KEY, id text);
INSERT INTO key_ids VALUES
    ('rsa',          '80D0F0E1A2F8AC9D'),
    ('rsa-prot',     '5FB2493C27ACEFF4'),
    ('elgamal',      'E9D3524EF5206793'),
    ('elgamal-prot', 'FBEE955E7029CC0A'),
    ('cv25519',      'E7F7E51628CCC51C'),
    ('nistp256',     '31E16B9E5015D425'),
    ('nistp384',     '51B8F8D376B8B784'),
    ('nistp521',     '15C1EBDA8510CF26');

CREATE TEMP TABLE misc(name text PRIMARY KEY, value bytea);
INSERT INTO misc VALUES
    ('signonly',      decode(:'signonly_pub', 'hex')),
    ('cv25519_pub',   decode(:'cv25519_pub', 'hex')),
    ('cv25519_sec',   decode(:'cv25519_sec', 'hex')),
    ('nistp256_pub',  decode(:'nistp256_pub', 'hex')),
    ('nistp256_sec',  decode(:'nistp256_sec', 'hex')),
    ('nistp384_pub',  decode(:'nistp384_pub', 'hex')),
    ('nistp384_sec',  decode(:'nistp384_sec', 'hex')),
    ('nistp521_pub',  decode(:'nistp521_pub', 'hex')),
    ('nistp521_sec',  decode(:'nistp521_sec', 'hex'));

CREATE OR REPLACE FUNCTION pg_temp.misc(k text) RETURNS bytea
LANGUAGE sql STABLE AS $$ SELECT value FROM misc WHERE name = k $$;

CREATE OR REPLACE FUNCTION pg_temp.key(k text) RETURNS bytea
LANGUAGE sql STABLE AS $$ SELECT pub FROM keys WHERE name = k $$;
CREATE OR REPLACE FUNCTION pg_temp.secret(k text) RETURNS bytea
LANGUAGE sql STABLE AS $$ SELECT sec FROM keys WHERE name = k $$;
CREATE OR REPLACE FUNCTION pg_temp.pass(k text) RETURNS text
LANGUAGE sql STABLE AS $$ SELECT psw FROM keys WHERE name = k $$;

-- Public key by name, for keys that live either in `keys` or in `misc`.
CREATE OR REPLACE FUNCTION pg_temp.pubkey(k text) RETURNS bytea
LANGUAGE sql STABLE AS $$
    SELECT coalesce(
        (SELECT pub FROM keys WHERE name = k),
        (SELECT value FROM misc WHERE name = k || '_pub'))
$$;

CREATE OR REPLACE FUNCTION pg_temp.blob(n int) RETURNS bytea
LANGUAGE sql IMMUTABLE AS $$
    SELECT decode(
        substr(repeat('00112233445566778899aabbccddeeff', n / 16 + 1), 1, n * 2),
        'hex')
$$;

-- Re-frame the first PKESK packet with one extra byte at the end of its body.
CREATE OR REPLACE FUNCTION pg_temp.pkesk_trailer(ct bytea) RETURNS bytea
LANGUAGE plpgsql AS $$
DECLARE
    first int := get_byte(ct, 1);
    len int;
    hdr int;
BEGIN
    IF first < 192 THEN
        len := first;
        hdr := 2;
    ELSE
        len := ((first - 192) << 8) + get_byte(ct, 2) + 192;
        hdr := 3;
    END IF;
    RETURN substring(ct from 1 for 1)
        || CASE WHEN len + 1 < 192
                THEN decode(lpad(to_hex(len + 1), 2, '0'), 'hex')
                ELSE decode(lpad(to_hex(((len + 1 - 192) >> 8) + 192), 2, '0')
                          || lpad(to_hex((len + 1 - 192) & 255), 2, '0'), 'hex')
           END
        || substring(ct from hdr + 1 for len)
        || '\x00'::bytea
        || substring(ct from hdr + len + 1);
END
$$;

-- One cross-check: ours -> contrib and contrib -> ours.
CREATE OR REPLACE FUNCTION pg_temp.cross_pub(
    payload bytea, k text, opts text DEFAULT '')
RETURNS text LANGUAGE plpgsql AS $$
DECLARE
    ct bytea;
    pt bytea;
BEGIN
    ct := pgp_pub_encrypt_bytea(payload, pg_temp.key(k), opts);
    pt := ref.pgp_pub_decrypt_bytea(ct, pg_temp.secret(k), pg_temp.pass(k), opts);
    IF pt IS DISTINCT FROM payload THEN
        RETURN 'ours -> contrib: plaintext mismatch';
    END IF;

    ct := ref.pgp_pub_encrypt_bytea(payload, pg_temp.key(k), opts);
    pt := pgp_pub_decrypt_bytea(ct, pg_temp.secret(k), pg_temp.pass(k), opts);
    IF pt IS DISTINCT FROM payload THEN
        RETURN 'contrib -> ours: plaintext mismatch';
    END IF;

    RETURN NULL;
END
$$;

CREATE OR REPLACE FUNCTION pg_temp.cross_text(
    payload text, k text, opts text DEFAULT '')
RETURNS text LANGUAGE plpgsql AS $$
DECLARE
    ct bytea;
    pt text;
BEGIN
    ct := pgp_pub_encrypt(payload, pg_temp.key(k), opts);
    pt := ref.pgp_pub_decrypt(ct, pg_temp.secret(k), pg_temp.pass(k), opts);
    IF pt IS DISTINCT FROM payload THEN
        RETURN 'ours -> contrib: plaintext mismatch';
    END IF;

    ct := ref.pgp_pub_encrypt(payload, pg_temp.key(k), opts);
    pt := pgp_pub_decrypt(ct, pg_temp.secret(k), pg_temp.pass(k), opts);
    IF pt IS DISTINCT FROM payload THEN
        RETURN 'contrib -> ours: plaintext mismatch';
    END IF;

    RETURN NULL;
END
$$;

CREATE OR REPLACE FUNCTION pg_temp.outcome(impl text, fn text, args text)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE
    res text;
BEGIN
    EXECUTE format('SELECT %I.%I(%s)', impl, fn, args) INTO res;
    RETURN 'ok';
EXCEPTION WHEN OTHERS THEN
    RETURN SQLSTATE || ': ' || SQLERRM;
END
$$;

DO $diff$
DECLARE
    checked int := 0;
    failures text[] := '{}';
    res text;
    k record;
    payload bytea;
    opts text;
    option_list text[] := ARRAY[
        '',
        'cipher-algo=aes128',
        'cipher-algo=aes192',
        'cipher-algo=aes256',
        'cipher-algo=3des',
        'cipher-algo=cast5',
        'cipher-algo=bf',
        'compress-algo=1',
        'compress-algo=2',
        'compress-algo=2,compress-level=9',
        'disable-mdc=1',
        'disable-mdc=1,cipher-algo=aes192'
    ];
    payloads bytea[] := ARRAY[
        '\x'::bytea,
        '\x00'::bytea,
        pg_temp.blob(4096)
    ];
BEGIN
    FOR k IN SELECT name FROM keys ORDER BY name LOOP
        FOREACH payload IN ARRAY payloads LOOP
            FOREACH opts IN ARRAY option_list LOOP
                res := pg_temp.cross_pub(payload, k.name, opts);
                checked := checked + 1;
                IF res IS NOT NULL THEN
                    failures := failures || format(
                        '%s %s [%s]: %s', k.name, octet_length(payload), opts, res);
                END IF;
            END LOOP;
        END LOOP;
    END LOOP;

    -- Text mode, including Unicode and CRLF conversion.
    FOREACH opts IN ARRAY ARRAY[
        '', 'cipher-algo=aes256', 'unicode-mode=1', 'convert-crlf=1',
        'unicode-mode=1,convert-crlf=1,compress-algo=1'
    ] LOOP
        res := pg_temp.cross_text('hello, world', 'rsa', opts);
        checked := checked + 1;
        IF res IS NOT NULL THEN
            failures := failures || format('text [%s]: %s', opts, res);
        END IF;

        res := pg_temp.cross_text('привет, мир', 'elgamal', opts);
        checked := checked + 1;
        IF res IS NOT NULL THEN
            failures := failures || format('unicode [%s]: %s', opts, res);
        END IF;
    END LOOP;

    -- Modern curves are a superset of contrib; check ours against itself.
    DECLARE
        curve text;
        cv_pub bytea;
        cv_sec bytea;
    BEGIN
        FOREACH curve IN ARRAY ARRAY['cv25519', 'nistp256', 'nistp384', 'nistp521'] LOOP
            cv_pub := pg_temp.misc(curve || '_pub');
            cv_sec := pg_temp.misc(curve || '_sec');
            FOREACH opts IN ARRAY ARRAY['', 'cipher-algo=aes256', 'compress-algo=2'] LOOP
                res := encode(pgp_pub_decrypt_bytea(
                    pgp_pub_encrypt_bytea(pg_temp.blob(100), cv_pub, opts), cv_sec, '', opts),
                    'hex');
                checked := checked + 1;
                IF res IS DISTINCT FROM encode(pg_temp.blob(100), 'hex') THEN
                    failures := failures || format('%s [%s]: round-trip mismatch', curve, opts);
                END IF;
            END LOOP;
        END LOOP;
    END;

    IF cardinality(failures) > 0 THEN
        RAISE EXCEPTION E'PGP public-key differential: % failure(s) out of % checks\n%',
            cardinality(failures), checked,
            array_to_string(failures[1:25], E'\n');
    END IF;
    RAISE NOTICE 'PGP public-key differential: % cross-checks passed', checked;
END
$diff$;

-- Error and malformed-input parity -----------------------------------------
DO $diff$
DECLARE
    checked int := 0;
    failures text[] := '{}';
    our_out text;
    ref_out text;
    ct_rsa bytea := pgp_pub_encrypt_bytea('\x41'::bytea, pg_temp.key('rsa'));
    ct_prot bytea := pgp_pub_encrypt_bytea('\x41'::bytea, pg_temp.key('rsa-prot'));
    ct_elg_prot bytea := pgp_pub_encrypt_bytea('\x41'::bytea, pg_temp.key('elgamal-prot'));
    ct_elg bytea := pgp_pub_encrypt_bytea('\x41'::bytea, pg_temp.key('elgamal'));
    pkesk bytea := substring(ct_rsa from 1 for 271);
    data bytea := substring(ct_rsa from 272);
    -- Version 4, AES-128, simple S2K/SHA-1, no encrypted session key.
    skesk bytea := decode('c30404070002', 'hex');
    v3_key bytea := decode('ce06030000000001', 'hex');
    unknown_key bytea := decode('b806040000000063', 'hex');
    name text;
    e41 text := format('%L::bytea', '\x41'::bytea);
    esec text := format('%L::bytea', pg_temp.secret('rsa'));
    epub text := format('%L::bytea', pg_temp.key('rsa'));
    two_keys text := format('%L::bytea', pg_temp.key('rsa') || pg_temp.key('rsa'));
BEGIN
    FOR name IN SELECT unnest(ARRAY[
        'encrypt-secret-key', 'decrypt-public-key', 'decrypt-wrong-key',
        'decrypt-wrong-password', 'decrypt-missing-password',
        'decrypt-elgamal-wrong-password', 'encrypt-sign-only', 'encrypt-keyring',
        'encrypt-v3-key', 'encrypt-unknown-algo', 'encrypt-empty-key',
        'decrypt-empty-key', 'decrypt-garbage', 'encrypt-bad-option',
        'encrypt-bad-cipher', 'encrypt-bzip2', 'no-data', 'data-first',
        'data-only', 'skesk-after-pkesk', 'skesk-before-pkesk',
        'trailing-garbage', 'two-pkesk', 'corrupt-pkesk',
        'pkesk-rsa-sign-algo', 'pkesk-trailing-byte-rsa',
        'pkesk-trailing-byte-elgamal', 'key-trailing-garbage'
    ]) LOOP
        IF name = 'encrypt-secret-key' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_encrypt_bytea', e41 || ', ' || esec);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_encrypt_bytea', e41 || ', ' || esec);
        ELSIF name = 'decrypt-public-key' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_rsa) || ', ' || epub);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_rsa) || ', ' || epub);
        ELSIF name = 'decrypt-wrong-key' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_rsa) || ', ' || format('%L::bytea', pg_temp.secret('elgamal')));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_rsa) || ', ' || format('%L::bytea', pg_temp.secret('elgamal')));
        ELSIF name = 'decrypt-wrong-password' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_prot) || ', ' || format('%L::bytea', pg_temp.secret('rsa-prot')) || ', ' || quote_literal('bad'));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_prot) || ', ' || format('%L::bytea', pg_temp.secret('rsa-prot')) || ', ' || quote_literal('bad'));
        ELSIF name = 'decrypt-missing-password' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_prot) || ', ' || format('%L::bytea', pg_temp.secret('rsa-prot')));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_prot) || ', ' || format('%L::bytea', pg_temp.secret('rsa-prot')));
        ELSIF name = 'decrypt-elgamal-wrong-password' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_elg_prot) || ', ' || format('%L::bytea', pg_temp.secret('elgamal-prot')) || ', ' || quote_literal('bad'));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_elg_prot) || ', ' || format('%L::bytea', pg_temp.secret('elgamal-prot')) || ', ' || quote_literal('bad'));
        ELSIF name = 'encrypt-sign-only' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_encrypt_bytea', e41 || ', ' || format('%L::bytea', pg_temp.misc('signonly')));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_encrypt_bytea', e41 || ', ' || format('%L::bytea', pg_temp.misc('signonly')));
        ELSIF name = 'encrypt-keyring' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_encrypt_bytea', e41 || ', ' || two_keys);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_encrypt_bytea', e41 || ', ' || two_keys);
        ELSIF name = 'encrypt-v3-key' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_encrypt_bytea', e41 || ', ' || format('%L::bytea', v3_key));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_encrypt_bytea', e41 || ', ' || format('%L::bytea', v3_key));
        ELSIF name = 'encrypt-unknown-algo' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_encrypt_bytea', e41 || ', ' || format('%L::bytea', unknown_key));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_encrypt_bytea', e41 || ', ' || format('%L::bytea', unknown_key));
        ELSIF name = 'encrypt-empty-key' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_encrypt_bytea', e41 || ', ' || format('%L::bytea', '\x'::bytea));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_encrypt_bytea', e41 || ', ' || format('%L::bytea', '\x'::bytea));
        ELSIF name = 'decrypt-empty-key' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_rsa) || ', ' || format('%L::bytea', '\x'::bytea));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_rsa) || ', ' || format('%L::bytea', '\x'::bytea));
        ELSIF name = 'decrypt-garbage' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', '\xdeadbeef'::bytea) || ', ' || esec);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', '\xdeadbeef'::bytea) || ', ' || esec);
        ELSIF name = 'encrypt-bad-option' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_encrypt_bytea', e41 || ', ' || epub || ', ' || quote_literal('nonsense=1'));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_encrypt_bytea', e41 || ', ' || epub || ', ' || quote_literal('nonsense=1'));
        ELSIF name = 'encrypt-bad-cipher' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_encrypt_bytea', e41 || ', ' || epub || ', ' || quote_literal('cipher-algo=idea'));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_encrypt_bytea', e41 || ', ' || epub || ', ' || quote_literal('cipher-algo=idea'));
        ELSIF name = 'encrypt-bzip2' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_encrypt_bytea', e41 || ', ' || epub || ', ' || quote_literal('compress-algo=3'));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_encrypt_bytea', e41 || ', ' || epub || ', ' || quote_literal('compress-algo=3'));
        ELSIF name = 'no-data' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', pkesk) || ', ' || esec);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', pkesk) || ', ' || esec);
        ELSIF name = 'data-first' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', data || pkesk) || ', ' || esec);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', data || pkesk) || ', ' || esec);
        ELSIF name = 'data-only' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', data) || ', ' || esec);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', data) || ', ' || esec);
        ELSIF name = 'skesk-after-pkesk' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_rsa || skesk) || ', ' || esec);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_rsa || skesk) || ', ' || esec);
        ELSIF name = 'skesk-before-pkesk' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', skesk || ct_rsa) || ', ' || esec);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', skesk || ct_rsa) || ', ' || esec);
        ELSIF name = 'trailing-garbage' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_rsa || '\x00'::bytea) || ', ' || esec);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', ct_rsa || '\x00'::bytea) || ', ' || esec);
        ELSIF name = 'two-pkesk' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', pkesk || ct_rsa) || ', ' || esec);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', pkesk || ct_rsa) || ', ' || esec);
        ELSIF name = 'corrupt-pkesk' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', overlay(ct_rsa placing '\x09'::bytea from 1 for 1)) || ', ' || esec);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', overlay(ct_rsa placing '\x09'::bytea from 1 for 1)) || ', ' || esec);
        ELSIF name = 'pkesk-rsa-sign-algo' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', overlay(ct_rsa placing '\x03'::bytea from 13 for 1)) || ', ' || esec);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', overlay(ct_rsa placing '\x03'::bytea from 13 for 1)) || ', ' || esec);
        ELSIF name = 'pkesk-trailing-byte-rsa' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', pg_temp.pkesk_trailer(ct_rsa)) || ', ' || esec);
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', pg_temp.pkesk_trailer(ct_rsa)) || ', ' || esec);
        ELSIF name = 'pkesk-trailing-byte-elgamal' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_decrypt_bytea', format('%L::bytea', pg_temp.pkesk_trailer(ct_elg)) || ', ' || format('%L::bytea', pg_temp.secret('elgamal')));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_decrypt_bytea', format('%L::bytea', pg_temp.pkesk_trailer(ct_elg)) || ', ' || format('%L::bytea', pg_temp.secret('elgamal')));
        ELSIF name = 'key-trailing-garbage' THEN
            our_out := pg_temp.outcome('public', 'pgp_pub_encrypt_bytea', e41 || ', ' || format('%L::bytea', pg_temp.key('rsa') || '\x00'::bytea));
            ref_out := pg_temp.outcome('ref', 'pgp_pub_encrypt_bytea', e41 || ', ' || format('%L::bytea', pg_temp.key('rsa') || '\x00'::bytea));
        END IF;

        checked := checked + 1;
        IF our_out IS DISTINCT FROM ref_out THEN
            failures := failures || format(
                'error %s: ours=%s contrib=%s', name, our_out, ref_out);
        END IF;
    END LOOP;

    IF cardinality(failures) > 0 THEN
        RAISE EXCEPTION E'PGP public-key differential: % failure(s) out of % checks\n%',
            cardinality(failures), checked,
            array_to_string(failures[1:25], E'\n');
    END IF;
    RAISE NOTICE 'PGP public-key differential: % error checks passed', checked;
END
$diff$;

-- Function catalogue parity -------------------------------------------------
DO $diff$
DECLARE
    ours text;
    ref text;
BEGIN
    SELECT string_agg(format('%s(%s):%s:%s:%s:%s', p.proname,
                             pg_get_function_identity_arguments(p.oid),
                             p.provolatile, p.proisstrict, p.proparallel,
                             pg_get_function_result(p.oid)),
                      E'\n' ORDER BY p.proname, pg_get_function_identity_arguments(p.oid))
      INTO ours
      FROM pg_proc p
     WHERE p.pronamespace = 'public'::regnamespace
       AND p.proname LIKE 'pgp_pub%';

    SELECT string_agg(format('%s(%s):%s:%s:%s:%s', p.proname,
                             pg_get_function_identity_arguments(p.oid),
                             p.provolatile, p.proisstrict, p.proparallel,
                             pg_get_function_result(p.oid)),
                      E'\n' ORDER BY p.proname, pg_get_function_identity_arguments(p.oid))
      INTO ref
      FROM pg_proc p
     WHERE p.pronamespace = 'ref'::regnamespace
       AND p.proname LIKE 'pgp_pub%';

    IF ours IS DISTINCT FROM ref THEN
        RAISE EXCEPTION E'PGP public-key catalogue mismatch\nours:\n%\ncontrib:\n%',
            ours, ref;
    END IF;

    IF ours IS NULL OR array_length(string_to_array(ours, E'\n'), 1) <> 10 THEN
        RAISE EXCEPTION 'PGP public-key catalogue: expected 10 functions, got %', ours;
    END IF;
END
$diff$;

-- pgp_key_id() on key blocks and public-key messages ------------------------
DO $diff$
DECLARE
    k record;
    ct bytea;
    our_id text;
    ref_id text;
BEGIN
    FOR k IN SELECT name FROM key_ids ORDER BY name LOOP
        SELECT id INTO our_id FROM key_ids WHERE name = k.name;
        IF pgp_key_id(pg_temp.pubkey(k.name)) IS DISTINCT FROM our_id THEN
            RAISE EXCEPTION 'pgp_key_id(%): ours=% expected=%',
                k.name, pgp_key_id(pg_temp.pubkey(k.name)), our_id;
        END IF;

        ct := pgp_pub_encrypt_bytea('\x41'::bytea, pg_temp.pubkey(k.name));
        IF pgp_key_id(ct) IS DISTINCT FROM our_id THEN
            RAISE EXCEPTION 'pgp_key_id on our message for %: % expected %',
                k.name, pgp_key_id(ct), our_id;
        END IF;

        -- contrib only knows RSA and ElGamal keys.
        IF k.name IN ('rsa', 'elgamal') THEN
            ref_id := ref.pgp_key_id(pg_temp.key(k.name));
            IF ref_id IS DISTINCT FROM our_id THEN
                RAISE EXCEPTION 'pgp_key_id(%): ours=% contrib=%',
                    k.name, our_id, ref_id;
            END IF;

            ct := ref.pgp_pub_encrypt_bytea('\x41'::bytea, pg_temp.key(k.name));
            IF pgp_key_id(ct) IS DISTINCT FROM our_id THEN
                RAISE EXCEPTION 'pgp_key_id on contrib message for %: % expected %',
                    k.name, pgp_key_id(ct), our_id;
            END IF;
        END IF;
    END LOOP;
END
$diff$;

-- Expect-* notices must not change the result; both sides only warn. --------
DO $diff$
DECLARE
    ct bytea;
    ours bytea;
    refp bytea;
    opts text := 'expect-cipher-algo=aes256,expect-compress-algo=2';
BEGIN
    ct := pgp_pub_encrypt_bytea(pg_temp.blob(64), pg_temp.key('rsa'), 'cipher-algo=aes128');
    ours := pgp_pub_decrypt_bytea(ct, pg_temp.secret('rsa'), '', opts);
    refp := ref.pgp_pub_decrypt_bytea(ct, pg_temp.secret('rsa'), '', opts);
    IF ours IS DISTINCT FROM refp OR ours IS DISTINCT FROM pg_temp.blob(64) THEN
        RAISE EXCEPTION 'expect-* options changed the result';
    END IF;
END
$diff$;
