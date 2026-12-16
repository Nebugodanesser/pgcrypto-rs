\set ON_ERROR_STOP on

-- Cross-compatibility checks for the symmetric PGP functions.
--
-- Every case encrypts with one implementation and decrypts with the other, in
-- both directions, and requires the plaintext to come back unchanged.  The
-- error block then compares the SQLSTATE and message of both implementations
-- for a corpus of malformed packets and invalid options.
--
-- Expects `pgcrypto` (Rust) in `public` and `pgcrypto_contrib` in `ref`.

-- Both libraries define pgcrypto.builtin_crypto_enabled in _PG_init(), so
-- load the contrib alias first: the Rust library then keeps contrib's
-- definition instead of failing with "attempt to redefine parameter".
LOAD 'pgcrypto_contrib';
LOAD 'pgcrypto';

CREATE OR REPLACE FUNCTION pg_temp.blob(n int) RETURNS bytea
LANGUAGE sql IMMUTABLE AS $$
    SELECT decode(
        substr(repeat('00112233445566778899aabbccddeeff', n / 16 + 1), 1, n * 2),
        'hex')
$$;

-- One cross-check: ours -> contrib and contrib -> ours.
CREATE OR REPLACE FUNCTION pg_temp.cross(payload bytea, opts text, pass text DEFAULT 'pw')
RETURNS text LANGUAGE plpgsql AS $$
DECLARE
    ct bytea;
    pt bytea;
BEGIN
    ct := pgp_sym_encrypt_bytea(payload, pass, opts);
    pt := ref.pgp_sym_decrypt_bytea(ct, pass, opts);
    IF pt IS DISTINCT FROM payload THEN
        RETURN 'ours -> contrib: plaintext mismatch';
    END IF;

    ct := ref.pgp_sym_encrypt_bytea(payload, pass, opts);
    pt := pgp_sym_decrypt_bytea(ct, pass, opts);
    IF pt IS DISTINCT FROM payload THEN
        RETURN 'contrib -> ours: plaintext mismatch';
    END IF;

    RETURN NULL;
END
$$;

CREATE OR REPLACE FUNCTION pg_temp.decrypt_outcome(impl text, ct bytea, opts text, pass text)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE
    pt bytea;
BEGIN
    IF impl = 'ref' THEN
        pt := ref.pgp_sym_decrypt_bytea(ct, pass, opts);
    ELSE
        pt := pgp_sym_decrypt_bytea(ct, pass, opts);
    END IF;
    RETURN 'OK ' || coalesce(encode(pt, 'hex'), '<NULL>');
EXCEPTION WHEN others THEN
    RETURN SQLSTATE || ' ' || SQLERRM;
END
$$;

CREATE OR REPLACE FUNCTION pg_temp.encrypt_outcome(impl text, payload bytea, opts text, pass text)
RETURNS text LANGUAGE plpgsql AS $$
BEGIN
    IF impl = 'ref' THEN
        PERFORM ref.pgp_sym_encrypt_bytea(payload, pass, opts);
    ELSE
        PERFORM pgp_sym_encrypt_bytea(payload, pass, opts);
    END IF;
    RETURN 'OK';
EXCEPTION WHEN others THEN
    RETURN SQLSTATE || ' ' || SQLERRM;
END
$$;

DO $diff$
DECLARE
    ciphers text[] := ARRAY['aes128', 'aes192', 'aes256', '3des', 'cast5', 'bf'];
    digests text[] := ARRAY['md5', 'sha1', 'ripemd160', 'sha256', 'sha384', 'sha512'];
    modes int[] := ARRAY[0, 1, 3];
    s2k_ciphers text[] := ARRAY['aes128', 'aes192', 'aes256', '3des', 'cast5', 'bf'];
    sizes int[] := ARRAY[0, 1, 15, 16, 17, 63, 64, 65, 255, 1000, 100000];

    failures text[] := ARRAY[]::text[];
    checked int := 0;
    c text;
    d text;
    m int;
    n int;
    opts text;
    payload bytea;
    problem text;

    ct bytea;
    our_out text;
    ref_out text;

    name text;
    pass text;
BEGIN
    -- Every cipher, every S2K mode, several payload sizes.
    FOREACH c IN ARRAY ciphers LOOP
        FOREACH m IN ARRAY modes LOOP
            FOREACH n IN ARRAY sizes LOOP
                opts := 'cipher-algo=' || c || ',s2k-mode=' || m;
                payload := pg_temp.blob(n);
                problem := pg_temp.cross(payload, opts);
                checked := checked + 1;
                IF problem IS NOT NULL THEN
                    failures := failures || format('%s size %s: %s', opts, n, problem);
                END IF;
            END LOOP;
        END LOOP;
    END LOOP;

    -- Every S2K digest, in every mode.
    FOREACH d IN ARRAY digests LOOP
        FOREACH m IN ARRAY modes LOOP
            FOREACH n IN ARRAY ARRAY[0, 17, 1000] LOOP
                opts := format('cipher-algo=aes128,s2k-mode=%s,s2k-digest-algo=%s', m, d);
                payload := pg_temp.blob(n);
                problem := pg_temp.cross(payload, opts);
                checked := checked + 1;
                IF problem IS NOT NULL THEN
                    failures := failures || format('%s size %s: %s', opts, n, problem);
                END IF;
            END LOOP;
        END LOOP;
    END LOOP;

    -- Compression, including level 0 and level 9.
    FOREACH opts IN ARRAY ARRAY[
        'compress-algo=1',
        'compress-algo=2',
        'compress-algo=1,compress-level=0',
        'compress-algo=1,compress-level=9',
        'compress-algo=2,compress-level=9'
    ] LOOP
        FOREACH c IN ARRAY ciphers LOOP
            FOREACH n IN ARRAY ARRAY[0, 17, 5000] LOOP
                payload := pg_temp.blob(n);
                problem := pg_temp.cross(
                    payload, format('cipher-algo=%s,%s', c, opts));
                checked := checked + 1;
                IF problem IS NOT NULL THEN
                    failures := failures || format('%s %s size %s: %s', c, opts, n, problem);
                END IF;
            END LOOP;
        END LOOP;
    END LOOP;

    -- Option quirks: MDC off, session key, CRLF conversion, and combinations.
    FOREACH opts IN ARRAY ARRAY[
        'disable-mdc=1',
        'sess-key=1',
        'sess-key=1,disable-mdc=1',
        'convert-crlf=1'
    ] LOOP
        FOREACH c IN ARRAY ciphers LOOP
            FOREACH n IN ARRAY ARRAY[17, 1000] LOOP
                payload := pg_temp.blob(n);
                problem := pg_temp.cross(
                    payload, format('cipher-algo=%s,%s', c, opts));
                checked := checked + 1;
                IF problem IS NOT NULL THEN
                    failures := failures || format('%s %s size %s: %s', c, opts, n, problem);
                END IF;
            END LOOP;
        END LOOP;
    END LOOP;

    -- `sess-key=1` lets the S2K cipher differ from the data cipher.  contrib
    -- reshapes the derived key for every data cipher, which is easy to get
    -- wrong for mismatched key sizes.
    FOREACH c IN ARRAY s2k_ciphers LOOP
        FOREACH d IN ARRAY ARRAY['aes128', 'aes256', '3des', 'bf'] LOOP
            opts := format(
                'cipher-algo=%s,s2k-cipher-algo=%s,sess-key=1', d, c);
            payload := pg_temp.blob(100);
            problem := pg_temp.cross(payload, opts);
            checked := checked + 1;
            IF problem IS NOT NULL THEN
                failures := failures || format('%s: %s', opts, problem);
            END IF;
        END LOOP;
    END LOOP;

    -- Text mode, including `unicode-mode` and CRLF conversion.
    FOREACH opts IN ARRAY ARRAY[
        'unicode-mode=1',
        'convert-crlf=1',
        'unicode-mode=1,convert-crlf=1'
    ] LOOP
        ct := pgp_sym_encrypt(E'line1\nline2\r\nПривет', 'pw', opts);
        IF ref.pgp_sym_decrypt(ct, 'pw', opts) IS DISTINCT FROM E'line1\nline2\r\nПривет' THEN
            failures := failures || format('text ours -> contrib %s: mismatch', opts);
        END IF;
        ct := ref.pgp_sym_encrypt(E'line1\nline2\r\nПривет', 'pw', opts);
        IF pgp_sym_decrypt(ct, 'pw', opts) IS DISTINCT FROM E'line1\nline2\r\nПривет' THEN
            failures := failures || format('text contrib -> ours %s: mismatch', opts);
        END IF;
        checked := checked + 2;
    END LOOP;

    -- Binary data must fail text decryption identically in both.
    ct := pgp_sym_encrypt_bytea(decode('00ff00ff', 'hex'), 'pw', '');
    ref_out := pg_temp.decrypt_outcome('ref', ct, '', 'pw');
    our_out := pg_temp.decrypt_outcome('ours', ct, '', 'pw');
    checked := checked + 1;
    IF our_out <> ref_out THEN
        failures := failures || format(
            'binary as text: ours=%s contrib=%s', our_out, ref_out);
    END IF;

    -- Error parity: mutations of a valid packet plus invalid options.
    ct := pgp_sym_encrypt_bytea(pg_temp.blob(64), 'pw', '');

    FOR name, pass IN
        SELECT * FROM (VALUES
            ('garbage',        'pw'),
            ('truncated',      'pw'),
            ('truncated-half', 'pw'),
            ('trailing-byte',  'pw'),
            ('doubled-packet', 'pw'),
            ('empty-packet',   'pw'),
            ('wrong-key',      'wrong'),
            ('empty-key',      ''),
            ('bad-option',     'pw'),
            ('bad-s2k-mode',   'pw'),
            ('twofish',        'pw'),
            ('unknown-digest', 'pw'),
            ('bzip2',          'pw'),
            ('cve-2026-14663', 'wrong key'),
            ('cve-2026-14663-ignore', 'wrong key')
        ) AS t(name, pass)
    LOOP
        our_out := NULL;
        ref_out := NULL;

        IF name = 'garbage' THEN
            our_out := pg_temp.decrypt_outcome('ours', decode('deadbeef', 'hex'), '', pass);
            ref_out := pg_temp.decrypt_outcome('ref',  decode('deadbeef', 'hex'), '', pass);
        ELSIF name = 'truncated' THEN
            our_out := pg_temp.decrypt_outcome('ours', substr(ct, 1, length(ct) - 1), '', pass);
            ref_out := pg_temp.decrypt_outcome('ref',  substr(ct, 1, length(ct) - 1), '', pass);
        ELSIF name = 'truncated-half' THEN
            our_out := pg_temp.decrypt_outcome('ours', substr(ct, 1, length(ct) / 2), '', pass);
            ref_out := pg_temp.decrypt_outcome('ref',  substr(ct, 1, length(ct) / 2), '', pass);
        ELSIF name = 'trailing-byte' THEN
            our_out := pg_temp.decrypt_outcome('ours', ct || '\x00'::bytea, '', pass);
            ref_out := pg_temp.decrypt_outcome('ref',  ct || '\x00'::bytea, '', pass);
        ELSIF name = 'doubled-packet' THEN
            our_out := pg_temp.decrypt_outcome('ours', ct || ct, '', pass);
            ref_out := pg_temp.decrypt_outcome('ref',  ct || ct, '', pass);
        ELSIF name = 'empty-packet' THEN
            our_out := pg_temp.decrypt_outcome('ours', '\x'::bytea, '', pass);
            ref_out := pg_temp.decrypt_outcome('ref',  '\x'::bytea, '', pass);
        ELSIF name = 'wrong-key' THEN
            our_out := pg_temp.decrypt_outcome('ours', ct, '', 'wrong');
            ref_out := pg_temp.decrypt_outcome('ref',  ct, '', 'wrong');
        ELSIF name = 'empty-key' THEN
            our_out := pg_temp.encrypt_outcome('ours', pg_temp.blob(8), '', '');
            ref_out := pg_temp.encrypt_outcome('ref',  pg_temp.blob(8), '', '');
        ELSIF name = 'bad-option' THEN
            our_out := pg_temp.encrypt_outcome('ours', pg_temp.blob(8), 'nosuch-option=1', pass);
            ref_out := pg_temp.encrypt_outcome('ref',  pg_temp.blob(8), 'nosuch-option=1', pass);
        ELSIF name = 'bad-s2k-mode' THEN
            our_out := pg_temp.decrypt_outcome('ours', set_byte(ct, 4, 2), '', pass);
            ref_out := pg_temp.decrypt_outcome('ref',  set_byte(ct, 4, 2), '', pass);
        ELSIF name = 'twofish' THEN
            our_out := pg_temp.decrypt_outcome('ours', set_byte(ct, 3, 10), '', pass);
            ref_out := pg_temp.decrypt_outcome('ref',  set_byte(ct, 3, 10), '', pass);
        ELSIF name = 'unknown-digest' THEN
            our_out := pg_temp.decrypt_outcome('ours', set_byte(ct, 5, 7), '', pass);
            ref_out := pg_temp.decrypt_outcome('ref',  set_byte(ct, 5, 7), '', pass);
        ELSIF name = 'bzip2' THEN
            our_out := pg_temp.encrypt_outcome('ours', pg_temp.blob(8), 'compress-algo=3', pass);
            ref_out := pg_temp.encrypt_outcome('ref',  pg_temp.blob(8), 'compress-algo=3', pass);
        ELSIF name IN ('cve-2026-14663', 'cve-2026-14663-ignore') THEN
            -- CVE-2026-14663: a message written by an OpenSSL build that did
            -- not actually support Blowfish.  With Blowfish available both
            -- implementations report corrupt data, with or without the
            -- recovery option.
            our_out := pg_temp.decrypt_outcome('ours', dearmor($armor$
-----BEGIN PGP MESSAGE-----

ww0EBAMC8wIKbtvzJtxi0jABUleCwFJWGCkYKcsNdABqdtXaU2VjcmV0LtMUlnPH3A2QBmZrcucm
1GPb/s2Bkdg=
=6aqD
-----END PGP MESSAGE-----
$armor$), CASE WHEN name LIKE '%-ignore' THEN 'ignore-cipher-failure=1' ELSE '' END, pass);
            ref_out := pg_temp.decrypt_outcome('ref', dearmor($armor$
-----BEGIN PGP MESSAGE-----

ww0EBAMC8wIKbtvzJtxi0jABUleCwFJWGCkYKcsNdABqdtXaU2VjcmV0LtMUlnPH3A2QBmZrcucm
1GPb/s2Bkdg=
=6aqD
-----END PGP MESSAGE-----
$armor$), CASE WHEN name LIKE '%-ignore' THEN 'ignore-cipher-failure=1' ELSE '' END, pass);
        END IF;

        checked := checked + 1;
        IF our_out IS DISTINCT FROM ref_out THEN
            failures := failures || format(
                'error %s: ours=%s contrib=%s', name, our_out, ref_out);
        END IF;
    END LOOP;

    IF cardinality(failures) > 0 THEN
        RAISE EXCEPTION E'PGP differential: % failure(s) out of % checks\n%',
            cardinality(failures), checked,
            array_to_string(failures[1:25], E'\n');
    END IF;
    RAISE NOTICE 'PGP differential: % cross-checks passed', checked;
END
$diff$;
