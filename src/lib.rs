use pgrx::prelude::*;

::pgrx::pg_module_magic!(name, version);

mod digest;
mod error;
mod mac;
mod random;

#[pg_extern(name = "digest", immutable, strict, parallel_safe)]
fn digest_text(data: &str, algorithm: &str) -> Vec<u8> {
    digest::digest_bytes(algorithm, data.as_bytes())
}

#[pg_extern(name = "digest", immutable, strict, parallel_safe)]
fn digest_bytea(data: &[u8], algorithm: &str) -> Vec<u8> {
    digest::digest_bytes(algorithm, data)
}

#[pg_extern(name = "hmac", immutable, strict, parallel_safe)]
fn hmac_text(data: &str, key: &str, algorithm: &str) -> Vec<u8> {
    mac::hmac_bytes(algorithm, key.as_bytes(), data.as_bytes())
}

#[pg_extern(name = "hmac", immutable, strict, parallel_safe)]
fn hmac_bytea(data: &[u8], key: &[u8], algorithm: &str) -> Vec<u8> {
    mac::hmac_bytes(algorithm, key, data)
}

// Catalog parity with contrib.
//
// pgrx emits named arguments (`"data" text`), while contrib declares none
// (`digest(text, text)`). Argument names are visible in `pg_proc.proargnames`
// and `\df`, so recreate the functions with the exact contrib shape. The
// bodies still point at the pgrx-generated wrappers.
//
// `gen_random_uuid()` needs `CREATE OR REPLACE` rather than `DROP`/`CREATE`:
// an unqualified `DROP FUNCTION gen_random_uuid()` resolves to the built-in
// `pg_catalog.gen_random_uuid()`. `CREATE OR REPLACE` looks the function up
// in the creation namespace instead, and also drops the `STRICT` marker that
// pgrx infers for zero-argument functions (contrib has none there).
::pgrx::extension_sql!(
    r#"
DROP FUNCTION digest(text, text);
CREATE FUNCTION digest(text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'digest_text_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION digest(bytea, text);
CREATE FUNCTION digest(bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'digest_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION hmac(text, text, text);
CREATE FUNCTION hmac(text, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'hmac_text_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION hmac(bytea, bytea, text);
CREATE FUNCTION hmac(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'hmac_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION gen_random_bytes(integer);
CREATE FUNCTION gen_random_bytes(integer) RETURNS bytea
AS 'MODULE_PATHNAME', 'gen_random_bytes_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION fips_mode();
CREATE FUNCTION fips_mode() RETURNS boolean
AS 'MODULE_PATHNAME', 'fips_mode_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION gen_random_uuid()
RETURNS uuid
AS 'MODULE_PATHNAME', 'gen_random_uuid_wrapper'
LANGUAGE c /* Rust */
VOLATILE PARALLEL SAFE;
"#,
    name = "contrib_catalog_parity",
    finalize
);

#[cfg(any(test, feature = "pg_test"))]
#[pg_schema]
mod tests {
    use pgrx::prelude::*;

    fn query_text(sql: &str) -> String {
        Spi::get_one::<String>(sql)
            .expect("SPI query failed")
            .expect("query returned NULL")
    }

    const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// `(name, digest("abc"), hmac("what do ya want for nothing?", "Jefe"))`
    ///
    /// The HMAC vectors are the classic "Jefe" test case; SHAKE and MD5-SHA1
    /// values come from OpenSSL 3 through contrib `pgcrypto`.
    const ALGORITHMS: &[(&str, &str, &str)] = &[
        (
            "md5",
            "900150983cd24fb0d6963f7d28e17f72",
            "750c783e6ab0b503eaa86e310a5db738",
        ),
        (
            "sha1",
            "a9993e364706816aba3e25717850c26c9cd0d89d",
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
        ),
        (
            "sha224",
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
            "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44",
        ),
        (
            "sha256",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            "sha384",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7",
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
             8e2240ca5e69e2c78b3239ecfab21649",
        ),
        (
            "sha512",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
             9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        ),
        (
            "sha512-224",
            "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",
            "4a530b31a79ebcce36916546317c45f247d83241dfb818fd37254bde",
        ),
        (
            "sha512-256",
            "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
            "6df7b24630d5ccb2ee335407081a87188c221489768fa2020513b2d593359456",
        ),
        (
            "sha3-224",
            "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
            "7fdb8dd88bd2f60d1b798634ad386811c2cfc85bfaf5d52bbace5e66",
        ),
        (
            "sha3-256",
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            "c7d4072e788877ae3596bbb0da73b887c9171f93095b294ae857fbe2645e1ba5",
        ),
        (
            "sha3-384",
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2\
             98d88cea927ac7f539f1edf228376d25",
            "f1101f8cbf9766fd6764d2ed61903f21ca9b18f57cf3e1a23ca13508a93243ce\
             48c045dc007f26a21b3f5e0e9df4c20a",
        ),
        (
            "sha3-512",
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
            "5a4bfeab6166427c7a3647b747292b8384537cdb89afb3bf5665e4c5e709350b\
             287baec921fd7ca0ee7a0c31d022a95e1fc92ba9d77df883960275beb4e62024",
        ),
        (
            "shake128",
            "5881092dd818bf5cf8a3ddb793fbcba7",
            "1741b9bbfaa6568767bd77608b16e0a2",
        ),
        (
            "shake256",
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739",
            "d78201873c81f985d872d727e31bd5ab67f05ccbfc91004f9cbd4a01ae9b5adb",
        ),
        (
            "blake2b512",
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
            "6ff884f8ddc2a6586b3c98a4cd6ebdf14ec10204b6710073eb5865ade37a2643\
             b8807c1335d107ecdb9ffeaeb6828c4625ba172c66379efcd222c2de11727ab4",
        ),
        (
            "blake2s256",
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
            "90b6281e2f3038c9056af0b4a7e763cae6fe5d9eb4386a0ec95237890c104ff0",
        ),
        (
            "sm3",
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
            "2e87f1d16862e6d964b50a5200bf2b10b764faa9680a296a2405f24bec39f882",
        ),
        (
            "ripemd160",
            "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
            "dda6c0213a485a9e24f4742064a7f033b43c4069",
        ),
        (
            "md5-sha1",
            "900150983cd24fb0d6963f7d28e17f72\
             a9993e364706816aba3e25717850c26c9cd0d89d",
            "72bbc5192c8aaa528f4e092f61897b8f46f1125f\
             faaad9d2ee3d3a71a5ac2383f54ce26e",
        ),
    ];

    #[pg_test]
    fn digest_known_answers() {
        for (algorithm, expected, _) in ALGORITHMS {
            let sql = format!("SELECT encode(digest('abc', '{algorithm}'), 'hex')");
            assert_eq!(query_text(&sql), *expected, "digest({algorithm})");
        }
    }

    #[pg_test]
    fn hmac_known_answers() {
        for (algorithm, _, expected) in ALGORITHMS {
            let sql = format!(
                "SELECT encode(hmac('what do ya want for nothing?', 'Jefe', '{algorithm}'), 'hex')"
            );
            assert_eq!(query_text(&sql), *expected, "hmac({algorithm})");
        }
    }

    #[pg_test]
    fn digest_bytea_overload() {
        assert_eq!(
            query_text("SELECT encode(digest('abc'::bytea, 'sha256'), 'hex')"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[pg_test]
    fn hmac_bytea_overload() {
        assert_eq!(
            query_text(
                "SELECT encode(hmac('what do ya want for nothing?'::bytea, 'Jefe'::bytea, 'sha256'), 'hex')"
            ),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[pg_test]
    fn digest_empty_input() {
        assert_eq!(
            query_text("SELECT encode(digest('', 'sha256'), 'hex')"),
            SHA256_EMPTY
        );
    }

    #[pg_test]
    fn digest_names_are_case_insensitive() {
        assert_eq!(
            query_text("SELECT encode(digest('abc', 'SHA256'), 'hex')"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[pg_test]
    fn digest_openssl_aliases() {
        let sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        for alias in ["sha-256", "sha2-256", "rsa-sha256"] {
            let sql = format!("SELECT encode(digest('abc', '{alias}'), 'hex')");
            assert_eq!(query_text(&sql), sha256, "digest({alias})");
        }
    }

    #[pg_test]
    #[should_panic(expected = "Cannot use \"nope\": No such hash algorithm")]
    fn digest_unknown_algorithm() {
        let _ = query_text("SELECT encode(digest('abc', 'nope'), 'hex')");
    }

    #[pg_test]
    #[should_panic(expected = "Cannot use \"nope\": No such hash algorithm")]
    fn hmac_unknown_algorithm() {
        let _ = query_text("SELECT encode(hmac('abc', 'key', 'nope'), 'hex')");
    }

    #[pg_test]
    fn strict_null_arguments_return_null() {
        assert_eq!(
            query_text("SELECT (digest(NULL, 'sha256') IS NULL)::text"),
            "true"
        );
        assert_eq!(
            query_text("SELECT (hmac('abc', NULL, 'sha256') IS NULL)::text"),
            "true"
        );
    }

    #[pg_test]
    fn gen_random_bytes_length() {
        assert_eq!(
            query_text("SELECT octet_length(gen_random_bytes(16))::text"),
            "16"
        );
    }

    #[pg_test]
    #[should_panic(expected = "Length not in range")]
    fn gen_random_bytes_rejects_zero() {
        let _ = query_text("SELECT gen_random_bytes(0)::text");
    }

    #[pg_test]
    #[should_panic(expected = "Length not in range")]
    fn gen_random_bytes_rejects_oversized() {
        let _ = query_text("SELECT gen_random_bytes(1025)::text");
    }

    #[pg_test]
    fn gen_random_uuid_is_v4() {
        assert_eq!(
            query_text(
                "SELECT (gen_random_uuid()::text ~ \
                 '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')::text"
            ),
            "true"
        );
    }

    #[pg_test]
    fn gen_random_uuid_is_not_strict() {
        assert_eq!(
            query_text(
                "SELECT proisstrict::text FROM pg_proc \
                 WHERE proname = 'gen_random_uuid' \
                 AND pronamespace = 'public'::regnamespace"
            ),
            "false"
        );
    }

    #[pg_test]
    fn fips_mode_is_false() {
        assert_eq!(query_text("SELECT fips_mode()::text"), "false");
    }
}

#[cfg(test)]
pub mod pg_test {
    pub fn setup(_options: Vec<&str>) {}

    #[must_use]
    pub fn postgresql_conf_options() -> Vec<&'static str> {
        vec![]
    }
}
