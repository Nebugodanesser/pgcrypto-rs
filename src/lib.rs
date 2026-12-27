use pgrx::prelude::*;
use zeroize::{Zeroize, Zeroizing};

::pgrx::pg_module_magic!(name, version);

/// `_PG_init()`: contrib defines `pgcrypto.builtin_crypto_enabled` when the
/// library is loaded, before any SQL function can consult it.
#[pg_guard]
pub extern "C-unwind" fn _PG_init() {
    guc::init();
}

mod armor;
mod compat;
mod crypt;
mod digest;
mod error;
mod guc;
mod mac;
mod name;
mod pgp;
mod random;
mod symmetric;

/// Panic-free entry points used by the cargo-fuzz targets. They are hidden
/// from SQL and from normal builds.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzz {
    pub fn verify_message(message: &[u8], key: &[u8]) {
        let _ = crate::pgp::verify_message(message, key);
    }

    pub fn verify_detached(data: &[u8], signature: &[u8], key: &[u8]) {
        let _ = crate::pgp::verify_detached(data, signature, key);
    }

    pub fn verify_message_unified(
        message: &[u8],
        key: &[u8],
        at_time: i64,
        trust_anchors: &[Option<&str>],
    ) {
        let _ = crate::pgp::verify_message_unified(
            message,
            key,
            at_time,
            trust_anchors.iter().copied(),
        );
    }

    pub fn verify_detached_unified(
        data: &[u8],
        signature: &[u8],
        key: &[u8],
        at_time: i64,
        trust_anchors: &[Option<&str>],
    ) {
        let _ = crate::pgp::verify_detached_unified(
            data,
            signature,
            key,
            at_time,
            trust_anchors.iter().copied(),
        );
    }

    pub fn parse_detached_signature(signature: &[u8]) -> bool {
        crate::pgp::fuzz_parse_detached_signature(signature)
    }

    pub fn parse_key_block(key: &[u8]) -> bool {
        crate::pgp::fuzz_parse_key_block(key)
    }

    pub fn key_status(key: &[u8], at_time: i64) -> bool {
        crate::pgp::fuzz_key_status(key, at_time)
    }

    pub fn key_status_v6(key: &[u8], at_time: i64) -> bool {
        crate::pgp::fuzz_key_status_v6(key, at_time)
    }

    pub fn sym_decrypt(data: &[u8], passphrase: &[u8], options: Option<&[u8]>, text_mode: bool) {
        let mut notice = |_message: &str| {};
        let _ = crate::pgp::sym_decrypt(data, passphrase, options, text_mode, &mut notice);
    }

    pub fn pub_decrypt(
        data: &[u8],
        key: &[u8],
        password: Option<&[u8]>,
        options: Option<&[u8]>,
        text_mode: bool,
    ) {
        let mut notice = |_message: &str| {};
        let _ = crate::pgp::pub_decrypt(data, key, password, options, text_mode, &mut notice);
    }

    pub fn sym_decrypt_unified(
        data: &[u8],
        passphrase: &[u8],
        options: Option<&[u8]>,
        text_mode: bool,
    ) {
        let mut notice = |_message: &str| {};
        let _ =
            crate::pgp::fuzz_sym_decrypt_unified(data, passphrase, options, text_mode, &mut notice);
    }

    pub fn pub_encrypt_unified(data: &[u8], key: &[u8], options: Option<&[u8]>, text_mode: bool) {
        let _ = crate::pgp::pub_encrypt_unified(data, key, options, text_mode);
    }

    pub fn pub_decrypt_unified(
        data: &[u8],
        key: &[u8],
        password: Option<&[u8]>,
        options: Option<&[u8]>,
        text_mode: bool,
    ) {
        let mut notice = |_message: &str| {};
        let _ =
            crate::pgp::pub_decrypt_unified(data, key, password, options, text_mode, &mut notice);
    }

    pub fn armor(data: &[u8]) {
        let encoded = crate::armor::encode(data, &[]);
        let _ = crate::armor::decode(encoded.as_bytes());
        let _ = crate::armor::extract_headers(encoded.as_bytes());
        let _ = crate::armor::decode(data);
        let _ = crate::armor::extract_headers(data);
    }

    /// Decode a fixture armor block with rPGP's reader. Unlike the frozen
    /// contrib-compatible `dearmor()` SQL function, this accepts the CRC-less
    /// blocks in RFC 9580 Appendix A (for example A.4), which fuzz targets
    /// include only to obtain the raw key bytes.
    pub fn armor_decode(data: &[u8]) -> Option<Vec<u8>> {
        let mut dearmor = ::pgp::armor::Dearmor::new(data);
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut dearmor, &mut bytes).ok()?;
        Some(bytes)
    }
}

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

#[pg_extern(immutable, strict, parallel_safe)]
fn crypt(password: &str, salt: &str) -> String {
    crypt::crypt(password, salt)
}

#[pg_extern(volatile, strict, parallel_safe)]
fn gen_salt(kind: &str) -> String {
    crypt::gen_salt(kind, 0)
}

#[pg_extern(name = "gen_salt", volatile, strict, parallel_safe)]
fn gen_salt_rounds(kind: &str, rounds: i32) -> String {
    crypt::gen_salt(kind, rounds)
}

#[pg_extern(immutable, strict, parallel_safe)]
fn encrypt(data: &[u8], key: &[u8], cipher_type: &str) -> Vec<u8> {
    symmetric::encrypt(data, key, cipher_type)
}

#[pg_extern(immutable, strict, parallel_safe)]
fn decrypt(data: &[u8], key: &[u8], cipher_type: &str) -> Vec<u8> {
    symmetric::decrypt(data, key, cipher_type)
}

#[pg_extern(immutable, strict, parallel_safe)]
fn encrypt_iv(data: &[u8], key: &[u8], iv: &[u8], cipher_type: &str) -> Vec<u8> {
    symmetric::encrypt_iv(data, key, iv, cipher_type)
}

#[pg_extern(immutable, strict, parallel_safe)]
fn decrypt_iv(data: &[u8], key: &[u8], iv: &[u8], cipher_type: &str) -> Vec<u8> {
    symmetric::decrypt_iv(data, key, iv, cipher_type)
}

// -- ASCII armor -----------------------------------------------------------

#[pg_extern(immutable, strict, parallel_safe)]
fn armor(data: &[u8]) -> String {
    armor::encode(data, &[])
}

#[pg_extern(name = "armor", immutable, strict, parallel_safe)]
fn armor_with_headers<'a>(
    data: &[u8],
    keys: pgrx::datum::Array<'a, &'a str>,
    values: pgrx::datum::Array<'a, &'a str>,
) -> String {
    armor::encode(data, &header_pairs(keys, values))
}

#[pg_extern(immutable, strict, parallel_safe)]
fn dearmor(data: &str) -> Vec<u8> {
    armor::decode(data.as_bytes()).unwrap_or_else(|| error::corrupt_armor())
}

#[pg_extern(immutable, strict, parallel_safe)]
fn pgp_armor_headers(
    data: &str,
) -> TableIterator<'static, (name!(key, String), name!(value, String))> {
    let headers = armor::extract_headers(data.as_bytes()).unwrap_or_else(|| error::corrupt_armor());
    TableIterator::new(headers)
}

// -- PGP symmetric ---------------------------------------------------------

/// `convert_charset()` through the server's encoding machinery. contrib
/// converts text arguments to/from UTF-8 when `unicode-mode` is set; the
/// conversion is the identity in a UTF-8 database.
fn convert_charset(data: &[u8], from: i32, to: i32) -> Vec<u8> {
    if from == to {
        return data.to_vec();
    }
    unsafe {
        let converted = pgrx::pg_sys::pg_do_encoding_conversion(
            data.as_ptr().cast_mut(),
            data.len() as i32,
            from,
            to,
        );
        if converted == data.as_ptr().cast_mut() {
            return data.to_vec();
        }
        let len = std::ffi::CStr::from_ptr(converted.cast()).to_bytes().len();
        let out = std::slice::from_raw_parts(converted, len).to_vec();
        pgrx::pg_sys::pfree(converted.cast());
        out
    }
}

const PG_UTF8: i32 = pgrx::pg_sys::pg_enc::PG_UTF8 as i32;

/// Validate a text-returning function's result, like contrib's
/// `pg_verifymbstr()` call in `pgp_sym_decrypt_text()`.
///
/// The bytes are returned as-is: the SQL declaration in
/// `contrib_catalog_parity` says the result is `text`, and the database
/// encoding need not be UTF-8.
fn text_result(bytes: Vec<u8>) -> Vec<u8> {
    unsafe {
        pgrx::pg_sys::pg_verifymbstr(bytes.as_ptr().cast(), bytes.len() as i32, false);
    }
    bytes
}

/// Copy a PostgreSQL-owned password/passphrase argument into a zeroizing
/// buffer for the duration of one PGP call so the extension's copy is cleared
/// promptly. PostgreSQL remains responsible for its own argument memory.
fn zeroizing_password_copy(password: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(password.to_vec())
}

fn zeroizing_optional_password(password: Option<&[u8]>) -> Option<Zeroizing<Vec<u8>>> {
    password.map(zeroizing_password_copy)
}

fn pgp_sym_encrypt_inner(
    data: &[u8],
    passphrase: &[u8],
    options: Option<&[u8]>,
    text: bool,
) -> Vec<u8> {
    let passphrase = zeroizing_password_copy(passphrase);
    let unicode = if text {
        pgp::unicode_mode(options).unwrap_or_else(|err| error::pgp(err))
    } else {
        false
    };
    let data = Zeroizing::new(if unicode {
        convert_charset(
            data,
            unsafe { pgrx::pg_sys::GetDatabaseEncoding() },
            PG_UTF8,
        )
    } else {
        data.to_vec()
    });
    pgp::sym_encrypt(&data, passphrase.as_slice(), options, text)
        .unwrap_or_else(|err| error::pgp(err))
}

fn pgp_sym_decrypt_inner(
    data: &[u8],
    passphrase: &[u8],
    options: Option<&[u8]>,
    text: bool,
) -> Vec<u8> {
    let passphrase = zeroizing_password_copy(passphrase);
    let mut notice = |message: &str| {
        ereport!(
            NOTICE,
            PgSqlErrorCode::ERRCODE_SUCCESSFUL_COMPLETION,
            message.to_string()
        );
    };
    let mut decrypted = pgp::sym_decrypt(data, passphrase.as_slice(), options, text, &mut notice)
        .unwrap_or_else(|err| error::pgp(err));
    if text && decrypted.unicode {
        let converted = convert_charset(&decrypted.data, PG_UTF8, unsafe {
            pgrx::pg_sys::GetDatabaseEncoding()
        });
        decrypted.data.zeroize();
        converted
    } else {
        decrypted.data
    }
}

// The arguments are declared as byte slices because `text` is not required to
// be UTF-8 (and often is not, in a non-UTF-8 database); the final
// `contrib_catalog_parity` block restores contrib's exact SQL signatures.

#[pg_extern(volatile, strict, parallel_safe)]
fn pgp_sym_encrypt(data: &[u8], passphrase: &[u8]) -> Vec<u8> {
    pgp_sym_encrypt_inner(data, passphrase, None, true)
}

#[pg_extern(name = "pgp_sym_encrypt", volatile, strict, parallel_safe)]
fn pgp_sym_encrypt_options(data: &[u8], passphrase: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_sym_encrypt_inner(data, passphrase, Some(options), true)
}

#[pg_extern(volatile, strict, parallel_safe)]
fn pgp_sym_encrypt_bytea(data: &[u8], passphrase: &[u8]) -> Vec<u8> {
    pgp_sym_encrypt_inner(data, passphrase, None, false)
}

#[pg_extern(name = "pgp_sym_encrypt_bytea", volatile, strict, parallel_safe)]
fn pgp_sym_encrypt_bytea_options(data: &[u8], passphrase: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_sym_encrypt_inner(data, passphrase, Some(options), false)
}

#[pg_extern(sql = false, immutable, strict, parallel_safe)]
fn pgp_sym_decrypt(data: &[u8], passphrase: &[u8]) -> Vec<u8> {
    text_result(pgp_sym_decrypt_inner(data, passphrase, None, true))
}

#[pg_extern(
    name = "pgp_sym_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_sym_decrypt_options(data: &[u8], passphrase: &[u8], options: &[u8]) -> Vec<u8> {
    text_result(pgp_sym_decrypt_inner(data, passphrase, Some(options), true))
}

#[pg_extern(sql = false, immutable, strict, parallel_safe)]
fn pgp_sym_decrypt_bytea(data: &[u8], passphrase: &[u8]) -> Vec<u8> {
    pgp_sym_decrypt_inner(data, passphrase, None, false)
}

#[pg_extern(
    name = "pgp_sym_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_sym_decrypt_bytea_options(data: &[u8], passphrase: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_sym_decrypt_inner(data, passphrase, Some(options), false)
}

/// Unified SQL 2.4 symmetric decryption path: frozen V4 shapes keep their
/// original behavior, while v6 SKESK/SEIPDv2 and v4 Argon2 SKESK are handled
/// by the additive strict decoders.
fn pgp_sym_decrypt_unified_inner(
    data: &[u8],
    passphrase: &[u8],
    options: Option<&[u8]>,
    text: bool,
) -> Vec<u8> {
    let passphrase = zeroizing_password_copy(passphrase);
    let mut notice = |message: &str| {
        ereport!(
            NOTICE,
            PgSqlErrorCode::ERRCODE_SUCCESSFUL_COMPLETION,
            message.to_string()
        );
    };
    let mut decrypted =
        pgp::sym_decrypt_unified(data, passphrase.as_slice(), options, text, &mut notice)
            .unwrap_or_else(|err| error::pgp(err));
    if text && decrypted.unicode {
        let converted = convert_charset(&decrypted.data, PG_UTF8, unsafe {
            pgrx::pg_sys::GetDatabaseEncoding()
        });
        decrypted.data.zeroize();
        converted
    } else {
        decrypted.data
    }
}

#[pg_extern(
    name = "pgp_sym_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_sym_decrypt_unified(data: &[u8], passphrase: &[u8]) -> Vec<u8> {
    text_result(pgp_sym_decrypt_unified_inner(data, passphrase, None, true))
}

#[pg_extern(
    name = "pgp_sym_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_sym_decrypt_options_unified(data: &[u8], passphrase: &[u8], options: &[u8]) -> Vec<u8> {
    text_result(pgp_sym_decrypt_unified_inner(
        data,
        passphrase,
        Some(options),
        true,
    ))
}

#[pg_extern(
    name = "pgp_sym_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_sym_decrypt_bytea_unified(data: &[u8], passphrase: &[u8]) -> Vec<u8> {
    pgp_sym_decrypt_unified_inner(data, passphrase, None, false)
}

#[pg_extern(
    name = "pgp_sym_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_sym_decrypt_bytea_options_unified(
    data: &[u8],
    passphrase: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_sym_decrypt_unified_inner(data, passphrase, Some(options), false)
}

// Frozen SQL 1.3-2.3 bind `pgp_key_id` to this V4-only wrapper. Its SQL is
// suppressed so fresh SQL 2.4 installs the unified wrapper instead.
#[pg_extern(sql = false, immutable, strict, parallel_safe)]
fn pgp_key_id(data: &[u8]) -> String {
    pgp::key_id(data)
        .unwrap_or_else(|err| error::pgp(err))
        .as_text()
}

// SQL 2.4 binds `pgp_key_id` to this wrapper, which detects V4/V6 key packets.
#[pg_extern(name = "pgp_key_id", sql = false, immutable, strict, parallel_safe)]
fn pgp_key_id_unified(data: &[u8]) -> String {
    pgp::key_id_unified(data)
        .unwrap_or_else(|err| error::pgp(err))
        .as_text()
}

fn pgp_pub_encrypt_inner(data: &[u8], key: &[u8], options: Option<&[u8]>, text: bool) -> Vec<u8> {
    let unicode = if text {
        pgp::unicode_mode(options).unwrap_or_else(|err| error::pgp(err))
    } else {
        false
    };
    let data = Zeroizing::new(if unicode {
        convert_charset(
            data,
            unsafe { pgrx::pg_sys::GetDatabaseEncoding() },
            PG_UTF8,
        )
    } else {
        data.to_vec()
    });
    pgp::pub_encrypt(&data, key, options, text).unwrap_or_else(|err| error::pgp(err))
}

fn pgp_pub_decrypt_inner(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
    text: bool,
) -> Vec<u8> {
    let password = zeroizing_optional_password(password);
    let password = password.as_ref().map(|password| password.as_slice());
    let mut notice = |message: &str| {
        ereport!(
            NOTICE,
            PgSqlErrorCode::ERRCODE_SUCCESSFUL_COMPLETION,
            message.to_owned()
        );
    };
    let mut decrypted = pgp::pub_decrypt(data, key, password, options, text, &mut notice)
        .unwrap_or_else(|err| error::pgp(err));
    if !text {
        return decrypted.data;
    }
    let data = if decrypted.unicode {
        let converted = convert_charset(&decrypted.data, PG_UTF8, unsafe {
            pgrx::pg_sys::GetDatabaseEncoding()
        });
        decrypted.data.zeroize();
        converted
    } else {
        decrypted.data
    };
    text_result(data)
}

#[pg_extern(sql = false, volatile, strict, parallel_safe)]
fn pgp_pub_encrypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_inner(data, key, None, true)
}

#[pg_extern(name = "pgp_pub_encrypt", sql = false, volatile, strict, parallel_safe)]
fn pgp_pub_encrypt_options(data: &[u8], key: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_inner(data, key, Some(options), true)
}

#[pg_extern(sql = false, volatile, strict, parallel_safe)]
fn pgp_pub_encrypt_bytea(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_inner(data, key, None, false)
}

#[pg_extern(
    name = "pgp_pub_encrypt_bytea",
    sql = false,
    volatile,
    strict,
    parallel_safe
)]
fn pgp_pub_encrypt_bytea_options(data: &[u8], key: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_inner(data, key, Some(options), false)
}

#[pg_extern(sql = false, immutable, strict, parallel_safe)]
fn pgp_pub_decrypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_inner(data, key, None, None, true)
}

#[pg_extern(
    name = "pgp_pub_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_pub_decrypt_password(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_inner(data, key, Some(password), None, true)
}

#[pg_extern(
    name = "pgp_pub_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_pub_decrypt_options(data: &[u8], key: &[u8], password: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_inner(data, key, Some(password), Some(options), true)
}

#[pg_extern(sql = false, immutable, strict, parallel_safe)]
fn pgp_pub_decrypt_bytea(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_inner(data, key, None, None, false)
}

#[pg_extern(
    name = "pgp_pub_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_pub_decrypt_bytea_password(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_inner(data, key, Some(password), None, false)
}

#[pg_extern(
    name = "pgp_pub_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_pub_decrypt_bytea_options(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_pub_decrypt_inner(data, key, Some(password), Some(options), false)
}

/// Unified SQL 2.4 `pgp_pub_encrypt*()`: V4 bytes remain unchanged while V6
/// recipient keys produce PKESK v6 + SEIPDv2 packets.
fn pgp_pub_encrypt_unified_inner(
    data: &[u8],
    key: &[u8],
    options: Option<&[u8]>,
    text: bool,
) -> Vec<u8> {
    let unicode = if text {
        pgp::unicode_mode(options).unwrap_or_else(|err| error::pgp(err))
    } else {
        false
    };
    let data = Zeroizing::new(if unicode {
        convert_charset(
            data,
            unsafe { pgrx::pg_sys::GetDatabaseEncoding() },
            PG_UTF8,
        )
    } else {
        data.to_vec()
    });
    pgp::pub_encrypt_unified(&data, key, options, text).unwrap_or_else(|err| error::pgp(err))
}

/// Unified SQL 2.4 `pgp_pub_decrypt*()`: dispatches V4/V6 key blocks with the
/// same charset, NOTICE and text-result handling as the frozen V4 wrappers.
fn pgp_pub_decrypt_unified_inner(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
    text: bool,
) -> Vec<u8> {
    let password = zeroizing_optional_password(password);
    let password = password.as_ref().map(|password| password.as_slice());
    let mut notice = |message: &str| {
        ereport!(
            NOTICE,
            PgSqlErrorCode::ERRCODE_SUCCESSFUL_COMPLETION,
            message.to_owned()
        );
    };
    let mut decrypted = pgp::pub_decrypt_unified(data, key, password, options, text, &mut notice)
        .unwrap_or_else(|err| error::pgp(err));
    if !text {
        return decrypted.data;
    }
    let data = if decrypted.unicode {
        let converted = convert_charset(&decrypted.data, PG_UTF8, unsafe {
            pgrx::pg_sys::GetDatabaseEncoding()
        });
        decrypted.data.zeroize();
        converted
    } else {
        decrypted.data
    };
    text_result(data)
}

#[pg_extern(name = "pgp_pub_encrypt", sql = false, volatile, strict, parallel_safe)]
fn pgp_pub_encrypt_unified(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_unified_inner(data, key, None, true)
}

#[pg_extern(name = "pgp_pub_encrypt", sql = false, volatile, strict, parallel_safe)]
fn pgp_pub_encrypt_options_unified(data: &[u8], key: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_unified_inner(data, key, Some(options), true)
}

#[pg_extern(
    name = "pgp_pub_encrypt_bytea",
    sql = false,
    volatile,
    strict,
    parallel_safe
)]
fn pgp_pub_encrypt_bytea_unified(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_unified_inner(data, key, None, false)
}

#[pg_extern(
    name = "pgp_pub_encrypt_bytea",
    sql = false,
    volatile,
    strict,
    parallel_safe
)]
fn pgp_pub_encrypt_bytea_options_unified(data: &[u8], key: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_unified_inner(data, key, Some(options), false)
}

#[pg_extern(
    name = "pgp_pub_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_pub_decrypt_unified(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_unified_inner(data, key, None, None, true)
}

#[pg_extern(
    name = "pgp_pub_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_pub_decrypt_password_unified(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_unified_inner(data, key, Some(password), None, true)
}

#[pg_extern(
    name = "pgp_pub_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_pub_decrypt_options_unified(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_pub_decrypt_unified_inner(data, key, Some(password), Some(options), true)
}

#[pg_extern(
    name = "pgp_pub_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_pub_decrypt_bytea_unified(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_unified_inner(data, key, None, None, false)
}

#[pg_extern(
    name = "pgp_pub_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_pub_decrypt_bytea_password_unified(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_unified_inner(data, key, Some(password), None, false)
}

#[pg_extern(
    name = "pgp_pub_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_pub_decrypt_bytea_options_unified(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_pub_decrypt_unified_inner(data, key, Some(password), Some(options), false)
}

// -- PGP signing and verification (extension-only SQL 2.1) ------------------

fn pgp_sign_inner(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
) -> Vec<u8> {
    let password = zeroizing_optional_password(password);
    let password = password.as_ref().map(|password| password.as_slice());
    pgp::sign_message(data, key, password, options).unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(volatile, strict, parallel_safe)]
fn pgp_sign(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_sign_inner(data, key, None, None)
}

#[pg_extern(name = "pgp_sign", volatile, strict, parallel_safe)]
fn pgp_sign_password(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_sign_inner(data, key, Some(password), None)
}

#[pg_extern(name = "pgp_sign", volatile, strict, parallel_safe)]
fn pgp_sign_options(data: &[u8], key: &[u8], password: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_sign_inner(data, key, Some(password), Some(options))
}

#[pg_extern(volatile, strict, parallel_safe)]
fn pgp_sign_bytea(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_sign_inner(data, key, None, None)
}

#[pg_extern(name = "pgp_sign_bytea", volatile, strict, parallel_safe)]
fn pgp_sign_bytea_password(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_sign_inner(data, key, Some(password), None)
}

#[pg_extern(name = "pgp_sign_bytea", volatile, strict, parallel_safe)]
fn pgp_sign_bytea_options(data: &[u8], key: &[u8], password: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_sign_inner(data, key, Some(password), Some(options))
}

#[pg_extern(immutable, strict, parallel_safe)]
fn pgp_verify(message: &[u8], key: &[u8]) -> Vec<u8> {
    let payload = pgp::verify_message(message, key).unwrap_or_else(|err| error::signing(err));
    text_result(payload)
}

#[pg_extern(immutable, strict, parallel_safe)]
fn pgp_verify_bytea(message: &[u8], key: &[u8]) -> Vec<u8> {
    pgp::verify_message(message, key).unwrap_or_else(|err| error::signing(err))
}

fn pgp_sign_detached_inner(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
) -> Vec<u8> {
    let password = zeroizing_optional_password(password);
    let password = password.as_ref().map(|password| password.as_slice());
    pgp::sign_detached(data, key, password, options).unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(volatile, strict, parallel_safe)]
fn pgp_sign_detached(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_sign_detached_inner(data, key, None, None)
}

#[pg_extern(name = "pgp_sign_detached", volatile, strict, parallel_safe)]
fn pgp_sign_detached_password(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_sign_detached_inner(data, key, Some(password), None)
}

#[pg_extern(name = "pgp_sign_detached", volatile, strict, parallel_safe)]
fn pgp_sign_detached_options(data: &[u8], key: &[u8], password: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_sign_detached_inner(data, key, Some(password), Some(options))
}

#[pg_extern(volatile, strict, parallel_safe)]
fn pgp_sign_detached_bytea(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_sign_detached_inner(data, key, None, None)
}

#[pg_extern(name = "pgp_sign_detached_bytea", volatile, strict, parallel_safe)]
fn pgp_sign_detached_bytea_password(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_sign_detached_inner(data, key, Some(password), None)
}

#[pg_extern(name = "pgp_sign_detached_bytea", volatile, strict, parallel_safe)]
fn pgp_sign_detached_bytea_options(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_sign_detached_inner(data, key, Some(password), Some(options))
}

fn pgp_verify_detached_inner(data: &[u8], signature: &[u8], key: &[u8]) -> bool {
    pgp::verify_detached(data, signature, key).unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(immutable, strict, parallel_safe)]
fn pgp_verify_detached(data: &[u8], signature: &[u8], key: &[u8]) -> bool {
    pgp_verify_detached_inner(data, signature, key)
}

#[pg_extern(immutable, strict, parallel_safe)]
fn pgp_verify_detached_bytea(data: &[u8], signature: &[u8], key: &[u8]) -> bool {
    pgp_verify_detached_inner(data, signature, key)
}

// -- PGP lifecycle-aware signing and verification (extension-only SQL 2.2) --

const PG_EPOCH_OFFSET_MICROS: i64 = 946_684_800_000_000;

fn timestamptz_to_unix_seconds(value: pgrx::datum::TimestampWithTimeZone) -> i64 {
    if !value.is_finite() {
        error::signing(pgp::SignError::InvalidTime);
    }
    // PostgreSQL's TimestampTz counts microseconds since 2000-01-01 UTC;
    // OpenPGP timestamps are Unix seconds since 1970-01-01 UTC.
    let raw: pgrx::pg_sys::TimestampTz = value.into();
    let micros = raw
        .checked_add(PG_EPOCH_OFFSET_MICROS)
        .unwrap_or_else(|| error::signing(pgp::SignError::InvalidTime));
    micros.div_euclid(1_000_000)
}

fn trust_anchors_from_array<'a>(anchors: pgrx::datum::Array<'a, &'a str>) -> Vec<[u8; 20]> {
    let values: Vec<Option<&str>> = anchors.iter().collect();
    pgp::parse_trust_anchors(values).unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(name = "pgp_verify", immutable, strict, parallel_safe)]
fn pgp_verify_at<'a>(
    message: &[u8],
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors = trust_anchors_from_array(trust_anchors);
    let payload = pgp::verify_message_at(message, key, at_time, &anchors)
        .unwrap_or_else(|err| error::signing(err));
    text_result(payload)
}

#[pg_extern(name = "pgp_verify_bytea", immutable, strict, parallel_safe)]
fn pgp_verify_bytea_at<'a>(
    message: &[u8],
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors = trust_anchors_from_array(trust_anchors);
    pgp::verify_message_at(message, key, at_time, &anchors)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(name = "pgp_verify_detached", immutable, strict, parallel_safe)]
fn pgp_verify_detached_at<'a>(
    data: &[u8],
    signature: &[u8],
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> bool {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors = trust_anchors_from_array(trust_anchors);
    pgp::verify_detached_at(data, signature, key, at_time, &anchors)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(name = "pgp_verify_detached_bytea", immutable, strict, parallel_safe)]
fn pgp_verify_detached_bytea_at<'a>(
    data: &[u8],
    signature: &[u8],
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> bool {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors = trust_anchors_from_array(trust_anchors);
    pgp::verify_detached_at(data, signature, key, at_time, &anchors)
        .unwrap_or_else(|err| error::signing(err))
}

// SQL 2.4 binds the lifecycle-aware verification functions to these unified
// V4/V6 wrappers. The frozen SQL 2.2/2.3 scripts keep the V4-only bindings
// above. Anchor strings are passed through raw so the Rust layer can choose
// the 40-hex V4 or 64-hex V6 width from the key packet version.
#[pg_extern(name = "pgp_verify", sql = false, immutable, strict, parallel_safe)]
fn pgp_verify_unified_at<'a>(
    message: &[u8],
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors: Vec<Option<&str>> = trust_anchors.iter().collect();
    let payload = pgp::verify_message_unified(message, key, at_time, anchors)
        .unwrap_or_else(|err| error::signing(err));
    text_result(payload)
}

#[pg_extern(
    name = "pgp_verify_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_verify_bytea_unified_at<'a>(
    message: &[u8],
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors: Vec<Option<&str>> = trust_anchors.iter().collect();
    pgp::verify_message_unified(message, key, at_time, anchors)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(
    name = "pgp_verify_detached",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_verify_detached_unified_at<'a>(
    data: &[u8],
    signature: &[u8],
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> bool {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors: Vec<Option<&str>> = trust_anchors.iter().collect();
    pgp::verify_detached_unified(data, signature, key, at_time, anchors)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(
    name = "pgp_verify_detached_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
fn pgp_verify_detached_bytea_unified_at<'a>(
    data: &[u8],
    signature: &[u8],
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> bool {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors: Vec<Option<&str>> = trust_anchors.iter().collect();
    pgp::verify_detached_unified(data, signature, key, at_time, anchors)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(name = "pgp_sign", volatile, strict, parallel_safe)]
fn pgp_sign_at(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let password = zeroizing_password_copy(password);
    pgp::sign_message_at(data, key, Some(password.as_slice()), Some(options), at_time)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(name = "pgp_sign_bytea", volatile, strict, parallel_safe)]
fn pgp_sign_bytea_at(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let password = zeroizing_password_copy(password);
    pgp::sign_message_at(data, key, Some(password.as_slice()), Some(options), at_time)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(name = "pgp_sign_detached", volatile, strict, parallel_safe)]
fn pgp_sign_detached_at(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let password = zeroizing_password_copy(password);
    pgp::sign_detached_at(data, key, Some(password.as_slice()), Some(options), at_time)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(name = "pgp_sign_detached_bytea", volatile, strict, parallel_safe)]
fn pgp_sign_detached_bytea_at(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let password = zeroizing_password_copy(password);
    pgp::sign_detached_at(data, key, Some(password.as_slice()), Some(options), at_time)
        .unwrap_or_else(|err| error::signing(err))
}

// SQL 2.4 binds the lifecycle-aware signing functions to these unified V4/V6
// wrappers. The frozen SQL 2.2/2.3 scripts keep the V4-only bindings above.
#[pg_extern(name = "pgp_sign", sql = false, volatile, strict, parallel_safe)]
fn pgp_sign_unified_at(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let password = zeroizing_password_copy(password);
    pgp::sign_message_unified_at(data, key, Some(password.as_slice()), Some(options), at_time)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(name = "pgp_sign_bytea", sql = false, volatile, strict, parallel_safe)]
fn pgp_sign_bytea_unified_at(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let password = zeroizing_password_copy(password);
    pgp::sign_message_unified_at(data, key, Some(password.as_slice()), Some(options), at_time)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(
    name = "pgp_sign_detached",
    sql = false,
    volatile,
    strict,
    parallel_safe
)]
fn pgp_sign_detached_unified_at(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let password = zeroizing_password_copy(password);
    pgp::sign_detached_unified_at(data, key, Some(password.as_slice()), Some(options), at_time)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(
    name = "pgp_sign_detached_bytea",
    sql = false,
    volatile,
    strict,
    parallel_safe
)]
fn pgp_sign_detached_bytea_unified_at(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let password = zeroizing_password_copy(password);
    pgp::sign_detached_unified_at(data, key, Some(password.as_slice()), Some(options), at_time)
        .unwrap_or_else(|err| error::signing(err))
}

// -- PGP key-status introspection (extension-only SQL 2.3) ------------------

fn unix_seconds_to_timestamptz(seconds: i64) -> pgrx::datum::TimestampWithTimeZone {
    let micros = seconds
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_sub(PG_EPOCH_OFFSET_MICROS))
        .unwrap_or_else(|| error::signing(pgp::SignError::InvalidTime));
    pgrx::datum::TimestampWithTimeZone::try_from(micros)
        .unwrap_or_else(|_| error::signing(pgp::SignError::InvalidTime))
}

// Frozen SQL 2.3 binds `pgp_key_status` to this V4-only wrapper. Its SQL is
// suppressed so fresh SQL 2.4 installs the unified wrapper instead.
#[pg_extern(sql = false, immutable, strict, parallel_safe)]
#[allow(clippy::type_complexity)]
fn pgp_key_status<'a>(
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> TableIterator<
    'static,
    (
        name!(fingerprint, String),
        name!(key_id, String),
        name!(primary_fingerprint, String),
        name!(is_subkey, bool),
        name!(can_certify, bool),
        name!(can_sign, bool),
        name!(can_encrypt, bool),
        name!(can_authenticate, bool),
        name!(created_at, pgrx::datum::TimestampWithTimeZone),
        name!(expires_at, Option<pgrx::datum::TimestampWithTimeZone>),
        name!(revoked_at, Option<pgrx::datum::TimestampWithTimeZone>),
        name!(trusted, bool),
        name!(valid, bool),
        name!(status, String),
        name!(reason, Option<String>),
    ),
> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors = trust_anchors_from_array(trust_anchors);
    let rows = pgp::key_status(key, at_time, &anchors)
        .unwrap_or_else(|err| error::signing(err))
        .into_iter()
        .map(|row| {
            (
                row.fingerprint,
                row.key_id,
                row.primary_fingerprint,
                row.is_subkey,
                row.can_certify,
                row.can_sign,
                row.can_encrypt,
                row.can_authenticate,
                unix_seconds_to_timestamptz(row.created_at),
                row.expires_at.map(unix_seconds_to_timestamptz),
                row.revoked_at.map(unix_seconds_to_timestamptz),
                row.trusted,
                row.valid,
                row.status.to_owned(),
                row.reason.map(str::to_owned),
            )
        });
    TableIterator::new(rows)
}

// SQL 2.4 binds `pgp_key_status` to this unified wrapper, which detects
// V4/V6 key packets and validates trust anchors for the detected version.
#[pg_extern(name = "pgp_key_status", sql = false, immutable, strict, parallel_safe)]
#[allow(clippy::type_complexity)]
fn pgp_key_status_unified<'a>(
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> TableIterator<
    'static,
    (
        name!(fingerprint, String),
        name!(key_id, String),
        name!(primary_fingerprint, String),
        name!(is_subkey, bool),
        name!(can_certify, bool),
        name!(can_sign, bool),
        name!(can_encrypt, bool),
        name!(can_authenticate, bool),
        name!(created_at, pgrx::datum::TimestampWithTimeZone),
        name!(expires_at, Option<pgrx::datum::TimestampWithTimeZone>),
        name!(revoked_at, Option<pgrx::datum::TimestampWithTimeZone>),
        name!(trusted, bool),
        name!(valid, bool),
        name!(status, String),
        name!(reason, Option<String>),
    ),
> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors: Vec<Option<&str>> = trust_anchors.iter().collect();
    let rows = pgp::key_status_unified(key, at_time, anchors)
        .unwrap_or_else(|err| error::signing(err))
        .into_iter()
        .map(|row| {
            (
                row.fingerprint,
                row.key_id,
                row.primary_fingerprint,
                row.is_subkey,
                row.can_certify,
                row.can_sign,
                row.can_encrypt,
                row.can_authenticate,
                unix_seconds_to_timestamptz(row.created_at),
                row.expires_at.map(unix_seconds_to_timestamptz),
                row.revoked_at.map(unix_seconds_to_timestamptz),
                row.trusted,
                row.valid,
                row.status.to_owned(),
                row.reason.map(str::to_owned),
            )
        });
    TableIterator::new(rows)
}

/// `parse_key_value_arrays()`: validate the header arrays and pair them up.
///
/// `Array::into_array_type()` is used to recover the dimensionality that
/// pgrx's element iterators intentionally hide; the pointer is then handed
/// back to the same array wrapper, so no data is copied or freed twice.
fn header_pairs<'a>(
    keys: pgrx::datum::Array<'a, &'a str>,
    values: pgrx::datum::Array<'a, &'a str>,
) -> Vec<(String, String)> {
    fn restore<'a>(
        array: pgrx::datum::Array<'a, &'a str>,
    ) -> (i32, pgrx::datum::Array<'a, &'a str>) {
        let raw = array.into_array_type();
        // SAFETY: `raw` points at a live ArrayType for the duration of the
        // call, and the reconstructed wrapper reads the same elements.
        let ndim = unsafe { (*raw).ndim };
        let array = unsafe {
            pgrx::datum::Array::from_polymorphic_datum(
                pgrx::pg_sys::Datum::from(raw.cast_mut()),
                false,
                pgrx::pg_sys::TEXTOID,
            )
        }
        .expect("strict array argument is not NULL");
        (ndim, array)
    }

    let (keys_ndim, keys) = restore(keys);
    let (values_ndim, values) = restore(values);
    if keys_ndim > 1 || keys_ndim != values_ndim {
        error::array_subscripts("wrong number of array subscripts");
    }
    if keys_ndim == 0 {
        return Vec::new();
    }

    let keys: Vec<_> = keys.iter().collect();
    let values: Vec<_> = values.iter().collect();
    if keys.len() != values.len() {
        error::array_subscripts("mismatched array dimensions");
    }

    keys.into_iter()
        .zip(values)
        .map(|(key, value)| {
            let Some(key) = key else {
                error::header_null("key");
            };
            let Some(value) = value else {
                error::header_null("value");
            };
            if !key.is_ascii() {
                error::header_non_ascii("key");
            }
            if key.contains(": ") {
                error::header_contains("key", ": ");
            }
            if key.contains('\n') {
                error::header_newlines("key");
            }
            if !value.is_ascii() {
                error::header_non_ascii("value");
            }
            if value.contains('\n') {
                error::header_newlines("value");
            }
            (key.to_owned(), value.to_owned())
        })
        .collect()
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

DROP FUNCTION crypt(text, text);
CREATE FUNCTION crypt(text, text) RETURNS text
AS 'MODULE_PATHNAME', 'crypt_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION gen_salt(text);
CREATE FUNCTION gen_salt(text) RETURNS text
AS 'MODULE_PATHNAME', 'gen_salt_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION gen_salt(text, integer);
CREATE FUNCTION gen_salt(text, integer) RETURNS text
AS 'MODULE_PATHNAME', 'gen_salt_rounds_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION encrypt(bytea, bytea, text);
CREATE FUNCTION encrypt(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'encrypt_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION decrypt(bytea, bytea, text);
CREATE FUNCTION decrypt(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'decrypt_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION encrypt_iv(bytea, bytea, bytea, text);
CREATE FUNCTION encrypt_iv(bytea, bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'encrypt_iv_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION decrypt_iv(bytea, bytea, bytea, text);
CREATE FUNCTION decrypt_iv(bytea, bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'decrypt_iv_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

-- Encryption functions are volatile because of the random session key, salt,
-- IV and prefix; decryption is immutable.
DROP FUNCTION pgp_sym_encrypt(bytea, bytea);
CREATE FUNCTION pgp_sym_encrypt(text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_encrypt_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sym_encrypt(bytea, bytea, bytea);
CREATE FUNCTION pgp_sym_encrypt(text, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_encrypt_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sym_encrypt_bytea(bytea, bytea);
CREATE FUNCTION pgp_sym_encrypt_bytea(bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_encrypt_bytea_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sym_encrypt_bytea(bytea, bytea, bytea);
CREATE FUNCTION pgp_sym_encrypt_bytea(bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_encrypt_bytea_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt(bytea, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt(bytea, text, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt_bytea(bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_bytea_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt_bytea(bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_bytea_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION armor(bytea);
CREATE FUNCTION armor(bytea) RETURNS text
AS 'MODULE_PATHNAME', 'armor_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION armor(bytea, text[], text[]);
CREATE FUNCTION armor(bytea, text[], text[]) RETURNS text
AS 'MODULE_PATHNAME', 'armor_with_headers_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION dearmor(text);
CREATE FUNCTION dearmor(text) RETURNS bytea
AS 'MODULE_PATHNAME', 'dearmor_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

-- The input argument is deliberately unnamed, and `key`/`value` are OUT
-- parameters, matching contrib's `proargnames` of {"",key,value}.
DROP FUNCTION pgp_armor_headers(text);
CREATE FUNCTION pgp_armor_headers(text, OUT key text, OUT value text)
RETURNS SETOF record
AS 'MODULE_PATHNAME', 'pgp_armor_headers_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_key_id(bytea);
CREATE FUNCTION pgp_key_id(bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_key_id_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt(text, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt(text, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_options_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_bytea_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_bytea_options_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_password_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea, text, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_password_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_options_unified_wrapper'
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

// Extension-only SQL 2.1 signing and verification API.
//
// pgrx emits named, bytea-typed overloads for the wrappers; recreate the
// public signatures with unnamed arguments and `text` where the API exposes
// text. The 2.0 catalogue above stays untouched.
::pgrx::extension_sql!(
    r#"
DROP FUNCTION pgp_sign(bytea, bytea);
CREATE FUNCTION pgp_sign(text, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign(bytea, bytea, bytea);
CREATE FUNCTION pgp_sign(text, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_password_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign(bytea, bytea, bytea, bytea);
CREATE FUNCTION pgp_sign(text, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_bytea(bytea, bytea);
CREATE FUNCTION pgp_sign_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_bytea(bytea, bytea, bytea);
CREATE FUNCTION pgp_sign_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_password_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_bytea(bytea, bytea, bytea, bytea);
CREATE FUNCTION pgp_sign_bytea(bytea, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify(bytea, bytea);
CREATE FUNCTION pgp_verify(bytea, bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_verify_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify_bytea(bytea, bytea);
CREATE FUNCTION pgp_verify_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_verify_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached(bytea, bytea);
CREATE FUNCTION pgp_sign_detached(text, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached(bytea, bytea, bytea);
CREATE FUNCTION pgp_sign_detached(text, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_password_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached(bytea, bytea, bytea, bytea);
CREATE FUNCTION pgp_sign_detached(text, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached_bytea(bytea, bytea);
CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached_bytea(bytea, bytea, bytea);
CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_password_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached_bytea(bytea, bytea, bytea, bytea);
CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_options_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify_detached(bytea, bytea, bytea);
CREATE FUNCTION pgp_verify_detached(text, bytea, bytea) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea);
CREATE FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_bytea_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
"#,
    name = "signing_api",
    requires = [
        pgp_sign,
        pgp_sign_password,
        pgp_sign_options,
        pgp_sign_bytea,
        pgp_sign_bytea_password,
        pgp_sign_bytea_options,
        pgp_verify,
        pgp_verify_bytea,
        pgp_sign_detached,
        pgp_sign_detached_password,
        pgp_sign_detached_options,
        pgp_sign_detached_bytea,
        pgp_sign_detached_bytea_password,
        pgp_sign_detached_bytea_options,
        pgp_verify_detached,
        pgp_verify_detached_bytea
    ]
);

// Extension-only SQL 2.2 lifecycle-aware signing and verification API.
//
// Same reshaping as 2.1: pgrx emits named wrappers; recreate the public
// signatures with unnamed arguments and text where the API exposes text.
// The frozen 2.1 functions above stay untouched.
::pgrx::extension_sql!(
    r#"
DROP FUNCTION pgp_sign(bytea, bytea, bytea, bytea, timestamptz);
CREATE FUNCTION pgp_sign(text, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_bytea(bytea, bytea, bytea, bytea, timestamptz);
CREATE FUNCTION pgp_sign_bytea(bytea, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached(bytea, bytea, bytea, bytea, timestamptz);
CREATE FUNCTION pgp_sign_detached(text, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_sign_detached_bytea(bytea, bytea, bytea, bytea, timestamptz);
CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify(bytea, bytea, timestamptz, text[]);
CREATE FUNCTION pgp_verify(bytea, bytea, timestamptz, text[]) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_verify_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify_bytea(bytea, bytea, timestamptz, text[]);
CREATE FUNCTION pgp_verify_bytea(bytea, bytea, timestamptz, text[]) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_verify_bytea_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify_detached(bytea, bytea, bytea, timestamptz, text[]);
CREATE FUNCTION pgp_verify_detached(text, bytea, bytea, timestamptz, text[]) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

DROP FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea, timestamptz, text[]);
CREATE FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea, timestamptz, text[]) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_bytea_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
"#,
    name = "lifecycle_api",
    requires = [
        pgp_sign_at,
        pgp_sign_bytea_at,
        pgp_sign_detached_at,
        pgp_sign_detached_bytea_at,
        pgp_verify_at,
        pgp_verify_bytea_at,
        pgp_verify_detached_at,
        pgp_verify_detached_bytea_at
    ]
);

// Extension-only SQL 2.3 key-status introspection API.
//
// pgrx emits named arguments for the wrapper; recreate the public signature
// with unnamed input arguments and named OUT columns, matching the style of
// the frozen 2.0/2.1/2.2 APIs. The frozen earlier functions stay untouched.
::pgrx::extension_sql!(
    r#"
DROP FUNCTION IF EXISTS pgp_key_status(bytea, timestamptz, text[]);
CREATE FUNCTION pgp_key_status(bytea, timestamptz, text[])
RETURNS TABLE (
    fingerprint text,
    key_id text,
    primary_fingerprint text,
    is_subkey boolean,
    can_certify boolean,
    can_sign boolean,
    can_encrypt boolean,
    can_authenticate boolean,
    created_at timestamptz,
    expires_at timestamptz,
    revoked_at timestamptz,
    trusted boolean,
    valid boolean,
    status text,
    reason text
)
AS 'MODULE_PATHNAME', 'pgp_key_status_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
"#,
    name = "key_status_api",
    requires = [pgp_key_status]
);

// Extension-only SQL 2.4 unified key inspection API.
//
// The two existing public functions are rebound in place to the unified
// V4/V6 wrappers via CREATE OR REPLACE, preserving user dependencies while
// leaving the 2.4 catalogue at 62 functions. Frozen 2.0-2.3 scripts keep
// binding to the V4-only wrappers. pgrx emits named arguments for wrappers,
// so recreate the public signatures with unnamed inputs and the exact 2.3
// OUT columns.
::pgrx::extension_sql!(
    r#"
CREATE OR REPLACE FUNCTION pgp_key_id(bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_key_id_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_key_status(bytea, timestamptz, text[])
RETURNS TABLE (
    fingerprint text,
    key_id text,
    primary_fingerprint text,
    is_subkey boolean,
    can_certify boolean,
    can_sign boolean,
    can_encrypt boolean,
    can_authenticate boolean,
    created_at timestamptz,
    expires_at timestamptz,
    revoked_at timestamptz,
    trusted boolean,
    valid boolean,
    status text,
    reason text
)
AS 'MODULE_PATHNAME', 'pgp_key_status_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
"#,
    name = "key_inspection_api_24",
    requires = ["key_status_api"]
);

// Extension-only SQL 2.4 unified signature verification API.
//
// The four lifecycle-aware verification overloads added in SQL 2.2 are
// rebound in place to V4/V6 wrappers via CREATE OR REPLACE. The 62-function
// catalogue stays unchanged, frozen 2.1-2.3 scripts keep binding to the
// V4-only wrappers, and the lifecycle-blind SQL 2.1 verification functions
// remain V4-only.
::pgrx::extension_sql!(
    r#"
CREATE OR REPLACE FUNCTION pgp_verify(bytea, bytea, timestamptz, text[]) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_verify_unified_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_verify_bytea(bytea, bytea, timestamptz, text[]) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_verify_bytea_unified_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_verify_detached(text, bytea, bytea, timestamptz, text[]) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_unified_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea, timestamptz, text[]) RETURNS boolean
AS 'MODULE_PATHNAME', 'pgp_verify_detached_bytea_unified_at_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
"#,
    name = "key_verification_api_24",
    requires = ["lifecycle_api"]
);

// Extension-only SQL 2.4 unified signature generation API.
//
// The four lifecycle-aware signing overloads added in SQL 2.2 are rebound in
// place to V4/V6 wrappers via CREATE OR REPLACE. The 62-function catalogue
// stays unchanged, frozen 2.1-2.3 scripts keep binding to the V4-only signing
// wrappers, and the lifecycle-blind SQL 2.1 signing functions remain V4-only.
::pgrx::extension_sql!(
    r#"
CREATE OR REPLACE FUNCTION pgp_sign(text, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_unified_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sign_bytea(bytea, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_bytea_unified_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sign_detached(text, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_unified_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text, text, timestamptz) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sign_detached_bytea_unified_at_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;
"#,
    name = "key_signing_api_24",
    requires = ["lifecycle_api"]
);

// Extension-only SQL 2.4 unified public-key and symmetric encryption /
// decryption API.
//
// The fourteen existing encryption/decryption overloads are rebound in place
// to V4/V6 unified wrappers via CREATE OR REPLACE. The 62-function catalogue
// stays unchanged, and frozen 2.0-2.3 scripts keep binding to the V4-only
// wrappers. Symmetric encryption stays frozen V4; symmetric decryption adds
// v6 SKESK/SEIPDv2 and Argon2 v4 SKESK handling.
::pgrx::extension_sql!(
    r#"
CREATE OR REPLACE FUNCTION pgp_sym_decrypt(bytea, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt(bytea, text, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt_bytea(bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_bytea_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_sym_decrypt_bytea(bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_sym_decrypt_bytea_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt(text, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt(text, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_options_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_bytea_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_encrypt_bytea_options_unified_wrapper'
LANGUAGE c VOLATILE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_password_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea, text, text) RETURNS text
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_password_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;

CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text, text) RETURNS bytea
AS 'MODULE_PATHNAME', 'pgp_pub_decrypt_bytea_options_unified_wrapper'
LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE;
"#,
    name = "key_encryption_api_24",
    requires = ["contrib_catalog_parity"]
);

#[cfg(any(test, feature = "pg_test"))]
#[pg_schema]
mod tests {
    use pgrx::prelude::*;

    /// The CVE-2026-14663 regression sample from contrib's `pgp-decrypt`
    /// test: a Blowfish message written by an OpenSSL build that did not
    /// actually have Blowfish.  This implementation always has Blowfish, so
    /// both the default and `ignore-cipher-failure=1` paths must reject it.
    const CVE_2026_14663: &str = "\
-----BEGIN PGP MESSAGE-----

ww0EBAMC8wIKbtvzJtxi0jABUleCwFJWGCkYKcsNdABqdtXaU2VjcmV0LtMUlnPH3A2QBmZrcucm
1GPb/s2Bkdg=
=6aqD
-----END PGP MESSAGE-----
";

    /// `scripts/gen-legacy-sql.py` derives the 1.3/1.4 install scripts from the
    /// `contrib_catalog_parity` block; this fails if either side has drifted.
    #[test]
    fn sql_scripts_match_the_catalog_parity_block() {
        fn statements(sql: &str) -> Vec<String> {
            let mut out = Vec::new();
            let mut current: Option<String> = None;
            for line in sql.lines() {
                if line.starts_with("CREATE ") {
                    current = Some(String::new());
                }
                if let Some(buf) = current.as_mut() {
                    buf.push_str(line);
                    buf.push('\n');
                    if line.trim_end().ends_with(';') {
                        out.push(
                            buf.split_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ")
                                .replace("CREATE OR REPLACE FUNCTION", "CREATE FUNCTION"),
                        );
                        current = None;
                    }
                }
            }
            out
        }

        let manifest = env!("CARGO_MANIFEST_DIR");
        let lib_rs = std::fs::read_to_string(format!("{manifest}/src/lib.rs")).unwrap();
        let source_block = |name: &str| {
            let marker = lib_rs
                .find(&format!("name = \"{name}\""))
                .unwrap_or_else(|| panic!("{name} block"));
            let start = lib_rs[..marker].rfind("r#\"").expect("raw string") + 3;
            let end = lib_rs[..marker].rfind("\"#,").expect("\"#,");
            statements(&lib_rs[start..end])
        };
        let block = source_block("contrib_catalog_parity");
        // Frozen 1.3/1.4 are strict V4 and bind all fifteen existing
        // encryption/decryption/key-inspection functions to the old wrappers;
        // only SQL 2.4 uses the unified V4/V6 wrappers.
        let unified_to_legacy = [
            ("'pgp_key_id_unified_wrapper'", "'pgp_key_id_wrapper'"),
            (
                "'pgp_sym_decrypt_unified_wrapper'",
                "'pgp_sym_decrypt_wrapper'",
            ),
            (
                "'pgp_sym_decrypt_options_unified_wrapper'",
                "'pgp_sym_decrypt_options_wrapper'",
            ),
            (
                "'pgp_sym_decrypt_bytea_unified_wrapper'",
                "'pgp_sym_decrypt_bytea_wrapper'",
            ),
            (
                "'pgp_sym_decrypt_bytea_options_unified_wrapper'",
                "'pgp_sym_decrypt_bytea_options_wrapper'",
            ),
            (
                "'pgp_pub_encrypt_unified_wrapper'",
                "'pgp_pub_encrypt_wrapper'",
            ),
            (
                "'pgp_pub_encrypt_options_unified_wrapper'",
                "'pgp_pub_encrypt_options_wrapper'",
            ),
            (
                "'pgp_pub_encrypt_bytea_unified_wrapper'",
                "'pgp_pub_encrypt_bytea_wrapper'",
            ),
            (
                "'pgp_pub_encrypt_bytea_options_unified_wrapper'",
                "'pgp_pub_encrypt_bytea_options_wrapper'",
            ),
            (
                "'pgp_pub_decrypt_unified_wrapper'",
                "'pgp_pub_decrypt_wrapper'",
            ),
            (
                "'pgp_pub_decrypt_password_unified_wrapper'",
                "'pgp_pub_decrypt_password_wrapper'",
            ),
            (
                "'pgp_pub_decrypt_options_unified_wrapper'",
                "'pgp_pub_decrypt_options_wrapper'",
            ),
            (
                "'pgp_pub_decrypt_bytea_unified_wrapper'",
                "'pgp_pub_decrypt_bytea_wrapper'",
            ),
            (
                "'pgp_pub_decrypt_bytea_password_unified_wrapper'",
                "'pgp_pub_decrypt_bytea_password_wrapper'",
            ),
            (
                "'pgp_pub_decrypt_bytea_options_unified_wrapper'",
                "'pgp_pub_decrypt_bytea_options_wrapper'",
            ),
        ];
        let frozen_block = block
            .iter()
            .map(|stmt| {
                unified_to_legacy
                    .iter()
                    .fold(stmt.clone(), |acc, (from, to)| acc.replace(from, to))
            })
            .collect::<Vec<_>>();
        assert!(
            frozen_block
                .iter()
                .all(|stmt| !stmt.contains("_unified_wrapper")),
            "frozen 1.3/1.4 scripts must bind only the V4-only wrappers"
        );
        let signing = source_block("signing_api");

        let script = |name: &str| {
            statements(&std::fs::read_to_string(format!("{manifest}/sql/{name}")).unwrap())
        };
        let v13 = script("pgcrypto--1.3.sql");
        let v14 = script("pgcrypto--1.4.sql");

        assert_eq!(v14, frozen_block, "sql/pgcrypto--1.4.sql is stale");
        assert_eq!(
            v13,
            frozen_block
                .iter()
                .filter(|stmt| !stmt.starts_with("CREATE FUNCTION fips_mode()"))
                .cloned()
                .collect::<Vec<_>>(),
            "sql/pgcrypto--1.3.sql is stale"
        );
        assert!(
            block
                .iter()
                .any(|stmt| stmt.starts_with("CREATE FUNCTION fips_mode()")),
            "the 1.3--1.4 upgrade script needs fips_mode()"
        );
        assert!(
            script("pgcrypto--1.3--1.4.sql").len() == 1,
            "sql/pgcrypto--1.3--1.4.sql should only add fips_mode()"
        );
        assert!(
            script("pgcrypto--1.4--2.0.sql").is_empty(),
            "sql/pgcrypto--1.4--2.0.sql should not create anything"
        );
        assert_eq!(
            script("pgcrypto--2.0--2.1.sql"),
            signing,
            "sql/pgcrypto--2.0--2.1.sql is stale"
        );
        assert_eq!(
            signing.len(),
            16,
            "SQL 2.1 adds sixteen signing API functions"
        );
        let lifecycle = source_block("lifecycle_api");
        assert_eq!(
            script("pgcrypto--2.1--2.2.sql"),
            lifecycle,
            "sql/pgcrypto--2.1--2.2.sql is stale"
        );
        assert_eq!(
            lifecycle.len(),
            8,
            "SQL 2.2 adds eight lifecycle-aware overloads"
        );
        let v21 = std::fs::read_to_string(format!("{manifest}/sql/pgcrypto--2.1.sql"))
            .expect("frozen 2.1 script");
        assert!(
            v21.contains("pgp_sign(text, bytea)") && !v21.contains("timestamptz"),
            "sql/pgcrypto--2.1.sql must be the frozen 2.1 script"
        );
        let key_status = source_block("key_status_api");
        assert_eq!(
            script("pgcrypto--2.2--2.3.sql"),
            key_status,
            "sql/pgcrypto--2.2--2.3.sql is stale"
        );
        assert_eq!(
            key_status.len(),
            1,
            "SQL 2.3 adds exactly one key-status helper"
        );
        assert!(
            key_status[0].starts_with("CREATE FUNCTION pgp_key_status(bytea, timestamptz, text[])"),
            "SQL 2.3 key-status helper has the expected signature"
        );
        let v22 = std::fs::read_to_string(format!("{manifest}/sql/pgcrypto--2.2.sql"))
            .expect("frozen 2.2 script");
        assert!(
            v22.contains("pgp_verify_detached(bytea, bytea, bytea, timestamptz, text[])")
                && v22.contains("pgp_sign_detached_bytea(bytea, bytea, text, text, timestamptz)")
                && !v22.contains("pgp_key_status")
                && !v22.contains("FUNCTION tests."),
            "sql/pgcrypto--2.2.sql must be the clean frozen 2.2 script"
        );
        let v23 = std::fs::read_to_string(format!("{manifest}/sql/pgcrypto--2.3.sql"))
            .expect("frozen 2.3 script");
        assert!(
            v23.contains("CREATE FUNCTION pgp_key_status(bytea, timestamptz, text[])")
                && v23.contains("'pgp_key_id_wrapper'")
                && v23.contains("'pgp_key_status_wrapper'")
                && !v23.contains("_v6")
                && !v23.contains("_unified_wrapper")
                && !v23.contains("FUNCTION tests."),
            "sql/pgcrypto--2.3.sql must be the clean frozen V4-only 2.3 script"
        );
        let v23_final_functions = v23
            .lines()
            .filter(|line| {
                line.starts_with("CREATE FUNCTION ")
                    || line.starts_with("CREATE OR REPLACE FUNCTION ")
            })
            .count();
        assert_eq!(
            v23_final_functions, 62,
            "sql/pgcrypto--2.3.sql must contain exactly the 62-function 2.3 catalogue"
        );
        let key_inspection_24 = source_block("key_inspection_api_24");
        assert_eq!(
            key_inspection_24.len(),
            2,
            "SQL 2.4 rebinds exactly pgp_key_id and pgp_key_status for key inspection"
        );
        assert!(
            key_inspection_24[0].starts_with("CREATE FUNCTION pgp_key_id(bytea)")
                && key_inspection_24[0].contains("'pgp_key_id_unified_wrapper'"),
            "SQL 2.4 pgp_key_id must bind the unified wrapper"
        );
        assert!(
            key_inspection_24[1].starts_with(
                "CREATE FUNCTION pgp_key_status(bytea, timestamptz, text[]) RETURNS TABLE ("
            ) && key_inspection_24[1].contains("'pgp_key_status_unified_wrapper'")
                && key_inspection_24[1].contains("LANGUAGE c IMMUTABLE STRICT PARALLEL SAFE"),
            "SQL 2.4 pgp_key_status must bind the unified wrapper with the 2.3 signature"
        );
        let key_verification_24 = source_block("key_verification_api_24");
        assert_eq!(
            key_verification_24.len(),
            4,
            "SQL 2.4 rebinds exactly the four lifecycle-aware verification functions"
        );
        assert!(
            key_verification_24[0]
                .starts_with("CREATE FUNCTION pgp_verify(bytea, bytea, timestamptz, text[])")
                && key_verification_24[0].contains("'pgp_verify_unified_at_wrapper'")
                && key_verification_24[1]
                    .starts_with("CREATE FUNCTION pgp_verify_bytea(bytea, bytea, timestamptz, text[])")
                && key_verification_24[1].contains("'pgp_verify_bytea_unified_at_wrapper'")
                && key_verification_24[2].starts_with(
                    "CREATE FUNCTION pgp_verify_detached(text, bytea, bytea, timestamptz, text[])"
                )
                && key_verification_24[2]
                    .contains("'pgp_verify_detached_unified_at_wrapper'")
                && key_verification_24[3].starts_with(
                    "CREATE FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea, timestamptz, text[])"
                )
                && key_verification_24[3]
                    .contains("'pgp_verify_detached_bytea_unified_at_wrapper'"),
            "SQL 2.4 verification functions must bind the unified V4/V6 wrappers"
        );
        let key_signing_24 = source_block("key_signing_api_24");
        assert_eq!(
            key_signing_24.len(),
            4,
            "SQL 2.4 rebinds exactly the four lifecycle-aware signing functions"
        );
        assert!(
            key_signing_24[0]
                .starts_with("CREATE FUNCTION pgp_sign(text, bytea, text, text, timestamptz)")
                && key_signing_24[0].contains("'pgp_sign_unified_at_wrapper'")
                && key_signing_24[1].starts_with(
                    "CREATE FUNCTION pgp_sign_bytea(bytea, bytea, text, text, timestamptz)"
                )
                && key_signing_24[1].contains("'pgp_sign_bytea_unified_at_wrapper'")
                && key_signing_24[2].starts_with(
                    "CREATE FUNCTION pgp_sign_detached(text, bytea, text, text, timestamptz)"
                )
                && key_signing_24[2].contains("'pgp_sign_detached_unified_at_wrapper'")
                && key_signing_24[3].starts_with(
                    "CREATE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text, text, timestamptz)"
                )
                && key_signing_24[3].contains("'pgp_sign_detached_bytea_unified_at_wrapper'"),
            "SQL 2.4 signing functions must bind the unified V4/V6 wrappers"
        );
        let key_encryption_24 = source_block("key_encryption_api_24");
        assert_eq!(
            key_encryption_24.len(),
            14,
            "SQL 2.4 rebinds the four symmetric-decryption and ten public-key encryption/decryption overloads"
        );
        for (idx, (prefix, wrapper)) in [
            (
                "CREATE FUNCTION pgp_sym_decrypt(bytea, text) RETURNS text",
                "'pgp_sym_decrypt_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_sym_decrypt(bytea, text, text) RETURNS text",
                "'pgp_sym_decrypt_options_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_sym_decrypt_bytea(bytea, text) RETURNS bytea",
                "'pgp_sym_decrypt_bytea_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_sym_decrypt_bytea(bytea, text, text) RETURNS bytea",
                "'pgp_sym_decrypt_bytea_options_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_encrypt(text, bytea) RETURNS bytea",
                "'pgp_pub_encrypt_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_encrypt(text, bytea, text) RETURNS bytea",
                "'pgp_pub_encrypt_options_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea) RETURNS bytea",
                "'pgp_pub_encrypt_bytea_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea, text) RETURNS bytea",
                "'pgp_pub_encrypt_bytea_options_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_decrypt(bytea, bytea) RETURNS text",
                "'pgp_pub_decrypt_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_decrypt(bytea, bytea, text) RETURNS text",
                "'pgp_pub_decrypt_password_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_decrypt(bytea, bytea, text, text) RETURNS text",
                "'pgp_pub_decrypt_options_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea) RETURNS bytea",
                "'pgp_pub_decrypt_bytea_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text) RETURNS bytea",
                "'pgp_pub_decrypt_bytea_password_unified_wrapper'",
            ),
            (
                "CREATE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text, text) RETURNS bytea",
                "'pgp_pub_decrypt_bytea_options_unified_wrapper'",
            ),
        ]
        .iter()
        .enumerate()
        {
            assert!(
                key_encryption_24[idx].starts_with(prefix)
                    && key_encryption_24[idx].contains(wrapper),
                "SQL 2.4 encryption/decryption overload {idx} must bind {wrapper}"
            );
        }
        let mut unified_24 = key_inspection_24.clone();
        unified_24.extend(key_verification_24);
        unified_24.extend(key_signing_24);
        unified_24.extend(key_encryption_24);
        assert_eq!(
            script("pgcrypto--2.3--2.4.sql"),
            unified_24,
            "sql/pgcrypto--2.3--2.4.sql is stale"
        );
        assert_eq!(
            unified_24.len(),
            24,
            "SQL 2.4 rebinds the two key-inspection, four verification, four signing and fourteen encryption/decryption functions"
        );
        let v24_upgrade = std::fs::read_to_string(format!("{manifest}/sql/pgcrypto--2.3--2.4.sql"))
            .expect("2.3--2.4 upgrade script");
        assert_eq!(
            v24_upgrade.matches("CREATE OR REPLACE FUNCTION").count(),
            24,
            "2.3--2.4 must rebind all twenty-four functions in place"
        );
        assert!(
            v24_upgrade.contains("CREATE OR REPLACE FUNCTION pgp_key_id(bytea)")
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_key_status(bytea, timestamptz, text[])"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_verify(bytea, bytea, timestamptz, text[])"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_verify_detached_bytea(bytea, bytea, bytea, timestamptz, text[])"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_sign(text, bytea, text, text, timestamptz)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_sign_detached_bytea(bytea, bytea, text, text, timestamptz)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_sym_decrypt(bytea, text)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_sym_decrypt_bytea(bytea, text, text)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_pub_encrypt(text, bytea)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_pub_encrypt_bytea(bytea, bytea, text)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_pub_decrypt(bytea, bytea, text, text)"
                )
                && v24_upgrade.contains(
                    "CREATE OR REPLACE FUNCTION pgp_pub_decrypt_bytea(bytea, bytea, text)"
                )
                && !v24_upgrade.contains("_v6")
                && !v24_upgrade.contains("'pgp_verify_at_wrapper'")
                && !v24_upgrade.contains("'pgp_sign_at_wrapper'")
                && !v24_upgrade.contains("'pgp_pub_encrypt_wrapper'")
                && !v24_upgrade.contains("'pgp_pub_decrypt_wrapper'")
                && !v24_upgrade.contains("'pgp_sym_decrypt_wrapper'"),
            "2.3--2.4 must only rebind the unified key-inspection, verification, signing and encryption/decryption functions"
        );
        assert_eq!(
            v23_final_functions, 62,
            "SQL 2.4 keeps the 62-function catalogue by rebinding existing functions"
        );
        assert!(
            !std::path::Path::new(&format!("{manifest}/sql/pgcrypto--2.4--2.5.sql")).exists()
                && !std::path::Path::new(&format!("{manifest}/sql/pgcrypto--2.5--2.6.sql"))
                    .exists(),
            "consolidated SQL 2.4 must not ship 2.5 or 2.6 upgrade scripts"
        );
        let v20 = std::fs::read_to_string(format!("{manifest}/sql/pgcrypto--2.0.sql"))
            .expect("frozen 2.0 script");
        assert!(
            !v20.contains("FUNCTION tests.") && v20.contains("gen_random_uuid"),
            "sql/pgcrypto--2.0.sql must be the clean frozen 2.0 script"
        );
        let v20_functions = v20
            .lines()
            .filter(|line| {
                line.starts_with("CREATE FUNCTION ")
                    || line.starts_with("CREATE OR REPLACE FUNCTION ")
            })
            .count();
        assert_eq!(
            v20_functions,
            block.len(),
            "sql/pgcrypto--2.0.sql must contain exactly the contrib catalogue"
        );
        assert_eq!(block.len(), 37, "the contrib catalogue is 37 functions");
    }

    /// The `debug=1` NOTICEs contrib's decrypt path emits, captured through
    /// the module's notice sink. Ciphertexts are dearmored from contrib's
    /// `sql/pgp-decrypt.sql`; the first two use the wrong passphrase, the last
    /// is a real BZip2 message.
    #[test]
    fn pgp_debug_notices_match_contrib() {
        use crate::pgp;

        fn decode(hex: &str) -> Vec<u8> {
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
                .collect()
        }

        fn decrypt(hex: &str, password: &[u8], text: bool) -> (pgp::Error, Vec<String>) {
            let mut notices = Vec::new();
            let mut notice = |message: &str| notices.push(message.to_string());
            let err = pgp::sym_decrypt(&decode(hex), password, Some(b"debug=1"), text, &mut notice)
                .expect_err("decryption must fail");
            (err, notices)
        }

        let (err, notices) = decrypt(
            "c30d04070302c5ff0f4eb401989765d23701eb2da3a04ec648b291bfbb6b6cdb05e5\
             9f28bb934848b520df5965547fd2d01db09786efcd98d556cc71a8b48fccd2c0788b\
             29264e46",
            b"wrong-key",
            true,
        );
        assert_eq!(err, pgp::Error::CorruptData);
        assert_eq!(
            notices,
            [
                "dbg: prefix_init: corrupt prefix",
                "dbg: parse_literal_data: data type=b",
                "dbg: mdcbuf_finish: bad MDC pkt hdr",
            ]
        );

        let (err, notices) = decrypt(
            "c30d04070302f6b2bf74c905e5996dd23701973010d66418daa61b2986f0f21dc467\
             9264d0ad88898f7647cd934615b304817ff1c9970cfb4f197b1deb9a18259a772a1c\
             f4a9fca7",
            b"wrong-key",
            true,
        );
        assert_eq!(err, pgp::Error::CorruptData);
        assert_eq!(
            notices,
            [
                "dbg: prefix_init: corrupt prefix",
                "dbg: parse_compressed_data: bzip2 unsupported",
                "dbg: mdcbuf_finish: bad MDC pkt hdr",
            ]
        );

        let (err, notices) = decrypt(
            "8c0d0407030246116b00a35c2d5260d263012c91b5702012364ff1ff776dd7327ed9\
             ea3b8c77e3820dcdeb0a41dd721e402c24589c25046e69cdb3b982eef1b8f40df936\
             cf27b690dac2f1ddb00786d61bd22def57d44ed741b0fbec94c9de11502000c36251\
             2084adb511cc7c3a43b99269bd8a",
            b"key",
            true,
        );
        assert_eq!(err, pgp::Error::UnsupportedCompression);
        assert_eq!(notices, ["dbg: parse_compressed_data: bzip2 unsupported"]);
    }

    fn query_text(sql: &str) -> String {
        Spi::get_one::<String>(sql)
            .expect("SPI query failed")
            .expect("query returned NULL")
    }

    fn query_bool(sql: &str) -> bool {
        Spi::get_one::<bool>(sql)
            .expect("SPI query failed")
            .expect("query returned NULL")
    }

    /// Run a statement and require it to fail with exactly `sqlstate` and
    /// `message`. The statement is evaluated inside a PL/pgSQL exception block
    /// so the surrounding test can continue.
    fn expect_sql_error(statement: &str, sqlstate: &str, message: &str) {
        let statement = statement
            .strip_prefix("SELECT ")
            .map(|rest| format!("PERFORM {rest}"))
            .unwrap_or_else(|| statement.to_owned());
        let sql = format!(
            "DO $do$ DECLARE msg text; state text; BEGIN \
               BEGIN {statement}; RAISE EXCEPTION 'expected an error'; \
               EXCEPTION WHEN OTHERS THEN \
                 GET STACKED DIAGNOSTICS msg = MESSAGE_TEXT, state = RETURNED_SQLSTATE; \
                 IF state <> '{sqlstate}' OR msg <> '{}' THEN \
                   RAISE EXCEPTION 'unexpected error %: %', state, msg; \
                 END IF; \
               END; \
             END $do$",
            message.replace('\'', "''"),
        );
        Spi::run(&sql).unwrap_or_else(|err| {
            panic!("expected {sqlstate} \"{message}\" for {statement}: {err}")
        });
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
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
    fn trusted_extension_keeps_contrib_privileges() {
        // contrib marks pgcrypto `trusted = true`, so a database owner can
        // install it without superuser rights. The flag must match for every
        // shipped version, not just the default one.
        assert_eq!(
            query_text(
                "SELECT bool_and(trusted)::text FROM pg_available_extension_versions \
                 WHERE name = 'pgcrypto'"
            ),
            "true"
        );

        // contrib's scripts issue no GRANTs: the 37 contrib functions rely on
        // the default PUBLIC EXECUTE privilege (proacl IS NULL) and belong to
        // the extension.  The 16 extension-only 2.1 signing functions, the 8
        // extension-only 2.2 lifecycle overloads, the 2.3 key-status helper
        // and the unified 2.4 key-inspection bindings keep the same default.  An
        // explicit ACL would silently break callers that rely on the default.
        // Restrict to the extension's own schema: a
        // `cargo pgrx test` install also registers the `tests` schema
        // functions as extension members.
        assert_eq!(
            query_text(
                "SELECT count(*)::text FROM pg_proc p \
                 JOIN pg_depend d ON d.classid = 'pg_proc'::regclass \
                   AND d.objid = p.oid AND d.deptype = 'e' \
                 WHERE d.refclassid = 'pg_extension'::regclass \
                   AND d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto') \
                   AND p.pronamespace = \
                       (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto')"
            ),
            "62"
        );
        assert_eq!(
            query_text(
                "SELECT count(*)::text FROM pg_proc p \
                 JOIN pg_depend d ON d.classid = 'pg_proc'::regclass \
                   AND d.objid = p.oid AND d.deptype = 'e' \
                 WHERE d.refclassid = 'pg_extension'::regclass \
                   AND d.refobjid = (SELECT oid FROM pg_extension WHERE extname = 'pgcrypto') \
                   AND p.pronamespace = \
                       (SELECT extnamespace FROM pg_extension WHERE extname = 'pgcrypto') \
                   AND p.proacl IS NOT NULL"
            ),
            "0"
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

    // -- crypt() / gen_salt() -------------------------------------------------

    /// Values produced by contrib pgcrypto 1.4 on PostgreSQL 19.
    ///
    /// Each group pins one code path:
    ///   * traditional DES, including contrib's lenient salt decoding (`@@`,
    ///     `a!`, `$2`) and the eight-byte password truncation;
    ///   * extended DES;
    ///   * md5-crypt, including the eight-character salt limit;
    ///   * bcrypt `$2a$` and `$2x$`: the same password hashes identically under
    ///     both prefixes, but an 8-bit character exposes the sign-extension bug
    ///     that `$2x$` exists to reproduce;
    ///   * sha-crypt, including the salt-only and non-default-rounds forms, the
    ///     sixteen-character salt limit, and contrib's raw-salt quirk where
    ///     `$5$$CCCC` hashes the leading `$` of digest B;
    ///   * round clamping: `rounds=0` and `rounds=-5` both report rounds=1000.
    const CRYPT_VECTORS: &[(&str, &str, &str)] = &[
        // traditional DES
        ("password", "ab", "abJnggxhB/yWI"),
        ("password", "@@", "@@UZoIyj/Hy/c"),
        ("password", "a!", "a!Av8awQ0AsR6"),
        ("password", "$2", "$2SXu7evaw9i."),
        ("12345678", "zz", "zzRtj6pNdfpLE"),
        ("longpassword", "ab", "abD6HAB6eqg.k"),
        ("äöü", "ab", "ab1QpimKinuI2"),
        ("12345678extra", "ab", "ab1iBa.N.U2C6"),
        // extended DES
        ("password", "_J9..CCCC", "_J9..CCCC.MOp/ZbelpA"),
        ("longpassword", "_J9..CCCC", "_J9..CCCCxI1fbvS1Hg."),
        // md5-crypt
        (
            "password",
            "$1$J9..CCCC",
            "$1$J9..CCCC$TXTPxdwAZ6jnFJChyekLf0",
        ),
        (
            "password",
            "$1$abcdefghij",
            "$1$abcdefgh$G//4keteveJp0qb8z2DxG/",
        ),
        (
            "longpassword",
            "$1$J9..CCCC",
            "$1$J9..CCCC$o.hVwQ7tEG9eA43.zTc.T0",
        ),
        // bcrypt
        (
            "password",
            "$2a$04$CCCCCCCCCCCCCCCCCCCCCC",
            "$2a$04$CCCCCCCCCCCCCCCCCCCCC.FXJHjF.8tyWAsIeGLxC7hC/nyX4QxgC",
        ),
        (
            "password",
            "$2x$04$CCCCCCCCCCCCCCCCCCCCCC",
            "$2x$04$CCCCCCCCCCCCCCCCCCCCC.FXJHjF.8tyWAsIeGLxC7hC/nyX4QxgC",
        ),
        (
            "password",
            "$2a$06$CCCCCCCCCCCCCCCCCCCCCC",
            "$2a$06$CCCCCCCCCCCCCCCCCCCCC.eG5Os3NZLWo4NAVXoZMGKr7gFT9r0Ay",
        ),
        (
            "ÿÿ",
            "$2a$04$CCCCCCCCCCCCCCCCCCCCCC",
            "$2a$04$CCCCCCCCCCCCCCCCCCCCC.XNUiBKQQyKyzAfAKj4RbWlJBdf9I0Ji",
        ),
        (
            "ÿÿ",
            "$2x$04$CCCCCCCCCCCCCCCCCCCCCC",
            "$2x$04$CCCCCCCCCCCCCCCCCCCCC.7UC4QNhqkba4IzGR4..CVSMQJfqzWvi",
        ),
        (
            "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "$2a$05$CCCCCCCCCCCCCCCCCCCCCC",
            "$2a$05$CCCCCCCCCCCCCCCCCCCCC.D7RDOYXakZhsFmh/LdqQNx0kQ424AFS",
        ),
        (
            "correct horse battery staple",
            "$2a$05$CCCCCCCCCCCCCCCCCCCCCC",
            "$2a$05$CCCCCCCCCCCCCCCCCCCCC.poIKaw08HWUz4zkVKLs8VPIydUmXBPC",
        ),
        // sha-crypt
        (
            "password",
            "$5$CCCCCCCCCCCCCCCC",
            "$5$CCCCCCCCCCCCCCCC$Gf/FR0yJW3LoNb0KfWMgEVG5JFtPiFLr.xs/quPcjZ3",
        ),
        (
            "password",
            "$5$rounds=1000$CCCCCCCCCCCCCCCC",
            "$5$rounds=1000$CCCCCCCCCCCCCCCC$FXVP96Cs2s6Uww7lFQi2P9fDk8.XSS0c8T4MDwm1NX/",
        ),
        (
            "password",
            "$5$abcdefghijklmnopq",
            "$5$abcdefghijklmnop$ieyonWfl7MR75BuN79Fkt2PqhPI43TsNZYGUObDGVI/",
        ),
        (
            "password",
            "$5$$CCCC",
            "$5$CCCC$agQJu58gY7/tUAKLp15yOnFuVIAQLmYA4r5Wilk8P30",
        ),
        (
            "password",
            "$5$rounds=1000$$CCCC",
            "$5$rounds=1000$CCCC$XwjX5wAy7CFRhuatxuxSm0S8lnLvWmPOCYEAKl2NvoC",
        ),
        (
            "password",
            "$5$rounds=0$CCCC",
            "$5$rounds=1000$CCCC$EBmzfYzmtH/N42EW8g7H2v4W92kEo3BFfkDmk2tj8/A",
        ),
        (
            "password",
            "$6$CCCCCCCCCCCCCCCC",
            "$6$CCCCCCCCCCCCCCCC$qZWeJCHsJvclyxqC/Le226BcJROWeh/uLn4SJY0INU1eb3E9v8H6C9KVPclXsSpSU4MC0VYY0/IW4BFdRkjOy.",
        ),
        (
            "password",
            "$6$$CCCC",
            "$6$CCCC$8YT.IjqycDjHAqsob2jh3MGgIOy.yO5AQwKaLjuUel44ATCRSNh0EbiXaG819cPeMeur0w7LubSVbp4e3qFiY/",
        ),
        (
            "correct horse battery staple",
            "$5$rounds=1000$CCCCCCCCCCCCCCCC",
            "$5$rounds=1000$CCCCCCCCCCCCCCCC$UZjuAiKsrNF1jK18zLigsT1qsB9nCkD1tJ0g5FO4eX/",
        ),
        (
            "correct horse battery staple",
            "$6$CCCCCCCCCCCCCCCC",
            "$6$CCCCCCCCCCCCCCCC$EkFUNKGg9BSdCr3JobVA/ndbonYTEmfLWkoOXiWKzZT55YpZK6Q9ZY020mD15MIT6.G7WYB3SEMUHtWkN/Dc5/",
        ),
    ];

    #[pg_test]
    fn crypt_known_answers() {
        for (password, salt, expected) in CRYPT_VECTORS {
            let sql = format!("SELECT crypt('{password}', '{salt}')");
            assert_eq!(query_text(&sql), *expected, "crypt({password}, {salt})");
        }
    }

    #[pg_test]
    fn crypt_sha_prints_rounds_only_when_requested() {
        let salt = query_text("SELECT crypt('password', '$5$CCCCCCCCCCCCCCCC')");
        assert!(!salt.contains("rounds="), "{salt}");
    }

    #[pg_test]
    #[should_panic(expected = "invalid character in salt string: \"!\"")]
    fn crypt_rejects_invalid_sha_salt_character() {
        let _ = query_text("SELECT crypt('password', '$5$bad!salt')");
    }

    #[pg_test]
    #[should_panic(expected = "bogus magic byte found in salt string")]
    fn crypt_rejects_magic_bytes_in_sha_salt() {
        let _ = query_text("SELECT crypt('password', '$5$CCCCCCCCCCCCCCCC$5$x')");
    }

    #[pg_test]
    #[should_panic(expected = "invalid rounds option specified in salt string")]
    fn crypt_rejects_rounds_option_in_sha_salt() {
        let _ = query_text("SELECT crypt('password', '$5$CCCCCCCCCCCCCCCCrounds=2')");
    }

    #[pg_test]
    #[should_panic(expected = "could not parse salt options")]
    fn crypt_rejects_unparsable_sha_rounds() {
        let _ = query_text("SELECT crypt('password', '$5$rounds=12x$CCCC')");
    }

    #[pg_test]
    #[should_panic(expected = "crypt(3) returned NULL")]
    fn crypt_rejects_xdes_with_zero_rounds() {
        let _ = query_text("SELECT crypt('password', '_....CCCC')");
    }

    #[pg_test]
    #[should_panic(expected = "invalid salt")]
    fn crypt_rejects_bcrypt_salt_with_21_characters() {
        let _ = query_text("SELECT crypt('password', '$2a$06$CCCCCCCCCCCCCCCCCCCCC')");
    }

    #[pg_test]
    fn builtin_crypto_is_on_by_default() {
        assert_eq!(query_text("SHOW pgcrypto.builtin_crypto_enabled"), "on");
    }

    #[pg_test]
    fn builtin_crypto_accepts_off_and_fips() {
        Spi::run("SET pgcrypto.builtin_crypto_enabled = off").unwrap();
        Spi::run("SET pgcrypto.builtin_crypto_enabled = fips").unwrap();
        // Without OpenSSL there is no FIPS mode to honour, so `fips` acts
        // like `on`.
        assert!(!query_text("SELECT crypt('password', 'CC')").is_empty());
        Spi::run("RESET pgcrypto.builtin_crypto_enabled").unwrap();
        assert_eq!(query_text("SHOW pgcrypto.builtin_crypto_enabled"), "on");
    }

    #[pg_test]
    #[should_panic(expected = "use of built-in crypto functions is disabled")]
    fn crypt_rejects_disabled_builtin_crypto() {
        Spi::run("SET pgcrypto.builtin_crypto_enabled = off").unwrap();
        let _ = query_text("SELECT crypt('password', 'CC')");
    }

    #[pg_test]
    #[should_panic(expected = "use of built-in crypto functions is disabled")]
    fn gen_salt_rejects_disabled_builtin_crypto() {
        Spi::run("SET pgcrypto.builtin_crypto_enabled = off").unwrap();
        let _ = query_text("SELECT gen_salt('des')");
    }

    #[pg_test]
    fn gen_salt_accepts_boundary_rounds() {
        let cases = [
            ("des", 2..=2, ""),
            ("des_end", 2..=2, ""),
            ("md5", 11..=11, "$1$"),
            ("xdes", 9..=9, "_"),
            ("xdes_max", 9..=9, "_"),
            ("bf_min", 29..=29, "$2a$04$"),
            ("bf_max", 29..=29, "$2a$31$"),
            ("sha256_min", 31..=31, "$5$rounds=1000$"),
            ("sha512_max", 36..=36, "$6$rounds=999999999$"),
        ];
        for (kind, length, prefix) in cases {
            let salt = match kind {
                "des_end" => query_text("SELECT gen_salt('des', 25)"),
                "xdes_max" => query_text("SELECT gen_salt('xdes', 16777215)"),
                "bf_min" => query_text("SELECT gen_salt('bf', 4)"),
                "bf_max" => query_text("SELECT gen_salt('bf', 31)"),
                "sha256_min" => query_text("SELECT gen_salt('sha256crypt', 1000)"),
                "sha512_max" => query_text("SELECT gen_salt('sha512crypt', 999999999)"),
                _ => query_text(&format!("SELECT gen_salt('{kind}')")),
            };
            assert!(length.contains(&salt.len()), "{kind}: {salt}");
            assert!(salt.starts_with(prefix), "{kind}: {salt}");
        }
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_des_rounds_24() {
        let _ = query_text("SELECT gen_salt('des', 24)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_md5_rounds_999() {
        let _ = query_text("SELECT gen_salt('md5', 999)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_xdes_rounds_too_large() {
        let _ = query_text("SELECT gen_salt('xdes', 16777216)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_xdes_negative_rounds() {
        let _ = query_text("SELECT gen_salt('xdes', -1)");
    }

    #[pg_test]
    fn gen_salt_shape() {
        let cases = [
            ("des", 2..=2, ""),
            ("md5", 11..=11, "$1$"),
            ("xdes", 9..=9, "_"),
            ("bf", 29..=29, "$2a$06$"),
            ("sha256crypt", 31..=31, "$5$rounds=5000$"),
            ("sha512crypt", 31..=31, "$6$rounds=5000$"),
        ];
        for (kind, length, prefix) in cases {
            let salt = query_text(&format!("SELECT gen_salt('{kind}')"));
            assert!(length.contains(&salt.len()), "{kind}: {salt}");
            assert!(salt.starts_with(prefix), "{kind}: {salt}");
        }
    }

    #[pg_test]
    fn gen_salt_types_are_case_insensitive() {
        let salt = query_text("SELECT gen_salt('BF', 4)");
        assert!(salt.starts_with("$2a$04$"), "{salt}");
        let salt = query_text("SELECT gen_salt('Sha512Crypt', 1000)");
        assert!(salt.starts_with("$6$rounds=1000$"), "{salt}");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_short_bf_rounds() {
        let _ = query_text("SELECT gen_salt('bf', 3)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_too_many_bf_rounds() {
        let _ = query_text("SELECT gen_salt('bf', 32)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_even_xdes_rounds() {
        let _ = query_text("SELECT gen_salt('xdes', 2)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_short_sha_rounds() {
        let _ = query_text("SELECT gen_salt('sha256crypt', 999)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Incorrect number of rounds")]
    fn gen_salt_rejects_oversized_sha_rounds() {
        let _ = query_text("SELECT gen_salt('sha512crypt', 1000000000)");
    }

    #[pg_test]
    #[should_panic(expected = "gen_salt: Unknown salt algorithm")]
    fn gen_salt_rejects_unknown_type() {
        let _ = query_text("SELECT gen_salt('sha256')");
    }

    #[pg_test]
    #[should_panic(expected = "crypt(3) returned NULL")]
    fn crypt_rejects_2_prefix() {
        let _ = query_text("SELECT crypt('password', '$2$06$CCCCCCCCCCCCCCCCCCCCC')");
    }

    #[pg_test]
    #[should_panic(expected = "invalid salt")]
    fn crypt_rejects_short_des_salt() {
        let _ = query_text("SELECT crypt('password', 'a')");
    }

    #[pg_test]
    #[should_panic(expected = "invalid salt")]
    fn crypt_rejects_short_bcrypt_salt() {
        let _ = query_text("SELECT crypt('password', '$2a$06$short')");
    }

    #[pg_test]
    fn gen_salt_round_trips_through_crypt() {
        for kind in ["des", "md5", "xdes", "bf", "sha256crypt", "sha512crypt"] {
            let salt = query_text(&format!("SELECT gen_salt('{kind}')"));
            let hash = query_text(&format!("SELECT crypt('correct horse', '{salt}')"));
            assert!(
                hash.starts_with(&salt[..2.min(salt.len())]),
                "{kind}: {hash}"
            );
            assert_eq!(
                query_text(&format!("SELECT crypt('correct horse', '{hash}')")),
                hash,
                "{kind} is not stable"
            );
        }
    }

    // -- encrypt() / decrypt() ------------------------------------------------

    /// Ciphertexts produced by contrib pgcrypto 1.4 on PostgreSQL 19 with the
    /// OpenSSL legacy provider enabled (needed for Blowfish, DES, 3DES and
    /// CAST5). Each row is `(type, key, iv, data, ciphertext)`; an empty IV
    /// means the `encrypt()`/`decrypt()` variant, which uses an all-zero IV.
    ///
    /// The table pins AES-128/192/256 selection, key truncation and
    /// zero-padding, the Blowfish and CAST5 short-key schedules, DES and 3DES
    /// key padding, IV padding/truncation, CFB output lengths (padding is
    /// ignored) and alias resolution.
    const CIPHER_VECTORS: &[(&str, &str, &str, &str, &str)] = &[
        (
            "aes-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "f7021c01de43c8147cd2477a7eba55b3511a06c6faeaa028d2bda69a7a80c1d1e5457f52c217b621eb94725265386523",
        ),
        (
            "aes-cbc/pad:none",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "00112233445566778899aabbccddeeff",
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        ),
        (
            "aes-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "f0e1d2c3b4a5968778695a4b3c2d1e0f",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "8f864889ae5dbf9c53a74d526acca02bc469afd945b3bc12ff15ecf9fa6cd6a2bb0bb681fdcc4e475f169643ec0e66b3",
        ),
        (
            "aes-ecb/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "f7021c01de43c8147cd2477a7eba55b3698dc29f6db0d5eda4eec682b3393abb021cf4d15412037af882263fd186b880",
        ),
        (
            "aes-ecb/pad:none",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "00112233445566778899aabbccddeeff",
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        ),
        (
            "aes-cfb/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "92c95e17f6fa32e1046fe310cebfb6590c2ffa76c3c46734aedb0c5c13e77c34897abc38898a48bb46197b",
        ),
        (
            "aes-cfb/pad:none",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "00112233445566",
            "c6b01904c3da3d",
        ),
        (
            "aes-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "1b552b0889c43585651a0457afa907f0afed136a15d30d3984cd6ad447591426601340ee429a0a2cf304add4ca280fa4",
        ),
        (
            "aes-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "bce46469e2f7ab6b7ea767bd3252529a843ba24e890e567ef600c4a6e1051ffc2012305e362438463838fad4043c22a6",
        ),
        (
            "aes-cbc/pad:none",
            "",
            "",
            "00112233445566778899aabbccddeeff",
            "c8a331ff8edd3db175e1545dbefb760b",
        ),
        (
            "aes-cbc/pad:none",
            "000102030405060708090a0b0c0d0e0f00000000",
            "",
            "00112233445566778899aabbccddeeff",
            "4482362b134eed2b6b05addc995ed2e2",
        ),
        (
            "aes-cbc/pad:none",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000000000000000",
            "",
            "00112233445566778899aabbccddeeff",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
        (
            "aes-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "010203",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "11f552455b4f9008bc2098cb460a847912a32da001a79e71e6718899337ae9aceb6d4b8fc9b9313f5b66e126d36a466a",
        ),
        (
            "aes-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "f0e1d2c3b4a5968778695a4b3c2d1e0faabbccdd",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "8f864889ae5dbf9c53a74d526acca02bc469afd945b3bc12ff15ecf9fa6cd6a2bb0bb681fdcc4e475f169643ec0e66b3",
        ),
        (
            "bf-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "acf3f188c68cd2d49d7279728b278baff5cc4f1277db3dffdb268c3232e259d9e8c65a7d71f6de80045b51a6d29790b7",
        ),
        (
            "bf-ecb/pad:none",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "00112233445566778899aabbccddeeff",
            "0263249aa34d999e8bce146874920c4b",
        ),
        (
            "bf-cfb/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "edfd976dae9d12930b7add10fefbc5511d4d5def15926a3fbf75227b87a349bb9249ec405b958c5a34d440",
        ),
        (
            "bf-cbc/pad:none",
            "4b",
            "",
            "00112233445566778899aabbccddeeff",
            "d5b4bd22da2b75a31eae7b95f18333cb",
        ),
        (
            "bf-cbc/pad:none",
            "4b4c4d",
            "",
            "00112233445566778899aabbccddeeff",
            "e5ecab0a5575578df137f9497c2d6635",
        ),
        (
            "bf-cbc/pad:none",
            "4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b",
            "",
            "00112233445566778899aabbccddeeff",
            "d5b4bd22da2b75a31eae7b95f18333cb",
        ),
        (
            "bf-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "f0e1d2c3b4a59687",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "eb36e8bae0f6bcd9ebc01ad19c5fa5b50a3409b3ea895d6ff40ea7f80a7ad7ed02eed02101db988966bae0b2239186ae",
        ),
        (
            "des-cbc/pad:pkcs",
            "0001020304050607",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "d88dc4d2332877c734fd7e0b114a5e6835c45a58a80eab4e4500c326481b50dda4ea26a5fcade8cd17f0dc1baf21df20",
        ),
        (
            "des-ecb/pad:none",
            "0001020304050607",
            "",
            "00112233445566778899aabbccddeeff",
            "3ef0a891cf8ed9908652cf6b1c7babb4",
        ),
        (
            "des-cbc/pad:none",
            "4b4c4d",
            "",
            "00112233445566778899aabbccddeeff",
            "f2c51464487aa3425b476b2653a51422",
        ),
        (
            "des-cbc/pad:pkcs",
            "0001020304050607",
            "f0e1d2c3b4a59687",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "4661e8b2c74b00b533584a8139f19961750dcc416d227f080500f258d4f844819d6c1a1decfff1520fabfa99039a6b94",
        ),
        (
            "des3-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "1769dcad83ebde9314a87ed7d37f4f6733e3fba8933ec9688313326dbec610cf2d62771edb85141ab56ab81ed9284cb6",
        ),
        (
            "des3-ecb/pad:none",
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "",
            "00112233445566778899aabbccddeeff",
            "97a25ba82b564f4c6142886a2ca8d53b",
        ),
        (
            "des3-cbc/pad:none",
            "0001020304050607",
            "",
            "00112233445566778899aabbccddeeff",
            "3ef0a891cf8ed990c477eb0902f0c54a",
        ),
        (
            "des3-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "f0e1d2c3b4a59687",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "85c481366566f4594e5af66d960998592cf3bff6ed58d8aa20447a7c96296ac249d5ee17317d3d137449e67d746829fe",
        ),
        (
            "cast5-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "a030082e441f27a76f0b214a68a32b6083db30825286a1f7f91daa799d6165b801fc12b77a3c49ce7db5338114fe1054",
        ),
        (
            "cast5-ecb/pad:none",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "00112233445566778899aabbccddeeff",
            "df7f1dd20217842a408499677faac03e",
        ),
        (
            "cast5-cbc/pad:none",
            "4b",
            "",
            "00112233445566778899aabbccddeeff",
            "afb191901973ae0be63df9334ad581ec",
        ),
        (
            "cast5-cbc/pad:none",
            "4b4c4d4e",
            "",
            "00112233445566778899aabbccddeeff",
            "f3b20c3280653e202c223c167b767e1e",
        ),
        (
            "cast5-cbc/pad:pkcs",
            "000102030405060708090a0b0c0d0e0f",
            "f0e1d2c3b4a59687",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "ee8e3a7638faea34f59608ff2d78e9d5dd01bde7075774d1b7fa5a06196f069cb9047fcc4a1c4a7433f79e494ba1758f",
        ),
        (
            "AES-CBC",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "f7021c01de43c8147cd2477a7eba55b3511a06c6faeaa028d2bda69a7a80c1d1e5457f52c217b621eb94725265386523",
        ),
        (
            "rijndael",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "f7021c01de43c8147cd2477a7eba55b3511a06c6faeaa028d2bda69a7a80c1d1e5457f52c217b621eb94725265386523",
        ),
        (
            "blowfish",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "acf3f188c68cd2d49d7279728b278baff5cc4f1277db3dffdb268c3232e259d9e8c65a7d71f6de80045b51a6d29790b7",
        ),
        (
            "3des",
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "1769dcad83ebde9314a87ed7d37f4f6733e3fba8933ec9688313326dbec610cf2d62771edb85141ab56ab81ed9284cb6",
        ),
        (
            "des",
            "0001020304050607",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "d88dc4d2332877c734fd7e0b114a5e6835c45a58a80eab4e4500c326481b50dda4ea26a5fcade8cd17f0dc1baf21df20",
        ),
        (
            "cast5",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "a030082e441f27a76f0b214a68a32b6083db30825286a1f7f91daa799d6165b801fc12b77a3c49ce7db5338114fe1054",
        ),
        (
            "aes-cbc//pad:pkcs/",
            "000102030405060708090a0b0c0d0e0f",
            "",
            "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67",
            "f7021c01de43c8147cd2477a7eba55b3511a06c6faeaa028d2bda69a7a80c1d1e5457f52c217b621eb94725265386523",
        ),
    ];

    #[pg_test]
    fn cipher_known_answers_match_contrib() {
        for &(spec, key, iv, data, expected) in CIPHER_VECTORS {
            let (call, undo) = if iv.is_empty() {
                (
                    format!("encrypt(decode('{data}','hex'), decode('{key}','hex'), '{spec}')"),
                    format!("decrypt(decode('{expected}','hex'), decode('{key}','hex'), '{spec}')"),
                )
            } else {
                (
                    format!(
                        "encrypt_iv(decode('{data}','hex'), decode('{key}','hex'), \
                         decode('{iv}','hex'), '{spec}')"
                    ),
                    format!(
                        "decrypt_iv(decode('{expected}','hex'), decode('{key}','hex'), \
                         decode('{iv}','hex'), '{spec}')"
                    ),
                )
            };
            assert_eq!(
                query_text(&format!("SELECT encode({call}, 'hex')")),
                expected,
                "{spec} key={key} iv={iv}"
            );
            assert_eq!(
                query_text(&format!("SELECT encode({undo}, 'hex')")),
                data,
                "{spec} does not decrypt its own ciphertext"
            );
        }
    }

    #[pg_test]
    fn cipher_round_trips_for_every_spec() {
        const SPECS: &[&str] = &[
            "aes-cbc",
            "aes-ecb",
            "aes-cfb",
            "bf-cbc",
            "bf-ecb",
            "bf-cfb",
            "des-cbc",
            "des-ecb",
            "des3-cbc",
            "des3-ecb",
            "cast5-cbc",
            "cast5-ecb",
        ];
        // 56 bytes: the maximum Blowfish key, so every cipher takes its own
        // maximum or a truncation of it.
        let key = "4b".repeat(56);
        let iv = "f0e1d2c3b4a5968778695a4b3c2d1e0f";

        for spec in SPECS {
            let block_size = if spec.starts_with("aes") { 16 } else { 8 };
            let cfb = spec.ends_with("-cfb");
            for pad in ["pkcs", "none"] {
                for len in [0usize, 1, 7, 8, 15, 16, 17, 32, 63, 64, 65, 100] {
                    if pad == "none" && !cfb && len % block_size != 0 {
                        continue;
                    }
                    let data = "41".repeat(len);
                    for with_iv in [false, true] {
                        let call = if with_iv {
                            format!(
                                "decrypt_iv(encrypt_iv(decode('{data}','hex'), \
                                 decode('{key}','hex'), decode('{iv}','hex'), \
                                 '{spec}/pad:{pad}'), decode('{key}','hex'), \
                                 decode('{iv}','hex'), '{spec}/pad:{pad}')"
                            )
                        } else {
                            format!(
                                "decrypt(encrypt(decode('{data}','hex'), \
                                 decode('{key}','hex'), '{spec}/pad:{pad}'), \
                                 decode('{key}','hex'), '{spec}/pad:{pad}')"
                            )
                        };
                        assert_eq!(
                            query_text(&format!("SELECT encode({call}, 'hex')")),
                            data,
                            "{spec}/pad:{pad} len={len} with_iv={with_iv}"
                        );
                    }
                }
            }
        }
    }

    /// `combo_init()` truncates or zero-pads key and IV material before the
    /// cipher sees it. These pairs must therefore be indistinguishable.
    #[pg_test]
    fn cipher_normalizes_keys_and_ivs() {
        let data = "00112233445566778899aabbccddeeff";
        let zeros16 = "00000000000000000000000000000000";
        let pairs = [
            ("aes-cbc/pad:none", "", zeros16),
            ("des-cbc/pad:none", "4b4c4d", "4b4c4d0000000000"),
            (
                "des3-cbc/pad:none",
                "4b4c4d",
                "4b4c4d000000000000000000000000000000000000000000000000",
            ),
            ("bf-cbc/pad:none", "4b", "4b4b4b4b"),
            ("bf-cbc/pad:none", "4b4c4d", "4b4c4d4b4c4d"),
            ("bf-cbc/pad:none", "", "00000000"),
            ("cast5-cbc/pad:none", "4b", "4b0000000000"),
            ("cast5-cbc/pad:none", "4b4c4d4e", "4b4c4d4e00"),
        ];
        for (spec, short_key, long_key) in pairs {
            let encrypt = |key: &str| {
                query_text(&format!(
                    "SELECT encode(encrypt(decode('{data}','hex'), \
                     decode('{key}','hex'), '{spec}'), 'hex')"
                ))
            };
            assert_eq!(
                encrypt(short_key),
                encrypt(long_key),
                "{spec} key={short_key}"
            );
        }

        // A short IV is zero-padded and a long one truncated to the block size.
        let iv = "f0e1d2c3b4a5968778695a4b3c2d1e0f";
        let encrypt_iv = |iv_hex: &str| {
            query_text(&format!(
                "SELECT encode(encrypt_iv(decode('{data}','hex'), \
                 decode('{zeros16}','hex'), decode('{iv_hex}','hex'), \
                 'aes-cbc/pad:none'), 'hex')"
            ))
        };
        assert_eq!(
            encrypt_iv("010203"),
            encrypt_iv("01020300000000000000000000000000")
        );
        assert_eq!(encrypt_iv(&format!("{iv}aabbccdd")), encrypt_iv(iv));
        assert_eq!(
            encrypt_iv(&"00".repeat(16)),
            query_text(&format!(
                "SELECT encode(encrypt(decode('{data}','hex'), \
                 decode('{zeros16}','hex'), 'aes-cbc/pad:none'), 'hex')"
            ))
        );
    }

    #[pg_test]
    fn cipher_cfb_ignores_padding() {
        assert_eq!(
            query_text(
                "SELECT octet_length(encrypt('abc'::bytea, 'K'::bytea, 'aes-cfb/pad:pkcs'))::text"
            ),
            "3"
        );
        assert_eq!(
            query_text(
                "SELECT encode(encrypt('abc'::bytea, 'K'::bytea, 'aes-cfb/pad:pkcs'), 'hex')"
            ),
            query_text(
                "SELECT encode(encrypt('abc'::bytea, 'K'::bytea, 'aes-cfb/pad:none'), 'hex')"
            )
        );
        assert_eq!(
            query_text(
                "SELECT encode(decrypt('abc'::bytea, 'K'::bytea, 'bf-cfb/pad:pkcs'), 'hex')"
            ),
            query_text(
                "SELECT encode(decrypt('abc'::bytea, 'K'::bytea, 'bf-cfb/pad:none'), 'hex')"
            )
        );
    }

    #[pg_test]
    fn cipher_accepts_uppercase_options() {
        let data = "decode(repeat('41', 16), 'hex')";
        assert_eq!(
            query_text(&format!(
                "SELECT encode(encrypt({data}, 'K'::bytea, 'AES-CBC/PAD:NONE'), 'hex')"
            )),
            query_text(&format!(
                "SELECT encode(encrypt({data}, 'K'::bytea, 'aes-cbc/pad:none'), 'hex')"
            ))
        );
    }

    #[pg_test]
    #[should_panic(expected = "Cannot use \"rot13\": No such cipher algorithm")]
    fn cipher_rejects_unknown_algorithm() {
        let _ = query_text("SELECT encrypt('abc', 'key', 'rot13')");
    }

    #[pg_test]
    #[should_panic(expected = "Cannot use \"aes-cbc/pad:foo\": No such cipher algorithm")]
    fn cipher_rejects_unknown_padding() {
        let _ = query_text("SELECT encrypt('abc', 'key', 'aes-cbc/pad:foo')");
    }

    #[pg_test]
    #[should_panic(expected = "Cannot use \"aes-cbc/mode:foo\": Unknown option")]
    fn cipher_rejects_unknown_option() {
        let _ = query_text("SELECT encrypt('abc', 'key', 'aes-cbc/mode:foo')");
    }

    #[pg_test]
    #[should_panic(expected = "Cannot use \"aes-cbc/x\": Badly formatted type")]
    fn cipher_rejects_malformed_option() {
        let _ = query_text("SELECT encrypt('abc', 'key', 'aes-cbc/x')");
    }

    #[pg_test]
    #[should_panic(expected = "encrypt error: Encryption failed")]
    fn cipher_rejects_partial_block_without_padding() {
        let _ = query_text("SELECT encrypt(decode('00', 'hex'), 'key', 'aes-cbc/pad:none')");
    }

    #[pg_test]
    #[should_panic(expected = "decrypt error: Decryption failed")]
    fn cipher_rejects_partial_block_on_decrypt() {
        let _ = query_text("SELECT decrypt(decode('00', 'hex'), 'key', 'aes-cbc/pad:none')");
    }

    #[pg_test]
    #[should_panic(expected = "decrypt error: Decryption failed")]
    fn cipher_rejects_bad_padding() {
        let _ = query_text(
            "SELECT decrypt(decode(repeat('00', 16), 'hex'), 'key', 'aes-cbc/pad:pkcs')",
        );
    }

    #[pg_test]
    #[should_panic(expected = "decrypt error: Decryption failed")]
    fn cipher_rejects_empty_padded_ciphertext() {
        let _ = query_text("SELECT decrypt(''::bytea, 'key', 'aes-cbc/pad:pkcs')");
    }

    #[pg_test]
    fn cipher_catalog_matches_contrib() {
        assert_eq!(
            query_text(
                "SELECT string_agg(proname || ':' || provolatile::text || ':' || \
                 proisstrict::text || ':' || proparallel::text || ':' || \
                 coalesce(proargnames::text, '-'), ',' ORDER BY proname) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace \
                 AND proname IN ('encrypt','decrypt','encrypt_iv','decrypt_iv')"
            ),
            "decrypt:i:true:s:-,decrypt_iv:i:true:s:-,encrypt:i:true:s:-,encrypt_iv:i:true:s:-"
        );
    }

    // -- armor() / dearmor() --------------------------------------------------

    const ARMOR_BEGIN: &str = "-----BEGIN PGP MESSAGE-----\n\n";
    const ARMOR_END: &str = "-----END PGP MESSAGE-----\n";

    #[pg_test]
    fn armor_known_answers_match_contrib() {
        let cases: &[(&str, &str)] = &[
            (
                "",
                "-----BEGIN PGP MESSAGE-----\n\n=twTO\n-----END PGP MESSAGE-----\n",
            ),
            (
                "616263",
                "-----BEGIN PGP MESSAGE-----\n\nYWJj\n=uhx7\n-----END PGP MESSAGE-----\n",
            ),
            (
                "000102030405060708090a0b0c0d0e0f",
                "-----BEGIN PGP MESSAGE-----\n\nAAECAwQFBgcICQoLDA0ODw==\n=H6Ay\n-----END PGP MESSAGE-----\n",
            ),
        ];
        for (data, expected) in cases {
            assert_eq!(
                query_text(&format!("SELECT armor(decode('{data}', 'hex'))")),
                *expected,
                "data={data}"
            );
        }

        // The Base64 payload is wrapped at 76 columns. Fifty-seven bytes fill
        // a line exactly; 56 and 58 exercise the padded and wrapped cases.
        let cases = [
            (
                56usize,
                format!("{ARMOR_BEGIN}{}=\n=AeJP\n{ARMOR_END}", "A".repeat(75)),
            ),
            (
                57,
                format!("{ARMOR_BEGIN}{}\n=ZAP7\n{ARMOR_END}", "A".repeat(76)),
            ),
            (
                58,
                format!("{ARMOR_BEGIN}{}\nAA==\n=hW/a\n{ARMOR_END}", "A".repeat(76)),
            ),
        ];
        for (len, expected) in cases {
            assert_eq!(
                query_text(&format!("SELECT armor(decode(repeat('00', {len}), 'hex'))")),
                expected,
                "length={len}"
            );
        }
    }

    #[pg_test]
    fn armor_with_headers_matches_contrib() {
        assert_eq!(
            query_text(
                "SELECT armor('abc'::bytea, ARRAY['Comment', 'Version']::text[], \
                 ARRAY['hello', '1.0']::text[])"
            ),
            "-----BEGIN PGP MESSAGE-----\nComment: hello\nVersion: 1.0\n\n\
             YWJj\n=uhx7\n-----END PGP MESSAGE-----\n"
        );
        assert_eq!(
            query_text("SELECT armor('abc'::bytea, '{}'::text[], '{}'::text[])"),
            "-----BEGIN PGP MESSAGE-----\n\nYWJj\n=uhx7\n-----END PGP MESSAGE-----\n"
        );
    }

    #[pg_test]
    fn armor_round_trips_for_many_lengths() {
        for len in 0..=160usize {
            let armored = query_text(&format!("SELECT armor(decode(repeat('a5', {len}), 'hex'))"));
            assert_eq!(
                query_text(&format!(
                    "SELECT encode(dearmor($armor${armored}$armor$), 'hex')"
                )),
                "a5".repeat(len),
                "length={len}"
            );
        }
    }

    #[pg_test]
    fn armor_headers_round_trip() {
        let armored = query_text(
            "SELECT armor('abc'::bytea, ARRAY['Comment', 'Version']::text[], \
             ARRAY['hello', '1.0']::text[])",
        );
        assert_eq!(
            query_text(&format!(
                "SELECT string_agg(key || '=' || value, ';' ORDER BY key) \
                 FROM pgp_armor_headers($armor${armored}$armor$)"
            )),
            "Comment=hello;Version=1.0"
        );

        let empty = query_text("SELECT armor('abc'::bytea)");
        assert_eq!(
            query_text(&format!(
                "SELECT count(*)::text FROM pgp_armor_headers($armor${empty}$armor$)"
            )),
            "0"
        );

        // A value may itself contain ": "; only the first one separates it
        // from the key, exactly as contrib's `strstr()` does.
        let armored =
            query_text("SELECT replace(armor('abc'::bytea), E'\\n\\n', E'\\nA: B: C\\n\\n')");
        assert_eq!(
            query_text(&format!(
                "SELECT key || '=' || value FROM pgp_armor_headers($armor${armored}$armor$)"
            )),
            "A=B: C"
        );
    }

    #[pg_test]
    fn dearmor_accepts_crlf_and_surrounding_text() {
        let armored = query_text("SELECT armor('abc'::bytea)");
        let crlf = armored.replace('\n', "\r\n");
        assert_eq!(
            query_text(&format!(
                "SELECT encode(dearmor($armor$junk\n{crlf}junk$armor$), 'hex')"
            )),
            "616263"
        );
    }

    /// PostgreSQL commit `7f81519ec3` rejects data after Base64 padding, but
    /// that fix was not backpatched; contrib 15–19 still decodes this block to
    /// `61 00`, and the CRC line covers those bytes.  Keep the old behaviour
    /// for drop-in compatibility (see `armor::base64_decode`).
    #[pg_test]
    fn dearmor_accepts_data_after_padding_like_contrib() {
        let armored = "-----BEGIN PGP MESSAGE-----\n\
                       \n\
                       YQ==\n\
                       AAAA\n\
                       =Pr0b\n\
                       -----END PGP MESSAGE-----\n";
        assert_eq!(
            query_text(&format!(
                "SELECT encode(dearmor($armor${armored}$armor$), 'hex')"
            )),
            "6100"
        );
    }

    #[pg_test]
    #[should_panic(expected = "Corrupt ascii-armor")]
    fn dearmor_rejects_junk() {
        let _ = query_text("SELECT dearmor('junk')");
    }

    #[pg_test]
    #[should_panic(expected = "Corrupt ascii-armor")]
    fn dearmor_rejects_bad_crc() {
        let _ = query_text("SELECT dearmor(replace(armor('abc'::bytea), 'uhx7', 'uhx8'))");
    }

    #[pg_test]
    #[should_panic(expected = "Corrupt ascii-armor")]
    fn armor_headers_reject_missing_separator() {
        let _ = query_text(
            "SELECT * FROM pgp_armor_headers(\
             replace(armor('abc'::bytea), E'\\n\\n', E'\\nBogus\\n\\n'))",
        );
    }

    #[pg_test]
    #[should_panic(expected = "header key must not contain non-ASCII characters")]
    fn armor_rejects_non_ascii_header_key() {
        let _ = query_text("SELECT armor('abc', ARRAY['ke' || chr(233)], ARRAY['v'])");
    }

    #[pg_test]
    #[should_panic(expected = "null value not allowed for header key")]
    fn armor_rejects_null_header_key() {
        let _ = query_text("SELECT armor('abc', ARRAY[NULL]::text[], ARRAY['v'])");
    }

    #[pg_test]
    #[should_panic(expected = "header key must not contain \": \"")]
    fn armor_rejects_colon_in_header_key() {
        let _ = query_text("SELECT armor('abc', ARRAY['a: b'], ARRAY['v'])");
    }

    #[pg_test]
    #[should_panic(expected = "header key must not contain newlines")]
    fn armor_rejects_newline_in_header_key() {
        let _ = query_text("SELECT armor('abc', ARRAY[E'a\\nb'], ARRAY['v'])");
    }

    #[pg_test]
    #[should_panic(expected = "header value must not contain newlines")]
    fn armor_rejects_newline_in_header_value() {
        let _ = query_text("SELECT armor('abc', ARRAY['a'], ARRAY[E'v\\nw'])");
    }

    #[pg_test]
    #[should_panic(expected = "mismatched array dimensions")]
    fn armor_rejects_mismatched_header_arrays() {
        let _ = query_text("SELECT armor('abc', ARRAY['a', 'b'], ARRAY['v'])");
    }

    #[pg_test]
    #[should_panic(expected = "wrong number of array subscripts")]
    fn armor_rejects_multidimensional_header_arrays() {
        let _ = query_text("SELECT armor('abc', ARRAY[['a', 'b']], ARRAY[['v', 'w']])");
    }

    #[pg_test]
    fn armor_catalog_matches_contrib() {
        assert_eq!(
            query_text(
                "SELECT string_agg(proname || '(' || pg_get_function_identity_arguments(oid) || \
                 '):' || proretset::text || ':' || coalesce(proargnames::text, '-') || ':' || \
                 coalesce(proargmodes::text, '-'), ',' \
                 ORDER BY proname, pg_get_function_identity_arguments(oid)) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace \
                 AND proname IN ('armor', 'dearmor', 'pgp_armor_headers')"
            ),
            "armor(bytea):false:-:-,armor(bytea, text[], text[]):false:-:-,\
             dearmor(text):false:-:-,pgp_armor_headers(text, OUT key text, OUT value text):true:{\"\",key,value}:{i,o,o}"
        );
    }

    // -- pgp_sym_encrypt() / pgp_sym_decrypt() ---------------------------------

    fn pgp_round_trip(data_hex: &str, opts: &str) -> String {
        query_text(&format!(
            "SELECT encode(pgp_sym_decrypt_bytea(\
             pgp_sym_encrypt_bytea(decode('{data_hex}', 'hex'), 'pw', '{opts}'), \
             'pw', '{opts}'), 'hex')"
        ))
    }

    #[pg_test]
    fn pgp_sym_round_trips_every_cipher_and_s2k_mode() {
        let data = "00112233445566778899aabbccddeeff";
        for cipher in ["aes128", "aes192", "aes256", "3des", "cast5", "bf"] {
            for mode in [0, 1, 3] {
                let opts = format!("cipher-algo={cipher},s2k-mode={mode}");
                assert_eq!(pgp_round_trip(data, &opts), data, "{opts}");
            }
        }

        // Payload sizes that straddle the 16-byte block, the 16 KiB chunk and
        // a multi-chunk message.
        for len in [0usize, 1, 15, 16, 17, 255, 4096, 100_000] {
            let payload = "41".repeat(len);
            assert_eq!(
                pgp_round_trip(&payload, "cipher-algo=aes128"),
                payload,
                "length={len}"
            );
        }
    }

    #[pg_test]
    fn pgp_sym_round_trips_every_s2k_digest() {
        let data = "00112233445566778899aabbccddeeff";
        for digest in ["md5", "sha1", "ripemd160", "sha256", "sha384", "sha512"] {
            for mode in [0, 1, 3] {
                let opts = format!("s2k-mode={mode},s2k-digest-algo={digest}");
                assert_eq!(pgp_round_trip(data, &opts), data, "{opts}");
            }
        }
    }

    #[pg_test]
    fn pgp_sym_round_trips_compression() {
        let data = "616263".repeat(2000);
        for algo in [1, 2] {
            for level in [0, 1, 6, 9] {
                for cipher in ["aes128", "bf", "cast5"] {
                    let opts =
                        format!("compress-algo={algo},compress-level={level},cipher-algo={cipher}");
                    assert_eq!(pgp_round_trip(&data, &opts), data, "{opts}");
                }
            }
        }
    }

    #[pg_test]
    fn pgp_sym_round_trips_session_keys() {
        let data = "deadbeef";
        for s2k_cipher in ["aes128", "aes192", "aes256", "3des", "cast5", "bf"] {
            for cipher in ["aes128", "aes256", "3des", "bf"] {
                let opts = format!("cipher-algo={cipher},s2k-cipher-algo={s2k_cipher},sess-key=1");
                assert_eq!(pgp_round_trip(data, &opts), data, "{opts}");
            }
        }

        // The old pre-MDC packet (tag 9) is only reachable with `disable-mdc`.
        let opts = "cipher-algo=aes256,disable-mdc=1";
        assert_eq!(pgp_round_trip(data, opts), data);
        assert_eq!(
            pgp_round_trip(data, "cipher-algo=3des,disable-mdc=1,sess-key=1"),
            data
        );
    }

    #[pg_test]
    fn pgp_sym_round_trips_text_mode() {
        let text = "Съешь же ещё этих мягких французских булок, да выпей чаю.\n";
        for opts in [
            "unicode-mode=1",
            "convert-crlf=1",
            "unicode-mode=1,convert-crlf=1",
        ] {
            let got = query_text(&format!(
                "SELECT pgp_sym_decrypt(pgp_sym_encrypt('{text}', 'pw', '{opts}'), \
                 'pw', '{opts}')"
            ));
            assert_eq!(got, text, "{opts}");
        }
    }

    /// A packet encrypted as binary data must not be accepted by the text
    /// decrypter.
    #[pg_test]
    #[should_panic(expected = "Not text data")]
    fn pgp_sym_text_rejects_binary_packet() {
        let _ = query_text(
            "SELECT pgp_sym_decrypt(\
             pgp_sym_encrypt_bytea(decode('00ff00ff', 'hex'), 'pw'), 'pw')",
        );
    }

    /// Packets produced by contrib itself; the plaintext must come back even
    /// though the random salt and iteration count are different every time.
    #[pg_test]
    fn pgp_sym_decrypts_contrib_known_answers() {
        let cases: &[(&str, &str)] = &[
            (
                "c30d04070302a1a9d7b3d6ac34c671d23401d5365a88c5592052b8d8c62e833e7ce06\
                 49b77492629bba6a5ca64ddbc963718159222ef4730c3c1efd8989cf029ec2425b2ef",
                "0001ff",
            ),
            (
                "c30d040703027b936479988c0c937ed23101f3bffdeb520065b8b43250b30b79b5f75c\
                 3b1ebe93098631c7781272dfd58e62d16d91b023b6b2781c469158934be2a1",
                "",
            ),
        ];
        for (message, plain) in cases {
            assert_eq!(
                query_text(&format!(
                    "SELECT encode(pgp_sym_decrypt_bytea(decode('{message}', 'hex'), 'pw'), 'hex')"
                )),
                *plain
            );
        }
    }

    /// `expect-*` options only produce NOTICEs, never errors; a matching set
    /// must be silent and a mismatching one must still return the plaintext.
    #[pg_test]
    fn pgp_sym_expect_options_report_metadata() {
        let data = "00112233";
        let encrypt = format!("pgp_sym_encrypt_bytea(decode('{data}', 'hex'), 'pw', '')");
        for opts in [
            "expect-cipher-algo=aes128,expect-s2k-mode=3,expect-s2k-digest-algo=sha1",
            "expect-cipher-algo=aes256",
            "expect-s2k-mode=0",
            "expect-s2k-digest-algo=sha512",
        ] {
            assert_eq!(
                query_text(&format!(
                    "SELECT encode(pgp_sym_decrypt_bytea({encrypt}, 'pw', '{opts}'), 'hex')"
                )),
                data,
                "{opts}"
            );
        }
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_sym_rejects_wrong_passphrase() {
        let _ = query_text(
            "SELECT pgp_sym_decrypt_bytea(\
             pgp_sym_encrypt_bytea(decode('41', 'hex'), 'right'), 'wrong')",
        );
    }

    /// CVE-2026-14663: an OpenSSL build without Blowfish used to "encrypt"
    /// with an uninitialised cipher, producing a cleartext wrapper that even
    /// the wrong key could peel off.  This implementation never negotiates a
    /// cipher at run time and must reject the sample as corrupt data.
    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_sym_rejects_cve_2026_14663_sample() {
        let _ = query_text(&format!(
            "SELECT pgp_sym_decrypt(dearmor($armor${CVE_2026_14663}$armor$), 'wrong key')"
        ));
    }

    /// `ignore-cipher-failure` exists in contrib only to recover messages from
    /// the CVE-2026-14663 fallback.  It must not make the same sample decrypt
    /// here, because the cipher is always available.
    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_sym_ignore_cipher_failure_does_not_recover_cleartext() {
        let _ = query_text(&format!(
            "SELECT pgp_sym_decrypt(dearmor($armor${CVE_2026_14663}$armor$), \
             'wrong key', 'ignore-cipher-failure=1')"
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_sym_rejects_corrupt_packet() {
        let _ = query_text("SELECT pgp_sym_decrypt_bytea(decode('deadbeef', 'hex'), 'pw')");
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_sym_rejects_truncated_packet() {
        let _ = query_text(
            "SELECT pgp_sym_decrypt_bytea(\
             substr(pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw'), 1, 10), 'pw')",
        );
    }

    /// contrib validates the S2K digest code while parsing the packet and
    /// reports corrupt data, unlike the option parser which reports an
    /// unsupported digest.
    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_sym_unknown_packet_digest_is_corrupt_data() {
        let _ = query_text(
            "SELECT pgp_sym_decrypt_bytea(\
             set_byte(pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw', ''), 5, 7), 'pw', '')",
        );
    }

    #[pg_test]
    #[should_panic(expected = "Unsupported digest algorithm")]
    fn pgp_sym_rejects_unknown_s2k_digest_option() {
        let _ = query_text(
            "SELECT pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw', 's2k-digest-algo=sha224')",
        );
    }

    #[pg_test]
    #[should_panic(expected = "Unsupported cipher algorithm")]
    fn pgp_sym_rejects_twofish() {
        let _ = query_text(
            "SELECT pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw', 'cipher-algo=twofish')",
        );
    }

    #[pg_test]
    #[should_panic(expected = "Unsupported compression algorithm")]
    fn pgp_sym_rejects_bzip2() {
        let _ = query_text(
            "SELECT pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw', 'compress-algo=3')",
        );
    }

    #[pg_test]
    #[should_panic(expected = "Illegal argument to function")]
    fn pgp_sym_rejects_empty_passphrase() {
        let _ = query_text("SELECT pgp_sym_encrypt_bytea(decode('41', 'hex'), '')");
    }

    #[pg_test]
    #[should_panic(expected = "Illegal argument to function")]
    fn pgp_sym_rejects_unknown_option() {
        let _ = query_text(
            "SELECT pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw', 'nosuch-option=1')",
        );
    }

    #[pg_test]
    fn pgp_sym_catalog_matches_contrib() {
        assert_eq!(
            query_text(
                "SELECT string_agg(proname || '(' || pg_get_function_identity_arguments(oid) || \
                 '):' || proretset::text || ':' || coalesce(proargnames::text, '-') || ':' || \
                 coalesce(proargmodes::text, '-'), ',' \
                 ORDER BY proname, pg_get_function_identity_arguments(oid)) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace \
                 AND proname IN ('pgp_sym_encrypt', 'pgp_sym_encrypt_bytea', \
                                 'pgp_sym_decrypt', 'pgp_sym_decrypt_bytea')"
            ),
            "pgp_sym_decrypt(bytea, text):false:-:-,pgp_sym_decrypt(bytea, text, text):false:-:-,\
             pgp_sym_decrypt_bytea(bytea, text):false:-:-,\
             pgp_sym_decrypt_bytea(bytea, text, text):false:-:-,\
             pgp_sym_encrypt(text, text):false:-:-,pgp_sym_encrypt(text, text, text):false:-:-,\
             pgp_sym_encrypt_bytea(bytea, text):false:-:-,\
             pgp_sym_encrypt_bytea(bytea, text, text):false:-:-"
        );
    }

    // -- pgp_key_id() --------------------------------------------------------

    fn key_id_of(bytes: &[u8]) -> String {
        let hex = hex(bytes);
        query_text(&format!("SELECT pgp_key_id(decode('{hex}', 'hex'))"))
    }

    #[pg_test]
    fn pgp_key_id_reads_rsa_public_and_secret_keys() {
        assert_eq!(
            key_id_of(include_bytes!("../tests/keys/rsa2048.pub.gpg")),
            "80D0F0E1A2F8AC9D"
        );
        assert_eq!(
            key_id_of(include_bytes!("../tests/keys/rsa2048.sec.gpg")),
            "80D0F0E1A2F8AC9D"
        );
    }

    #[pg_test]
    fn pgp_key_id_reads_elgamal_and_curve_keys() {
        assert_eq!(
            key_id_of(include_bytes!("../tests/keys/elgamal2048.pub.gpg")),
            "E9D3524EF5206793"
        );
        assert_eq!(
            key_id_of(include_bytes!("../tests/keys/cv25519.pub.gpg")),
            "E7F7E51628CCC51C"
        );
    }

    #[pg_test]
    fn pgp_key_id_reports_symkey_for_symmetric_messages() {
        assert_eq!(
            query_text("SELECT pgp_key_id(pgp_sym_encrypt_bytea(decode('41', 'hex'), 'pw'))"),
            "SYMKEY"
        );
    }

    #[pg_test]
    fn pgp_key_id_reports_anykey_for_wildcard_pkesk() {
        // Tag 1, body: version 3, all-zero key ID, RSA algorithm.
        assert_eq!(
            query_text("SELECT pgp_key_id(decode('c10a03000000000000000001', 'hex'))"),
            "ANYKEY"
        );
    }

    #[pg_test]
    #[should_panic(expected = "No encryption key found")]
    fn pgp_key_id_rejects_keys_without_encryption_subkey() {
        let _ = key_id_of(include_bytes!("../tests/keys/signonly.pub.gpg"));
    }

    #[pg_test]
    #[should_panic(expected = "Only V4 key packets are supported")]
    fn pgp_key_id_rejects_v3_key_packets() {
        let _ = query_text("SELECT pgp_key_id(decode('ce0103', 'hex'))");
    }

    #[pg_test]
    #[should_panic(expected = "Unknown public-key encryption algorithm")]
    fn pgp_key_id_rejects_unknown_public_algorithms() {
        let _ = query_text("SELECT pgp_key_id(decode('ce06040000000063', 'hex'))");
    }

    #[pg_test]
    #[should_panic(expected = "Several keys given - pgcrypto does not handle keyring")]
    fn pgp_key_id_rejects_keyrings() {
        let mut two = include_bytes!("../tests/keys/rsa2048.pub.gpg").to_vec();
        two.extend_from_slice(include_bytes!("../tests/keys/rsa2048.pub.gpg"));
        let _ = key_id_of(&two);
    }

    #[pg_test]
    fn pgp_key_id_catalog_matches_contrib() {
        assert_eq!(
            query_text(
                "SELECT proname || '(' || pg_get_function_identity_arguments(oid) || '):' || \
                 provolatile::text || ':' || proisstrict::text || ':' || proparallel::text \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_id'"
            ),
            "pgp_key_id(bytea):i:true:s"
        );
    }

    // -- pgp_pub_encrypt() / pgp_pub_decrypt() -------------------------------

    const RSA_PUB: &[u8] = include_bytes!("../tests/keys/rsa2048.pub.gpg");
    const RSA_SEC: &[u8] = include_bytes!("../tests/keys/rsa2048.sec.gpg");
    const RSA_PROT_PUB: &[u8] = include_bytes!("../tests/keys/rsa2048-protected.pub.gpg");
    const RSA_PROT_SEC: &[u8] = include_bytes!("../tests/keys/rsa2048-protected.sec.gpg");
    const ELGAMAL_PUB: &[u8] = include_bytes!("../tests/keys/elgamal2048.pub.gpg");
    const ELGAMAL_SEC: &[u8] = include_bytes!("../tests/keys/elgamal2048.sec.gpg");
    const ELGAMAL_PROT_PUB: &[u8] = include_bytes!("../tests/keys/elgamal2048-protected.pub.gpg");
    const ELGAMAL_PROT_SEC: &[u8] = include_bytes!("../tests/keys/elgamal2048-protected.sec.gpg");
    const CV25519_PUB: &[u8] = include_bytes!("../tests/keys/cv25519.pub.gpg");
    const CV25519_SEC: &[u8] = include_bytes!("../tests/keys/cv25519.sec.gpg");
    const NISTP256_PUB: &[u8] = include_bytes!("../tests/keys/ecdh-nistp256.pub.gpg");
    const NISTP256_SEC: &[u8] = include_bytes!("../tests/keys/ecdh-nistp256.sec.gpg");
    const NISTP384_PUB: &[u8] = include_bytes!("../tests/keys/ecdh-nistp384.pub.gpg");
    const NISTP384_SEC: &[u8] = include_bytes!("../tests/keys/ecdh-nistp384.sec.gpg");
    const NISTP521_PUB: &[u8] = include_bytes!("../tests/keys/ecdh-nistp521.pub.gpg");
    const NISTP521_SEC: &[u8] = include_bytes!("../tests/keys/ecdh-nistp521.sec.gpg");
    const SIGNONLY_PUB: &[u8] = include_bytes!("../tests/keys/signonly.pub.gpg");

    /// Encrypt and decrypt with the given key pair, in text or bytea mode, and
    /// require the payload to come back unchanged.
    fn pub_round_trip(
        pub_key: &[u8],
        sec_key: &[u8],
        password: &str,
        payload: &[u8],
        opts: &str,
    ) -> bool {
        query_bool(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 pgp_pub_encrypt_bytea(decode('{}', 'hex'), decode('{}', 'hex'), '{}'), \
                 decode('{}', 'hex'), '{}', '{}') = decode('{}', 'hex')",
            hex(payload),
            hex(pub_key),
            opts,
            hex(sec_key),
            password,
            opts,
            hex(payload),
        ))
    }

    fn pub_round_trip_default(pub_key: &[u8], sec_key: &[u8], payload: &[u8]) -> bool {
        query_bool(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 pgp_pub_encrypt_bytea(decode('{}', 'hex'), decode('{}', 'hex')), \
                 decode('{}', 'hex')) = decode('{}', 'hex')",
            hex(payload),
            hex(pub_key),
            hex(sec_key),
            hex(payload),
        ))
    }

    fn patterned(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[pg_test]
    fn pgp_pub_rsa_round_trips() {
        for payload in [
            &[][..],
            &[0x00][..],
            &[0x41, 0x42][..],
            &patterned(4096)[..],
        ] {
            assert!(pub_round_trip_default(RSA_PUB, RSA_SEC, payload));
        }
        for opts in [
            "cipher-algo=aes128",
            "cipher-algo=aes192",
            "cipher-algo=aes256",
            "cipher-algo=3des",
            "cipher-algo=cast5",
            "cipher-algo=bf",
            "compress-algo=1",
            "compress-algo=2,compress-level=9",
            "disable-mdc=1",
        ] {
            assert!(
                pub_round_trip(RSA_PUB, RSA_SEC, "", &patterned(1024), opts),
                "rsa round trip failed for {opts}"
            );
        }
    }

    #[pg_test]
    fn pgp_pub_elgamal_round_trips() {
        for payload in [&[][..], &[0x00][..], &patterned(4096)[..]] {
            assert!(pub_round_trip_default(ELGAMAL_PUB, ELGAMAL_SEC, payload));
        }
        for opts in ["cipher-algo=aes256", "compress-algo=2", "disable-mdc=1"] {
            assert!(
                pub_round_trip(ELGAMAL_PUB, ELGAMAL_SEC, "", &patterned(1024), opts),
                "elgamal round trip failed for {opts}"
            );
        }
    }

    #[pg_test]
    fn pgp_pub_protected_keys_round_trip() {
        for (pub_key, sec_key) in [
            (RSA_PROT_PUB, RSA_PROT_SEC),
            (ELGAMAL_PROT_PUB, ELGAMAL_PROT_SEC),
        ] {
            assert!(pub_round_trip(pub_key, sec_key, "secret", b"payload", ""));
            assert!(pub_round_trip(
                pub_key,
                sec_key,
                "secret",
                &patterned(2048),
                "cipher-algo=aes256,compress-algo=2"
            ));
        }
    }

    #[pg_test]
    fn pgp_pub_cv25519_round_trips() {
        // Curve25519 ECDH is an extension over contrib's RSA/ElGamal support.
        for opts in ["", "cipher-algo=aes256", "compress-algo=2", "disable-mdc=1"] {
            assert!(
                pub_round_trip(CV25519_PUB, CV25519_SEC, "", &patterned(1024), opts),
                "cv25519 round trip failed for {opts}"
            );
        }
    }

    #[pg_test]
    fn pgp_pub_nist_curves_round_trip() {
        for (curve, pub_key, sec_key) in [
            ("nistp256", NISTP256_PUB, NISTP256_SEC),
            ("nistp384", NISTP384_PUB, NISTP384_SEC),
            ("nistp521", NISTP521_PUB, NISTP521_SEC),
        ] {
            for opts in ["", "cipher-algo=aes256,compress-algo=2"] {
                assert!(
                    pub_round_trip(pub_key, sec_key, "", &patterned(512), opts),
                    "{curve} round trip failed for {opts}"
                );
            }
        }
    }

    #[pg_test]
    fn pgp_armor_decodes_a_real_public_key() {
        assert!(query_bool(&format!(
            "SELECT dearmor(convert_from(decode('{}', 'hex'), 'UTF8')) = \
             decode('{}', 'hex')",
            hex(include_bytes!("../tests/keys/rsa2048.pub.asc")),
            hex(RSA_PUB),
        )));
    }

    #[pg_test]
    fn pgp_pub_text_mode_converts_encoding_and_line_ends() {
        assert!(query_bool(&format!(
            "SELECT pgp_pub_decrypt( \
                 pgp_pub_encrypt('привет, мир', decode('{}', 'hex'), \
                                 'unicode-mode=1,convert-crlf=1,compress-algo=1'), \
                 decode('{}', 'hex'), '', \
                 'unicode-mode=1,convert-crlf=1,compress-algo=1') = E'привет, мир'",
            hex(RSA_PUB),
            hex(RSA_SEC),
        )));
    }

    #[pg_test]
    #[should_panic(expected = "Refusing to encrypt with secret key")]
    fn pgp_pub_encrypt_rejects_secret_keys() {
        let _ = query_text(&format!(
            "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex'))",
            hex(RSA_SEC)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Cannot decrypt with public key")]
    fn pgp_pub_decrypt_rejects_public_keys() {
        let _ = query_text(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex')), \
                 decode('{}', 'hex'))",
            hex(RSA_PUB),
            hex(RSA_PUB)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key")]
    fn pgp_pub_decrypt_rejects_the_wrong_key() {
        let _ = query_text(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex')), \
                 decode('{}', 'hex'))",
            hex(RSA_PUB),
            hex(ELGAMAL_SEC)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Need password for secret key")]
    fn pgp_pub_decrypt_needs_the_secret_key_password() {
        let _ = query_text(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex')), \
                 decode('{}', 'hex'))",
            hex(RSA_PROT_PUB),
            hex(RSA_PROT_SEC)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_pub_decrypt_rejects_a_wrong_password() {
        let _ = query_text(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex')), \
                 decode('{}', 'hex'), 'bad')",
            hex(RSA_PROT_PUB),
            hex(RSA_PROT_SEC)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "No encryption key found")]
    fn pgp_pub_encrypt_rejects_signing_only_keys() {
        let _ = query_text(&format!(
            "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex'))",
            hex(SIGNONLY_PUB)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Several keys given - pgcrypto does not handle keyring")]
    fn pgp_pub_encrypt_rejects_keyrings() {
        let mut two = RSA_PUB.to_vec();
        two.extend_from_slice(RSA_PUB);
        let _ = query_text(&format!(
            "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex'))",
            hex(&two)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Unknown public-key encryption algorithm")]
    fn pgp_pub_decrypt_rejects_rsa_sign_pkesk() {
        // contrib only accepts RSA encrypt/encrypt+sign in a PKESK, not RSA
        // sign, even though the latter is a valid key algorithm.
        let _ = query_text(&format!(
            "SELECT pgp_pub_decrypt_bytea( \
                 overlay(pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex')) \
                         placing '\\x03'::bytea from 13 for 1), \
                 decode('{}', 'hex'))",
            hex(RSA_PUB),
            hex(RSA_SEC)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key or corrupt data")]
    fn pgp_pub_decrypt_rejects_pkesk_trailing_bytes() {
        // An RSA-2048 PKESK has a 268-byte body; 269 encodes as c0 4d.
        let _ = query_text(&format!(
            "WITH c AS ( \
                 SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex')) AS ct) \
             SELECT pgp_pub_decrypt_bytea( \
                 '\\xc1c04d'::bytea || substring(ct from 4 for 268) \
                 || '\\x00'::bytea || substring(ct from 272), \
                 decode('{}', 'hex')) \
             FROM c",
            hex(RSA_PUB),
            hex(RSA_SEC)
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Only V4 key packets are supported")]
    fn pgp_pub_encrypt_rejects_v3_keys() {
        let _ = query_text(
            "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('ce06030000000001', 'hex'))",
        );
    }

    #[pg_test]
    #[should_panic(expected = "Unknown public-key encryption algorithm")]
    fn pgp_pub_encrypt_rejects_unknown_algorithms() {
        let _ = query_text(
            "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('ce06040000000063', 'hex'))",
        );
    }

    #[pg_test]
    fn pgp_pub_catalog_matches_contrib() {
        assert_eq!(
            query_text(
                "SELECT string_agg(proname || '(' || pg_get_function_identity_arguments(oid) || \
                 '):' || provolatile::text || ':' || proisstrict::text || ':' || \
                 proparallel::text || ':' || pg_get_function_result(oid), ',' \
                 ORDER BY proname, pg_get_function_identity_arguments(oid)) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace AND proname LIKE 'pgp\\_pub%'"
            ),
            "pgp_pub_decrypt(bytea, bytea):i:true:s:text,\
             pgp_pub_decrypt(bytea, bytea, text):i:true:s:text,\
             pgp_pub_decrypt(bytea, bytea, text, text):i:true:s:text,\
             pgp_pub_decrypt_bytea(bytea, bytea):i:true:s:bytea,\
             pgp_pub_decrypt_bytea(bytea, bytea, text):i:true:s:bytea,\
             pgp_pub_decrypt_bytea(bytea, bytea, text, text):i:true:s:bytea,\
             pgp_pub_encrypt(text, bytea):v:true:s:bytea,\
             pgp_pub_encrypt(text, bytea, text):v:true:s:bytea,\
             pgp_pub_encrypt_bytea(bytea, bytea):v:true:s:bytea,\
             pgp_pub_encrypt_bytea(bytea, bytea, text):v:true:s:bytea"
        );
    }

    // -- pgp_sign() / pgp_verify() (SQL 2.1, extension-only) -----------------

    const ED25519_PRIMARY_PUB: &[u8] = include_bytes!("../tests/keys/cv25519.pub.gpg");
    const ED25519_PROT_PUB: &[u8] = include_bytes!("../tests/keys/ed25519-prot.sec.pub.gpg");
    const ED25519_PROT_SEC: &[u8] = include_bytes!("../tests/keys/ed25519-prot.sec.gpg");
    const ED25519_SUB_PUB: &[u8] = include_bytes!("../tests/keys/ed25519-sub.pub.gpg");
    const ED25519_SUB_SEC: &[u8] = include_bytes!("../tests/keys/ed25519-sub.sec.gpg");
    const ED25519_CERTONLY_SEC: &[u8] = include_bytes!("../tests/keys/ed25519-certonly.sec.gpg");
    const RSA3072_SEC: &[u8] = include_bytes!("../tests/keys/rsa3072.sec.gpg");
    const RSA3072_PUB: &[u8] = include_bytes!("../tests/keys/rsa3072.pub.gpg");
    const RSA3072_PROT_SEC: &[u8] = include_bytes!("../tests/keys/rsa3072-protected.sec.gpg");
    const RSA3072_PROT_PUB: &[u8] = include_bytes!("../tests/keys/rsa3072-protected.pub.gpg");
    const RSA4096_SEC: &[u8] = include_bytes!("../tests/keys/rsa4096.sec.gpg");
    const RSA4096_PUB: &[u8] = include_bytes!("../tests/keys/rsa4096.pub.gpg");
    const RSA4096_PROT_SEC: &[u8] = include_bytes!("../tests/keys/rsa4096-protected.sec.gpg");
    const RSA4096_PROT_PUB: &[u8] = include_bytes!("../tests/keys/rsa4096-protected.pub.gpg");
    const ECDSA_P256_SEC: &[u8] = include_bytes!("../tests/keys/ecdsa-p256.sec.gpg");
    const ECDSA_P256_PUB: &[u8] = include_bytes!("../tests/keys/ecdsa-p256.sec.pub.gpg");
    const ECDSA_P256_PROT_SEC: &[u8] = include_bytes!("../tests/keys/ecdsa-p256-protected.sec.gpg");
    const ECDSA_P256_PROT_PUB: &[u8] =
        include_bytes!("../tests/keys/ecdsa-p256-protected.sec.pub.gpg");
    const ECDSA_P384_SEC: &[u8] = include_bytes!("../tests/keys/ecdsa-p384.sec.gpg");
    const ECDSA_P384_PUB: &[u8] = include_bytes!("../tests/keys/ecdsa-p384.sec.pub.gpg");
    const ECDSA_P521_SEC: &[u8] = include_bytes!("../tests/keys/ecdsa-p521.sec.gpg");
    const ECDSA_P521_PUB: &[u8] = include_bytes!("../tests/keys/ecdsa-p521.sec.pub.gpg");
    const DSA_VERIFY_SEC: &[u8] = include_bytes!("../tests/keys/dsa2048-verify.sec.gpg");
    const ENCRYPT_ONLY_SEC: &[u8] = include_bytes!("../tests/keys/encrypt-only.sec.gpg");
    const ROGUE_SUBKEY_PUB: &[u8] = include_bytes!("../tests/keys/rogue-subkey.pub.gpg");
    const ROGUE_SUBKEY_SEC: &[u8] = include_bytes!("../tests/keys/rogue-subkey.sec.gpg");
    const UNSIGNED_SUBKEY_PUB: &[u8] = include_bytes!("../tests/keys/unsigned-subkey.pub.gpg");
    const ED25519_MULTISUB_SEC: &[u8] = include_bytes!("../tests/keys/ed25519-multisub.sec.gpg");
    const ED25519_PRIMARY_SUB_SEC: &[u8] =
        include_bytes!("../tests/keys/ed25519-primary-sub.sec.gpg");
    const ED25519_PRIMARY_SUB_PUB: &[u8] =
        include_bytes!("../tests/keys/ed25519-primary-sub.pub.gpg");
    const GPG_ED25519_PRIMARY: &[u8] = include_bytes!("../tests/signed/gpg-ed25519-primary.bin");
    const GPG_ED25519_PROTECTED: &[u8] =
        include_bytes!("../tests/signed/gpg-ed25519-protected.bin");
    const GPG_ED25519_SUBKEY: &[u8] = include_bytes!("../tests/signed/gpg-ed25519-subkey.bin");
    const GPG_RSA2048: &[u8] = include_bytes!("../tests/signed/gpg-rsa2048.bin");
    const GPG_RSA2048_SHA1: &[u8] = include_bytes!("../tests/signed/gpg-rsa2048-sha1.bin");
    const GPG_RSA2048_PROTECTED: &[u8] =
        include_bytes!("../tests/signed/gpg-rsa2048-protected.bin");
    const GPG_RSA3072: &[u8] = include_bytes!("../tests/signed/gpg-rsa3072.bin");
    const GPG_RSA4096: &[u8] = include_bytes!("../tests/signed/gpg-rsa4096.bin");
    const GPG_ECDSA_P256: &[u8] = include_bytes!("../tests/signed/gpg-ecdsa-p256.bin");
    const GPG_ECDSA_P384: &[u8] = include_bytes!("../tests/signed/gpg-ecdsa-p384.bin");
    const GPG_ECDSA_P521: &[u8] = include_bytes!("../tests/signed/gpg-ecdsa-p521.bin");
    const GPG_DSA2048: &[u8] = include_bytes!("../tests/signed/gpg-dsa2048.bin");
    const GPG_DETACHED_ED25519_PRIMARY: &[u8] =
        include_bytes!("../tests/detached/gpg-ed25519-primary.sig");
    const GPG_DETACHED_ED25519_PROTECTED: &[u8] =
        include_bytes!("../tests/detached/gpg-ed25519-protected.sig");
    const GPG_DETACHED_ED25519_SUBKEY: &[u8] =
        include_bytes!("../tests/detached/gpg-ed25519-subkey.sig");
    const GPG_DETACHED_ED25519_TEXTMODE: &[u8] =
        include_bytes!("../tests/detached/gpg-ed25519-textmode.sig");
    const GPG_DETACHED_RSA2048: &[u8] = include_bytes!("../tests/detached/gpg-rsa2048.sig");
    const GPG_DETACHED_RSA2048_SHA1: &[u8] =
        include_bytes!("../tests/detached/gpg-rsa2048-sha1.sig");
    const GPG_DETACHED_RSA2048_PROTECTED: &[u8] =
        include_bytes!("../tests/detached/gpg-rsa2048-protected.sig");
    const GPG_DETACHED_RSA3072: &[u8] = include_bytes!("../tests/detached/gpg-rsa3072.sig");
    const GPG_DETACHED_RSA4096: &[u8] = include_bytes!("../tests/detached/gpg-rsa4096.sig");
    const GPG_DETACHED_ECDSA_P256: &[u8] = include_bytes!("../tests/detached/gpg-ecdsa-p256.sig");
    const GPG_DETACHED_ECDSA_P384: &[u8] = include_bytes!("../tests/detached/gpg-ecdsa-p384.sig");
    const GPG_DETACHED_ECDSA_P521: &[u8] = include_bytes!("../tests/detached/gpg-ecdsa-p521.sig");
    const GPG_DETACHED_DSA2048: &[u8] = include_bytes!("../tests/detached/gpg-dsa2048.sig");

    const LIFECYCLE_CONTROL_PUB: &[u8] = include_bytes!("../tests/keys/lifecycle-control.pub.gpg");
    const LIFECYCLE_CONTROL_SEC: &[u8] = include_bytes!("../tests/keys/lifecycle-control.sec.gpg");
    const LIFECYCLE_CONTROL_MESSAGE: &[u8] = include_bytes!("../tests/keys/lifecycle-control.bin");
    const LIFECYCLE_CONTROL_SIG: &[u8] = include_bytes!("../tests/keys/lifecycle-control.sig");
    const LIFECYCLE_EXPIRED_KEY_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-expired-key.pub.gpg");
    const LIFECYCLE_EXPIRED_KEY_SEC: &[u8] =
        include_bytes!("../tests/keys/lifecycle-expired-key.sec.gpg");
    const LIFECYCLE_EXPIRED_KEY_MESSAGE: &[u8] =
        include_bytes!("../tests/keys/lifecycle-expired-key.bin");
    const LIFECYCLE_EXPIRED_KEY_SIG: &[u8] =
        include_bytes!("../tests/keys/lifecycle-expired-key.sig");
    const LIFECYCLE_EXPIRED_SUBKEY_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-expired-subkey.pub.gpg");
    const LIFECYCLE_EXPIRED_SUBKEY_SEC: &[u8] =
        include_bytes!("../tests/keys/lifecycle-expired-subkey.sec.gpg");
    const LIFECYCLE_EXPIRED_SUBKEY_MESSAGE: &[u8] =
        include_bytes!("../tests/keys/lifecycle-expired-subkey.bin");
    const LIFECYCLE_EXPIRED_SUBKEY_SIG: &[u8] =
        include_bytes!("../tests/keys/lifecycle-expired-subkey.sig");
    const LIFECYCLE_EXPIRED_SIGNATURE_MESSAGE: &[u8] =
        include_bytes!("../tests/keys/lifecycle-expired-signature.bin");
    const LIFECYCLE_EXPIRED_SIGNATURE_SIG: &[u8] =
        include_bytes!("../tests/keys/lifecycle-expired-signature.sig");
    const LIFECYCLE_REVOKED_KEY_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-key.pub.gpg");
    const LIFECYCLE_REVOKED_KEY_OLD_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-key-old.pub.gpg");
    const LIFECYCLE_REVOKED_KEY_SEC: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-key.sec.gpg");
    const LIFECYCLE_REVOKED_KEY_MESSAGE: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-key.bin");
    const LIFECYCLE_REVOKED_KEY_SIG: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-key.sig");
    const LIFECYCLE_REVOKED_SUBKEY_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-subkey.pub.gpg");
    const LIFECYCLE_REVOKED_SUBKEY_OLD_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-subkey-old.pub.gpg");
    const LIFECYCLE_REVOKED_SUBKEY_SEC: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-subkey.sec.gpg");
    const LIFECYCLE_REVOKED_SUBKEY_MESSAGE: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-subkey.bin");
    const LIFECYCLE_REVOKED_SUBKEY_SIG: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-subkey.sig");
    const LIFECYCLE_REVOKED_UID_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-uid.pub.gpg");
    const LIFECYCLE_REVOKED_UID_ONLY_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-uid-only.pub.gpg");
    const LIFECYCLE_REVOKED_UID_OLD_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-uid-old.pub.gpg");
    const LIFECYCLE_REVOKED_UID_MESSAGE: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-uid.bin");
    const LIFECYCLE_REVOKED_UID_SIG: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-uid.sig");
    const LIFECYCLE_DESIGNATED_REVOKER_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-designated-revoker.pub.gpg");
    const LIFECYCLE_DESIGNATED_REVOKER_MESSAGE: &[u8] =
        include_bytes!("../tests/keys/lifecycle-designated-revoker.bin");
    const LIFECYCLE_DESIGNATED_REVOKER_SIG: &[u8] =
        include_bytes!("../tests/keys/lifecycle-designated-revoker.sig");
    const LIFECYCLE_MULTI_UID_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-multi-uid.pub.gpg");
    const LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-revoked-primary-subkey.pub.gpg");
    const LIFECYCLE_DOUBLE_REVOKED_KEY_PUB: &[u8] =
        include_bytes!("../tests/keys/lifecycle-double-revoked-key.pub.gpg");

    const V6_ED25519_PUB: &[u8] = include_bytes!("../tests/v6/generated/ed25519-x25519-v6.pub.gpg");
    const V6_ED25519_SEC: &[u8] = include_bytes!("../tests/v6/generated/ed25519-x25519-v6.sec.gpg");
    const V6_PROTECTED_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-protected.pub.gpg");
    const V6_PROTECTED_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-protected.sec.gpg");
    const V6_DIRECT_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-direct.pub.gpg");
    const V6_DIRECT_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-direct.sec.gpg");
    const V6_SIGNSUB_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-signsub.pub.gpg");
    const V6_SIGNSUB_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-signsub.sec.gpg");
    const V6_ED448_PUB: &[u8] = include_bytes!("../tests/v6/generated/ed448-x448-v6.pub.gpg");
    const V6_ED448_SEC: &[u8] = include_bytes!("../tests/v6/generated/ed448-x448-v6.sec.gpg");
    const V6_PROTECTED_ED448_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed448-x448-v6-protected.pub.gpg");
    const V6_PROTECTED_ED448_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed448-x448-v6-protected.sec.gpg");
    const V6_SIGNSUB_PROTECTED_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-signsub-protected.pub.gpg");
    const V6_SIGNSUB_PROTECTED_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-signsub-protected.sec.gpg");
    const V6_SHA384_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-sha384.pub.gpg");
    const V6_SHA384_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-sha384.sec.gpg");
    const V6_NO_SELF_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-no-active-selfsig.pub.gpg");
    const V6_NO_SELF_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-no-active-selfsig.sec.gpg");
    const V6_EXPIRED_KEY_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-expired-key.pub.gpg");
    const V6_EXPIRED_KEY_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-expired-key.sec.gpg");
    const V6_EXPIRED_SUB_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-expired-subkey.pub.gpg");
    const V6_EXPIRED_SUB_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-expired-subkey.sec.gpg");
    const V6_REVOKED_KEY_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-revoked-key.pub.gpg");
    const V6_REVOKED_KEY_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-revoked-key.sec.gpg");
    const V6_REVOKED_SUB_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-revoked-subkey.pub.gpg");
    const V6_REVOKED_SUB_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-revoked-subkey.sec.gpg");
    const V6_DESIGNATED_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-designated-revoker.pub.gpg");
    const V6_DESIGNATED_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-designated-revoker.sec.gpg");
    const V6_FOREIGN_PUB: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-foreign-revocation.pub.gpg");
    const V6_FOREIGN_SEC: &[u8] =
        include_bytes!("../tests/v6/generated/ed25519-x25519-v6-foreign-revocation.sec.gpg");

    const V6_RFC_A3: &str = include_str!("../tests/v6/rfc9580/rfc9580-a3-v6-cert.asc");
    const V6_RFC_A4: &str = include_str!("../tests/v6/rfc9580/rfc9580-a4-v6-secret.asc");
    const V6_RFC_A5: &str = include_str!("../tests/v6/rfc9580/rfc9580-a5-v6-secret-locked.asc");
    const V6_RFC_A7: &str = include_str!("../tests/v6/rfc9580/rfc9580-a7-inline-signed.asc");
    const V6_RFC_A7_PAYLOAD: &[u8] =
        b"What we need from the grocery store:\n\n- tofu\n- vegetables\n- noodles\n";
    const V6_RFC_A8: &str = include_str!("../tests/v6/rfc9580/rfc9580-a8-x25519-ocb.asc");
    const V6_RFC_A9: &str = include_str!("../tests/v6/rfc9580/rfc9580-a9-eax.asc");
    const V6_RFC_A10: &str = include_str!("../tests/v6/rfc9580/rfc9580-a10-ocb.asc");
    const V6_RFC_A11: &str = include_str!("../tests/v6/rfc9580/rfc9580-a11-gcm.asc");
    const V6_RFC_A12_1: &str = include_str!("../tests/v6/rfc9580/rfc9580-a12-argon2-aes128.asc");
    const V6_RFC_A12_2: &str = include_str!("../tests/v6/rfc9580/rfc9580-a12-argon2-aes192.asc");
    const V6_RFC_A12_3: &str = include_str!("../tests/v6/rfc9580/rfc9580-a12-argon2-aes256.asc");
    const V6_ENCRYPTED_ED25519: &[u8] =
        include_bytes!("../tests/v6/generated/encrypted-ed25519-x25519-v6.msg");
    const V6_ENCRYPTED_ED25519_AES128: &[u8] =
        include_bytes!("../tests/v6/generated/encrypted-ed25519-x25519-v6-aes128.msg");
    const V6_ENCRYPTED_ED25519_AES192: &[u8] =
        include_bytes!("../tests/v6/generated/encrypted-ed25519-x25519-v6-aes192.msg");
    const V6_ENCRYPTED_PROTECTED: &[u8] =
        include_bytes!("../tests/v6/generated/encrypted-ed25519-x25519-v6-protected.msg");
    const V6_ENCRYPTED_ED448: &[u8] =
        include_bytes!("../tests/v6/generated/encrypted-ed448-x448-v6.msg");
    const V6_ENCRYPTED_TEXT: &[u8] =
        include_bytes!("../tests/v6/generated/encrypted-ed25519-x25519-v6-text.msg");

    const V6_PAYLOAD: &[u8] = include_bytes!("../tests/v6/generated/message.txt");
    const V6_DETACHED_ED25519: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-v6.sig");
    const V6_DETACHED_SIGNSUB: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-signsub-v6.sig");
    const V6_DETACHED_ED448: &[u8] = include_bytes!("../tests/v6/generated/detached-ed448-v6.sig");
    const V6_DETACHED_SHA384: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-sha384-v6.sig");
    const V6_DETACHED_SHA3_256: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-sha3-256-v6.sig");
    const V6_DETACHED_SHA3_512: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-sha3-512-v6.sig");
    const V6_DETACHED_DIRECT: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-direct-v6.sig");
    const V6_DETACHED_NOSIGN: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-nosign-v6.sig");
    const V6_DETACHED_KEYID: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-keyid-v6.sig");
    const V6_DETACHED_FUTURE: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-future-v6.sig");
    const V6_DETACHED_EXPIRING: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-expiring-v6.sig");
    const V6_DETACHED_NO_SELF: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-no-self-v6.sig");
    const V6_DETACHED_EXPIRED_KEY: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-expired-key-v6.sig");
    const V6_DETACHED_REVOKED_KEY: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-revoked-key-v6.sig");
    const V6_DETACHED_REVOKED_SUBKEY: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-revoked-subkey-v6.sig");
    const V6_DETACHED_DESIGNATED: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-designated-v6.sig");
    const V6_DETACHED_FOREIGN: &[u8] =
        include_bytes!("../tests/v6/generated/detached-ed25519-foreign-v6.sig");
    const V6_SIGNED_ED25519: &[u8] = include_bytes!("../tests/v6/generated/signed-ed25519-v6.msg");
    const V6_SIGNED_SIGNSUB: &[u8] =
        include_bytes!("../tests/v6/generated/signed-ed25519-signsub-v6.msg");
    const V6_SIGNED_ED448: &[u8] = include_bytes!("../tests/v6/generated/signed-ed448-v6.msg");
    const V6_SIGNED_SHA384: &[u8] =
        include_bytes!("../tests/v6/generated/signed-ed25519-sha384-v6.msg");
    const V6_SIGNED_SHA3_256: &[u8] =
        include_bytes!("../tests/v6/generated/signed-ed25519-sha3-256-v6.msg");
    const V6_SIGNED_FUTURE: &[u8] =
        include_bytes!("../tests/v6/generated/signed-ed25519-future-v6.msg");
    const V6_SIGNED_EXPIRING: &[u8] =
        include_bytes!("../tests/v6/generated/signed-ed25519-expiring-v6.msg");

    const V6_T0: &str = "timestamptz '2026-01-01 00:00:00+00'";
    const V6_SIGNED_AT: &str = "timestamptz '2026-01-01 01:00:00+00'";
    const V6_REVOKED_AT: &str = "timestamptz '2026-01-01 02:00:00+00'";
    const V6_KEY_EXPIRES: &str = "timestamptz '2026-01-02 00:00:00+00'";

    const V6_ED25519_FPR: &str = "D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D";
    const V6_ED25519_SUB_FPR: &str =
        "EF17768708971326E369ED407B4E152E3BE01FFC7B3887A3AD6AC45B19A04228";
    const V6_PROTECTED_FPR: &str =
        "0A9448FBC447D9FABDA3914792BDC7F2E51EFD3641ABD9630809F63BB0503EBA";
    const V6_PROTECTED_SUB_FPR: &str =
        "0B45E404BFD180F03C81262D6EEFB841273B9ED758F7504BDCBFF12E4548D18E";
    const V6_DIRECT_FPR: &str = "6DF312145CD8E95BEACDABE00149446FDF2610386A8CB8EC804EDC8134ABCBC2";
    const V6_DIRECT_SUB_FPR: &str =
        "D5CD6C179D09AF6C801FAB37C8C36D8F89AED8235716E7117277EA657A5E95DC";
    const V6_SIGNSUB_FPR: &str = "10ED9CF07AA2650D273E1D8FE2636AB02434FC3A348A593E72D98EBA0B58600F";
    const V6_SIGNSUB_SIGN_FPR: &str =
        "C83127AEEB89B8DCFF52A79CA45803BA8C0E446D9E0A980705AEF7E685E6E90A";
    const V6_SIGNSUB_ENC_FPR: &str =
        "46AE2BD6DD45F46E938F7C93619AA08B432061019F86415B1FE69F61996F64AC";
    const V6_ED448_FPR: &str = "7E28DE22CCEABE90999CF636A93E9D2DE2E4E62ADDA7B58B1F4E670A2B2CC314";
    const V6_ED448_SUB_FPR: &str =
        "14679FF4B0E95EFCAC65B1110A042DD230B1410AAFC5FF9C288B814DD5D5059E";
    const V6_PROTECTED_ED448_FPR: &str =
        "59193EC14644E434B33E62D7F1CAB128B0191354CE24B6E965D0C8BE5AB15E9A";
    const V6_SIGNSUB_PROTECTED_FPR: &str =
        "BE09CFBA4AFFDD1CBE0BC6D0C370C2DCFB9A7418E32078AEEA7CA0D32ECF981C";
    const V6_RFC_A3_FPR: &str = "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9";
    const V6_RFC_A3_SUB_FPR: &str =
        "12C83F1E706F6308FE151A417743A1F033790E93E9978488D1DB378DA9930885";
    const V6_SHA384_FPR: &str = "3226530229192AD975F914AE6F615BEB53302960EA0CC3027FC05812D4EF9FBE";
    const V6_SHA384_SUB_FPR: &str =
        "FBCE3482A635EAFF1B19AEAD7D7101A7507D4972654F8825A3E124B328A8EF77";
    const V6_NO_SELF_FPR: &str = "62996DEC1061DC67C95A0909E815B621B32BFA553468B53476F504BC2EF9DC78";
    const V6_NO_SELF_SUB_FPR: &str =
        "8E7929A0CC016429740BF8A8306F56B77AC65905692F11E968606085C2775898";
    const V6_EXPIRED_KEY_FPR: &str =
        "2DFFA7891D79B1F4D31B967EB6F8E0A9736375104ABB56D6EFB0FC0EBE7B7535";
    const V6_EXPIRED_KEY_SUB_FPR: &str =
        "B2E7B0C3AB92B06BB6C2B29F99E3CBD4C7CE9F6482BC26B576C5AA86E1CA820E";
    const V6_EXPIRED_SUB_FPR: &str =
        "D943283C8787786B10D1CDA9215ABDC01852B449E476218834E34D14E901121D";
    const V6_EXPIRED_ENC_SUB_FPR: &str =
        "840A56FAA0ECCA6DAAAF1026E602026DAA0C5E9E55F19565D7A7C00221FDEBC1";
    const V6_REVOKED_KEY_FPR: &str =
        "3B67B42645EAD141DD5A679A75A0730A5E3DF03026D0FD7D7BE511904FD6A1FA";
    const V6_REVOKED_KEY_SUB_FPR: &str =
        "66A0D17092F2E34E930124EDFD3E364AF0832ECA3BABD589302F06634A811209";
    const V6_REVOKED_SUB_FPR: &str =
        "B4AD3D7C11E02A89A444AA851D32A8D3E305C651D044DFA1A2E1209C5435D433";
    const V6_REVOKED_ENC_SUB_FPR: &str =
        "02BF6FCF5671BAC8CFBA11457C92984820B1E5FC03B58351025422846330F658";
    const V6_DESIGNATED_FPR: &str =
        "0486A7A04D93AB2F5F30DEB5EB79017CC6361C1F531FE11877FE80BD561B8496";
    const V6_DESIGNATED_SUB_FPR: &str =
        "D36D37F2A11E919ADFEACE09B61BB5BDB54E9E9E26333F264763E16495B935B5";
    const V6_FOREIGN_FPR: &str = "F33AFC40A871BB617193F4E389367E9FCA83131218E86360C67F086758EB9F61";
    const V6_FOREIGN_SUB_FPR: &str =
        "FD88A33EF74C0308FCA942F6809AB36A65C9EECB3F6C8F96E3DE59FB1493F1D5";

    const LIFECYCLE_T0: &str = "timestamptz '2025-01-01 00:00:00+00'";
    const LIFECYCLE_SIGNED_AT: &str = "timestamptz '2025-01-01 01:00:00+00'";
    const LIFECYCLE_REVOKED_AT: &str = "timestamptz '2025-01-01 02:00:00+00'";
    const LIFECYCLE_KEY_EXPIRES: &str = "timestamptz '2025-01-02 00:00:00+00'";
    const LIFECYCLE_SIG_EXPIRES: &str = "timestamptz '2025-01-02 01:00:00+00'";

    const CONTROL_FPR: &str = "295F44C997A36054D83CEF79F0834C7C7C189CF7";
    const EXPIRED_KEY_FPR: &str = "0A3E333C95EB3F3E2D6E1A29D7ACFF02F4CA3C9F";
    const EXPIRED_SUBKEY_PRIMARY_FPR: &str = "80ACFEC86E57B39DBAB7E394AC52E43A8B28ECDA";
    const EXPIRED_SUBKEY_FPR: &str = "8C71B8B51A20A89CB6E5E090D6282482197548FA";
    const REVOKED_KEY_FPR: &str = "B49C6F436E9826130826C762101ADF9F6C0004E7";
    const REVOKED_SUBKEY_PRIMARY_FPR: &str = "F7B5EC41968E875CE4D045A71E727920291496AB";
    const REVOKED_SUBKEY_SUBKEY_FPR: &str = "CB3016D74F43DACD697A8E10C49ABE29FF41032A";
    const REVOKED_UID_FPR: &str = "F84C21A75F84A9C89CAF816E884ED17A870CB4F0";
    const DESIGNATED_REVOKER_FPR: &str = "7DE4679358958404FDF72A529D4BAD522C9B79C9";
    const MULTI_UID_FPR: &str = "E70C79F7337FAC3202E0580CDC8C1EF6EA4584FD";
    const MULTI_UID_SUBKEY_FPR: &str = "BEDB80229D2DCD2D46192A93EEA79F38B534E466";
    const REVOKED_PRIMARY_SUBKEY_FPR: &str = "0B74A29F0F462574FA3E99A321AAEB6748300DFF";
    const REVOKED_PRIMARY_SUBKEY_SUBKEY_FPR: &str = "14DF3365FAE61BFEC9C9C585CDAF288CE2D0D1D6";
    const DOUBLE_REVOKED_KEY_FPR: &str = "233C1BE7BA910703A01D7E541501C01DAAAFFE37";

    #[pg_test]
    fn pgp_sign_catalog_matches_api() {
        assert_eq!(
            query_text(
                "SELECT string_agg(proname || '(' || pg_get_function_identity_arguments(oid) || \
                 '):' || provolatile::text || ':' || proisstrict::text || ':' || \
                 proparallel::text || ':' || pg_get_function_result(oid), ',' \
                 ORDER BY proname, pg_get_function_identity_arguments(oid)) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace AND \
                       (proname LIKE 'pgp\\_sign%' OR proname LIKE 'pgp\\_verify%')"
            ),
            "pgp_sign(text, bytea):v:true:s:bytea,\
             pgp_sign(text, bytea, text):v:true:s:bytea,\
             pgp_sign(text, bytea, text, text):v:true:s:bytea,\
             pgp_sign(text, bytea, text, text, timestamp with time zone):v:true:s:bytea,\
             pgp_sign_bytea(bytea, bytea):v:true:s:bytea,\
             pgp_sign_bytea(bytea, bytea, text):v:true:s:bytea,\
             pgp_sign_bytea(bytea, bytea, text, text):v:true:s:bytea,\
             pgp_sign_bytea(bytea, bytea, text, text, timestamp with time zone):v:true:s:bytea,\
             pgp_sign_detached(text, bytea):v:true:s:bytea,\
             pgp_sign_detached(text, bytea, text):v:true:s:bytea,\
             pgp_sign_detached(text, bytea, text, text):v:true:s:bytea,\
             pgp_sign_detached(text, bytea, text, text, timestamp with time zone):v:true:s:bytea,\
             pgp_sign_detached_bytea(bytea, bytea):v:true:s:bytea,\
             pgp_sign_detached_bytea(bytea, bytea, text):v:true:s:bytea,\
             pgp_sign_detached_bytea(bytea, bytea, text, text):v:true:s:bytea,\
             pgp_sign_detached_bytea(bytea, bytea, text, text, timestamp with time zone):v:true:s:bytea,\
             pgp_verify(bytea, bytea):i:true:s:text,\
             pgp_verify(bytea, bytea, timestamp with time zone, text[]):i:true:s:text,\
             pgp_verify_bytea(bytea, bytea):i:true:s:bytea,\
             pgp_verify_bytea(bytea, bytea, timestamp with time zone, text[]):i:true:s:bytea,\
             pgp_verify_detached(text, bytea, bytea):i:true:s:boolean,\
             pgp_verify_detached(text, bytea, bytea, timestamp with time zone, text[]):i:true:s:boolean,\
             pgp_verify_detached_bytea(bytea, bytea, bytea):i:true:s:boolean,\
             pgp_verify_detached_bytea(bytea, bytea, bytea, timestamp with time zone, text[]):i:true:s:boolean"
        );
        assert!(query_bool(
            "SELECT bool_and(proargnames IS NULL) FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND \
                   (proname LIKE 'pgp\\_sign%' OR proname LIKE 'pgp\\_verify%')"
        ));
    }

    #[pg_test]
    fn pgp_sign_text_and_bytea_round_trip() {
        assert!(query_bool(&format!(
            "SELECT pgp_verify( \
                 pgp_sign('привет, мир'::text, decode('{}', 'hex')), \
                 decode('{}', 'hex')) = 'привет, мир'::text",
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_verify_bytea( \
                 pgp_sign_bytea(decode('00410d0a', 'hex'), \
                                decode('{}', 'hex'), ''), \
                 decode('{}', 'hex')) = decode('00410d0a', 'hex')",
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), NULL::text) IS NULL",
            hex(ED25519_SUB_SEC),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_verify(NULL::bytea, decode('{}', 'hex')) IS NULL",
            hex(ED25519_SUB_PUB),
        )));
    }

    #[pg_test]
    fn pgp_sign_protected_key_and_options() {
        assert!(query_bool(&format!(
            "SELECT pgp_verify( \
                 pgp_sign('protected'::text, decode('{}', 'hex'), 'secret'), \
                 decode('{}', 'hex')) = 'protected'::text",
            hex(ED25519_PROT_SEC),
            hex(ED25519_PROT_PUB),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_verify( \
                 pgp_sign('options'::text, decode('{}', 'hex'), 'secret', \
                          'digest-algo=sha256'), \
                 decode('{}', 'hex')) = 'options'::text",
            hex(ED25519_PROT_SEC),
            hex(ED25519_PROT_PUB),
        )));
    }

    #[pg_test]
    fn pgp_sign_rsa_and_ecdsa_round_trip() {
        for (secret, public, password, options, label) in [
            (RSA_SEC, RSA_PUB, "", "digest-algo=sha512", "rsa2048"),
            (RSA_PROT_SEC, RSA_PROT_PUB, "secret", "", "rsa2048-prot"),
            (RSA3072_SEC, RSA3072_PUB, "", "", "rsa3072"),
            (
                RSA3072_PROT_SEC,
                RSA3072_PROT_PUB,
                "secret",
                "digest-algo=sha384",
                "rsa3072-prot",
            ),
            (
                RSA4096_SEC,
                RSA4096_PUB,
                "",
                "digest-algo=sha512",
                "rsa4096",
            ),
            (
                RSA4096_PROT_SEC,
                RSA4096_PROT_PUB,
                "secret",
                "",
                "rsa4096-prot",
            ),
            (
                ECDSA_P256_SEC,
                ECDSA_P256_PUB,
                "",
                "digest-algo=sha384",
                "p256",
            ),
            (
                ECDSA_P256_PROT_SEC,
                ECDSA_P256_PROT_PUB,
                "secret",
                "",
                "p256-prot",
            ),
            (
                ECDSA_P384_SEC,
                ECDSA_P384_PUB,
                "",
                "digest-algo=sha512",
                "p384",
            ),
            (ECDSA_P521_SEC, ECDSA_P521_PUB, "", "", "p521"),
            (
                ED25519_PRIMARY_SUB_SEC,
                ED25519_PRIMARY_SUB_PUB,
                "",
                "",
                "ed25519-primary-sub",
            ),
        ] {
            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify( \
                         pgp_sign('{label}'::text, decode('{}', 'hex'), '{password}', '{options}'), \
                         decode('{}', 'hex')) = '{label}'::text",
                    hex(secret),
                    hex(public),
                )),
                "round trip failed for {label}"
            );
        }

        // Verification accepts a keyring when exactly one key matches the issuer.
        let keyring = format!("{}{}", hex(ED25519_PRIMARY_PUB), hex(RSA_PUB));
        assert!(query_bool(&format!(
            "SELECT pgp_verify_bytea( \
                 pgp_sign_bytea(decode('6b657972696e67', 'hex'), \
                                decode('{}', 'hex')), \
                 decode('{}', 'hex')) = decode('6b657972696e67', 'hex')",
            hex(RSA_SEC),
            keyring,
        )));
    }

    #[pg_test]
    fn pgp_verify_gpg_rsa_ecdsa_and_dsa_fixtures() {
        let cases = [
            (GPG_RSA2048, RSA_PUB, hex(b"GnuPG RSA2048\n"), "rsa2048"),
            (
                GPG_RSA2048_SHA1,
                RSA_PUB,
                hex(b"GnuPG RSA2048 SHA1\n"),
                "rsa2048-sha1",
            ),
            (
                GPG_RSA2048_PROTECTED,
                RSA_PROT_PUB,
                hex(b"GnuPG RSA2048 protected\n"),
                "rsa2048-protected",
            ),
            (
                GPG_RSA2048_PROTECTED,
                RSA_PROT_SEC,
                hex(b"GnuPG RSA2048 protected\n"),
                "rsa2048-protected-secret",
            ),
            (GPG_RSA3072, RSA3072_PUB, hex(b"GnuPG RSA3072\n"), "rsa3072"),
            (GPG_RSA4096, RSA4096_PUB, hex(b"GnuPG RSA4096\n"), "rsa4096"),
            (
                GPG_ECDSA_P256,
                ECDSA_P256_PUB,
                hex(b"GnuPG ECDSA P-256\n"),
                "ecdsa-p256",
            ),
            (
                GPG_ECDSA_P384,
                ECDSA_P384_PUB,
                hex(b"GnuPG ECDSA P-384\n"),
                "ecdsa-p384",
            ),
            (
                GPG_ECDSA_P521,
                ECDSA_P521_PUB,
                hex(b"GnuPG ECDSA P-521\n"),
                "ecdsa-p521",
            ),
            (
                GPG_DSA2048,
                include_bytes!("../tests/keys/dsa2048-verify.pub.gpg"),
                hex(b"GnuPG DSA verify\n"),
                "dsa2048-verify-only",
            ),
        ];
        for (message, key, expected, label) in cases {
            assert!(
                query_bool(&format!(
                    "SELECT encode(pgp_verify_bytea(decode('{}', 'hex'), \
                                                 decode('{}', 'hex')), 'hex') = '{}'",
                    hex(message),
                    hex(key),
                    expected,
                )),
                "GnuPG fixture did not verify: {label}"
            );
        }
    }

    #[pg_test]
    #[should_panic(expected = "Corrupt key packet")]
    fn pgp_verify_rejects_forged_subkey_block() {
        let _ = query_text(&format!(
            "SELECT pgp_verify_bytea( \
               pgp_sign_bytea(decode('78', 'hex'), decode('{}', 'hex')), \
               decode('{}', 'hex'))",
            hex(ED25519_SUB_SEC),
            hex(ROGUE_SUBKEY_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Corrupt key packet")]
    fn pgp_verify_rejects_unsigned_subkey_block() {
        let _ = query_text(&format!(
            "SELECT pgp_verify_bytea( \
               pgp_sign_bytea(decode('78', 'hex'), decode('{}', 'hex')), \
               decode('{}', 'hex'))",
            hex(ED25519_SUB_SEC),
            hex(UNSIGNED_SUBKEY_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Corrupt key packet")]
    fn pgp_sign_rejects_forged_subkey_secret_block() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(ROGUE_SUBKEY_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "No signing key found")]
    fn pgp_sign_rejects_encryption_only_key() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(ENCRYPT_ONLY_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Several signing keys found")]
    fn pgp_sign_rejects_ambiguous_signing_subkeys() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(ED25519_MULTISUB_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Unsupported signing algorithm")]
    fn pgp_sign_rejects_dsa_secret_key() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(DSA_VERIFY_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Digest algorithm \"sha256\" is too weak for NIST P-384")]
    fn pgp_sign_rejects_weak_ecdsa_digest() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), '', 'digest-algo=sha256')",
            hex(ECDSA_P384_SEC),
        ));
    }

    #[pg_test]
    fn pgp_verify_gpg_ed25519_fixtures() {
        let expected_primary = hex(b"GnuPG Ed25519 primary\n");
        let expected_protected = hex("GnuPG Ed25519 protected: привет\n".as_bytes());
        let expected_subkey = hex(b"GnuPG Ed25519 subkey\n");
        for (message, key, expected) in [
            (
                GPG_ED25519_PRIMARY,
                ED25519_PRIMARY_PUB,
                expected_primary.as_str(),
            ),
            (
                GPG_ED25519_PROTECTED,
                ED25519_PROT_PUB,
                expected_protected.as_str(),
            ),
            (
                GPG_ED25519_PROTECTED,
                ED25519_PROT_SEC,
                expected_protected.as_str(),
            ),
            (
                GPG_ED25519_SUBKEY,
                ED25519_SUB_PUB,
                expected_subkey.as_str(),
            ),
        ] {
            assert!(
                query_bool(&format!(
                    "SELECT encode(pgp_verify_bytea(decode('{}', 'hex'), \
                                                decode('{}', 'hex')), 'hex') = '{}'",
                    hex(message),
                    hex(key),
                    expected,
                )),
                "GnuPG fixture did not verify"
            );
        }
        assert!(query_bool(&format!(
            "SELECT pgp_verify(decode('{}', 'hex'), decode('{}', 'hex')) = \
                    'GnuPG Ed25519 protected: привет' || chr(10)",
            hex(GPG_ED25519_PROTECTED),
            hex(ED25519_PROT_PUB),
        )));
    }

    #[pg_test]
    fn pgp_sign_detached_text_and_bytea_round_trip() {
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached(
                 'привет, мир'::text,
                 pgp_sign_detached('привет, мир'::text, decode('{}', 'hex')),
                 decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached_bytea(
                 convert_to('привет, мир'::text, 'UTF8'),
                 pgp_sign_detached('привет, мир'::text, decode('{}', 'hex')),
                 decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached_bytea(
                 decode('00410d0a', 'hex'),
                 pgp_sign_detached_bytea(decode('00410d0a', 'hex'),
                                         decode('{}', 'hex'), ''),
                 decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
        // Detached signatures are binary; line endings are not canonicalised.
        assert!(query_bool(&format!(
            r#"SELECT NOT pgp_verify_detached_bytea(
                 decode('000a', 'hex'),
                 pgp_sign_detached_bytea(decode('000d0a', 'hex'),
                                         decode('{}', 'hex')),
                 decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached_bytea(
                 decode('ff00', 'hex'),
                 pgp_sign_detached_bytea(decode('ff00', 'hex'),
                                         decode('{}', 'hex')),
                 decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
    }

    #[pg_test]
    fn pgp_sign_detached_protected_keys_options_and_null() {
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached('protected'::text,
                 pgp_sign_detached('protected'::text, decode('{}', 'hex'), 'secret'),
                 decode('{}', 'hex'))"#,
            hex(ED25519_PROT_SEC),
            hex(ED25519_PROT_PUB),
        )));
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached('options'::text,
                 pgp_sign_detached('options'::text, decode('{}', 'hex'), 'secret',
                                   'digest-algo=sha256'),
                 decode('{}', 'hex'))"#,
            hex(ED25519_PROT_SEC),
            hex(ED25519_PROT_PUB),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'), NULL::text) IS NULL",
            hex(ED25519_SUB_SEC),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_sign_detached(NULL::text, decode('{}', 'hex')) IS NULL",
            hex(ED25519_SUB_SEC),
        )));
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached(NULL::text,
                 pgp_sign_detached('x'::text, decode('{}', 'hex')),
                 decode('{}', 'hex')) IS NULL"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        )));
    }

    #[pg_test]
    fn pgp_sign_detached_rsa_and_ecdsa_round_trip() {
        for (secret, public, password, options, label) in [
            (RSA_SEC, RSA_PUB, "", "digest-algo=sha512", "rsa2048"),
            (RSA_PROT_SEC, RSA_PROT_PUB, "secret", "", "rsa2048-prot"),
            (RSA3072_SEC, RSA3072_PUB, "", "", "rsa3072"),
            (
                RSA3072_PROT_SEC,
                RSA3072_PROT_PUB,
                "secret",
                "digest-algo=sha384",
                "rsa3072-prot",
            ),
            (
                RSA4096_SEC,
                RSA4096_PUB,
                "",
                "digest-algo=sha512",
                "rsa4096",
            ),
            (
                RSA4096_PROT_SEC,
                RSA4096_PROT_PUB,
                "secret",
                "",
                "rsa4096-prot",
            ),
            (
                ECDSA_P256_SEC,
                ECDSA_P256_PUB,
                "",
                "digest-algo=sha384",
                "p256",
            ),
            (
                ECDSA_P256_PROT_SEC,
                ECDSA_P256_PROT_PUB,
                "secret",
                "",
                "p256-prot",
            ),
            (
                ECDSA_P384_SEC,
                ECDSA_P384_PUB,
                "",
                "digest-algo=sha512",
                "p384",
            ),
            (ECDSA_P521_SEC, ECDSA_P521_PUB, "", "", "p521"),
            (
                ED25519_PRIMARY_SUB_SEC,
                ED25519_PRIMARY_SUB_PUB,
                "",
                "",
                "ed25519-primary-sub",
            ),
        ] {
            assert!(
                query_bool(&format!(
                    r#"SELECT pgp_verify_detached('{label}'::text,
                         pgp_sign_detached('{label}'::text, decode('{}', 'hex'),
                                           '{password}', '{options}'),
                         decode('{}', 'hex'))"#,
                    hex(secret),
                    hex(public),
                )),
                "detached round trip failed for {label}"
            );
        }
    }

    #[pg_test]
    fn pgp_verify_detached_false_for_wrong_data_or_key() {
        let sig = format!(
            "pgp_sign_detached('detached payload'::text, decode('{}', 'hex'))",
            hex(ED25519_SUB_SEC),
        );
        assert!(query_bool(&format!(
            r#"SELECT NOT pgp_verify_detached('other payload'::text, {sig},
                                             decode('{}', 'hex'))"#,
            hex(ED25519_SUB_PUB),
        )));
        assert!(query_bool(&format!(
            r#"SELECT NOT pgp_verify_detached('detached payload'::text, {sig},
                                             decode('{}', 'hex'))"#,
            hex(ED25519_PROT_PUB),
        )));

        // A keyring verifies via the unique issuer match; an unrelated key
        // returns false, and duplicate matching keys are ambiguous.
        let keyring = format!("{}{}", hex(ED25519_PRIMARY_PUB), hex(ED25519_SUB_PUB));
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached('detached payload'::text, {sig},
                                         decode('{keyring}', 'hex'))"#
        )));
        let wrong_keyring = format!("{}{}", hex(ED25519_PRIMARY_PUB), hex(RSA_PUB));
        assert!(query_bool(&format!(
            r#"SELECT NOT pgp_verify_detached('detached payload'::text, {sig},
                                             decode('{wrong_keyring}', 'hex'))"#
        )));

        // Verification accepts a secret key block without its password.
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached('detached payload'::text, {sig},
                                         decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
        )));
        let protected_sig = format!(
            "pgp_sign_detached('protected block'::text, decode('{}', 'hex'), 'secret')",
            hex(ED25519_PROT_SEC),
        );
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached('protected block'::text, {protected_sig},
                                         decode('{}', 'hex'))"#,
            hex(ED25519_PROT_SEC),
        )));
    }

    #[pg_test]
    #[should_panic(expected = "Several key blocks given")]
    fn pgp_verify_detached_rejects_duplicate_matching_keys() {
        let sig = format!(
            "pgp_sign_detached('detached payload'::text, decode('{}', 'hex'))",
            hex(ED25519_SUB_SEC),
        );
        let duplicate = format!("{0}{0}", hex(ED25519_SUB_PUB));
        let _ = query_text(&format!(
            r#"SELECT pgp_verify_detached('detached payload'::text, {sig},
                                         decode('{duplicate}', 'hex'))"#
        ));
    }

    #[pg_test]
    fn pgp_verify_detached_gpg_fixtures() {
        let cases: &[(&[u8], &[u8], &str, &str)] = &[
            (
                GPG_DETACHED_ED25519_PRIMARY,
                ED25519_PRIMARY_PUB,
                "GnuPG Ed25519 primary\n",
                "ed25519-primary",
            ),
            (
                GPG_DETACHED_ED25519_PROTECTED,
                ED25519_PROT_PUB,
                "GnuPG Ed25519 protected: привет\n",
                "ed25519-protected",
            ),
            (
                GPG_DETACHED_ED25519_SUBKEY,
                ED25519_SUB_PUB,
                "GnuPG Ed25519 subkey\n",
                "ed25519-subkey",
            ),
            (GPG_DETACHED_RSA2048, RSA_PUB, "GnuPG RSA2048\n", "rsa2048"),
            (
                GPG_DETACHED_RSA2048_SHA1,
                RSA_PUB,
                "GnuPG RSA2048 SHA1\n",
                "rsa2048-sha1",
            ),
            (
                GPG_DETACHED_RSA2048_PROTECTED,
                RSA_PROT_PUB,
                "GnuPG RSA2048 protected\n",
                "rsa2048-protected",
            ),
            (
                GPG_DETACHED_RSA3072,
                RSA3072_PUB,
                "GnuPG RSA3072\n",
                "rsa3072",
            ),
            (
                GPG_DETACHED_RSA4096,
                RSA4096_PUB,
                "GnuPG RSA4096\n",
                "rsa4096",
            ),
            (
                GPG_DETACHED_ECDSA_P256,
                ECDSA_P256_PUB,
                "GnuPG ECDSA P-256\n",
                "ecdsa-p256",
            ),
            (
                GPG_DETACHED_ECDSA_P384,
                ECDSA_P384_PUB,
                "GnuPG ECDSA P-384\n",
                "ecdsa-p384",
            ),
            (
                GPG_DETACHED_ECDSA_P521,
                ECDSA_P521_PUB,
                "GnuPG ECDSA P-521\n",
                "ecdsa-p521",
            ),
            (
                GPG_DETACHED_DSA2048,
                include_bytes!("../tests/keys/dsa2048-verify.pub.gpg"),
                "GnuPG DSA verify\n",
                "dsa2048-verify-only",
            ),
        ];
        for (signature, key, payload, label) in cases {
            assert!(
                query_bool(&format!(
                    r#"SELECT pgp_verify_detached_bytea(decode('{}', 'hex'),
                         decode('{}', 'hex'), decode('{}', 'hex'))"#,
                    hex(payload.as_bytes()),
                    hex(signature),
                    hex(key),
                )),
                "GnuPG detached fixture did not verify: {label}"
            );
            assert!(
                query_bool(&format!(
                    r#"SELECT NOT pgp_verify_detached_bytea(
                         decode('77726f6e67', 'hex'),
                         decode('{}', 'hex'), decode('{}', 'hex'))"#,
                    hex(signature),
                    hex(key),
                )),
                "GnuPG detached fixture verified wrong payload: {label}"
            );
        }

        // GnuPG --textmode signatures canonicalise LF and CRLF, and verify as
        // text and bytea.
        let lf_hex = hex(b"GnuPG Ed25519 text\n");
        let crlf_hex = hex(b"GnuPG Ed25519 text\r\n");
        for payload in [&lf_hex, &crlf_hex] {
            assert!(query_bool(&format!(
                r#"SELECT pgp_verify_detached_bytea(decode('{payload}', 'hex'),
                     decode('{}', 'hex'), decode('{}', 'hex'))"#,
                hex(GPG_DETACHED_ED25519_TEXTMODE),
                hex(ED25519_PRIMARY_PUB),
            )));
        }
        assert!(query_bool(&format!(
            r#"SELECT pgp_verify_detached(E'GnuPG Ed25519 text\n',
                 decode('{}', 'hex'), decode('{}', 'hex'))"#,
            hex(GPG_DETACHED_ED25519_TEXTMODE),
            hex(ED25519_PRIMARY_PUB),
        )));
        assert!(query_bool(&format!(
            r#"SELECT NOT pgp_verify_detached_bytea(
                 decode('{}', 'hex'), decode('{}', 'hex'),
                 decode('{}', 'hex'))"#,
            hex(b"GnuPG Ed25519 text"),
            hex(GPG_DETACHED_ED25519_TEXTMODE),
            hex(ED25519_PRIMARY_PUB),
        )));
    }

    #[pg_test]
    #[should_panic(expected = "Malformed signed message")]
    fn pgp_verify_detached_rejects_malformed_signature() {
        let _ = query_text(&format!(
            r#"SELECT pgp_verify_detached('x'::text, decode('00', 'hex'),
                                         decode('{}', 'hex'))"#,
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Several signatures found")]
    fn pgp_verify_detached_rejects_multiple_signatures() {
        let _ = query_text(&format!(
            r#"WITH s AS (SELECT pgp_sign_detached('x'::text, decode('{}', 'hex')) AS sig)
               SELECT pgp_verify_detached('x'::text, sig || sig,
                                          decode('{}', 'hex')) FROM s"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Malformed signed message")]
    fn pgp_verify_detached_rejects_signed_message_input() {
        let _ = query_text(&format!(
            r#"SELECT pgp_verify_detached('x'::text,
                 pgp_sign('x'::text, decode('{}', 'hex')),
                 decode('{}', 'hex'))"#,
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Cannot sign with public key")]
    fn pgp_sign_detached_rejects_public_key() {
        let _ = query_text(&format!(
            "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'))",
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Need password for secret key")]
    fn pgp_sign_detached_rejects_missing_password() {
        let _ = query_text(&format!(
            "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'))",
            hex(ED25519_PROT_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Unsupported signing algorithm")]
    fn pgp_sign_detached_rejects_dsa_secret_key() {
        let _ = query_text(&format!(
            "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'))",
            hex(DSA_VERIFY_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Digest algorithm \"sha256\" is too weak for NIST P-384")]
    fn pgp_sign_detached_rejects_weak_ecdsa_digest() {
        let _ = query_text(&format!(
            "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'), '', 'digest-algo=sha256')",
            hex(ECDSA_P384_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Unknown signing option \"text-mode\"")]
    fn pgp_sign_detached_rejects_unknown_option() {
        let _ = query_text(&format!(
            "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'), '', 'text-mode=1')",
            hex(ED25519_SUB_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Signature verification failed")]
    fn pgp_verify_rejects_tampered_payload() {
        let sql = format!(
            "WITH s AS (SELECT pgp_sign('tampered payload'::text, \
                                      decode('{}', 'hex'), 'secret') AS m), \
             p AS (SELECT m, position(decode('{}', 'hex') IN m) AS pos FROM s) \
             SELECT pgp_verify_bytea( \
                 set_byte(m, pos - 1, get_byte(m, pos - 1) # 1), \
                 decode('{}', 'hex')) FROM p",
            hex(ED25519_PROT_SEC),
            hex(b"tampered payload"),
            hex(ED25519_PROT_PUB),
        );
        let _ = query_text(&sql);
    }

    #[pg_test]
    #[should_panic(expected = "Signature verification failed")]
    fn pgp_verify_rejects_tampered_signature() {
        let sql = format!(
            "WITH s AS (SELECT pgp_sign('tamper signature'::text, \
                                      decode('{}', 'hex')) AS m) \
             SELECT pgp_verify_bytea( \
                 set_byte(m, octet_length(m) - 1, \
                          get_byte(m, octet_length(m) - 1) # 1), \
                 decode('{}', 'hex')) FROM s",
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        );
        let _ = query_text(&sql);
    }

    #[pg_test]
    #[should_panic(expected = "Need password for secret key")]
    fn pgp_sign_rejects_missing_password() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(ED25519_PROT_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Need password for secret key")]
    fn pgp_sign_rejects_empty_password_for_protected_key() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), '')",
            hex(ED25519_PROT_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "No signing key found")]
    fn pgp_sign_rejects_key_without_signing_capability() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(ED25519_CERTONLY_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Unsupported digest algorithm \"sha1\"")]
    fn pgp_sign_rejects_unsupported_digest() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), '', 'digest-algo=sha1')",
            hex(ED25519_SUB_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Malformed signing options")]
    fn pgp_sign_rejects_malformed_options() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), '', 'digest-algo')",
            hex(ED25519_SUB_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Malformed signed message")]
    fn pgp_verify_rejects_malformed_message() {
        let _ = query_text(&format!(
            "SELECT pgp_verify_bytea(decode('00', 'hex'), decode('{}', 'hex'))",
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Message is not signed")]
    fn pgp_verify_rejects_unsigned_message() {
        let _ = query_text(&format!(
            "SELECT pgp_verify_bytea(\
                 decode('cb086200000000006869', 'hex'), \
                 decode('{}', 'hex'))",
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "invalid byte sequence")]
    fn pgp_verify_text_rejects_non_utf8_payload() {
        let _ = query_text(&format!(
            "SELECT pgp_verify( \
                 pgp_sign_bytea(decode('ff', 'hex'), decode('{}', 'hex')), \
                 decode('{}', 'hex'))",
            hex(ED25519_SUB_SEC),
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Wrong password for secret key")]
    fn pgp_sign_rejects_wrong_password() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), 'wrong')",
            hex(ED25519_PROT_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Cannot sign with public key")]
    fn pgp_sign_rejects_public_key() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'))",
            hex(ED25519_SUB_PUB),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Unknown signing option \"text-mode\"")]
    fn pgp_sign_rejects_unknown_option() {
        let _ = query_text(&format!(
            "SELECT pgp_sign('x'::text, decode('{}', 'hex'), '', 'text-mode=1')",
            hex(ED25519_SUB_SEC),
        ));
    }

    #[pg_test]
    #[should_panic(expected = "Wrong key")]
    fn pgp_verify_rejects_wrong_key() {
        let _ = query_text(&format!(
            "SELECT pgp_verify(pgp_sign('x'::text, decode('{}', 'hex')), \
                               decode('{}', 'hex'))",
            hex(ED25519_SUB_SEC),
            hex(ED25519_PROT_PUB),
        ));
    }

    // -- pgp_sign() / pgp_verify() lifecycle overloads (SQL 2.2) ------------

    fn timeline_verify_bytea(message: &[u8], key: &[u8], at: &str, anchors: &str) -> String {
        format!(
            "SELECT pgp_verify_bytea(decode('{}', 'hex'), decode('{}', 'hex'), {at}, {anchors})",
            hex(message),
            hex(key),
        )
    }

    fn timeline_verify_text(message: &[u8], key: &[u8], at: &str, anchors: &str) -> String {
        format!(
            "SELECT pgp_verify(decode('{}', 'hex'), decode('{}', 'hex'), {at}, {anchors})",
            hex(message),
            hex(key),
        )
    }

    fn timeline_verify_detached(
        data: &[u8],
        signature: &[u8],
        key: &[u8],
        at: &str,
        anchors: &str,
    ) -> String {
        format!(
            "SELECT pgp_verify_detached_bytea(decode('{}', 'hex'), decode('{}', 'hex'), \
             decode('{}', 'hex'), {at}, {anchors})",
            hex(data),
            hex(signature),
            hex(key),
        )
    }

    fn timeline_verify_detached_text(
        data: &[u8],
        signature: &[u8],
        key: &[u8],
        at: &str,
        anchors: &str,
    ) -> String {
        format!(
            "SELECT pgp_verify_detached(convert_from(decode('{}', 'hex'), 'UTF8'), \
             decode('{}', 'hex'), decode('{}', 'hex'), {at}, {anchors})",
            hex(data),
            hex(signature),
            hex(key),
        )
    }

    fn negate_select(statement: String) -> String {
        let expression = statement.strip_prefix("SELECT ").expect("SELECT statement");
        format!("SELECT NOT ({expression})")
    }

    #[pg_test]
    fn pgp_lifecycle_control_verifies_with_explicit_time_and_anchor() {
        let payload = b"lifecycle payload lifecycle-control\n";
        let good = format!("ARRAY['{CONTROL_FPR}']");
        let lower_padded = format!("ARRAY['  {}  ']", CONTROL_FPR.to_ascii_lowercase());
        let payload_hex = hex(payload);

        assert!(query_bool(&format!(
            "{} = decode('{payload_hex}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &good,
            )
        )));
        assert!(query_bool(&format!(
            "{} = convert_from(decode('{payload_hex}', 'hex'), 'UTF8')",
            timeline_verify_text(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &lower_padded,
            )
        )));
        assert!(query_bool(&timeline_verify_detached(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &good,
        )));
        assert!(query_bool(&timeline_verify_detached_text(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &lower_padded,
        )));

        // The 2.2 signing overloads validate the key at the explicit time but
        // sign with the current wall clock; verify the produced signatures at
        // a later time under the explicit anchor.
        let later = "now() + interval '1 minute'";
        assert!(query_bool(&format!(
            "SELECT pgp_verify_bytea( \
                 pgp_sign_bytea('signed at explicit time'::bytea, \
                   decode('{}', 'hex'), ''::text, ''::text, {}), \
                 decode('{}', 'hex'), {later}, {good}) = 'signed at explicit time'::bytea",
            hex(LIFECYCLE_CONTROL_SEC),
            LIFECYCLE_SIGNED_AT,
            hex(LIFECYCLE_CONTROL_PUB),
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_verify_detached( \
                 'detached signed at explicit time'::text, \
                 pgp_sign_detached('detached signed at explicit time'::text, \
                   decode('{}', 'hex'), ''::text, ''::text, {}), \
                 decode('{}', 'hex'), {later}, {good})",
            hex(LIFECYCLE_CONTROL_SEC),
            LIFECYCLE_SIGNED_AT,
            hex(LIFECYCLE_CONTROL_PUB),
        )));
    }

    #[pg_test]
    fn pgp_lifecycle_control_enforces_time_and_trust_policy() {
        let payload = b"lifecycle payload lifecycle-control\n";
        let untrusted = "ARRAY[]::text[]";
        // A signature is not valid before its creation time.
        expect_sql_error(
            &timeline_verify_detached(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_T0,
                &format!("ARRAY['{CONTROL_FPR}']"),
            ),
            "39000",
            "Signature is not yet valid",
        );
        expect_sql_error(
            &timeline_verify_text(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_T0,
                &format!("ARRAY['{CONTROL_FPR}']"),
            ),
            "39000",
            "Signature is not yet valid",
        );
        // Owner trust is caller-supplied policy: an empty list, another key's
        // fingerprint or a malformed entry never grants trust.
        for anchors in [untrusted.to_owned(), format!("ARRAY['{EXPIRED_KEY_FPR}']")] {
            expect_sql_error(
                &timeline_verify_detached(
                    payload,
                    LIFECYCLE_CONTROL_SIG,
                    LIFECYCLE_CONTROL_PUB,
                    LIFECYCLE_SIGNED_AT,
                    &anchors,
                ),
                "39000",
                "Key is not trusted",
            );
            expect_sql_error(
                &timeline_verify_bytea(
                    LIFECYCLE_CONTROL_MESSAGE,
                    LIFECYCLE_CONTROL_PUB,
                    LIFECYCLE_SIGNED_AT,
                    &anchors,
                ),
                "39000",
                "Key is not trusted",
            );
        }
        let statement = timeline_verify_detached(
            payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            "ARRAY['not-a-fingerprint']",
        );
        expect_sql_error(
            &statement,
            "22023",
            "Malformed trust anchor \"not-a-fingerprint\"",
        );
        for (anchors, message) in [
            ("ARRAY['  ']", "Malformed trust anchor \"  \""),
            ("ARRAY[NULL]::text[]", "Malformed trust anchor \"\""),
        ] {
            let statement = timeline_verify_detached(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                anchors,
            );
            expect_sql_error(&statement, "22023", message);
        }
        for at_time in ["timestamptz 'infinity'", "timestamptz '-infinity'"] {
            let statement = timeline_verify_detached(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                at_time,
                &format!("ARRAY['{CONTROL_FPR}']"),
            );
            expect_sql_error(&statement, "22023", "Invalid lifecycle time");
        }
    }

    #[pg_test]
    fn pgp_lifecycle_expired_key_subkey_and_signature() {
        let expired_key_payload = b"lifecycle payload lifecycle-expired-key\n";
        let expired_subkey_payload = b"lifecycle payload lifecycle-expired-subkey\n";
        let expired_sig_payload = b"lifecycle payload expired-signature\n";
        let key_anchor = format!("ARRAY['{EXPIRED_KEY_FPR}']");
        let subkey_anchor = format!("ARRAY['{EXPIRED_SUBKEY_PRIMARY_FPR}']");
        let control_anchor = format!("ARRAY['{CONTROL_FPR}']");
        let last_valid = "timestamptz '2025-01-01 23:59:59+00'";

        // Expired primary key: valid up to one second before expiry, then
        // rejected for both signed messages and detached signatures.
        assert!(query_bool(&format!(
            "{} = decode('{}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_EXPIRED_KEY_MESSAGE,
                LIFECYCLE_EXPIRED_KEY_PUB,
                last_valid,
                &key_anchor,
            ),
            hex(expired_key_payload),
        )));
        assert!(query_bool(&timeline_verify_detached(
            expired_key_payload,
            LIFECYCLE_EXPIRED_KEY_SIG,
            LIFECYCLE_EXPIRED_KEY_PUB,
            last_valid,
            &key_anchor,
        )));
        for at_time in [
            LIFECYCLE_KEY_EXPIRES,
            "timestamptz '2025-01-02 00:00:01+00'",
        ] {
            for statement in [
                timeline_verify_detached(
                    expired_key_payload,
                    LIFECYCLE_EXPIRED_KEY_SIG,
                    LIFECYCLE_EXPIRED_KEY_PUB,
                    at_time,
                    &key_anchor,
                ),
                timeline_verify_text(
                    LIFECYCLE_EXPIRED_KEY_MESSAGE,
                    LIFECYCLE_EXPIRED_KEY_PUB,
                    at_time,
                    &key_anchor,
                ),
            ] {
                expect_sql_error(&statement, "39000", "Key has expired");
            }
        }
        // The frozen 2.1 API remains lifecycle-blind.
        assert!(query_bool(&format!(
            "SELECT pgp_verify_detached(convert_from(decode('{}', 'hex'), 'UTF8'), \
             decode('{}', 'hex'), decode('{}', 'hex'))",
            hex(expired_key_payload),
            hex(LIFECYCLE_EXPIRED_KEY_SIG),
            hex(LIFECYCLE_EXPIRED_KEY_PUB),
        )));

        // Signing at explicit times enforces the same key lifecycle.
        expect_sql_error(
            &format!(
                "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'), \
                 ''::text, ''::text, {})",
                hex(LIFECYCLE_EXPIRED_KEY_SEC),
                LIFECYCLE_KEY_EXPIRES,
            ),
            "39000",
            "Key has expired",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_sign('x'::text, decode('{}', 'hex'), \
                 ''::text, ''::text, timestamptz '2024-12-31 23:59:59+00')",
                hex(LIFECYCLE_EXPIRED_KEY_SEC),
            ),
            "39000",
            "Key is not yet valid",
        );

        // Expired signing subkey has its own binding expiry.
        assert!(query_bool(&format!(
            "{} = decode('{}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_EXPIRED_SUBKEY_MESSAGE,
                LIFECYCLE_EXPIRED_SUBKEY_PUB,
                last_valid,
                &subkey_anchor,
            ),
            hex(expired_subkey_payload),
        )));
        assert!(query_bool(&timeline_verify_detached(
            expired_subkey_payload,
            LIFECYCLE_EXPIRED_SUBKEY_SIG,
            LIFECYCLE_EXPIRED_SUBKEY_PUB,
            last_valid,
            &subkey_anchor,
        )));
        for statement in [
            timeline_verify_detached(
                expired_subkey_payload,
                LIFECYCLE_EXPIRED_SUBKEY_SIG,
                LIFECYCLE_EXPIRED_SUBKEY_PUB,
                LIFECYCLE_KEY_EXPIRES,
                &subkey_anchor,
            ),
            timeline_verify_text(
                LIFECYCLE_EXPIRED_SUBKEY_MESSAGE,
                LIFECYCLE_EXPIRED_SUBKEY_PUB,
                LIFECYCLE_KEY_EXPIRES,
                &subkey_anchor,
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has expired");
        }
        expect_sql_error(
            &format!(
                "SELECT pgp_sign('x'::text, decode('{}', 'hex'), \
                 ''::text, ''::text, {})",
                hex(LIFECYCLE_EXPIRED_SUBKEY_SEC),
                LIFECYCLE_KEY_EXPIRES,
            ),
            "39000",
            "Key has expired",
        );

        // Signature expiration is enforced at the signature's own expiry.
        assert!(query_bool(&format!(
            "{} = decode('{}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_EXPIRED_SIGNATURE_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                "timestamptz '2025-01-02 00:59:59+00'",
                &control_anchor,
            ),
            hex(expired_sig_payload),
        )));
        assert!(query_bool(&timeline_verify_detached(
            expired_sig_payload,
            LIFECYCLE_EXPIRED_SIGNATURE_SIG,
            LIFECYCLE_CONTROL_PUB,
            "timestamptz '2025-01-02 00:59:59+00'",
            &control_anchor,
        )));
        for statement in [
            timeline_verify_detached(
                expired_sig_payload,
                LIFECYCLE_EXPIRED_SIGNATURE_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIG_EXPIRES,
                &control_anchor,
            ),
            timeline_verify_text(
                LIFECYCLE_EXPIRED_SIGNATURE_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIG_EXPIRES,
                &control_anchor,
            ),
        ] {
            expect_sql_error(&statement, "39000", "Signature has expired");
        }
    }

    #[pg_test]
    fn pgp_lifecycle_revocation_and_old_key_block_caveat() {
        let revoked_key_payload = b"lifecycle payload lifecycle-revoked-key\n";
        let revoked_subkey_payload = b"lifecycle payload lifecycle-revoked-subkey\n";
        let revoked_uid_payload = b"lifecycle payload lifecycle-revoked-uid\n";
        let designated_payload = b"lifecycle payload lifecycle-designated-revoker\n";
        let key_anchor = format!("ARRAY['{REVOKED_KEY_FPR}']");
        let subkey_anchor = format!("ARRAY['{REVOKED_SUBKEY_PRIMARY_FPR}']");
        let uid_anchor = format!("ARRAY['{REVOKED_UID_FPR}']");
        let designated_anchor = format!("ARRAY['{DESIGNATED_REVOKER_FPR}']");
        let before_revocation = "timestamptz '2025-01-01 01:59:59+00'";
        let after_revocation = "timestamptz '2025-01-01 03:00:00+00'";

        // Revoked primary key.
        assert!(query_bool(&format!(
            "{} = decode('{}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_REVOKED_KEY_MESSAGE,
                LIFECYCLE_REVOKED_KEY_PUB,
                before_revocation,
                &key_anchor,
            ),
            hex(revoked_key_payload),
        )));
        assert!(query_bool(&timeline_verify_detached(
            revoked_key_payload,
            LIFECYCLE_REVOKED_KEY_SIG,
            LIFECYCLE_REVOKED_KEY_PUB,
            before_revocation,
            &key_anchor,
        )));
        for statement in [
            timeline_verify_detached(
                revoked_key_payload,
                LIFECYCLE_REVOKED_KEY_SIG,
                LIFECYCLE_REVOKED_KEY_PUB,
                LIFECYCLE_REVOKED_AT,
                &key_anchor,
            ),
            timeline_verify_text(
                LIFECYCLE_REVOKED_KEY_MESSAGE,
                LIFECYCLE_REVOKED_KEY_PUB,
                LIFECYCLE_REVOKED_AT,
                &key_anchor,
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has been revoked");
        }
        expect_sql_error(
            &format!(
                "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'), \
                 ''::text, ''::text, {})",
                hex(LIFECYCLE_REVOKED_KEY_SEC),
                LIFECYCLE_REVOKED_AT,
            ),
            "39000",
            "Key has been revoked",
        );
        // An old exported key block has no revocation packet and still
        // verifies; callers must supply an updated key block.
        assert!(query_bool(&timeline_verify_detached(
            revoked_key_payload,
            LIFECYCLE_REVOKED_KEY_SIG,
            LIFECYCLE_REVOKED_KEY_OLD_PUB,
            after_revocation,
            &key_anchor,
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_verify_detached(convert_from(decode('{}', 'hex'), 'UTF8'), \
             decode('{}', 'hex'), decode('{}', 'hex'))",
            hex(revoked_key_payload),
            hex(LIFECYCLE_REVOKED_KEY_SIG),
            hex(LIFECYCLE_REVOKED_KEY_PUB),
        )));

        // Revoked signing subkey.
        assert!(query_bool(&format!(
            "{} = decode('{}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_REVOKED_SUBKEY_MESSAGE,
                LIFECYCLE_REVOKED_SUBKEY_PUB,
                before_revocation,
                &subkey_anchor,
            ),
            hex(revoked_subkey_payload),
        )));
        for statement in [
            timeline_verify_detached(
                revoked_subkey_payload,
                LIFECYCLE_REVOKED_SUBKEY_SIG,
                LIFECYCLE_REVOKED_SUBKEY_PUB,
                LIFECYCLE_REVOKED_AT,
                &subkey_anchor,
            ),
            timeline_verify_text(
                LIFECYCLE_REVOKED_SUBKEY_MESSAGE,
                LIFECYCLE_REVOKED_SUBKEY_PUB,
                LIFECYCLE_REVOKED_AT,
                &subkey_anchor,
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has been revoked");
        }
        assert!(query_bool(&timeline_verify_detached(
            revoked_subkey_payload,
            LIFECYCLE_REVOKED_SUBKEY_SIG,
            LIFECYCLE_REVOKED_SUBKEY_OLD_PUB,
            after_revocation,
            &subkey_anchor,
        )));
        expect_sql_error(
            &format!(
                "SELECT pgp_sign_detached('x'::text, decode('{}', 'hex'), \
                 ''::text, ''::text, {})",
                hex(LIFECYCLE_REVOKED_SUBKEY_SEC),
                LIFECYCLE_REVOKED_AT,
            ),
            "39000",
            "Key has been revoked",
        );

        // Revoking a non-primary user ID leaves the key usable; a block whose
        // only user ID is revoked fails at and after the revocation time.
        assert!(query_bool(&format!(
            "{} = decode('{}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_REVOKED_UID_MESSAGE,
                LIFECYCLE_REVOKED_UID_PUB,
                LIFECYCLE_REVOKED_AT,
                &uid_anchor,
            ),
            hex(revoked_uid_payload),
        )));
        assert!(query_bool(&timeline_verify_detached_text(
            revoked_uid_payload,
            LIFECYCLE_REVOKED_UID_SIG,
            LIFECYCLE_REVOKED_UID_ONLY_PUB,
            before_revocation,
            &uid_anchor,
        )));
        for statement in [
            timeline_verify_detached(
                revoked_uid_payload,
                LIFECYCLE_REVOKED_UID_SIG,
                LIFECYCLE_REVOKED_UID_ONLY_PUB,
                LIFECYCLE_REVOKED_AT,
                &uid_anchor,
            ),
            timeline_verify_text(
                LIFECYCLE_REVOKED_UID_MESSAGE,
                LIFECYCLE_REVOKED_UID_ONLY_PUB,
                LIFECYCLE_REVOKED_AT,
                &uid_anchor,
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has been revoked");
        }
        assert!(query_bool(&timeline_verify_detached(
            revoked_uid_payload,
            LIFECYCLE_REVOKED_UID_SIG,
            LIFECYCLE_REVOKED_UID_OLD_PUB,
            after_revocation,
            &uid_anchor,
        )));

        // Designated revokers fail closed in 2.2; the frozen 2.1 API keeps its
        // lifecycle-blind behavior.
        for statement in [
            timeline_verify_detached(
                designated_payload,
                LIFECYCLE_DESIGNATED_REVOKER_SIG,
                LIFECYCLE_DESIGNATED_REVOKER_PUB,
                LIFECYCLE_SIGNED_AT,
                &designated_anchor,
            ),
            timeline_verify_text(
                LIFECYCLE_DESIGNATED_REVOKER_MESSAGE,
                LIFECYCLE_DESIGNATED_REVOKER_PUB,
                LIFECYCLE_SIGNED_AT,
                &designated_anchor,
            ),
        ] {
            expect_sql_error(&statement, "39000", "Unsupported revocation mechanism");
        }
        assert!(query_bool(&format!(
            "SELECT pgp_verify_detached(convert_from(decode('{}', 'hex'), 'UTF8'), \
             decode('{}', 'hex'), decode('{}', 'hex'))",
            hex(designated_payload),
            hex(LIFECYCLE_DESIGNATED_REVOKER_SIG),
            hex(LIFECYCLE_DESIGNATED_REVOKER_PUB),
        )));
    }

    // -- pgp_key_status() introspection (SQL 2.3) ---------------------------

    fn status_rows_sql(key: &[u8], at_time: &str, anchors: &str) -> String {
        format!(
            "SELECT coalesce(string_agg(concat_ws('|', \
                 fingerprint, key_id, primary_fingerprint, \
                 is_subkey::text, can_certify::text, can_sign::text, \
                 can_encrypt::text, can_authenticate::text, \
                 extract(epoch FROM created_at)::bigint::text, \
                 coalesce(extract(epoch FROM expires_at)::bigint::text, 'NULL'), \
                 coalesce(extract(epoch FROM revoked_at)::bigint::text, 'NULL'), \
                 trusted::text, valid::text, status, coalesce(reason, 'NULL')), \
                 E'\\n' ORDER BY fingerprint), '') \
             FROM pgp_key_status(decode('{}', 'hex'), {at_time}, {anchors})",
            hex(key),
        )
    }

    fn status_rows(key: &[u8], at_time: &str, anchors: &str) -> String {
        query_text(&status_rows_sql(key, at_time, anchors))
    }

    #[pg_test]
    fn pgp_key_status_catalog_matches_api() {
        assert_eq!(
            query_text(
                "SELECT proname || '(' || pg_get_function_identity_arguments(oid) || \
                 '):' || provolatile::text || ':' || proisstrict::text || ':' || \
                 proparallel::text || ':' || pg_get_function_result(oid) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_status'"
            ),
            "pgp_key_status(bytea, timestamp with time zone, text[]):i:true:s:\
             TABLE(fingerprint text, key_id text, primary_fingerprint text, \
             is_subkey boolean, can_certify boolean, can_sign boolean, \
             can_encrypt boolean, can_authenticate boolean, \
             created_at timestamp with time zone, expires_at timestamp with time zone, \
             revoked_at timestamp with time zone, trusted boolean, valid boolean, \
             status text, reason text)"
        );
        // The public SQL signature uses positional inputs and named OUT
        // columns, like the frozen 2.0/2.1/2.2 APIs.
        assert!(query_bool(
            "SELECT proargnames IS NOT NULL AND proargmodes = \
                    ARRAY['i','i','i','t','t','t','t','t','t','t','t','t','t','t','t','t','t','t']::\"char\"[] \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_status'"
        ));
    }

    #[pg_test]
    fn pgp_key_status_rows_capabilities_and_trust() {
        let anchor = format!("ARRAY['{CONTROL_FPR}']");
        assert_eq!(
            status_rows(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &anchor),
            format!(
                "{CONTROL_FPR}|F0834C7C7C189CF7|{CONTROL_FPR}|\
                 false|true|true|false|false|1735689600|NULL|NULL|true|true|valid|NULL"
            )
        );
        // Trust anchors are whitespace-trimmed and case-insensitive; duplicate
        // anchors are harmless. Trust never changes lifecycle validity.
        let padded = format!(
            "ARRAY['  {}  ', '{}']",
            CONTROL_FPR.to_ascii_lowercase(),
            CONTROL_FPR
        );
        assert_eq!(
            status_rows(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &padded),
            status_rows(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &anchor)
        );
        assert!(
            status_rows(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, "ARRAY[]::text[]")
                .contains("|false|true|valid|NULL")
        );
        // A subkey fingerprint never makes the primary key trusted.
        assert_eq!(
            status_rows(
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_T0,
                &format!("ARRAY['{EXPIRED_SUBKEY_FPR}']")
            ),
            status_rows(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, "ARRAY[]::text[]")
        );
        // Public and secret key blocks both work; secret key material is not
        // exposed in the status rows.
        assert_eq!(
            status_rows(LIFECYCLE_CONTROL_SEC, LIFECYCLE_T0, &anchor),
            status_rows(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &anchor)
        );
        // Negative and fractional timestamps use floor-to-seconds semantics.
        assert!(
            status_rows(
                LIFECYCLE_CONTROL_PUB,
                "timestamptz '1969-12-31 23:59:59.999999+00'",
                &anchor
            )
            .contains("|false|not_yet_valid|Key is not yet valid")
        );
        assert!(
            status_rows(
                LIFECYCLE_CONTROL_PUB,
                "timestamptz '2024-12-31 23:59:59.999999+00'",
                &anchor
            )
            .contains("|false|not_yet_valid|Key is not yet valid")
        );
        assert!(
            status_rows(
                LIFECYCLE_CONTROL_PUB,
                "timestamptz '2025-01-01 00:00:00.000000+00'",
                &anchor
            )
            .contains("|true|true|valid|NULL")
        );
    }

    #[pg_test]
    fn pgp_key_status_expiry_revocation_and_component_rows() {
        let last_valid = "timestamptz '2025-01-01 23:59:59+00'";
        let expired_pub = status_rows(LIFECYCLE_EXPIRED_KEY_PUB, last_valid, "ARRAY[]::text[]");
        assert!(expired_pub.contains(&format!(
            "{EXPIRED_KEY_FPR}|D7ACFF02F4CA3C9F|{EXPIRED_KEY_FPR}|\
             false|true|true|false|false|1735689600|1735776000|NULL|false|true|valid|NULL"
        )));
        let expired = status_rows(
            LIFECYCLE_EXPIRED_KEY_PUB,
            LIFECYCLE_KEY_EXPIRES,
            "ARRAY[]::text[]",
        );
        assert!(expired.contains(&format!(
            "{EXPIRED_KEY_FPR}|D7ACFF02F4CA3C9F|{EXPIRED_KEY_FPR}|\
             false|true|true|false|false|1735689600|1735776000|NULL|\
             false|false|expired|Key has expired"
        )));

        // Primary row first, then subkey row; each carries its own capability
        // set and effective expiry boundary.
        let subkeys = status_rows(LIFECYCLE_EXPIRED_SUBKEY_PUB, last_valid, "ARRAY[]::text[]");
        assert_eq!(
            subkeys,
            format!(
                "{EXPIRED_SUBKEY_PRIMARY_FPR}|AC52E43A8B28ECDA|{EXPIRED_SUBKEY_PRIMARY_FPR}|\
                 false|true|false|false|false|1735689600|NULL|NULL|false|true|valid|NULL\n\
                 {EXPIRED_SUBKEY_FPR}|D6282482197548FA|{EXPIRED_SUBKEY_PRIMARY_FPR}|\
                 true|false|true|false|false|1735689600|1735776000|NULL|false|true|valid|NULL"
            )
        );
        let subkey_expired = status_rows(
            LIFECYCLE_EXPIRED_SUBKEY_PUB,
            LIFECYCLE_KEY_EXPIRES,
            "ARRAY[]::text[]",
        );
        assert!(subkey_expired.contains(&format!(
            "{EXPIRED_SUBKEY_PRIMARY_FPR}|AC52E43A8B28ECDA|{EXPIRED_SUBKEY_PRIMARY_FPR}|\
             false|true|false|false|false|1735689600|NULL|NULL|false|true|valid|NULL"
        )));
        assert!(subkey_expired.contains(&format!(
            "{EXPIRED_SUBKEY_FPR}|D6282482197548FA|{EXPIRED_SUBKEY_PRIMARY_FPR}|\
             true|false|true|false|false|1735689600|1735776000|NULL|\
             false|false|expired|Key has expired"
        )));

        // A future verified revocation is reported in revoked_at, but becomes
        // effective only at the revocation timestamp.
        let revoked_before = status_rows(
            LIFECYCLE_REVOKED_KEY_PUB,
            "timestamptz '2025-01-01 01:59:59+00'",
            "ARRAY[]::text[]",
        );
        assert!(revoked_before.contains(&format!(
            "{REVOKED_KEY_FPR}|101ADF9F6C0004E7|{REVOKED_KEY_FPR}|"
        )));
        assert!(revoked_before.contains("|1735696800|false|true|valid|NULL"));
        let revoked = status_rows(
            LIFECYCLE_REVOKED_KEY_PUB,
            LIFECYCLE_REVOKED_AT,
            "ARRAY[]::text[]",
        );
        assert!(revoked.contains("|1735696800|false|false|revoked|Key has been revoked"));
        assert!(
            status_rows(
                LIFECYCLE_REVOKED_KEY_OLD_PUB,
                LIFECYCLE_REVOKED_AT,
                "ARRAY[]::text[]"
            )
            .contains("|false|true|valid|NULL")
        );

        // Revoking a subkey leaves the primary valid; revoking the primary
        // fails closed for every subkey row and carries the primary boundary.
        let revoked_subkey = status_rows(
            LIFECYCLE_REVOKED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_AT,
            "ARRAY[]::text[]",
        );
        assert!(revoked_subkey.contains(&format!(
            "{REVOKED_SUBKEY_PRIMARY_FPR}|1E727920291496AB|{REVOKED_SUBKEY_PRIMARY_FPR}|\
             false|true|false|false|false|1735689600|NULL|NULL|false|true|valid|NULL"
        )));
        assert!(revoked_subkey.contains(&format!(
            "{REVOKED_SUBKEY_SUBKEY_FPR}|C49ABE29FF41032A|{REVOKED_SUBKEY_PRIMARY_FPR}|\
             true|false|true|false|false|1735689600|NULL|1735696800|\
             false|false|revoked|Key has been revoked"
        )));

        let cascade_before = status_rows(
            LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
            "timestamptz '2025-01-01 01:59:59+00'",
            "ARRAY[]::text[]",
        );
        assert!(cascade_before.contains(&format!(
            "{REVOKED_PRIMARY_SUBKEY_FPR}|21AAEB6748300DFF|{REVOKED_PRIMARY_SUBKEY_FPR}|\
             false|true|false|false|false|1735689600|NULL|1735696800|\
             false|true|valid|NULL"
        )));
        assert!(cascade_before.contains(&format!(
            "{REVOKED_PRIMARY_SUBKEY_SUBKEY_FPR}|CDAF288CE2D0D1D6|{REVOKED_PRIMARY_SUBKEY_FPR}|\
             true|false|true|false|false|1735689600|NULL|1735696800|\
             false|true|valid|NULL"
        )));
        let cascade = status_rows(
            LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
            LIFECYCLE_REVOKED_AT,
            "ARRAY[]::text[]",
        );
        assert!(cascade.contains(&format!(
            "{REVOKED_PRIMARY_SUBKEY_FPR}|21AAEB6748300DFF|{REVOKED_PRIMARY_SUBKEY_FPR}|\
             false|true|false|false|false|1735689600|NULL|1735696800|\
             false|false|revoked|Key has been revoked"
        )));
        assert!(cascade.contains(&format!(
            "{REVOKED_PRIMARY_SUBKEY_SUBKEY_FPR}|CDAF288CE2D0D1D6|{REVOKED_PRIMARY_SUBKEY_FPR}|\
             true|false|true|false|false|1735689600|NULL|1735696800|\
             false|false|revoked|Key has been revoked"
        )));

        // Multiple verified revocations report the earliest timestamp.
        let double = status_rows(
            LIFECYCLE_DOUBLE_REVOKED_KEY_PUB,
            LIFECYCLE_REVOKED_AT,
            "ARRAY[]::text[]",
        );
        assert!(double.starts_with(&format!("{DOUBLE_REVOKED_KEY_FPR}|")));
        assert!(double.contains("|1735696800|false|false|revoked|Key has been revoked"));
    }

    #[pg_test]
    fn pgp_key_status_future_uid_unsupported_and_keyring() {
        // A future secondary UID does not hide active primary self-signatures.
        let multi = status_rows(LIFECYCLE_MULTI_UID_PUB, LIFECYCLE_T0, "ARRAY[]::text[]");
        assert!(multi.contains(&format!(
            "{MULTI_UID_FPR}|DC8C1EF6EA4584FD|{MULTI_UID_FPR}|\
             false|true|false|false|false|1735689600|NULL|NULL|false|true|valid|NULL"
        )));
        assert!(multi.contains(&format!(
            "{MULTI_UID_SUBKEY_FPR}|EEA79F38B534E466|{MULTI_UID_FPR}|\
             true|false|true|false|false|1735689600|NULL|NULL|false|true|valid|NULL"
        )));

        // Revoking a non-primary UID leaves the key valid; a block whose only
        // UID is revoked becomes revoked at the revocation timestamp.
        let uid = status_rows(
            LIFECYCLE_REVOKED_UID_PUB,
            LIFECYCLE_REVOKED_AT,
            "ARRAY[]::text[]",
        );
        assert!(uid.contains("|false|true|valid|NULL"));
        let uid_only = status_rows(
            LIFECYCLE_REVOKED_UID_ONLY_PUB,
            LIFECYCLE_REVOKED_AT,
            "ARRAY[]::text[]",
        );
        assert!(uid_only.contains("|1735696800|false|false|revoked|Key has been revoked"));

        // Designated revokers fail closed, even when trusted and while the
        // primary key would otherwise be valid.
        let designated = status_rows(
            LIFECYCLE_DESIGNATED_REVOKER_PUB,
            LIFECYCLE_SIGNED_AT,
            &format!("ARRAY['{DESIGNATED_REVOKER_FPR}']"),
        );
        assert!(designated.contains(&format!(
            "{DESIGNATED_REVOKER_FPR}|9D4BAD522C9B79C9|{DESIGNATED_REVOKER_FPR}|\
             false|false|false|false|false|1735689600|NULL|NULL|\
             true|false|unsupported_revocation|Unsupported revocation mechanism"
        )));

        // Keyring order is preserved per block, and trust is per primary key.
        let mut keyring = LIFECYCLE_CONTROL_PUB.to_vec();
        keyring.extend_from_slice(LIFECYCLE_EXPIRED_SUBKEY_PUB);
        let ordered = query_text(&format!(
            "SELECT string_agg(fingerprint, ',' ORDER BY rn) FROM (                SELECT fingerprint, row_number() OVER () AS rn                FROM pgp_key_status(decode('{}', 'hex'), {LIFECYCLE_KEY_EXPIRES}, ARRAY['{EXPIRED_SUBKEY_PRIMARY_FPR}'])              ) rows",
            hex(&keyring),
        ));
        assert_eq!(
            ordered,
            format!("{CONTROL_FPR},{EXPIRED_SUBKEY_PRIMARY_FPR},{EXPIRED_SUBKEY_FPR}")
        );
        let rows = status_rows(
            &keyring,
            LIFECYCLE_KEY_EXPIRES,
            &format!("ARRAY['{EXPIRED_SUBKEY_PRIMARY_FPR}']"),
        );
        let lines: Vec<&str> = rows.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with(&format!("{CONTROL_FPR}|F0834C7C7C189CF7|")));
        assert!(lines[0].contains("|false|true|valid|NULL"));
        assert!(lines[1].starts_with(&format!("{EXPIRED_SUBKEY_PRIMARY_FPR}|AC52E43A8B28ECDA|")));
        assert!(lines[1].contains("|true|true|valid|NULL"));
        assert!(lines[2].starts_with(&format!("{EXPIRED_SUBKEY_FPR}|D6282482197548FA|")));
        assert!(lines[2].contains("|true|false|expired|Key has expired"));
    }

    #[pg_test]
    fn pgp_key_status_rejects_bad_inputs_and_is_strict() {
        let anchor = format!("ARRAY['{CONTROL_FPR}']");
        for at_time in ["timestamptz 'infinity'", "timestamptz '-infinity'"] {
            expect_sql_error(
                &format!(
                    "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {at_time}, {anchor})",
                    hex(LIFECYCLE_CONTROL_PUB)
                ),
                "22023",
                "Invalid lifecycle time",
            );
        }
        for (anchors, message) in [
            (
                "ARRAY['not-a-fingerprint']",
                "Malformed trust anchor \"not-a-fingerprint\"",
            ),
            ("ARRAY['  ']", "Malformed trust anchor \"  \""),
            ("ARRAY[NULL]::text[]", "Malformed trust anchor \"\""),
        ] {
            expect_sql_error(
                &format!(
                    "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {LIFECYCLE_T0}, {anchors})",
                    hex(LIFECYCLE_CONTROL_PUB)
                ),
                "22023",
                message,
            );
        }
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('00', 'hex'), {LIFECYCLE_T0}, {anchor})"
            ),
            "39000",
            "Corrupt key packet",
        );
        // STRICT: NULL in any argument yields an empty result set.
        for statement in [
            format!("SELECT count(*)::text FROM pgp_key_status(NULL, {LIFECYCLE_T0}, {anchor})"),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('{}', 'hex'), NULL, {anchor})",
                hex(LIFECYCLE_CONTROL_PUB)
            ),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('{}', 'hex'), {LIFECYCLE_T0}, NULL)",
                hex(LIFECYCLE_CONTROL_PUB)
            ),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('{}', 'hex'), NULL, NULL)",
                hex(LIFECYCLE_CONTROL_PUB)
            ),
        ] {
            assert_eq!(query_text(&statement), "0");
        }
    }

    #[pg_test]
    fn pgp_key_status_keyring_boundary_soak() {
        const REPEATS: usize = 8;
        let mut keyring = Vec::new();
        for _ in 0..REPEATS {
            keyring.extend_from_slice(LIFECYCLE_CONTROL_PUB);
        }
        for key in [
            LIFECYCLE_EXPIRED_KEY_PUB,
            LIFECYCLE_EXPIRED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_KEY_PUB,
            LIFECYCLE_REVOKED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_UID_ONLY_PUB,
            LIFECYCLE_DESIGNATED_REVOKER_PUB,
            LIFECYCLE_MULTI_UID_PUB,
            LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
            LIFECYCLE_DOUBLE_REVOKED_KEY_PUB,
        ] {
            keyring.extend_from_slice(key);
        }
        let blob = hex(&keyring);
        let anchor = format!("ARRAY['{CONTROL_FPR}']");
        let summary = |at_time: &str| {
            query_text(&format!(
                "SELECT concat_ws('|', \
                     count(*)::text, \
                     count(*) FILTER (WHERE trusted)::text, \
                     count(*) FILTER (WHERE status = 'valid')::text, \
                     count(*) FILTER (WHERE status = 'expired')::text, \
                     count(*) FILTER (WHERE status = 'revoked')::text, \
                     count(*) FILTER (WHERE status = 'unsupported_revocation')::text, \
                     count(*) FILTER (WHERE is_subkey)::text) \
                 FROM pgp_key_status(decode('{}', 'hex'), {at_time}, {anchor})",
                blob,
            ))
        };
        assert_eq!(summary(LIFECYCLE_T0), "21|8|20|0|0|1|4");
        assert_eq!(summary(LIFECYCLE_KEY_EXPIRES), "21|8|12|2|6|1|4");
        // A trailing malformed block rejects the whole keyring.
        let mut corrupt = LIFECYCLE_CONTROL_PUB.to_vec();
        corrupt
            .extend_from_slice(&LIFECYCLE_EXPIRED_KEY_PUB[..LIFECYCLE_EXPIRED_KEY_PUB.len() - 1]);
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {LIFECYCLE_T0}, {anchor})",
                hex(&corrupt)
            ),
            "39000",
            "Corrupt key packet",
        );
    }

    // -- pgp_key_id() / pgp_key_status() (SQL 2.4) ---------------------

    fn key_id_v6_of(bytes: &[u8]) -> String {
        query_text(&format!(
            "SELECT pgp_key_id(decode('{}', 'hex'))",
            hex(bytes)
        ))
    }

    fn v6_dearmor(text: &str) -> Vec<u8> {
        let mut dearmor = ::pgp::armor::Dearmor::new(text.as_bytes());
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut dearmor, &mut bytes).expect("v6 armor");
        bytes
    }

    fn minimal_v6_key(version: u8, algorithm: u8, material: &[u8]) -> Vec<u8> {
        let mut body = vec![version];
        body.extend_from_slice(&0u32.to_be_bytes());
        body.push(algorithm);
        body.extend_from_slice(&(material.len() as u32).to_be_bytes());
        body.extend_from_slice(material);
        let mut packet = vec![0xc0 | 6];
        if body.len() < 192 {
            packet.push(body.len() as u8);
        } else {
            packet.push(255);
            packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
        }
        packet.extend_from_slice(&body);
        packet
    }

    fn rewrite_v6_secret_packet(
        key: &[u8],
        target_tag: u8,
        mutate: impl FnOnce(&mut [u8], usize),
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(key.len());
        let mut pos = 0usize;
        let mut pending = Some(mutate);
        while pos < key.len() {
            let header_start = pos;
            let first = key[pos];
            pos += 1;
            let (tag, len) = if first & 0x40 != 0 {
                let tag = first & 0x3f;
                let len = match key[pos] {
                    b if b < 192 => {
                        pos += 1;
                        b as usize
                    }
                    b if b <= 223 => {
                        let b2 = key[pos + 1] as usize;
                        pos += 2;
                        (((b as usize) - 192) << 8) + b2 + 192
                    }
                    255 => {
                        let value = u32::from_be_bytes(
                            key[pos + 1..pos + 5].try_into().expect("packet length"),
                        ) as usize;
                        pos += 5;
                        value
                    }
                    _ => panic!("partial packet length in V6 key fixture"),
                };
                (tag, len)
            } else {
                let tag = (first >> 2) & 0x0f;
                let len = match first & 0x03 {
                    0 => {
                        let value = key[pos] as usize;
                        pos += 1;
                        value
                    }
                    1 => {
                        let value = u16::from_be_bytes(
                            key[pos..pos + 2].try_into().expect("packet length"),
                        ) as usize;
                        pos += 2;
                        value
                    }
                    2 => {
                        let value = u32::from_be_bytes(
                            key[pos..pos + 4].try_into().expect("packet length"),
                        ) as usize;
                        pos += 4;
                        value
                    }
                    _ => panic!("indeterminate packet length in V6 key fixture"),
                };
                (tag, len)
            };
            let body_start = pos;
            let body_end = body_start + len;
            let mut body = key[body_start..body_end].to_vec();
            if tag == target_tag && pending.is_some() {
                let material_len =
                    u32::from_be_bytes(body[6..10].try_into().expect("key material length"))
                        as usize;
                let public_len = 10 + material_len;
                pending.take().expect("pending mutation")(&mut body, public_len);
            }
            out.extend_from_slice(&key[header_start..body_start]);
            out.extend_from_slice(&body);
            pos = body_end;
        }
        assert!(
            pending.is_none(),
            "key has a V6 secret packet with tag {target_tag}"
        );
        out
    }

    fn rewrite_first_v6_secret_packet(
        key: &[u8],
        mutate: impl FnOnce(&mut [u8], usize),
    ) -> Vec<u8> {
        rewrite_v6_secret_packet(key, 5, mutate)
    }

    fn status_rows_v6_sql(key: &[u8], at_time: &str, anchors: &str) -> String {
        format!(
            "SELECT coalesce(string_agg(row_text, E'\\n' ORDER BY rn), '') FROM ( \
                 SELECT row_number() OVER () AS rn, concat_ws('|', \
                     fingerprint, key_id, primary_fingerprint, \
                     is_subkey::text, can_certify::text, can_sign::text, \
                     can_encrypt::text, can_authenticate::text, \
                     extract(epoch FROM created_at)::bigint::text, \
                     coalesce(extract(epoch FROM expires_at)::bigint::text, 'NULL'), \
                     coalesce(extract(epoch FROM revoked_at)::bigint::text, 'NULL'), \
                     trusted::text, valid::text, status, coalesce(reason, 'NULL')) AS row_text \
                 FROM pgp_key_status(decode('{}', 'hex'), {at_time}, {anchors}) \
             ) rows",
            hex(key),
        )
    }

    fn status_rows_v6(key: &[u8], at_time: &str, anchors: &str) -> String {
        query_text(&status_rows_v6_sql(key, at_time, anchors))
    }

    #[pg_test]
    fn pgp_key_id_unified_catalog_and_v6_fixtures() {
        assert_eq!(
            query_text(
                "SELECT proname || '(' || pg_get_function_identity_arguments(oid) || '):' || \
                 provolatile::text || ':' || proisstrict::text || ':' || proparallel::text \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_id'"
            ),
            "pgp_key_id(bytea):i:true:s"
        );
        assert!(query_bool(
            "SELECT proargnames IS NULL AND prosrc = 'pgp_key_id_unified_wrapper' \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_id'"
        ));
        assert!(query_bool(
            "SELECT count(*) = 0 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_id_v6'"
        ));

        for (key, expected) in [
            (V6_ED25519_PUB, "EF17768708971326"),
            (V6_ED25519_SEC, "EF17768708971326"),
            (V6_PROTECTED_PUB, "0B45E404BFD180F0"),
            (V6_DIRECT_SEC, "D5CD6C179D09AF6C"),
            (V6_SIGNSUB_PUB, "46AE2BD6DD45F46E"),
            (V6_ED448_SEC, "14679FF4B0E95EFC"),
            (V6_SHA384_PUB, "FBCE3482A635EAFF"),
        ] {
            assert_eq!(key_id_v6_of(key), expected);
        }
        for armored in [V6_RFC_A3, V6_RFC_A4, V6_RFC_A5] {
            assert_eq!(key_id_v6_of(&v6_dearmor(armored)), "12C83F1E706F6308");
        }

        let expect_id_error = |key: &[u8], sqlstate: &str, message: &str| {
            expect_sql_error(
                &format!("SELECT pgp_key_id(decode('{}', 'hex'))", hex(key)),
                sqlstate,
                message,
            )
        };
        // Unified dispatch keeps V4 key-ID behavior and rejects V5 and mixed
        // V4/V6 keyrings explicitly.
        assert_eq!(key_id_v6_of(RSA_PUB), "80D0F0E1A2F8AC9D");
        let v5 = minimal_v6_key(5, 27, &[0u8; 32]);
        expect_id_error(&v5, "39000", "Only V4 and V6 key packets are supported");
        let mut mixed_versions = RSA_PUB.to_vec();
        mixed_versions.extend_from_slice(V6_ED25519_PUB);
        expect_id_error(
            &mixed_versions,
            "39000",
            "Cannot mix V4 and V6 keys in one keyring",
        );
        mixed_versions.clear();
        mixed_versions.extend_from_slice(V6_ED25519_PUB);
        mixed_versions.extend_from_slice(RSA_PUB);
        expect_id_error(
            &mixed_versions,
            "39000",
            "Cannot mix V4 and V6 keys in one keyring",
        );
        expect_id_error(
            &minimal_v6_key(6, 27, &[0u8; 32]),
            "39000",
            "No encryption key found",
        );
        expect_id_error(
            &minimal_v6_key(6, 99, &[0u8; 32]),
            "39000",
            "Unknown public-key encryption algorithm",
        );
        let mut keyring = V6_ED25519_PUB.to_vec();
        keyring.extend_from_slice(V6_DIRECT_PUB);
        expect_id_error(
            &keyring,
            "39000",
            "Several keys given - pgcrypto does not handle keyring",
        );
        expect_id_error(&[0xc1, 2, 3, 0], "39000", "Wrong key or corrupt data");
        expect_id_error(&[0xfc, 1, 0], "39000", "Wrong key or corrupt data");
        assert!(query_bool("SELECT pgp_key_id(NULL) IS NULL"));
    }

    #[pg_test]
    fn pgp_key_status_unified_catalog_matches_api() {
        assert_eq!(
            query_text(
                "SELECT proname || '(' || pg_get_function_identity_arguments(oid) || \
                 '):' || provolatile::text || ':' || proisstrict::text || ':' || \
                 proparallel::text || ':' || pg_get_function_result(oid) \
                 FROM pg_proc \
                 WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_status'"
            ),
            "pgp_key_status(bytea, timestamp with time zone, text[]):i:true:s:\
             TABLE(fingerprint text, key_id text, primary_fingerprint text, \
             is_subkey boolean, can_certify boolean, can_sign boolean, \
             can_encrypt boolean, can_authenticate boolean, \
             created_at timestamp with time zone, expires_at timestamp with time zone, \
             revoked_at timestamp with time zone, trusted boolean, valid boolean, \
             status text, reason text)"
        );
        assert!(query_bool(
            "SELECT proargnames IS NOT NULL AND proargmodes = \
                    ARRAY['i','i','i','t','t','t','t','t','t','t','t','t','t','t','t','t','t','t']::\"char\"[] \
                    AND proargnames[1:3] = ARRAY['','','']::text[] \
                    AND proargnames[4:18] = ARRAY[ \
                        'fingerprint','key_id','primary_fingerprint','is_subkey', \
                        'can_certify','can_sign','can_encrypt','can_authenticate', \
                        'created_at','expires_at','revoked_at','trusted','valid', \
                        'status','reason']::text[] \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_status'"
        ));
        assert!(query_bool(
            "SELECT prosrc = 'pgp_key_status_unified_wrapper' FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_status'"
        ));
        assert!(query_bool(
            "SELECT count(*) = 0 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace AND proname = 'pgp_key_status_v6'"
        ));
    }

    #[pg_test]
    fn pgp_key_status_unified_v6_rows_capabilities_and_trust() {
        for (pub_key, sec_key, primary, primary_id, sub, sub_id) in [
            (
                V6_ED25519_PUB,
                V6_ED25519_SEC,
                V6_ED25519_FPR,
                "D5DE8F51FE9FFD82",
                V6_ED25519_SUB_FPR,
                "EF17768708971326",
            ),
            (
                V6_PROTECTED_PUB,
                V6_PROTECTED_SEC,
                V6_PROTECTED_FPR,
                "0A9448FBC447D9FA",
                V6_PROTECTED_SUB_FPR,
                "0B45E404BFD180F0",
            ),
            (
                V6_DIRECT_PUB,
                V6_DIRECT_SEC,
                V6_DIRECT_FPR,
                "6DF312145CD8E95B",
                V6_DIRECT_SUB_FPR,
                "D5CD6C179D09AF6C",
            ),
            (
                V6_ED448_PUB,
                V6_ED448_SEC,
                V6_ED448_FPR,
                "7E28DE22CCEABE90",
                V6_ED448_SUB_FPR,
                "14679FF4B0E95EFC",
            ),
            (
                V6_SHA384_PUB,
                V6_SHA384_SEC,
                V6_SHA384_FPR,
                "3226530229192AD9",
                V6_SHA384_SUB_FPR,
                "FBCE3482A635EAFF",
            ),
        ] {
            let anchor = format!("ARRAY['{primary}']");
            let expected = format!(
                "{primary}|{primary_id}|{primary}|\
                 false|true|true|false|false|1767225600|NULL|NULL|true|true|valid|NULL\n\
                 {sub}|{sub_id}|{primary}|\
                 true|false|false|true|false|1767225600|NULL|NULL|true|true|valid|NULL"
            );
            assert_eq!(status_rows_v6(pub_key, V6_T0, &anchor), expected);
            assert_eq!(status_rows_v6(sec_key, V6_T0, &anchor), expected);
        }

        // Signing subkey first, then the encryption subkey, in packet order.
        let signsub_anchor = format!("ARRAY['{V6_SIGNSUB_FPR}']");
        let expected_signsub = format!(
            "{V6_SIGNSUB_FPR}|10ED9CF07AA2650D|{V6_SIGNSUB_FPR}|\
             false|true|false|false|false|1767225600|NULL|NULL|true|true|valid|NULL\n\
             {V6_SIGNSUB_SIGN_FPR}|C83127AEEB89B8DC|{V6_SIGNSUB_FPR}|\
             true|false|true|false|false|1767225600|NULL|NULL|true|true|valid|NULL\n\
             {V6_SIGNSUB_ENC_FPR}|46AE2BD6DD45F46E|{V6_SIGNSUB_FPR}|\
             true|false|false|true|false|1767225600|NULL|NULL|true|true|valid|NULL"
        );
        assert_eq!(
            status_rows_v6(V6_SIGNSUB_PUB, V6_T0, &signsub_anchor),
            expected_signsub
        );
        assert_eq!(
            status_rows_v6(V6_SIGNSUB_SEC, V6_T0, &signsub_anchor),
            expected_signsub
        );

        // RFC 9580 Appendix A.3 certificate, A.4 secret key and A.5 locked
        // secret key all yield the same lifecycle rows.
        let rfc_anchor = format!("ARRAY['{V6_RFC_A3_FPR}']");
        let expected_rfc = format!(
            "{V6_RFC_A3_FPR}|CB186C4F0609A697|{V6_RFC_A3_FPR}|\
             false|true|true|false|false|1669824483|NULL|NULL|true|true|valid|NULL\n\
             {V6_RFC_A3_SUB_FPR}|12C83F1E706F6308|{V6_RFC_A3_FPR}|\
             true|false|false|true|false|1669824483|NULL|NULL|true|true|valid|NULL"
        );
        for armored in [V6_RFC_A3, V6_RFC_A4, V6_RFC_A5] {
            let key = v6_dearmor(armored);
            assert_eq!(status_rows_v6(&key, V6_T0, &rfc_anchor), expected_rfc);
        }

        // Anchors are whitespace-trimmed, case-insensitive and deduplicated;
        // trust never changes lifecycle validity and subkeys never trust the
        // primary key.
        let anchor = format!("ARRAY['{V6_ED25519_FPR}']");
        let direct = status_rows_v6(V6_ED25519_PUB, V6_T0, &anchor);
        let padded = format!(
            "ARRAY['  {}  ', '{}']",
            V6_ED25519_FPR.to_ascii_lowercase(),
            V6_ED25519_FPR
        );
        assert_eq!(status_rows_v6(V6_ED25519_PUB, V6_T0, &padded), direct);
        let untrusted = status_rows_v6(V6_ED25519_PUB, V6_T0, "ARRAY[]::text[]");
        assert!(untrusted.contains("|false|true|valid|NULL"));
        assert!(!untrusted.contains("|true|true|valid|NULL"));
        assert_eq!(
            status_rows_v6(
                V6_ED25519_PUB,
                V6_T0,
                &format!("ARRAY['{V6_ED25519_SUB_FPR}']")
            ),
            untrusted
        );
        assert!(
            status_rows_v6(
                V6_ED25519_PUB,
                "timestamptz '2025-12-31 23:59:59.999999+00'",
                &anchor
            )
            .contains("|false|not_yet_valid|Key is not yet valid")
        );
        assert_eq!(
            status_rows_v6(
                V6_ED25519_PUB,
                "timestamptz '2026-01-01 00:00:00.000000+00'",
                &anchor
            ),
            direct
        );
    }

    #[pg_test]
    fn pgp_key_status_unified_v6_lifecycle_expiry_and_revocation() {
        // A future direct-key self-signature does not count yet.
        let no_self = status_rows_v6(V6_NO_SELF_PUB, V6_T0, "ARRAY[]::text[]");
        assert_eq!(
            no_self,
            format!(
                "{V6_NO_SELF_FPR}|62996DEC1061DC67|{V6_NO_SELF_FPR}|\
                 false|false|false|false|false|1767225600|NULL|NULL|\
                 false|false|no_valid_self_signature|Key has no valid self-signature\n\
                 {V6_NO_SELF_SUB_FPR}|8E7929A0CC016429|{V6_NO_SELF_FPR}|\
                 true|false|false|true|false|1767225600|NULL|NULL|\
                 false|false|no_valid_self_signature|Key has no valid self-signature"
            )
        );
        assert_eq!(
            status_rows_v6(V6_NO_SELF_SEC, V6_T0, "ARRAY[]::text[]"),
            no_self
        );
        let no_self_later = status_rows_v6(V6_NO_SELF_PUB, V6_SIGNED_AT, "ARRAY[]::text[]");
        assert_eq!(no_self_later.lines().count(), 2);
        assert!(
            no_self_later
                .lines()
                .all(|line| line.contains("|false|true|valid|NULL"))
        );

        // Expired primary: both rows carry the primary expiry boundary and
        // fail closed once it is reached.
        let expired_before = status_rows_v6(V6_EXPIRED_KEY_PUB, V6_T0, "ARRAY[]::text[]");
        assert_eq!(
            expired_before,
            format!(
                "{V6_EXPIRED_KEY_FPR}|2DFFA7891D79B1F4|{V6_EXPIRED_KEY_FPR}|\
                 false|true|true|false|false|1767225600|1767312000|NULL|\
                 false|true|valid|NULL\n\
                 {V6_EXPIRED_KEY_SUB_FPR}|B2E7B0C3AB92B06B|{V6_EXPIRED_KEY_FPR}|\
                 true|false|false|true|false|1767225600|1767312000|NULL|\
                 false|true|valid|NULL"
            )
        );
        assert_eq!(
            status_rows_v6(V6_EXPIRED_KEY_SEC, V6_T0, "ARRAY[]::text[]"),
            expired_before
        );
        let expired = status_rows_v6(V6_EXPIRED_KEY_PUB, V6_KEY_EXPIRES, "ARRAY[]::text[]");
        assert!(expired.contains(&format!(
            "{V6_EXPIRED_KEY_FPR}|2DFFA7891D79B1F4|{V6_EXPIRED_KEY_FPR}|\
             false|true|true|false|false|1767225600|1767312000|NULL|\
             false|false|expired|Key has expired"
        )));
        assert!(expired.contains(&format!(
            "{V6_EXPIRED_KEY_SUB_FPR}|B2E7B0C3AB92B06B|{V6_EXPIRED_KEY_FPR}|\
             true|false|false|true|false|1767225600|1767312000|NULL|\
             false|false|expired|Key has expired"
        )));

        // Expired subkey leaves the primary valid.
        let sub_before = status_rows_v6(V6_EXPIRED_SUB_PUB, V6_T0, "ARRAY[]::text[]");
        assert_eq!(
            sub_before,
            format!(
                "{V6_EXPIRED_SUB_FPR}|D943283C8787786B|{V6_EXPIRED_SUB_FPR}|\
                 false|true|true|false|false|1767225600|NULL|NULL|false|true|valid|NULL\n\
                 {V6_EXPIRED_ENC_SUB_FPR}|840A56FAA0ECCA6D|{V6_EXPIRED_SUB_FPR}|\
                 true|false|false|true|false|1767225600|1767312000|NULL|\
                 false|true|valid|NULL"
            )
        );
        assert_eq!(
            status_rows_v6(V6_EXPIRED_SUB_SEC, V6_T0, "ARRAY[]::text[]"),
            sub_before
        );
        let sub_expired = status_rows_v6(V6_EXPIRED_SUB_PUB, V6_KEY_EXPIRES, "ARRAY[]::text[]");
        assert!(sub_expired.contains(&format!(
            "{V6_EXPIRED_SUB_FPR}|D943283C8787786B|{V6_EXPIRED_SUB_FPR}|\
             false|true|true|false|false|1767225600|NULL|NULL|false|true|valid|NULL"
        )));
        assert!(sub_expired.contains(&format!(
            "{V6_EXPIRED_ENC_SUB_FPR}|840A56FAA0ECCA6D|{V6_EXPIRED_SUB_FPR}|\
             true|false|false|true|false|1767225600|1767312000|NULL|\
             false|false|expired|Key has expired"
        )));

        // Primary revocation is visible before it takes effect and cascades
        // to all subkey rows at its timestamp.
        let revoked_before = status_rows_v6(V6_REVOKED_KEY_PUB, V6_T0, "ARRAY[]::text[]");
        assert_eq!(
            revoked_before,
            format!(
                "{V6_REVOKED_KEY_FPR}|3B67B42645EAD141|{V6_REVOKED_KEY_FPR}|\
                 false|true|true|false|false|1767225600|NULL|1767232800|\
                 false|true|valid|NULL\n\
                 {V6_REVOKED_KEY_SUB_FPR}|66A0D17092F2E34E|{V6_REVOKED_KEY_FPR}|\
                 true|false|false|true|false|1767225600|NULL|1767232800|\
                 false|true|valid|NULL"
            )
        );
        assert_eq!(
            status_rows_v6(V6_REVOKED_KEY_SEC, V6_T0, "ARRAY[]::text[]"),
            revoked_before
        );
        let revoked = status_rows_v6(V6_REVOKED_KEY_PUB, V6_REVOKED_AT, "ARRAY[]::text[]");
        assert!(revoked.contains(&format!(
            "{V6_REVOKED_KEY_FPR}|3B67B42645EAD141|{V6_REVOKED_KEY_FPR}|\
             false|true|true|false|false|1767225600|NULL|1767232800|\
             false|false|revoked|Key has been revoked"
        )));
        assert!(revoked.contains(&format!(
            "{V6_REVOKED_KEY_SUB_FPR}|66A0D17092F2E34E|{V6_REVOKED_KEY_FPR}|\
             true|false|false|true|false|1767225600|NULL|1767232800|\
             false|false|revoked|Key has been revoked"
        )));

        // Revoking a subkey leaves the primary valid.
        let revoked_sub_before = status_rows_v6(V6_REVOKED_SUB_PUB, V6_T0, "ARRAY[]::text[]");
        assert_eq!(
            revoked_sub_before,
            format!(
                "{V6_REVOKED_SUB_FPR}|B4AD3D7C11E02A89|{V6_REVOKED_SUB_FPR}|\
                 false|true|true|false|false|1767225600|NULL|NULL|false|true|valid|NULL\n\
                 {V6_REVOKED_ENC_SUB_FPR}|02BF6FCF5671BAC8|{V6_REVOKED_SUB_FPR}|\
                 true|false|false|true|false|1767225600|NULL|1767232800|\
                 false|true|valid|NULL"
            )
        );
        assert_eq!(
            status_rows_v6(V6_REVOKED_SUB_SEC, V6_T0, "ARRAY[]::text[]"),
            revoked_sub_before
        );
        let revoked_sub = status_rows_v6(V6_REVOKED_SUB_PUB, V6_REVOKED_AT, "ARRAY[]::text[]");
        assert!(revoked_sub.contains(&format!(
            "{V6_REVOKED_SUB_FPR}|B4AD3D7C11E02A89|{V6_REVOKED_SUB_FPR}|\
             false|true|true|false|false|1767225600|NULL|NULL|false|true|valid|NULL"
        )));
        assert!(revoked_sub.contains(&format!(
            "{V6_REVOKED_ENC_SUB_FPR}|02BF6FCF5671BAC8|{V6_REVOKED_SUB_FPR}|\
             true|false|false|true|false|1767225600|NULL|1767232800|\
             false|false|revoked|Key has been revoked"
        )));
    }

    #[pg_test]
    fn pgp_key_status_unified_v6_unsupported_revocation_fails_closed() {
        for (pub_key, sec_key, primary, sub) in [
            (
                V6_DESIGNATED_PUB,
                V6_DESIGNATED_SEC,
                V6_DESIGNATED_FPR,
                V6_DESIGNATED_SUB_FPR,
            ),
            (
                V6_FOREIGN_PUB,
                V6_FOREIGN_SEC,
                V6_FOREIGN_FPR,
                V6_FOREIGN_SUB_FPR,
            ),
        ] {
            let anchor = format!("ARRAY['{primary}']");
            for (key, trusted) in [(pub_key, true), (sec_key, true)] {
                let rows = status_rows_v6(key, V6_T0, &anchor);
                let expected = format!(
                    "{primary}|{}|{primary}|\
                     false|false|false|false|false|1767225600|NULL|NULL|\
                     true|false|unsupported_revocation|Unsupported revocation mechanism\n\
                     {sub}|{}|{primary}|\
                     true|false|false|false|false|1767225600|NULL|NULL|\
                     true|false|unsupported_revocation|Unsupported revocation mechanism",
                    &primary[..16],
                    &sub[..16],
                );
                assert_eq!(rows, expected);
                assert!(trusted);
            }
            let untrusted = status_rows_v6(pub_key, V6_T0, "ARRAY[]::text[]");
            assert_eq!(untrusted.lines().count(), 2);
            assert!(untrusted.lines().all(|line| {
                line.contains(
                    "|false|false|unsupported_revocation|Unsupported revocation mechanism",
                )
            }));
            let later = status_rows_v6(pub_key, "timestamptz '2026-02-01 00:00:00+00'", &anchor);
            assert!(
                later
                    .lines()
                    .all(|line| line.contains("|false|unsupported_revocation|"))
            );
        }
    }

    #[pg_test]
    fn pgp_key_status_unified_v6_keyring_and_rejects_bad_inputs() {
        // Keyring order, trust per primary block and unsupported-revocation
        // isolation.
        let mut keyring = V6_DIRECT_PUB.to_vec();
        keyring.extend_from_slice(V6_ED25519_PUB);
        keyring.extend_from_slice(V6_SIGNSUB_PUB);
        let anchors = format!("ARRAY['{V6_DIRECT_FPR}', '{V6_SIGNSUB_FPR}']");
        let rows = status_rows_v6(&keyring, V6_T0, &anchors);
        let lines: Vec<&str> = rows.lines().collect();
        assert_eq!(lines.len(), 7);
        let expected = [
            (V6_DIRECT_FPR, "6DF312145CD8E95B", true),
            (V6_DIRECT_SUB_FPR, "D5CD6C179D09AF6C", true),
            (V6_ED25519_FPR, "D5DE8F51FE9FFD82", false),
            (V6_ED25519_SUB_FPR, "EF17768708971326", false),
            (V6_SIGNSUB_FPR, "10ED9CF07AA2650D", true),
            (V6_SIGNSUB_SIGN_FPR, "C83127AEEB89B8DC", true),
            (V6_SIGNSUB_ENC_FPR, "46AE2BD6DD45F46E", true),
        ];
        for (line, (fingerprint, key_id, trusted)) in lines.iter().zip(expected) {
            assert!(line.starts_with(&format!("{fingerprint}|{key_id}|")));
            assert!(line.contains(&format!("|{trusted}|true|valid|NULL")));
        }

        let mut mixed = V6_DESIGNATED_PUB.to_vec();
        mixed.extend_from_slice(V6_ED25519_PUB);
        let mixed_rows = status_rows_v6(
            &mixed,
            V6_T0,
            &format!("ARRAY['{V6_DESIGNATED_FPR}', '{V6_ED25519_FPR}']"),
        );
        let mixed_lines: Vec<&str> = mixed_rows.lines().collect();
        assert_eq!(mixed_lines.len(), 4);
        assert!(mixed_lines[0].starts_with(&format!("{V6_DESIGNATED_FPR}|")));
        assert!(mixed_lines[0].contains("|true|false|unsupported_revocation|"));
        assert!(mixed_lines[1].starts_with(&format!("{V6_DESIGNATED_SUB_FPR}|")));
        assert!(mixed_lines[1].contains("|true|false|unsupported_revocation|"));
        assert!(mixed_lines[2].starts_with(&format!("{V6_ED25519_FPR}|")));
        assert!(mixed_lines[2].contains("|true|true|valid|NULL"));
        assert!(mixed_lines[3].starts_with(&format!("{V6_ED25519_SUB_FPR}|")));
        assert!(mixed_lines[3].contains("|true|true|valid|NULL"));

        // Lifecycle time errors precede malformed-anchor and key errors,
        // even when the key version would be rejected.
        for (key, anchors) in [
            (V6_ED25519_PUB, format!("ARRAY['{V6_ED25519_FPR}']")),
            (V6_ED25519_PUB, "ARRAY['not-a-fingerprint']".to_owned()),
            (
                minimal_v6_key(5, 27, &[0u8; 32]).as_slice(),
                format!("ARRAY['{V6_ED25519_FPR}']"),
            ),
        ] {
            for at_time in ["timestamptz 'infinity'", "timestamptz '-infinity'"] {
                expect_sql_error(
                    &format!(
                        "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {at_time}, {anchors})",
                        hex(key)
                    ),
                    "22023",
                    "Invalid lifecycle time",
                );
            }
        }
        let good_anchor = format!("ARRAY['{V6_ED25519_FPR}']");
        let v4_anchor = format!("ARRAY['{CONTROL_FPR}']");
        for (anchors, message) in [
            (
                format!("ARRAY['{CONTROL_FPR}']"),
                format!("Malformed trust anchor \"{CONTROL_FPR}\""),
            ),
            (
                "ARRAY['not-a-fingerprint']".to_owned(),
                "Malformed trust anchor \"not-a-fingerprint\"".to_owned(),
            ),
            (
                format!("ARRAY['{}']", "0".repeat(63)),
                format!("Malformed trust anchor \"{}\"", "0".repeat(63)),
            ),
            (
                format!("ARRAY['{}']", "0".repeat(65)),
                format!("Malformed trust anchor \"{}\"", "0".repeat(65)),
            ),
            (
                format!("ARRAY['G{}']", "0".repeat(63)),
                format!("Malformed trust anchor \"G{}\"", "0".repeat(63)),
            ),
            (
                "ARRAY['  ']".to_owned(),
                "Malformed trust anchor \"  \"".to_owned(),
            ),
            (
                "ARRAY[NULL]::text[]".to_owned(),
                "Malformed trust anchor \"\"".to_owned(),
            ),
        ] {
            expect_sql_error(
                &format!(
                    "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {anchors})",
                    hex(V6_ED25519_PUB)
                ),
                "22023",
                &message,
            );
        }
        // The anchor width is selected from the detected key version: V4
        // rejects 64-hex V6 anchors and V6 rejects 40-hex V4 anchors.
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {LIFECYCLE_T0}, ARRAY['{V6_ED25519_FPR}'])",
                hex(LIFECYCLE_CONTROL_PUB)
            ),
            "22023",
            &format!("Malformed trust anchor \"{V6_ED25519_FPR}\""),
        );
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {v4_anchor})",
                hex(V6_ED25519_PUB)
            ),
            "22023",
            &format!("Malformed trust anchor \"{CONTROL_FPR}\""),
        );

        // V5 keys are rejected explicitly, but malformed anchors still take
        // precedence over the key-version error.
        let v5 = minimal_v6_key(5, 27, &[0u8; 32]);
        for anchors in [
            good_anchor.clone(),
            v4_anchor.clone(),
            "ARRAY[]::text[]".to_owned(),
        ] {
            expect_sql_error(
                &format!(
                    "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {anchors})",
                    hex(&v5)
                ),
                "39000",
                "Only V4 and V6 key packets are supported",
            );
        }
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, ARRAY['not-a-fingerprint'])",
                hex(&v5)
            ),
            "22023",
            "Malformed trust anchor \"not-a-fingerprint\"",
        );

        // Mixed V4/V6 keyrings are rejected as a whole; anchor validation
        // still happens first.
        let mut mixed_versions = V6_ED25519_PUB.to_vec();
        mixed_versions.extend_from_slice(LIFECYCLE_CONTROL_PUB);
        for anchors in [
            good_anchor.clone(),
            v4_anchor.clone(),
            format!("ARRAY['{V6_ED25519_FPR}', '{CONTROL_FPR}']"),
            "ARRAY[]::text[]".to_owned(),
        ] {
            expect_sql_error(
                &format!(
                    "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {anchors})",
                    hex(&mixed_versions)
                ),
                "39000",
                "Cannot mix V4 and V6 keys in one keyring",
            );
        }
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, ARRAY['not-a-fingerprint'])",
                hex(&mixed_versions)
            ),
            "22023",
            "Malformed trust anchor \"not-a-fingerprint\"",
        );

        let truncated = &V6_ED25519_PUB[..V6_ED25519_PUB.len() - 1];
        let mut tampered = V6_ED25519_PUB.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        // Inputs whose version cannot be detected keep the V4 anchor policy;
        // once the anchors are valid the key parser reports the corruption.
        for key in [&[][..], b"not a key".as_slice(), truncated] {
            expect_sql_error(
                &format!(
                    "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {v4_anchor})",
                    hex(key)
                ),
                "39000",
                "Corrupt key packet",
            );
        }
        // Framing corruption leaves the version unknown, so a 64-hex anchor
        // is rejected under the V4 anchor policy before key parsing.
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {good_anchor})",
                hex(truncated)
            ),
            "22023",
            &format!("Malformed trust anchor \"{V6_ED25519_FPR}\""),
        );
        // A well-framed V6 key reaches the V6 parser and fails closed.
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {good_anchor})",
                hex(&tampered)
            ),
            "39000",
            "Corrupt key packet",
        );
        // Anchor width is checked before the V6 key parser rejects a V4
        // anchor.
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {v4_anchor})",
                hex(&tampered)
            ),
            "22023",
            &format!("Malformed trust anchor \"{CONTROL_FPR}\""),
        );
        let mut trailing = V6_ED25519_PUB.to_vec();
        trailing.extend_from_slice(&V6_ED25519_PUB[..V6_ED25519_PUB.len() - 1]);
        expect_sql_error(
            &format!(
                "SELECT count(*) FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, {v4_anchor})",
                hex(&trailing)
            ),
            "39000",
            "Corrupt key packet",
        );

        // STRICT: NULL in any argument yields an empty result set.
        for statement in [
            format!("SELECT count(*)::text FROM pgp_key_status(NULL, {V6_T0}, {good_anchor})"),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('{}', 'hex'), NULL, {good_anchor})",
                hex(V6_ED25519_PUB)
            ),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('{}', 'hex'), {V6_T0}, NULL)",
                hex(V6_ED25519_PUB)
            ),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('{}', 'hex'), NULL, NULL)",
                hex(V6_ED25519_PUB)
            ),
            format!(
                "SELECT count(*)::text FROM pgp_key_status(decode('00', 'hex'), {V6_T0}, NULL)"
            ),
        ] {
            assert_eq!(query_text(&statement), "0");
        }
    }

    // -- pgp_verify() unified V4/V6 overloads (SQL 2.4) ---------------------

    #[pg_test]
    fn pgp_verify_unified_catalog_bindings() {
        for (proname, arguments, expected) in [
            (
                "pgp_verify",
                "bytea, bytea, timestamp with time zone, text[]",
                "pgp_verify_unified_at_wrapper",
            ),
            (
                "pgp_verify_bytea",
                "bytea, bytea, timestamp with time zone, text[]",
                "pgp_verify_bytea_unified_at_wrapper",
            ),
            (
                "pgp_verify_detached",
                "text, bytea, bytea, timestamp with time zone, text[]",
                "pgp_verify_detached_unified_at_wrapper",
            ),
            (
                "pgp_verify_detached_bytea",
                "bytea, bytea, bytea, timestamp with time zone, text[]",
                "pgp_verify_detached_bytea_unified_at_wrapper",
            ),
        ] {
            assert_eq!(
                query_text(&format!(
                    "SELECT prosrc FROM pg_proc \
                     WHERE pronamespace = 'public'::regnamespace \
                       AND proname = '{proname}' \
                       AND pg_get_function_identity_arguments(oid) = '{arguments}'"
                )),
                expected,
                "{proname}({arguments}) must bind the unified V4/V6 wrapper"
            );
        }
        // The lifecycle-blind SQL 2.1 verification functions stay V4-only;
        // there is no lifecycle-blind V6 API and no parallel _v6 family.
        for (proname, arguments, expected) in [
            ("pgp_verify", "bytea, bytea", "pgp_verify_wrapper"),
            (
                "pgp_verify_bytea",
                "bytea, bytea",
                "pgp_verify_bytea_wrapper",
            ),
            (
                "pgp_verify_detached",
                "text, bytea, bytea",
                "pgp_verify_detached_wrapper",
            ),
            (
                "pgp_verify_detached_bytea",
                "bytea, bytea, bytea",
                "pgp_verify_detached_bytea_wrapper",
            ),
        ] {
            assert_eq!(
                query_text(&format!(
                    "SELECT prosrc FROM pg_proc \
                     WHERE pronamespace = 'public'::regnamespace \
                       AND proname = '{proname}' \
                       AND pg_get_function_identity_arguments(oid) = '{arguments}'"
                )),
                expected,
                "{proname}({arguments}) must stay V4-only"
            );
        }
        assert!(query_bool(
            "SELECT count(*) = 0 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname LIKE 'pgp\\_verify%' \
               AND (prosrc LIKE '%unified%' OR prosrc LIKE '%_v6%') \
               AND proname NOT IN ('pgp_verify', 'pgp_verify_bytea', \
                                   'pgp_verify_detached', 'pgp_verify_detached_bytea')"
        ));
        assert!(query_bool(
            "SELECT count(*) = 4 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_verify', 'pgp_verify_bytea', \
                               'pgp_verify_detached', 'pgp_verify_detached_bytea') \
               AND prosrc LIKE '%_unified_at_wrapper'"
        ));
        assert!(query_bool(
            "SELECT bool_and(proargnames IS NULL AND provolatile = 'i' \
                             AND proisstrict AND proparallel = 's') \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_verify', 'pgp_verify_bytea', \
                               'pgp_verify_detached', 'pgp_verify_detached_bytea')"
        ));
    }

    #[pg_test]
    fn pgp_verify_unified_v6_signed_messages_fixtures() {
        let payload_hex = hex(V6_PAYLOAD);
        for (message, key, anchor) in [
            (V6_SIGNED_ED25519, V6_ED25519_PUB, V6_ED25519_FPR),
            (V6_SIGNED_SIGNSUB, V6_SIGNSUB_PUB, V6_SIGNSUB_FPR),
            (V6_SIGNED_ED448, V6_ED448_PUB, V6_ED448_FPR),
            (V6_SIGNED_SHA384, V6_SHA384_PUB, V6_SHA384_FPR),
            (V6_SIGNED_SHA3_256, V6_ED25519_PUB, V6_ED25519_FPR),
        ] {
            let anchors = format!("ARRAY['{anchor}']");
            assert!(query_bool(&format!(
                "{} = decode('{payload_hex}', 'hex')",
                timeline_verify_bytea(message, key, V6_T0, &anchors)
            )));
            assert!(query_bool(&format!(
                "{} = convert_from(decode('{payload_hex}', 'hex'), 'UTF8')",
                timeline_verify_text(message, key, V6_T0, &anchors)
            )));
        }

        // RFC 9580 Appendix A.7 inline-signed message with the A.3
        // certificate and its 64-hex primary fingerprint.
        let a3 = v6_dearmor(V6_RFC_A3);
        let a7 = v6_dearmor(V6_RFC_A7);
        let rfc_anchors = format!("ARRAY['{V6_RFC_A3_FPR}']");
        let rfc_payload_hex = hex(V6_RFC_A7_PAYLOAD);
        let at = "to_timestamp(1700000000)";
        assert!(query_bool(&format!(
            "{} = decode('{rfc_payload_hex}', 'hex')",
            timeline_verify_bytea(&a7, &a3, at, &rfc_anchors)
        )));
        assert!(query_bool(&format!(
            "{} = convert_from(decode('{rfc_payload_hex}', 'hex'), 'UTF8')",
            timeline_verify_text(&a7, &a3, at, &rfc_anchors)
        )));
        expect_sql_error(
            &timeline_verify_bytea(&a7, &a3, at, &format!("ARRAY['{V6_RFC_A3_SUB_FPR}']")),
            "39000",
            "Key is not trusted",
        );

        // Whitespace and letter case in 64-hex anchors are ignored.
        let padded = format!("ARRAY['  {}  ']", V6_ED25519_FPR.to_ascii_lowercase());
        assert!(query_bool(&format!(
            "{} = decode('{payload_hex}', 'hex')",
            timeline_verify_bytea(V6_SIGNED_ED25519, V6_ED25519_PUB, V6_T0, &padded)
        )));

        // Tampering with the inline payload is rejected.
        let mut tampered = V6_SIGNED_ED25519.to_vec();
        let pos = tampered
            .windows(V6_PAYLOAD.len())
            .position(|window| window == V6_PAYLOAD)
            .expect("v6 payload in message");
        tampered[pos] ^= 1;
        expect_sql_error(
            &timeline_verify_bytea(
                &tampered,
                V6_ED25519_PUB,
                V6_T0,
                &format!("ARRAY['{V6_ED25519_FPR}']"),
            ),
            "39000",
            "Signature verification failed",
        );
    }

    #[pg_test]
    fn pgp_verify_unified_v6_detached_fixtures() {
        for (signature, key, anchor) in [
            (V6_DETACHED_ED25519, V6_ED25519_PUB, V6_ED25519_FPR),
            (V6_DETACHED_SIGNSUB, V6_SIGNSUB_PUB, V6_SIGNSUB_FPR),
            (V6_DETACHED_ED448, V6_ED448_PUB, V6_ED448_FPR),
            (V6_DETACHED_SHA384, V6_SHA384_PUB, V6_SHA384_FPR),
            (V6_DETACHED_SHA3_256, V6_ED25519_PUB, V6_ED25519_FPR),
            (V6_DETACHED_SHA3_512, V6_ED25519_PUB, V6_ED25519_FPR),
            (V6_DETACHED_DIRECT, V6_DIRECT_PUB, V6_DIRECT_FPR),
            (V6_DETACHED_KEYID, V6_ED25519_PUB, V6_ED25519_FPR),
        ] {
            let anchors = format!("ARRAY['{anchor}']");
            assert!(query_bool(&timeline_verify_detached(
                V6_PAYLOAD, signature, key, V6_T0, &anchors,
            )));
            assert!(query_bool(&timeline_verify_detached_text(
                V6_PAYLOAD, signature, key, V6_T0, &anchors,
            )));
            assert!(query_bool(&negate_select(timeline_verify_detached(
                b"different payload\n",
                signature,
                key,
                V6_T0,
                &anchors,
            ))));
            assert!(query_bool(&negate_select(timeline_verify_detached_text(
                b"different payload\n",
                signature,
                key,
                V6_T0,
                &anchors,
            ))));
        }

        // A trust anchor only trusts keys in its keyring: an unrelated V6
        // primary yields false for a detached signature.
        assert!(query_bool(&negate_select(timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_ED25519,
            V6_DIRECT_PUB,
            V6_T0,
            &format!("ARRAY['{V6_DIRECT_FPR}']"),
        ))));
        // A certify-only primary signature fails the signing capability check.
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_NOSIGN,
                V6_SIGNSUB_PUB,
                V6_T0,
                &format!("ARRAY['{V6_SIGNSUB_FPR}']"),
            ),
            "39000",
            "Key is not valid for signing",
        );
        // Malformed signatures and messages surface as malformed errors once
        // version-matched anchors are valid.
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                b"not a signature",
                V6_ED25519_PUB,
                V6_T0,
                &format!("ARRAY['{V6_ED25519_FPR}']"),
            ),
            "39000",
            "Malformed signed message",
        );
        expect_sql_error(
            &timeline_verify_bytea(
                b"not a message",
                V6_ED25519_PUB,
                V6_T0,
                &format!("ARRAY['{V6_ED25519_FPR}']"),
            ),
            "39000",
            "Malformed signed message",
        );
    }

    #[pg_test]
    fn pgp_verify_unified_v6_lifecycle_and_trust_policy() {
        let ed25519 = format!("ARRAY['{V6_ED25519_FPR}']");
        let sha384 = format!("ARRAY['{V6_SHA384_FPR}']");

        // Signature creation and expiration boundaries.
        for at in [V6_T0, "timestamptz '2026-01-01 00:59:59+00'"] {
            expect_sql_error(
                &timeline_verify_detached(
                    V6_PAYLOAD,
                    V6_DETACHED_FUTURE,
                    V6_ED25519_PUB,
                    at,
                    &ed25519,
                ),
                "39000",
                "Signature is not yet valid",
            );
            assert!(query_bool(&timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_EXPIRING,
                V6_ED25519_PUB,
                at,
                &ed25519,
            )));
            expect_sql_error(
                &timeline_verify_bytea(V6_SIGNED_FUTURE, V6_ED25519_PUB, at, &ed25519),
                "39000",
                "Signature is not yet valid",
            );
            assert!(query_bool(&format!(
                "{} = decode('{}', 'hex')",
                timeline_verify_bytea(V6_SIGNED_EXPIRING, V6_ED25519_PUB, at, &ed25519,),
                hex(V6_PAYLOAD),
            )));
        }
        assert!(query_bool(&timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_FUTURE,
            V6_ED25519_PUB,
            V6_SIGNED_AT,
            &ed25519,
        )));
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_EXPIRING,
                V6_ED25519_PUB,
                V6_SIGNED_AT,
                &ed25519,
            ),
            "39000",
            "Signature has expired",
        );
        expect_sql_error(
            &timeline_verify_bytea(V6_SIGNED_EXPIRING, V6_ED25519_PUB, V6_SIGNED_AT, &ed25519),
            "39000",
            "Signature has expired",
        );

        // Future direct-key self-signature: key invalid at T0, valid later.
        let no_self = format!("ARRAY['{V6_NO_SELF_FPR}']");
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_NO_SELF,
                V6_NO_SELF_PUB,
                V6_T0,
                &no_self,
            ),
            "39000",
            "Key has no valid self-signature",
        );
        assert!(query_bool(&timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_NO_SELF,
            V6_NO_SELF_PUB,
            V6_SIGNED_AT,
            &no_self,
        )));

        // Expired and revoked primary keys fail closed at the boundary.
        let expired = format!("ARRAY['{V6_EXPIRED_KEY_FPR}']");
        let before_expiry = format!("{V6_KEY_EXPIRES} - interval '1 second'");
        assert!(query_bool(&timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_EXPIRED_KEY,
            V6_EXPIRED_KEY_PUB,
            &before_expiry,
            &expired,
        )));
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_EXPIRED_KEY,
                V6_EXPIRED_KEY_PUB,
                V6_KEY_EXPIRES,
                &expired,
            ),
            "39000",
            "Key has expired",
        );

        let revoked = format!("ARRAY['{V6_REVOKED_KEY_FPR}']");
        let before_revocation = format!("{V6_REVOKED_AT} - interval '1 second'");
        assert!(query_bool(&timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_REVOKED_KEY,
            V6_REVOKED_KEY_PUB,
            &before_revocation,
            &revoked,
        )));
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_REVOKED_KEY,
                V6_REVOKED_KEY_PUB,
                V6_REVOKED_AT,
                &revoked,
            ),
            "39000",
            "Key has been revoked",
        );

        // A revoked subkey does not invalidate a signature by the primary.
        let revoked_sub = format!("ARRAY['{V6_REVOKED_SUB_FPR}']");
        for at in [V6_T0, V6_REVOKED_AT] {
            assert!(query_bool(&timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_REVOKED_SUBKEY,
                V6_REVOKED_SUB_PUB,
                at,
                &revoked_sub,
            )));
        }

        // Unsupported V6 revocation mechanisms fail closed when trusted;
        // untrusted keys still report trust first (2.2 policy ordering).
        for (signature, key, primary) in [
            (V6_DETACHED_DESIGNATED, V6_DESIGNATED_PUB, V6_DESIGNATED_FPR),
            (V6_DETACHED_FOREIGN, V6_FOREIGN_PUB, V6_FOREIGN_FPR),
        ] {
            expect_sql_error(
                &timeline_verify_detached(
                    V6_PAYLOAD,
                    signature,
                    key,
                    V6_T0,
                    &format!("ARRAY['{primary}']"),
                ),
                "39000",
                "Unsupported revocation mechanism",
            );
            expect_sql_error(
                &timeline_verify_detached(V6_PAYLOAD, signature, key, V6_T0, "ARRAY[]::text[]"),
                "39000",
                "Key is not trusted",
            );
        }

        // Empty or subkey anchors never establish primary-key trust.
        for anchors in [
            "ARRAY[]::text[]".to_owned(),
            format!("ARRAY['{V6_ED25519_SUB_FPR}']"),
        ] {
            expect_sql_error(
                &timeline_verify_detached(
                    V6_PAYLOAD,
                    V6_DETACHED_ED25519,
                    V6_ED25519_PUB,
                    V6_T0,
                    &anchors,
                ),
                "39000",
                "Key is not trusted",
            );
        }

        // SHA-384 fixture has no signature expiration.
        assert!(query_bool(&timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_SHA384,
            V6_SHA384_PUB,
            "timestamptz '2026-01-02 00:00:00+00'",
            &sha384,
        )));

        // Non-finite lifecycle time is rejected as an invalid parameter.
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_ED25519,
                V6_ED25519_PUB,
                "timestamptz 'infinity'",
                &ed25519,
            ),
            "22023",
            "Invalid lifecycle time",
        );
    }

    #[pg_test]
    fn pgp_verify_unified_anchor_widths_and_error_precedence() {
        let v6_anchor = format!("ARRAY['{V6_ED25519_FPR}']");
        let v4_anchor = format!("ARRAY['{CONTROL_FPR}']");
        let v4_payload = b"lifecycle payload lifecycle-control\n";

        // Anchor width follows the detected key version.
        let v4_message_statement = timeline_verify_bytea(
            LIFECYCLE_CONTROL_MESSAGE,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &v6_anchor,
        );
        let v4_detached_statement = timeline_verify_detached(
            v4_payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &v6_anchor,
        );
        expect_sql_error(
            &v4_message_statement,
            "22023",
            &format!("Malformed trust anchor \"{V6_ED25519_FPR}\""),
        );
        expect_sql_error(
            &v4_detached_statement,
            "22023",
            &format!("Malformed trust anchor \"{V6_ED25519_FPR}\""),
        );
        expect_sql_error(
            &timeline_verify_bytea(V6_SIGNED_ED25519, V6_ED25519_PUB, V6_T0, &v4_anchor),
            "22023",
            &format!("Malformed trust anchor \"{CONTROL_FPR}\""),
        );
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_ED25519,
                V6_ED25519_PUB,
                V6_T0,
                &v4_anchor,
            ),
            "22023",
            &format!("Malformed trust anchor \"{CONTROL_FPR}\""),
        );

        // Malformed anchors are reported before corrupt-key/message/signature
        // errors for both V6 and V4/unknown inputs.
        for (anchor, displayed) in [
            ("ARRAY['not-a-fingerprint']", "not-a-fingerprint"),
            ("ARRAY['']", ""),
            ("ARRAY[NULL::text]", ""),
        ] {
            for key in [V6_ED25519_PUB, LIFECYCLE_CONTROL_PUB, &b"not a key"[..]] {
                expect_sql_error(
                    &timeline_verify_detached(b"not data", b"not a signature", key, V6_T0, anchor),
                    "22023",
                    &format!("Malformed trust anchor \"{displayed}\""),
                );
                expect_sql_error(
                    &timeline_verify_bytea(b"not a message", key, V6_T0, anchor),
                    "22023",
                    &format!("Malformed trust anchor \"{displayed}\""),
                );
            }
        }

        // Valid anchors then surface key, message and signature errors.
        // Unknown key input keeps the strict 40-hex V4 anchor width.
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_ED25519,
                b"not a key",
                V6_T0,
                &v4_anchor,
            ),
            "39000",
            "Corrupt key packet",
        );
        // A truncated V6 key no longer parses as V6, so its profile is unknown
        // and the strict 40-hex V4 anchor width applies before the key error.
        expect_sql_error(
            &timeline_verify_bytea(
                V6_SIGNED_ED25519,
                &V6_ED25519_PUB[..V6_ED25519_PUB.len() - 1],
                V6_T0,
                &v4_anchor,
            ),
            "39000",
            "Corrupt key packet",
        );
        expect_sql_error(
            &timeline_verify_bytea(
                V6_SIGNED_ED25519,
                &V6_ED25519_PUB[..V6_ED25519_PUB.len() - 1],
                V6_T0,
                &v6_anchor,
            ),
            "22023",
            &format!("Malformed trust anchor \"{V6_ED25519_FPR}\""),
        );

        // V5 keys and mixed V4/V6 keyrings validate anchor syntax first, then
        // reject the key version explicitly.
        let v5 = minimal_v6_key(5, 27, &[0u8; 32]);
        let mut mixed = LIFECYCLE_CONTROL_PUB.to_vec();
        mixed.extend_from_slice(V6_ED25519_PUB);
        for (key, message) in [
            (&v5, "Only V4 and V6 key packets are supported"),
            (&mixed, "Cannot mix V4 and V6 keys in one keyring"),
        ] {
            expect_sql_error(
                &timeline_verify_detached(
                    b"not data",
                    b"not a signature",
                    key,
                    V6_T0,
                    "ARRAY['bad']",
                ),
                "22023",
                "Malformed trust anchor \"bad\"",
            );
            expect_sql_error(
                &timeline_verify_bytea(b"not a message", key, V6_T0, "ARRAY['bad']"),
                "22023",
                "Malformed trust anchor \"bad\"",
            );
            for anchors in [&v4_anchor, &v6_anchor] {
                expect_sql_error(
                    &timeline_verify_detached(b"not data", b"not a signature", key, V6_T0, anchors),
                    "39000",
                    message,
                );
                expect_sql_error(
                    &timeline_verify_bytea(b"not a message", key, V6_T0, anchors),
                    "39000",
                    message,
                );
            }
        }
    }

    #[pg_test]
    fn pgp_verify_unified_version_matching_and_v4_parity() {
        let v6_anchor = format!("ARRAY['{V6_ED25519_FPR}']");
        let v4_anchor = format!("ARRAY['{CONTROL_FPR}']");
        let v4_payload = b"lifecycle payload lifecycle-control\n";

        // A V6 signature cannot verify against a V4 key and vice versa.
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_ED25519,
                LIFECYCLE_CONTROL_PUB,
                V6_T0,
                &v4_anchor,
            ),
            "39000",
            "Unsupported signature",
        );
        expect_sql_error(
            &timeline_verify_bytea(V6_SIGNED_ED25519, LIFECYCLE_CONTROL_PUB, V6_T0, &v4_anchor),
            "39000",
            "Unsupported signature",
        );
        expect_sql_error(
            &timeline_verify_detached(
                v4_payload,
                LIFECYCLE_CONTROL_SIG,
                V6_ED25519_PUB,
                LIFECYCLE_SIGNED_AT,
                &v6_anchor,
            ),
            "39000",
            "Unsupported signature",
        );
        expect_sql_error(
            &timeline_verify_bytea(
                LIFECYCLE_CONTROL_MESSAGE,
                V6_ED25519_PUB,
                LIFECYCLE_SIGNED_AT,
                &v6_anchor,
            ),
            "39000",
            "Unsupported signature",
        );

        // Unified dispatch preserves V4 verification and lifecycle policy.
        let payload_hex = hex(v4_payload);
        assert!(query_bool(&format!(
            "{} = decode('{payload_hex}', 'hex')",
            timeline_verify_bytea(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &v4_anchor,
            )
        )));
        assert!(query_bool(&format!(
            "{} = convert_from(decode('{payload_hex}', 'hex'), 'UTF8')",
            timeline_verify_text(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &v4_anchor,
            )
        )));
        assert!(query_bool(&timeline_verify_detached(
            v4_payload,
            LIFECYCLE_CONTROL_SIG,
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_SIGNED_AT,
            &v4_anchor,
        )));
        expect_sql_error(
            &timeline_verify_detached(
                v4_payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_T0,
                &v4_anchor,
            ),
            "39000",
            "Signature is not yet valid",
        );
        expect_sql_error(
            &timeline_verify_detached(
                v4_payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                "ARRAY[]::text[]",
            ),
            "39000",
            "Key is not trusted",
        );

        // The lifecycle-blind SQL 2.1 verification functions remain V4-only.
        expect_sql_error(
            &format!(
                "SELECT pgp_verify_bytea(decode('{}', 'hex'), decode('{}', 'hex'))",
                hex(V6_SIGNED_ED25519),
                hex(V6_ED25519_PUB),
            ),
            "39000",
            "Corrupt key packet",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_verify_detached_bytea(decode('{}', 'hex'), \
                 decode('{}', 'hex'), decode('{}', 'hex'))",
                hex(V6_PAYLOAD),
                hex(V6_DETACHED_ED25519),
                hex(V6_ED25519_PUB),
            ),
            "39000",
            "Corrupt key packet",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_verify_detached(convert_from(decode('{}', 'hex'), 'UTF8'), \
                 decode('{}', 'hex'), decode('{}', 'hex'))",
                hex(V6_PAYLOAD),
                hex(V6_DETACHED_ED25519),
                hex(V6_ED25519_PUB),
            ),
            "39000",
            "Corrupt key packet",
        );
    }

    #[pg_test]
    fn pgp_verify_unified_v6_keyrings_duplicates_and_strict_nulls() {
        let ed25519 = format!("ARRAY['{V6_ED25519_FPR}']");
        let mut keyring = V6_DIRECT_PUB.to_vec();
        keyring.extend_from_slice(V6_ED25519_PUB);
        assert!(query_bool(&timeline_verify_detached(
            V6_PAYLOAD,
            V6_DETACHED_ED25519,
            &keyring,
            V6_T0,
            &ed25519,
        )));
        expect_sql_error(
            &timeline_verify_detached(
                V6_PAYLOAD,
                V6_DETACHED_ED25519,
                &keyring,
                V6_T0,
                "ARRAY[]::text[]",
            ),
            "39000",
            "Key is not trusted",
        );

        let mut duplicate = V6_ED25519_PUB.to_vec();
        duplicate.extend_from_slice(V6_ED25519_PUB);
        expect_sql_error(
            &timeline_verify_detached(V6_PAYLOAD, V6_DETACHED_ED25519, &duplicate, V6_T0, &ed25519),
            "39000",
            "Several key blocks given",
        );

        // STRICT: NULL in any argument yields NULL through the unified
        // lifecycle-aware verification overloads.
        let message = hex(V6_SIGNED_ED25519);
        let signature = hex(V6_DETACHED_ED25519);
        let key = hex(V6_ED25519_PUB);
        let payload = hex(V6_PAYLOAD);
        for statement in [
            format!(
                "SELECT pgp_verify(NULL::bytea, decode('{key}', 'hex'), {V6_T0}, {ed25519}) IS NULL"
            ),
            format!(
                "SELECT pgp_verify(decode('{message}', 'hex'), NULL::bytea, {V6_T0}, {ed25519}) IS NULL"
            ),
            format!(
                "SELECT pgp_verify(decode('{message}', 'hex'), decode('{key}', 'hex'), \
                 NULL::timestamptz, {ed25519}) IS NULL"
            ),
            format!(
                "SELECT pgp_verify(decode('{message}', 'hex'), decode('{key}', 'hex'), \
                 {V6_T0}, NULL::text[]) IS NULL"
            ),
            format!(
                "SELECT pgp_verify_bytea(NULL::bytea, decode('{key}', 'hex'), \
                 {V6_T0}, {ed25519}) IS NULL"
            ),
            format!(
                "SELECT pgp_verify_detached(NULL::text, decode('{signature}', 'hex'), \
                 decode('{key}', 'hex'), {V6_T0}, {ed25519}) IS NULL"
            ),
            format!(
                "SELECT pgp_verify_detached_bytea(decode('{payload}', 'hex'), \
                 NULL::bytea, decode('{key}', 'hex'), {V6_T0}, {ed25519}) IS NULL"
            ),
        ] {
            assert!(query_bool(&statement), "{statement}");
        }
    }

    // -- pgp_sign() unified V4/V6 overloads (SQL 2.4) -----------------------

    #[pg_test]
    fn pgp_sign_unified_catalog_bindings() {
        for (proname, arguments, expected) in [
            (
                "pgp_sign",
                "text, bytea, text, text, timestamp with time zone",
                "pgp_sign_unified_at_wrapper",
            ),
            (
                "pgp_sign_bytea",
                "bytea, bytea, text, text, timestamp with time zone",
                "pgp_sign_bytea_unified_at_wrapper",
            ),
            (
                "pgp_sign_detached",
                "text, bytea, text, text, timestamp with time zone",
                "pgp_sign_detached_unified_at_wrapper",
            ),
            (
                "pgp_sign_detached_bytea",
                "bytea, bytea, text, text, timestamp with time zone",
                "pgp_sign_detached_bytea_unified_at_wrapper",
            ),
        ] {
            assert_eq!(
                query_text(&format!(
                    "SELECT prosrc FROM pg_proc \
                     WHERE pronamespace = 'public'::regnamespace \
                       AND proname = '{proname}' \
                       AND pg_get_function_identity_arguments(oid) = '{arguments}'"
                )),
                expected,
                "{proname}({arguments}) must bind the unified V4/V6 wrapper"
            );
        }
        // The lifecycle-blind SQL 2.1 signing functions stay V4-only; there
        // is no lifecycle-blind V6 signing API and no parallel _v6 family.
        for (proname, arguments, expected) in [
            ("pgp_sign", "text, bytea", "pgp_sign_wrapper"),
            ("pgp_sign", "text, bytea, text", "pgp_sign_password_wrapper"),
            (
                "pgp_sign",
                "text, bytea, text, text",
                "pgp_sign_options_wrapper",
            ),
            ("pgp_sign_bytea", "bytea, bytea", "pgp_sign_bytea_wrapper"),
            (
                "pgp_sign_bytea",
                "bytea, bytea, text",
                "pgp_sign_bytea_password_wrapper",
            ),
            (
                "pgp_sign_bytea",
                "bytea, bytea, text, text",
                "pgp_sign_bytea_options_wrapper",
            ),
            (
                "pgp_sign_detached",
                "text, bytea",
                "pgp_sign_detached_wrapper",
            ),
            (
                "pgp_sign_detached",
                "text, bytea, text",
                "pgp_sign_detached_password_wrapper",
            ),
            (
                "pgp_sign_detached",
                "text, bytea, text, text",
                "pgp_sign_detached_options_wrapper",
            ),
            (
                "pgp_sign_detached_bytea",
                "bytea, bytea",
                "pgp_sign_detached_bytea_wrapper",
            ),
            (
                "pgp_sign_detached_bytea",
                "bytea, bytea, text",
                "pgp_sign_detached_bytea_password_wrapper",
            ),
            (
                "pgp_sign_detached_bytea",
                "bytea, bytea, text, text",
                "pgp_sign_detached_bytea_options_wrapper",
            ),
        ] {
            assert_eq!(
                query_text(&format!(
                    "SELECT prosrc FROM pg_proc \
                     WHERE pronamespace = 'public'::regnamespace \
                       AND proname = '{proname}' \
                       AND pg_get_function_identity_arguments(oid) = '{arguments}'"
                )),
                expected,
                "{proname}({arguments}) must stay V4-only"
            );
        }
        assert!(query_bool(
            "SELECT count(*) = 0 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname LIKE 'pgp\\_sign%' \
               AND (prosrc LIKE '%unified%' OR prosrc LIKE '%_v6%') \
               AND proname NOT IN ('pgp_sign', 'pgp_sign_bytea', \
                                   'pgp_sign_detached', 'pgp_sign_detached_bytea')"
        ));
        assert!(query_bool(
            "SELECT count(*) = 4 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_sign', 'pgp_sign_bytea', \
                               'pgp_sign_detached', 'pgp_sign_detached_bytea') \
               AND prosrc LIKE '%_unified_at_wrapper'"
        ));
        assert!(query_bool(
            "SELECT bool_and(proargnames IS NULL AND provolatile = 'v' \
                             AND proisstrict AND proparallel = 's') \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_sign', 'pgp_sign_bytea', \
                               'pgp_sign_detached', 'pgp_sign_detached_bytea')"
        ));
    }

    #[pg_test]
    fn pgp_sign_unified_v6_inline_and_detached_round_trips() {
        let payload = "v6 unified signing payload";
        let payload_hex = hex(payload.as_bytes());
        let verify_at = "(now() + interval '1 hour')";
        type Case<'a> = (&'a str, &'a [u8], &'a [u8], &'a str, &'a str, &'a str);
        let cases: &[Case<'_>] = &[
            (
                "ed25519",
                V6_ED25519_SEC,
                V6_ED25519_PUB,
                "",
                "",
                V6_ED25519_FPR,
            ),
            (
                "protected-ed25519",
                V6_PROTECTED_SEC,
                V6_PROTECTED_PUB,
                "secret",
                "",
                V6_PROTECTED_FPR,
            ),
            (
                "direct",
                V6_DIRECT_SEC,
                V6_DIRECT_PUB,
                "",
                "",
                V6_DIRECT_FPR,
            ),
            (
                "signsub",
                V6_SIGNSUB_SEC,
                V6_SIGNSUB_PUB,
                "",
                "",
                V6_SIGNSUB_FPR,
            ),
            ("ed448", V6_ED448_SEC, V6_ED448_PUB, "", "", V6_ED448_FPR),
            (
                "protected-ed448",
                V6_PROTECTED_ED448_SEC,
                V6_PROTECTED_ED448_PUB,
                "secret",
                "",
                V6_PROTECTED_ED448_FPR,
            ),
            (
                "protected-signsub",
                V6_SIGNSUB_PROTECTED_SEC,
                V6_SIGNSUB_PROTECTED_PUB,
                "secret",
                "",
                V6_SIGNSUB_PROTECTED_FPR,
            ),
        ];

        for (label, secret, public, password, options, anchor) in cases {
            let key = hex(secret);
            let pub_key = hex(public);
            let anchors = format!("ARRAY['{anchor}']");

            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify(pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                       '{password}', '{options}', {V6_T0}), decode('{pub_key}', 'hex'), \
                       {verify_at}, {anchors}) = '{payload}'::text"
                )),
                "{label}: inline text signing/verification failed"
            );
            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify_bytea(pgp_sign_bytea(decode('{payload_hex}', 'hex'), \
                       decode('{key}', 'hex'), '{password}', '{options}', {V6_T0}), \
                       decode('{pub_key}', 'hex'), {verify_at}, {anchors}) = \
                       decode('{payload_hex}', 'hex')"
                )),
                "{label}: inline bytea signing/verification failed"
            );

            // V6 signatures are salted and therefore non-deterministic; both
            // fresh signatures must verify independently.
            assert!(
                query_bool(&format!(
                    "WITH s AS ( \
                       SELECT pgp_sign_detached('{payload}'::text, decode('{key}', 'hex'), \
                                '{password}', '{options}', {V6_T0}) AS a, \
                              pgp_sign_detached('{payload}'::text, decode('{key}', 'hex'), \
                                '{password}', '{options}', {V6_T0}) AS b) \
                     SELECT a <> b \
                        AND pgp_verify_detached('{payload}'::text, a, decode('{pub_key}', 'hex'), \
                              {verify_at}, {anchors}) \
                        AND pgp_verify_detached('{payload}'::text, b, decode('{pub_key}', 'hex'), \
                              {verify_at}, {anchors}) FROM s"
                )),
                "{label}: detached text signing/verification failed"
            );
            assert!(
                query_bool(&format!(
                    "WITH s AS ( \
                       SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                                decode('{key}', 'hex'), '{password}', '{options}', {V6_T0}) AS a, \
                              pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                                decode('{key}', 'hex'), '{password}', '{options}', {V6_T0}) AS b) \
                     SELECT a <> b \
                        AND pgp_verify_detached_bytea(decode('{payload_hex}', 'hex'), a, \
                              decode('{pub_key}', 'hex'), {verify_at}, {anchors}) \
                        AND pgp_verify_detached_bytea(decode('{payload_hex}', 'hex'), b, \
                              decode('{pub_key}', 'hex'), {verify_at}, {anchors}) FROM s"
                )),
                "{label}: detached bytea signing/verification failed"
            );
        }
    }

    #[pg_test]
    fn pgp_sign_unified_v6_options_and_ed448_digests() {
        let payload = "v6 digest selection";
        let payload_hex = hex(payload.as_bytes());
        let verify_at = "(now() + interval '1 hour')";
        let ed25519_key = hex(V6_ED25519_SEC);
        let ed25519_pub = hex(V6_ED25519_PUB);
        let ed448_key = hex(V6_ED448_SEC);
        let ed448_pub = hex(V6_ED448_PUB);
        let ed25519_anchors = format!("ARRAY['{V6_ED25519_FPR}']");
        let ed448_anchors = format!("ARRAY['{V6_ED448_FPR}']");

        for options in [
            "digest-algo=sha256",
            "digest-algo=sha384",
            "digest-algo=sha512",
        ] {
            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify(pgp_sign('{payload}'::text, decode('{ed25519_key}', 'hex'), \
                       '', '{options}', {V6_T0}), decode('{ed25519_pub}', 'hex'), \
                       {verify_at}, {ed25519_anchors}) = '{payload}'::text"
                )),
                "inline {options}"
            );
            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify_detached_bytea(decode('{payload_hex}', 'hex'), \
                       pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                         decode('{ed25519_key}', 'hex'), '', '{options}', {V6_T0}), \
                       decode('{ed25519_pub}', 'hex'), {verify_at}, {ed25519_anchors})"
                )),
                "detached {options}"
            );
        }

        for options in ["", "digest-algo=sha512"] {
            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify(pgp_sign('{payload}'::text, decode('{ed448_key}', 'hex'), \
                       '', '{options}', {V6_T0}), decode('{ed448_pub}', 'hex'), \
                       {verify_at}, {ed448_anchors}) = '{payload}'::text"
                )),
                "Ed448 inline options '{options}'"
            );
            assert!(
                query_bool(&format!(
                    "SELECT pgp_verify_detached('{payload}'::text, \
                       pgp_sign_detached('{payload}'::text, \
                         decode('{ed448_key}', 'hex'), '', '{options}', {V6_T0}), \
                       decode('{ed448_pub}', 'hex'), {verify_at}, {ed448_anchors})"
                )),
                "Ed448 detached options '{options}'"
            );
        }

        for digest in ["sha256", "sha384"] {
            let options = format!("digest-algo={digest}");
            let message = format!("Digest algorithm \"{digest}\" is too weak for Ed448");
            for statement in [
                format!(
                    "SELECT pgp_sign('{payload}'::text, decode('{ed448_key}', 'hex'), \
                     '', '{options}', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_bytea(decode('{payload_hex}', 'hex'), \
                     decode('{ed448_key}', 'hex'), '', '{options}', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_detached('{payload}'::text, decode('{ed448_key}', 'hex'), \
                     '', '{options}', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                     decode('{ed448_key}', 'hex'), '', '{options}', {V6_T0})"
                ),
            ] {
                expect_sql_error(&statement, "22023", &message);
            }
        }

        for (options, code, message) in [
            (
                "text-mode=1",
                "22023",
                "Unknown signing option \"text-mode\"",
            ),
            (
                "digest-algo=sha1",
                "22023",
                "Unsupported digest algorithm \"sha1\"",
            ),
            ("digest-algo", "22023", "Malformed signing options"),
        ] {
            for statement in [
                format!(
                    "SELECT pgp_sign('{payload}'::text, decode('{ed25519_key}', 'hex'), \
                     '', '{options}', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                     decode('{ed25519_key}', 'hex'), '', '{options}', {V6_T0})"
                ),
            ] {
                expect_sql_error(&statement, code, message);
            }
        }

        for statement in [
            format!(
                "SELECT pgp_sign('x'::text, decode('{ed25519_key}', 'hex'), '', '', \
                 timestamptz 'infinity')"
            ),
            format!(
                "SELECT pgp_sign_detached('x'::text, decode('{ed25519_key}', 'hex'), '', '', \
                 timestamptz 'infinity')"
            ),
        ] {
            expect_sql_error(&statement, "22023", "Invalid lifecycle time");
        }
    }

    #[pg_test]
    fn pgp_sign_unified_v6_lifecycle_and_version_errors() {
        let payload = "v6 lifecycle signing";
        let payload_hex = hex(payload.as_bytes());
        let key = hex(V6_ED25519_SEC);
        let expired_key = hex(V6_EXPIRED_KEY_SEC);
        let revoked_key = hex(V6_REVOKED_KEY_SEC);
        let no_self_key = hex(V6_NO_SELF_SEC);
        let designated_key = hex(V6_DESIGNATED_SEC);
        let foreign_key = hex(V6_FOREIGN_SEC);

        // Creation time itself is valid; one second before is not.
        assert!(query_bool(&format!(
            "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), '', '', \
             {V6_T0}) IS NOT NULL"
        )));
        for at in [
            format!("{V6_T0} - interval '1 second'"),
            "timestamptz '2025-12-31 23:59:59+00'".to_owned(),
        ] {
            for statement in [
                format!("SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), '', '', {at})"),
                format!(
                    "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                     decode('{key}', 'hex'), '', '', {at})"
                ),
            ] {
                expect_sql_error(&statement, "39000", "Key is not yet valid");
            }
        }

        // Expiry and revocation take effect at their exact boundary.
        let before_expiry = format!("{V6_T0} + interval '1 hour'");
        assert!(query_bool(&format!(
            "SELECT pgp_sign('{payload}'::text, decode('{expired_key}', 'hex'), '', '', \
             {before_expiry}) IS NOT NULL"
        )));
        for statement in [
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{expired_key}', 'hex'), '', '', \
                 {V6_KEY_EXPIRES})"
            ),
            format!(
                "SELECT pgp_sign_detached('{payload}'::text, decode('{expired_key}', 'hex'), \
                 '', '', {V6_KEY_EXPIRES})"
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has expired");
        }

        let before_revocation = format!("{V6_REVOKED_AT} - interval '1 second'");
        assert!(query_bool(&format!(
            "SELECT pgp_sign_bytea(decode('{payload_hex}', 'hex'), decode('{revoked_key}', 'hex'), \
             '', '', {before_revocation}) IS NOT NULL"
        )));
        for statement in [
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{revoked_key}', 'hex'), \
                 '', '', {V6_REVOKED_AT})"
            ),
            format!(
                "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                 decode('{revoked_key}', 'hex'), '', '', {V6_REVOKED_AT})"
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has been revoked");
        }

        // No active self-signature and unsupported revocations fail closed.
        for statement in [
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{no_self_key}', 'hex'), \
                 '', '', {V6_T0})"
            ),
            format!(
                "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                 decode('{no_self_key}', 'hex'), '', '', {V6_T0})"
            ),
        ] {
            expect_sql_error(&statement, "39000", "Key has no valid self-signature");
        }
        for key_hex in [&designated_key, &foreign_key] {
            for statement in [
                format!(
                    "SELECT pgp_sign('{payload}'::text, decode('{key_hex}', 'hex'), \
                     '', '', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_detached('{payload}'::text, decode('{key_hex}', 'hex'), \
                     '', '', {V6_T0})"
                ),
            ] {
                expect_sql_error(&statement, "39000", "Unsupported revocation mechanism");
            }
        }

        // V5 keys and mixed V4/V6 keyrings are rejected explicitly.
        let v5 = hex(&minimal_v6_key(5, 27, &[0u8; 32]));
        let mut mixed = ED25519_SUB_SEC.to_vec();
        mixed.extend_from_slice(V6_ED25519_SEC);
        let mixed = hex(&mixed);
        for (bad_key, message) in [
            (&v5, "Only V4 and V6 key packets are supported"),
            (&mixed, "Cannot mix V4 and V6 keys in one keyring"),
        ] {
            for statement in [
                format!(
                    "SELECT pgp_sign('{payload}'::text, decode('{bad_key}', 'hex'), \
                     '', '', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_detached('{payload}'::text, decode('{bad_key}', 'hex'), \
                     '', '', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_bytea(decode('{payload_hex}', 'hex'), \
                     decode('{bad_key}', 'hex'), '', '', {V6_T0})"
                ),
                format!(
                    "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                     decode('{bad_key}', 'hex'), '', '', {V6_T0})"
                ),
            ] {
                expect_sql_error(&statement, "39000", message);
            }
        }
    }

    #[pg_test]
    fn pgp_sign_unified_v6_passwords_protection_and_v4_only_bindings() {
        let payload = "v6 protected signing";
        let payload_hex = hex(payload.as_bytes());
        let protected = [
            (
                "protected-ed25519",
                hex(V6_PROTECTED_SEC),
                hex(V6_PROTECTED_PUB),
            ),
            (
                "protected-ed448",
                hex(V6_PROTECTED_ED448_SEC),
                hex(V6_PROTECTED_ED448_PUB),
            ),
            (
                "protected-signsub",
                hex(V6_SIGNSUB_PROTECTED_SEC),
                hex(V6_SIGNSUB_PROTECTED_PUB),
            ),
        ];

        for (label, key, public) in &protected {
            for password in ["", "wrong-password"] {
                for (statement, message) in [
                    (
                        format!(
                            "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                             '{password}', '', {V6_T0})"
                        ),
                        if password.is_empty() {
                            "Need password for secret key"
                        } else {
                            "Wrong password for secret key"
                        },
                    ),
                    (
                        format!(
                            "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                             decode('{key}', 'hex'), '{password}', '', {V6_T0})"
                        ),
                        if password.is_empty() {
                            "Need password for secret key"
                        } else {
                            "Wrong password for secret key"
                        },
                    ),
                ] {
                    expect_sql_error(&statement, "39000", message);
                }
            }
            // Correct password signs; the unprotected path ignores unrelated
            // password text and an unrelated password on public keys is moot.
            assert!(query_bool(&format!(
                "SELECT pgp_verify(pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                 'secret', '', {V6_T0}), decode('{public}', 'hex'), \
                 (now() + interval '1 hour'), ARRAY['{}']) = '{payload}'::text",
                match *label {
                    "protected-ed25519" => V6_PROTECTED_FPR,
                    "protected-ed448" => V6_PROTECTED_ED448_FPR,
                    _ => V6_SIGNSUB_PROTECTED_FPR,
                }
            )));
        }

        // An unprotected V6 key ignores supplied password text.
        assert!(query_bool(&format!(
            "SELECT pgp_sign('{payload}'::text, decode('{}', 'hex'), 'unused', '', \
             {V6_T0}) IS NOT NULL",
            hex(V6_ED25519_SEC)
        )));

        // Public keys, multiple key blocks and malformed protection headers.
        let public = hex(V6_ED25519_PUB);
        for (statement, code, message) in [
            (
                format!(
                    "SELECT pgp_sign('{payload}'::text, decode('{public}', 'hex'), '', '', \
                     {V6_T0})"
                ),
                "39000",
                "Cannot sign with public key",
            ),
            (
                format!(
                    "SELECT pgp_sign_detached('{payload}'::text, decode('{public}', 'hex'), \
                     '', '', {V6_T0})"
                ),
                "39000",
                "Cannot sign with public key",
            ),
        ] {
            expect_sql_error(&statement, code, message);
        }
        let mut multiple = V6_ED25519_SEC.to_vec();
        multiple.extend_from_slice(V6_PROTECTED_SEC);
        let multiple = hex(&multiple);
        for statement in [
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{multiple}', 'hex'), \
                 'secret', '', {V6_T0})"
            ),
            format!(
                "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                 decode('{multiple}', 'hex'), 'secret', '', {V6_T0})"
            ),
        ] {
            expect_sql_error(&statement, "39000", "Several key blocks given");
        }

        for (_fixture, secret) in [
            ("ed25519", V6_PROTECTED_SEC),
            ("ed448", V6_PROTECTED_ED448_SEC),
        ] {
            let tampered = [
                (
                    "usage",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        assert_eq!(body[public_len], 0xfd);
                        body[public_len] = 0xff;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "cipher",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        assert_eq!(body[public_len + 2], 9);
                        body[public_len + 2] = 6;
                    }),
                    "Unsupported cipher algorithm",
                ),
                (
                    "aead",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        assert_eq!(body[public_len + 3], 2);
                        body[public_len + 3] = 99;
                    }),
                    "Unsupported cipher algorithm",
                ),
                (
                    "outer-length",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        body[public_len + 1] -= 1;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "s2k-length",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        body[public_len + 4] += 1;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "s2k-type",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        assert_eq!(body[public_len + 5], 4);
                        body[public_len + 5] = 1;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "argon2-t",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        body[public_len + 22] = 0;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "argon2-p",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        body[public_len + 23] = 33;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "argon2-m",
                    rewrite_first_v6_secret_packet(secret, |body, public_len| {
                        body[public_len + 24] = 22;
                    }),
                    "Corrupt key packet",
                ),
            ];
            for (_label, key, message) in tampered {
                let key = hex(&key);
                for password in ["", "wrong", "secret"] {
                    for statement in [
                        format!(
                            "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                             '{password}', '', {V6_T0})"
                        ),
                        format!(
                            "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                             decode('{key}', 'hex'), '{password}', '', {V6_T0})"
                        ),
                    ] {
                        expect_sql_error(&statement, "39000", message);
                    }
                }
            }

            // Corrupting the AEAD nonce or ciphertext reaches unlock checks:
            // empty passwords report the missing-password error and any
            // supplied wrong password reports WrongPassword.
            for key in [
                rewrite_first_v6_secret_packet(secret, |body, public_len| {
                    body[public_len + 25] ^= 1;
                }),
                rewrite_first_v6_secret_packet(secret, |body, public_len| {
                    body[public_len + 40] ^= 1;
                }),
            ] {
                let key = hex(&key);
                for password in ["", "wrong", "secret"] {
                    let message = if password.is_empty() {
                        "Need password for secret key"
                    } else {
                        "Wrong password for secret key"
                    };
                    for statement in [
                        format!(
                            "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                             '{password}', '', {V6_T0})"
                        ),
                        format!(
                            "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                             decode('{key}', 'hex'), '{password}', '', {V6_T0})"
                        ),
                    ] {
                        expect_sql_error(&statement, "39000", message);
                    }
                }
            }
        }

        // The lifecycle-blind SQL 2.1 signing functions remain V4-only and
        // reject V6 keys even in the default 2.4 installation.
        let v6_key = hex(V6_ED25519_SEC);
        let frozen_calls = [
            format!("pgp_sign('x'::text, decode('{v6_key}', 'hex'))"),
            format!("pgp_sign('x'::text, decode('{v6_key}', 'hex'), '')"),
            format!("pgp_sign('x'::text, decode('{v6_key}', 'hex'), '', '')"),
            format!("pgp_sign_bytea(decode('78', 'hex'), decode('{v6_key}', 'hex'))"),
            format!("pgp_sign_bytea(decode('78', 'hex'), decode('{v6_key}', 'hex'), '')"),
            format!("pgp_sign_bytea(decode('78', 'hex'), decode('{v6_key}', 'hex'), '', '')"),
            format!("pgp_sign_detached('x'::text, decode('{v6_key}', 'hex'))"),
            format!("pgp_sign_detached('x'::text, decode('{v6_key}', 'hex'), '')"),
            format!("pgp_sign_detached('x'::text, decode('{v6_key}', 'hex'), '', '')"),
            format!("pgp_sign_detached_bytea(decode('78', 'hex'), decode('{v6_key}', 'hex'))"),
            format!("pgp_sign_detached_bytea(decode('78', 'hex'), decode('{v6_key}', 'hex'), '')"),
            format!(
                "pgp_sign_detached_bytea(decode('78', 'hex'), decode('{v6_key}', 'hex'), \
                 '', '')"
            ),
        ];
        for call in frozen_calls {
            expect_sql_error(&format!("SELECT {call}"), "39000", "Corrupt key packet");
        }

        // STRICT: NULL in any argument yields NULL through the unified
        // lifecycle-aware signing overloads.
        let key = hex(V6_ED25519_SEC);
        let payload_hex = hex(payload.as_bytes());
        for statement in [
            format!("SELECT pgp_sign(NULL::text, decode('{key}', 'hex'), '', '', {V6_T0}) IS NULL"),
            format!("SELECT pgp_sign('{payload}'::text, NULL::bytea, '', '', {V6_T0}) IS NULL"),
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                 NULL::text, '', {V6_T0}) IS NULL"
            ),
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                 '', NULL::text, {V6_T0}) IS NULL"
            ),
            format!(
                "SELECT pgp_sign('{payload}'::text, decode('{key}', 'hex'), \
                 '', '', NULL::timestamptz) IS NULL"
            ),
            format!(
                "SELECT pgp_sign_bytea(NULL::bytea, decode('{key}', 'hex'), \
                 '', '', {V6_T0}) IS NULL"
            ),
            format!(
                "SELECT pgp_sign_detached(NULL::text, decode('{key}', 'hex'), \
                 '', '', {V6_T0}) IS NULL"
            ),
            format!(
                "SELECT pgp_sign_detached_bytea(decode('{payload_hex}', 'hex'), \
                 decode('{key}', 'hex'), '', '', {V6_T0}) IS NOT NULL"
            ),
        ] {
            assert!(query_bool(&statement), "{statement}");
        }
    }

    #[pg_test]
    fn pgp_sign_error_sqlstates() {
        for options in ["text-mode=1", "digest-algo=sha1", "digest-algo"] {
            for function in ["pgp_sign", "pgp_sign_detached"] {
                let option_error = format!(
                    "DO $do$ BEGIN \
                       PERFORM {function}('x'::text, decode('{}', 'hex'), '', '{}'); \
                       RAISE EXCEPTION 'expected an invalid-parameter error'; \
                     EXCEPTION WHEN invalid_parameter_value THEN NULL; END $do$",
                    hex(ED25519_SUB_SEC),
                    options,
                );
                Spi::run(&option_error).unwrap_or_else(|err| {
                    panic!("{function} option error {options} has SQLSTATE 22023: {err}")
                });
            }
        }

        let operational = [
            format!(
                "PERFORM pgp_sign('x'::text, decode('{}', 'hex'));",
                hex(ED25519_SUB_PUB),
            ),
            format!(
                "PERFORM pgp_sign('x'::text, decode('{}', 'hex'));",
                hex(ED25519_CERTONLY_SEC),
            ),
            format!(
                "PERFORM pgp_sign('x'::text, decode('{}', 'hex'));",
                hex(DSA_VERIFY_SEC),
            ),
            format!(
                "PERFORM pgp_verify_bytea(decode('00', 'hex'), decode('{}', 'hex'));",
                hex(ED25519_SUB_PUB),
            ),
            format!(
                "PERFORM pgp_sign('x'::text, decode('{}', 'hex'));",
                hex(ROGUE_SUBKEY_SEC),
            ),
            format!(
                "PERFORM pgp_sign_detached('x'::text, decode('{}', 'hex'));",
                hex(ED25519_SUB_PUB),
            ),
            format!(
                "PERFORM pgp_verify_detached('x'::text, decode('00', 'hex'), \
                                             decode('{}', 'hex'));",
                hex(ED25519_SUB_PUB),
            ),
        ];
        for statement in operational {
            let key_error = format!(
                "DO $do$ BEGIN \
                   {statement} \
                   RAISE EXCEPTION 'expected an operational error'; \
                 EXCEPTION WHEN external_routine_invocation_exception THEN NULL; END $do$"
            );
            Spi::run(&key_error)
                .unwrap_or_else(|err| panic!("key error has SQLSTATE 39000: {err}"));
        }
    }

    // -- pgp_*encrypt/decrypt() unified V4/V6 overloads (SQL 2.4) ----------

    #[pg_test]
    fn pgp_encryption_unified_catalog_bindings() {
        for (proname, arguments, expected) in [
            (
                "pgp_sym_decrypt",
                "bytea, text",
                "pgp_sym_decrypt_unified_wrapper",
            ),
            (
                "pgp_sym_decrypt",
                "bytea, text, text",
                "pgp_sym_decrypt_options_unified_wrapper",
            ),
            (
                "pgp_sym_decrypt_bytea",
                "bytea, text",
                "pgp_sym_decrypt_bytea_unified_wrapper",
            ),
            (
                "pgp_sym_decrypt_bytea",
                "bytea, text, text",
                "pgp_sym_decrypt_bytea_options_unified_wrapper",
            ),
            (
                "pgp_pub_encrypt",
                "text, bytea",
                "pgp_pub_encrypt_unified_wrapper",
            ),
            (
                "pgp_pub_encrypt",
                "text, bytea, text",
                "pgp_pub_encrypt_options_unified_wrapper",
            ),
            (
                "pgp_pub_encrypt_bytea",
                "bytea, bytea",
                "pgp_pub_encrypt_bytea_unified_wrapper",
            ),
            (
                "pgp_pub_encrypt_bytea",
                "bytea, bytea, text",
                "pgp_pub_encrypt_bytea_options_unified_wrapper",
            ),
            (
                "pgp_pub_decrypt",
                "bytea, bytea",
                "pgp_pub_decrypt_unified_wrapper",
            ),
            (
                "pgp_pub_decrypt",
                "bytea, bytea, text",
                "pgp_pub_decrypt_password_unified_wrapper",
            ),
            (
                "pgp_pub_decrypt",
                "bytea, bytea, text, text",
                "pgp_pub_decrypt_options_unified_wrapper",
            ),
            (
                "pgp_pub_decrypt_bytea",
                "bytea, bytea",
                "pgp_pub_decrypt_bytea_unified_wrapper",
            ),
            (
                "pgp_pub_decrypt_bytea",
                "bytea, bytea, text",
                "pgp_pub_decrypt_bytea_password_unified_wrapper",
            ),
            (
                "pgp_pub_decrypt_bytea",
                "bytea, bytea, text, text",
                "pgp_pub_decrypt_bytea_options_unified_wrapper",
            ),
        ] {
            assert_eq!(
                query_text(&format!(
                    "SELECT prosrc FROM pg_proc \
                     WHERE pronamespace = 'public'::regnamespace \
                       AND proname = '{proname}' \
                       AND pg_get_function_identity_arguments(oid) = '{arguments}'"
                )),
                expected,
                "{proname}({arguments}) must bind the unified V4/V6 wrapper"
            );
        }

        // Symmetric encryption stays on the frozen V4 wrappers; only
        // decryption gained V6/Argon2 parsing in SQL 2.4.
        for (proname, arguments, expected) in [
            ("pgp_sym_encrypt", "text, text", "pgp_sym_encrypt_wrapper"),
            (
                "pgp_sym_encrypt",
                "text, text, text",
                "pgp_sym_encrypt_options_wrapper",
            ),
            (
                "pgp_sym_encrypt_bytea",
                "bytea, text",
                "pgp_sym_encrypt_bytea_wrapper",
            ),
            (
                "pgp_sym_encrypt_bytea",
                "bytea, text, text",
                "pgp_sym_encrypt_bytea_options_wrapper",
            ),
        ] {
            assert_eq!(
                query_text(&format!(
                    "SELECT prosrc FROM pg_proc \
                     WHERE pronamespace = 'public'::regnamespace \
                       AND proname = '{proname}' \
                       AND pg_get_function_identity_arguments(oid) = '{arguments}'"
                )),
                expected,
                "{proname}({arguments}) must stay V4-only"
            );
        }

        assert!(query_bool(
            "SELECT count(*) = 14 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_sym_decrypt', 'pgp_sym_decrypt_bytea', \
                               'pgp_pub_encrypt', 'pgp_pub_encrypt_bytea', \
                               'pgp_pub_decrypt', 'pgp_pub_decrypt_bytea') \
               AND prosrc LIKE '%unified%'"
        ));
        assert!(query_bool(
            "SELECT count(*) = 24 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND prosrc LIKE '%unified%'"
        ));
        assert!(query_bool(
            "SELECT count(*) = 0 FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname LIKE 'pgp\\_%v6%'"
        ));
        assert!(query_bool(
            "SELECT bool_and(proargnames IS NULL) FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_sym_decrypt', 'pgp_sym_decrypt_bytea', \
                               'pgp_pub_encrypt', 'pgp_pub_encrypt_bytea', \
                               'pgp_pub_decrypt', 'pgp_pub_decrypt_bytea') \
               AND prosrc LIKE '%unified%'"
        ));
        assert!(query_bool(
            "SELECT bool_and(provolatile = 'i' AND proisstrict AND proparallel = 's') \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_sym_decrypt', 'pgp_sym_decrypt_bytea', \
                               'pgp_pub_decrypt', 'pgp_pub_decrypt_bytea') \
               AND prosrc LIKE '%unified%'"
        ));
        assert!(query_bool(
            "SELECT bool_and(provolatile = 'v' AND proisstrict AND proparallel = 's') \
             FROM pg_proc \
             WHERE pronamespace = 'public'::regnamespace \
               AND proname IN ('pgp_pub_encrypt', 'pgp_pub_encrypt_bytea') \
               AND prosrc LIKE '%unified%'"
        ));
    }

    #[pg_test]
    fn pgp_encryption_unified_rfc9580_vectors() {
        let hello = hex(b"Hello, world!");
        let a4 = hex(&v6_dearmor(V6_RFC_A4));
        let a5 = hex(&v6_dearmor(V6_RFC_A5));
        let a8 = hex(&v6_dearmor(V6_RFC_A8));

        // RFC 9580 A.8: hidden-recipient X25519 + SEIPDv2 AES-128-OCB.
        assert_eq!(
            query_text(&format!(
                "SELECT encode(pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), \
                 decode('{a4}', 'hex')), 'hex')"
            )),
            hello
        );
        assert_eq!(
            query_text(&format!(
                "SELECT encode(pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), \
                 decode('{a4}', 'hex'), '', ''), 'hex')"
            )),
            hello
        );
        // A.5 is the same key locked with Argon2 + AEAD.
        assert_eq!(
            query_text(&format!(
                "SELECT encode(pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), \
                 decode('{a5}', 'hex'), 'correct horse battery staple'), 'hex')"
            )),
            hello
        );
        for (call, message) in [
            (
                format!(
                    "SELECT pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), decode('{a5}', 'hex'))"
                ),
                "Need password for secret key",
            ),
            (
                format!(
                    "SELECT pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), \
                     decode('{a5}', 'hex'), '')"
                ),
                "Need password for secret key",
            ),
            (
                format!(
                    "SELECT pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), \
                     decode('{a5}', 'hex'), 'wrong')"
                ),
                "Wrong password for secret key",
            ),
        ] {
            expect_sql_error(&call, "39000", message);
        }
        expect_sql_error(
            &format!("SELECT pgp_pub_decrypt(decode('{a8}', 'hex'), decode('{a4}', 'hex'))"),
            "39000",
            "Not text data",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{a8}', 'hex'), decode('{}', 'hex'))",
                hex(V6_ED25519_SEC)
            ),
            "39000",
            "Wrong key",
        );

        // RFC 9580 A.9-A.11: v6 SKESK + SEIPDv2 with EAX, OCB and GCM.
        for (name, armor, cipher) in [
            ("A.9", V6_RFC_A9, "aes128"),
            ("A.10", V6_RFC_A10, "aes128"),
            ("A.11", V6_RFC_A11, "aes128"),
        ] {
            let message = hex(&v6_dearmor(armor));
            assert_eq!(
                query_text(&format!(
                    "SELECT encode(pgp_sym_decrypt_bytea(decode('{message}', 'hex'), \
                     'password'), 'hex')"
                )),
                hello,
                "{name}"
            );
            // expect-* is diagnostic only: matching and mismatching sets both
            // return the plaintext.
            for options in [
                format!(
                    "expect-cipher-algo={cipher},expect-s2k-mode=3,\
                     expect-s2k-digest-algo=sha256,expect-sess-key=1,\
                     expect-s2k-cipher-algo={cipher},expect-disable-mdc=0"
                ),
                "expect-cipher-algo=aes256,expect-s2k-mode=1".to_owned(),
            ] {
                assert_eq!(
                    query_text(&format!(
                        "SELECT encode(pgp_sym_decrypt_bytea(decode('{message}', 'hex'), \
                         'password', '{options}'), 'hex')"
                    )),
                    hello,
                    "{name}: {options}"
                );
            }
            expect_sql_error(
                &format!("SELECT pgp_sym_decrypt_bytea(decode('{message}', 'hex'), 'wrong')"),
                "39000",
                "Wrong key or corrupt data",
            );
            expect_sql_error(
                &format!("SELECT pgp_sym_decrypt_bytea(decode('{message}', 'hex'), '')"),
                "39000",
                "Illegal argument to function",
            );
            expect_sql_error(
                &format!("SELECT pgp_sym_decrypt(decode('{message}', 'hex'), 'password')"),
                "39000",
                "Not text data",
            );
        }

        // RFC 9580 A.12.1-A.12.3: v4 SKESK with Argon2 + v1 SEIPD.
        for (name, armor, cipher) in [
            ("A.12.1", V6_RFC_A12_1, "aes128"),
            ("A.12.2", V6_RFC_A12_2, "aes192"),
            ("A.12.3", V6_RFC_A12_3, "aes256"),
        ] {
            let message = hex(&v6_dearmor(armor));
            assert_eq!(
                query_text(&format!(
                    "SELECT encode(pgp_sym_decrypt_bytea(decode('{message}', 'hex'), \
                     'password'), 'hex')"
                )),
                hello,
                "{name}"
            );
            let options = format!(
                "expect-cipher-algo={cipher},expect-s2k-mode=4,expect-s2k-count=0,\
                 expect-sess-key=1,expect-s2k-cipher-algo={cipher},expect-disable-mdc=0"
            );
            assert_eq!(
                query_text(&format!(
                    "SELECT encode(pgp_sym_decrypt_bytea(decode('{message}', 'hex'), \
                     'password', '{options}'), 'hex')"
                )),
                hello,
                "{name}: {options}"
            );
            expect_sql_error(
                &format!("SELECT pgp_sym_decrypt_bytea(decode('{message}', 'hex'), 'wrong')"),
                "39000",
                "Wrong key or corrupt data",
            );
            expect_sql_error(
                &format!("SELECT pgp_sym_decrypt(decode('{message}', 'hex'), 'password')"),
                "39000",
                "Not text data",
            );
            expect_sql_error(
                &format!("SELECT pgp_sym_decrypt_bytea(decode('{message}', 'hex'), '')"),
                "39000",
                "Illegal argument to function",
            );
        }
    }

    #[pg_test]
    #[allow(clippy::type_complexity)]
    fn pgp_encryption_unified_v6_pub_fixtures_and_round_trips() {
        let binary_cases: &[(&[u8], &[u8], &str, &[u8], &str)] = &[
            (
                V6_ENCRYPTED_ED25519,
                V6_ED25519_SEC,
                "",
                b"pgcrypto RFC 9580 v6 encrypted fixture\n",
                "ed25519-aes256",
            ),
            (
                V6_ENCRYPTED_ED25519_AES128,
                V6_ED25519_SEC,
                "",
                b"pgcrypto RFC 9580 v6 AES-128 fixture\n",
                "ed25519-aes128",
            ),
            (
                V6_ENCRYPTED_ED25519_AES192,
                V6_ED25519_SEC,
                "",
                b"pgcrypto RFC 9580 v6 AES-192 fixture\n",
                "ed25519-aes192",
            ),
            (
                V6_ENCRYPTED_PROTECTED,
                V6_PROTECTED_SEC,
                "secret",
                b"pgcrypto RFC 9580 v6 protected-key fixture\n",
                "ed25519-protected",
            ),
            (
                V6_ENCRYPTED_ED448,
                V6_ED448_SEC,
                "",
                b"pgcrypto RFC 9580 v6 Ed448+X448 fixture\n",
                "ed448-x448",
            ),
        ];
        for (message, key, password, expected, label) in binary_cases {
            let message = hex(message);
            let key = hex(key);
            let expected = hex(expected);
            let short = if password.is_empty() {
                format!("pgp_pub_decrypt_bytea(decode('{message}', 'hex'), decode('{key}', 'hex'))")
            } else {
                format!(
                    "pgp_pub_decrypt_bytea(decode('{message}', 'hex'), decode('{key}', 'hex'), \
                     '{password}')"
                )
            };
            assert_eq!(
                query_text(&format!("SELECT encode({short}, 'hex')")),
                expected,
                "{label} 2/3-arg"
            );
            let full = format!(
                "pgp_pub_decrypt_bytea(decode('{message}', 'hex'), decode('{key}', 'hex'), \
                 '{password}', '')"
            );
            assert_eq!(
                query_text(&format!("SELECT encode({full}, 'hex')")),
                expected,
                "{label} 4-arg"
            );
        }

        // Text literal fixture decrypts through the text overload.
        let text_message = hex(V6_ENCRYPTED_TEXT);
        let text_key = hex(V6_ED25519_SEC);
        assert_eq!(
            query_text(&format!(
                "SELECT pgp_pub_decrypt(decode('{text_message}', 'hex'), \
                 decode('{text_key}', 'hex'))"
            )),
            "Hello, world!\n"
        );

        // Encrypt/decrypt round trips across key shapes, ciphers and
        // compression, including protected-key passwords.
        let payload = b"v6 round trip payload\x00binary";
        let payload_hex = hex(payload);
        let key_cases: &[(&[u8], &[u8], &str, &str)] = &[
            (V6_ED25519_PUB, V6_ED25519_SEC, "", "ed25519"),
            (V6_ED448_PUB, V6_ED448_SEC, "", "ed448"),
            (V6_DIRECT_PUB, V6_DIRECT_SEC, "", "direct"),
            (V6_SIGNSUB_PUB, V6_SIGNSUB_SEC, "", "signsub"),
            (V6_PROTECTED_PUB, V6_PROTECTED_SEC, "secret", "protected"),
        ];
        for (public, secret, password, label) in key_cases {
            let public = hex(public);
            let secret = hex(secret);
            let decrypt = if password.is_empty() {
                format!(
                    "pgp_pub_decrypt_bytea(pgp_pub_encrypt_bytea(\
                     decode('{payload_hex}', 'hex'), decode('{public}', 'hex'), '{{options}}'), \
                     decode('{secret}', 'hex'))"
                )
            } else {
                format!(
                    "pgp_pub_decrypt_bytea(pgp_pub_encrypt_bytea(\
                     decode('{payload_hex}', 'hex'), decode('{public}', 'hex'), '{{options}}'), \
                     decode('{secret}', 'hex'), '{password}')"
                )
            };
            for options in [
                "",
                "cipher-algo=aes128",
                "cipher-algo=aes192",
                "cipher-algo=aes256",
                "compress-algo=1",
                "compress-algo=2,compress-level=9",
            ] {
                let call = decrypt.replace("{options}", options);
                assert!(
                    query_bool(&format!("SELECT {call} = decode('{payload_hex}', 'hex')")),
                    "{label} options {options}"
                );
            }
        }

        // Text mode, Unicode and CRLF conversion on the V6 path.
        let public = hex(V6_ED25519_PUB);
        let secret = hex(V6_ED25519_SEC);
        assert!(query_bool(&format!(
            "SELECT pgp_pub_decrypt(pgp_pub_encrypt('hello'::text, \
             decode('{public}', 'hex'), ''), decode('{secret}', 'hex')) = 'hello'::text"
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_pub_decrypt(pgp_pub_encrypt('привет, мир'::text, \
             decode('{public}', 'hex'), 'unicode-mode=1'), \
             decode('{secret}', 'hex')) = 'привет, мир'::text"
        )));
        assert!(query_bool(&format!(
            "SELECT pgp_pub_decrypt(pgp_pub_encrypt(E'line1\\nline2'::text, \
             decode('{public}', 'hex'), 'convert-crlf=1'), decode('{secret}', 'hex'), \
             '', 'convert-crlf=1') = E'line1\\nline2'::text"
        )));

        // Protected-key password failures and wrong key/public-key errors.
        let protected_message = hex(V6_ENCRYPTED_PROTECTED);
        let protected_key = hex(V6_PROTECTED_SEC);
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{protected_message}', 'hex'), \
                 decode('{protected_key}', 'hex'))"
            ),
            "39000",
            "Need password for secret key",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{protected_message}', 'hex'), \
                 decode('{protected_key}', 'hex'), 'wrong')"
            ),
            "39000",
            "Wrong password for secret key",
        );

        // Tampered protected-key headers fail before password checks and KDF
        // work for both protected fixtures. The encryption subkey (tag 7) is
        // the packet selected for PKESK decryption.
        let protected_fixtures = [
            (
                "ed25519",
                V6_PROTECTED_PUB,
                V6_PROTECTED_SEC,
                hex(V6_ENCRYPTED_PROTECTED),
            ),
            (
                "ed448",
                V6_PROTECTED_ED448_PUB,
                V6_PROTECTED_ED448_SEC,
                query_text(&format!(
                    "SELECT encode(pgp_pub_encrypt_bytea(decode('41', 'hex'), \
                     decode('{}', 'hex')), 'hex')",
                    hex(V6_PROTECTED_ED448_PUB)
                )),
            ),
        ];
        for (_fixture, _public, secret, message) in protected_fixtures {
            let header_cases = [
                (
                    "usage",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        assert_eq!(body[public_len], 0xfd);
                        body[public_len] = 0xff;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "cipher",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        assert_eq!(body[public_len + 2], 9);
                        body[public_len + 2] = 6;
                    }),
                    "Unsupported cipher algorithm",
                ),
                (
                    "aead",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        assert_eq!(body[public_len + 3], 2);
                        body[public_len + 3] = 99;
                    }),
                    "Unsupported cipher algorithm",
                ),
                (
                    "outer-length",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 1] -= 1;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "s2k-length",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 4] += 1;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "s2k-type",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        assert_eq!(body[public_len + 5], 4);
                        body[public_len + 5] = 1;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "argon2-t",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 22] = 0;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "argon2-p",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 23] = 33;
                    }),
                    "Corrupt key packet",
                ),
                (
                    "argon2-m",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 24] = 22;
                    }),
                    "Corrupt key packet",
                ),
            ];
            for (_label, key, expected) in header_cases {
                let key = hex(&key);
                for password in [None, Some(""), Some("wrong"), Some("secret")] {
                    let statement = match password {
                        None => format!(
                            "SELECT pgp_pub_decrypt_bytea(decode('{message}', 'hex'), \
                             decode('{key}', 'hex'))"
                        ),
                        Some(password) => format!(
                            "SELECT pgp_pub_decrypt_bytea(decode('{message}', 'hex'), \
                             decode('{key}', 'hex'), '{password}')"
                        ),
                    };
                    expect_sql_error(&statement, "39000", expected);
                }
            }

            for (_label, key) in [
                (
                    "nonce",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 25] ^= 1;
                    }),
                ),
                (
                    "secret-ciphertext",
                    rewrite_v6_secret_packet(secret, 7, |body, public_len| {
                        body[public_len + 40] ^= 1;
                    }),
                ),
            ] {
                let key = hex(&key);
                for password in [None, Some(""), Some("wrong"), Some("secret")] {
                    let expected = match password {
                        None | Some("") => "Need password for secret key",
                        Some(_) => "Wrong password for secret key",
                    };
                    let statement = match password {
                        None => format!(
                            "SELECT pgp_pub_decrypt_bytea(decode('{message}', 'hex'), \
                             decode('{key}', 'hex'))"
                        ),
                        Some(password) => format!(
                            "SELECT pgp_pub_decrypt_bytea(decode('{message}', 'hex'), \
                             decode('{key}', 'hex'), '{password}')"
                        ),
                    };
                    expect_sql_error(&statement, "39000", expected);
                }
            }
        }
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{protected_message}', 'hex'), \
                 decode('{}', 'hex'))",
                hex(V6_ED25519_SEC)
            ),
            "39000",
            "Wrong key",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{}', 'hex'), decode('{}', 'hex'))",
                hex(V6_ENCRYPTED_ED25519),
                hex(V6_ED448_SEC)
            ),
            "39000",
            "Wrong key",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{protected_message}', 'hex'), \
                 decode('{}', 'hex'))",
                hex(V6_PROTECTED_PUB)
            ),
            "39000",
            "Cannot decrypt with public key",
        );
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex'))",
                hex(V6_ED25519_SEC)
            ),
            "39000",
            "Refusing to encrypt with secret key",
        );

        // Tampered V6 ciphertext is authenticated and rejected.
        let mut tampered = V6_ENCRYPTED_ED25519.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{}', 'hex'), decode('{}', 'hex'))",
                hex(&tampered),
                hex(V6_ED25519_SEC)
            ),
            "39000",
            "Wrong key or corrupt data",
        );
    }

    #[pg_test]
    fn pgp_encryption_unified_v5_mixed_and_bad_options() {
        let v5 = hex(&minimal_v6_key(5, 27, &[0u8; 32]));
        let v6_message = hex(V6_ENCRYPTED_ED25519);
        let v6_public = hex(V6_ED25519_PUB);
        let v6_secret = hex(V6_ED25519_SEC);

        for statement in [
            format!("SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{v5}', 'hex'))"),
            format!("SELECT pgp_pub_encrypt('x'::text, decode('{v5}', 'hex'))"),
            format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{v6_message}', 'hex'), \
                 decode('{v5}', 'hex'))"
            ),
            format!("SELECT pgp_pub_decrypt(decode('{v6_message}', 'hex'), decode('{v5}', 'hex'))"),
        ] {
            expect_sql_error(
                &statement,
                "39000",
                "Only V4 and V6 key packets are supported",
            );
        }

        let mut mixed_public = RSA_PUB.to_vec();
        mixed_public.extend_from_slice(V6_ED25519_PUB);
        let mut mixed_secret = RSA_SEC.to_vec();
        mixed_secret.extend_from_slice(V6_ED25519_SEC);
        for statement in [
            format!(
                "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), decode('{}', 'hex'))",
                hex(&mixed_public)
            ),
            format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{v6_message}', 'hex'), \
                 decode('{}', 'hex'))",
                hex(&mixed_secret)
            ),
        ] {
            expect_sql_error(
                &statement,
                "39000",
                "Cannot mix V4 and V6 keys in one keyring",
            );
        }

        // V6 encryption is AES-only and rejects invalid option strings.
        for (options, message) in [
            ("cipher-algo=3des", "Unsupported cipher algorithm"),
            ("cipher-algo=cast5", "Unsupported cipher algorithm"),
            ("cipher-algo=twofish", "Unsupported cipher algorithm"),
            ("bogus=1", "Illegal argument to function"),
        ] {
            expect_sql_error(
                &format!(
                    "SELECT pgp_pub_encrypt_bytea(decode('41', 'hex'), \
                     decode('{v6_public}', 'hex'), '{options}')"
                ),
                "39000",
                message,
            );
        }
        expect_sql_error(
            &format!(
                "SELECT pgp_pub_decrypt_bytea(decode('{v6_message}', 'hex'), \
                 decode('{v6_secret}', 'hex'), '', 'bogus=1')"
            ),
            "39000",
            "Illegal argument to function",
        );

        let a9 = hex(&v6_dearmor(V6_RFC_A9));
        expect_sql_error(
            &format!("SELECT pgp_sym_decrypt_bytea(decode('{a9}', 'hex'), 'password', 'bogus=1')"),
            "39000",
            "Illegal argument to function",
        );

        // A v5 SKESK packet is rejected explicitly instead of falling back to
        // the frozen V4 parser.
        let mut v5_skesk = v6_dearmor(V6_RFC_A9);
        v5_skesk[2] = 5;
        expect_sql_error(
            &format!(
                "SELECT pgp_sym_decrypt_bytea(decode('{}', 'hex'), 'password')",
                hex(&v5_skesk)
            ),
            "39000",
            "Only V4 and V6 key packets are supported",
        );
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
