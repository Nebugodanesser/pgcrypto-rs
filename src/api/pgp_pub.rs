//! Public-key PGP encryption/decryption SQL wrappers.

use pgrx::prelude::*;
use zeroize::{Zeroize, Zeroizing};

use super::{PG_UTF8, convert_charset, text_result, zeroizing_optional_password};
use crate::{error, pgp};

pub(crate) fn pgp_pub_encrypt_inner(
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
    pgp::pub_encrypt(&data, key, options, text).unwrap_or_else(|err| error::pgp(err))
}

pub(crate) fn pgp_pub_decrypt_inner(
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
pub(crate) fn pgp_pub_encrypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_inner(data, key, None, true)
}

#[pg_extern(name = "pgp_pub_encrypt", sql = false, volatile, strict, parallel_safe)]
pub(crate) fn pgp_pub_encrypt_options(data: &[u8], key: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_inner(data, key, Some(options), true)
}

#[pg_extern(sql = false, volatile, strict, parallel_safe)]
pub(crate) fn pgp_pub_encrypt_bytea(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_inner(data, key, None, false)
}

#[pg_extern(
    name = "pgp_pub_encrypt_bytea",
    sql = false,
    volatile,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_pub_encrypt_bytea_options(data: &[u8], key: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_inner(data, key, Some(options), false)
}

#[pg_extern(sql = false, immutable, strict, parallel_safe)]
pub(crate) fn pgp_pub_decrypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_inner(data, key, None, None, true)
}

#[pg_extern(
    name = "pgp_pub_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_pub_decrypt_password(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_inner(data, key, Some(password), None, true)
}

#[pg_extern(
    name = "pgp_pub_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_pub_decrypt_options(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_pub_decrypt_inner(data, key, Some(password), Some(options), true)
}

#[pg_extern(sql = false, immutable, strict, parallel_safe)]
pub(crate) fn pgp_pub_decrypt_bytea(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_inner(data, key, None, None, false)
}

#[pg_extern(
    name = "pgp_pub_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_pub_decrypt_bytea_password(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_inner(data, key, Some(password), None, false)
}

#[pg_extern(
    name = "pgp_pub_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_pub_decrypt_bytea_options(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_pub_decrypt_inner(data, key, Some(password), Some(options), false)
}

/// Unified SQL 2.4 `pgp_pub_encrypt*()`: V4 bytes remain unchanged while V6
/// recipient keys produce PKESK v6 + SEIPDv2 packets.
pub(crate) fn pgp_pub_encrypt_unified_inner(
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
pub(crate) fn pgp_pub_decrypt_unified_inner(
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
pub(crate) fn pgp_pub_encrypt_unified(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_unified_inner(data, key, None, true)
}

#[pg_extern(name = "pgp_pub_encrypt", sql = false, volatile, strict, parallel_safe)]
pub(crate) fn pgp_pub_encrypt_options_unified(data: &[u8], key: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_unified_inner(data, key, Some(options), true)
}

#[pg_extern(
    name = "pgp_pub_encrypt_bytea",
    sql = false,
    volatile,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_pub_encrypt_bytea_unified(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_encrypt_unified_inner(data, key, None, false)
}

#[pg_extern(
    name = "pgp_pub_encrypt_bytea",
    sql = false,
    volatile,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_pub_encrypt_bytea_options_unified(
    data: &[u8],
    key: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_pub_encrypt_unified_inner(data, key, Some(options), false)
}

#[pg_extern(
    name = "pgp_pub_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_pub_decrypt_unified(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_unified_inner(data, key, None, None, true)
}

#[pg_extern(
    name = "pgp_pub_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_pub_decrypt_password_unified(
    data: &[u8],
    key: &[u8],
    password: &[u8],
) -> Vec<u8> {
    pgp_pub_decrypt_unified_inner(data, key, Some(password), None, true)
}

#[pg_extern(
    name = "pgp_pub_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_pub_decrypt_options_unified(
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
pub(crate) fn pgp_pub_decrypt_bytea_unified(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_pub_decrypt_unified_inner(data, key, None, None, false)
}

#[pg_extern(
    name = "pgp_pub_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_pub_decrypt_bytea_password_unified(
    data: &[u8],
    key: &[u8],
    password: &[u8],
) -> Vec<u8> {
    pgp_pub_decrypt_unified_inner(data, key, Some(password), None, false)
}

#[pg_extern(
    name = "pgp_pub_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_pub_decrypt_bytea_options_unified(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_pub_decrypt_unified_inner(data, key, Some(password), Some(options), false)
}
