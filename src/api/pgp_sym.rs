//! Symmetric PGP encryption/decryption SQL wrappers.

use pgrx::prelude::*;
use zeroize::{Zeroize, Zeroizing};

use super::{PG_UTF8, convert_charset, text_result, zeroizing_password_copy};
use crate::{error, pgp};

// -- PGP symmetric ---------------------------------------------------------

pub(crate) fn pgp_sym_encrypt_inner(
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

pub(crate) fn pgp_sym_decrypt_inner(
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
pub(crate) fn pgp_sym_encrypt(data: &[u8], passphrase: &[u8]) -> Vec<u8> {
    pgp_sym_encrypt_inner(data, passphrase, None, true)
}

#[pg_extern(name = "pgp_sym_encrypt", volatile, strict, parallel_safe)]
pub(crate) fn pgp_sym_encrypt_options(data: &[u8], passphrase: &[u8], options: &[u8]) -> Vec<u8> {
    pgp_sym_encrypt_inner(data, passphrase, Some(options), true)
}

#[pg_extern(volatile, strict, parallel_safe)]
pub(crate) fn pgp_sym_encrypt_bytea(data: &[u8], passphrase: &[u8]) -> Vec<u8> {
    pgp_sym_encrypt_inner(data, passphrase, None, false)
}

#[pg_extern(name = "pgp_sym_encrypt_bytea", volatile, strict, parallel_safe)]
pub(crate) fn pgp_sym_encrypt_bytea_options(
    data: &[u8],
    passphrase: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_sym_encrypt_inner(data, passphrase, Some(options), false)
}

#[pg_extern(sql = false, immutable, strict, parallel_safe)]
pub(crate) fn pgp_sym_decrypt(data: &[u8], passphrase: &[u8]) -> Vec<u8> {
    text_result(pgp_sym_decrypt_inner(data, passphrase, None, true))
}

#[pg_extern(
    name = "pgp_sym_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_sym_decrypt_options(data: &[u8], passphrase: &[u8], options: &[u8]) -> Vec<u8> {
    text_result(pgp_sym_decrypt_inner(data, passphrase, Some(options), true))
}

#[pg_extern(sql = false, immutable, strict, parallel_safe)]
pub(crate) fn pgp_sym_decrypt_bytea(data: &[u8], passphrase: &[u8]) -> Vec<u8> {
    pgp_sym_decrypt_inner(data, passphrase, None, false)
}

#[pg_extern(
    name = "pgp_sym_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_sym_decrypt_bytea_options(
    data: &[u8],
    passphrase: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_sym_decrypt_inner(data, passphrase, Some(options), false)
}

/// Unified SQL 2.4 symmetric decryption path: frozen V4 shapes keep their
/// original behavior, while v6 SKESK/SEIPDv2 and v4 Argon2 SKESK are handled
/// by the additive strict decoders.
pub(crate) fn pgp_sym_decrypt_unified_inner(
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
pub(crate) fn pgp_sym_decrypt_unified(data: &[u8], passphrase: &[u8]) -> Vec<u8> {
    text_result(pgp_sym_decrypt_unified_inner(data, passphrase, None, true))
}

#[pg_extern(
    name = "pgp_sym_decrypt",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_sym_decrypt_options_unified(
    data: &[u8],
    passphrase: &[u8],
    options: &[u8],
) -> Vec<u8> {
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
pub(crate) fn pgp_sym_decrypt_bytea_unified(data: &[u8], passphrase: &[u8]) -> Vec<u8> {
    pgp_sym_decrypt_unified_inner(data, passphrase, None, false)
}

#[pg_extern(
    name = "pgp_sym_decrypt_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_sym_decrypt_bytea_options_unified(
    data: &[u8],
    passphrase: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_sym_decrypt_unified_inner(data, passphrase, Some(options), false)
}
