//! PostgreSQL SQL bindings for the extension functions.
//!
//! These modules contain only the thin `#[pg_extern]` wrappers: argument
//! conversion, encoding/text-result handling and mapping Rust errors to the
//! extension SQLSTATEs. The OpenPGP, crypto and armoring implementations live
//! in the sibling modules at the crate root. SQL catalog parity scripts stay
//! in `src/lib.rs`.

use zeroize::Zeroizing;

pub(crate) mod armor;
pub(crate) mod cipher;
pub(crate) mod crypt;
pub(crate) mod digest;
pub(crate) mod key;
pub(crate) mod pgp_pub;
pub(crate) mod pgp_sym;
pub(crate) mod signing;

/// `convert_charset()` through the server's encoding machinery. contrib
/// converts text arguments to/from UTF-8 when `unicode-mode` is set; the
/// conversion is the identity in a UTF-8 database.
pub(super) fn convert_charset(data: &[u8], from: i32, to: i32) -> Vec<u8> {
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

pub(super) const PG_UTF8: i32 = pgrx::pg_sys::pg_enc::PG_UTF8 as i32;

/// Validate a text-returning function's result, like contrib's
/// `pg_verifymbstr()` call in `pgp_sym_decrypt_text()`.
///
/// The bytes are returned as-is: the SQL declaration in
/// `contrib_catalog_parity` says the result is `text`, and the database
/// encoding need not be UTF-8.
pub(super) fn text_result(bytes: Vec<u8>) -> Vec<u8> {
    unsafe {
        pgrx::pg_sys::pg_verifymbstr(bytes.as_ptr().cast(), bytes.len() as i32, false);
    }
    bytes
}

/// Copy a PostgreSQL-owned password/passphrase argument into a zeroizing
/// buffer for the duration of one PGP call so the extension's copy is cleared
/// promptly. PostgreSQL remains responsible for its own argument memory.
pub(super) fn zeroizing_password_copy(password: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(password.to_vec())
}

pub(super) fn zeroizing_optional_password(password: Option<&[u8]>) -> Option<Zeroizing<Vec<u8>>> {
    password.map(zeroizing_password_copy)
}

const PG_EPOCH_OFFSET_MICROS: i64 = 946_684_800_000_000;

pub(super) fn timestamptz_to_unix_seconds(value: pgrx::datum::TimestampWithTimeZone) -> i64 {
    if !value.is_finite() {
        crate::error::signing(crate::pgp::SignError::InvalidTime);
    }
    // PostgreSQL's TimestampTz counts microseconds since 2000-01-01 UTC;
    // OpenPGP timestamps are Unix seconds since 1970-01-01 UTC.
    let raw: pgrx::pg_sys::TimestampTz = value.into();
    let micros = raw
        .checked_add(PG_EPOCH_OFFSET_MICROS)
        .unwrap_or_else(|| crate::error::signing(crate::pgp::SignError::InvalidTime));
    micros.div_euclid(1_000_000)
}

pub(super) fn unix_seconds_to_timestamptz(seconds: i64) -> pgrx::datum::TimestampWithTimeZone {
    let micros = seconds
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_sub(PG_EPOCH_OFFSET_MICROS))
        .unwrap_or_else(|| crate::error::signing(crate::pgp::SignError::InvalidTime));
    pgrx::datum::TimestampWithTimeZone::try_from(micros)
        .unwrap_or_else(|_| crate::error::signing(crate::pgp::SignError::InvalidTime))
}

pub(super) fn trust_anchors_from_array<'a>(
    anchors: pgrx::datum::Array<'a, &'a str>,
) -> Vec<[u8; 20]> {
    let values: Vec<Option<&str>> = anchors.iter().collect();
    crate::pgp::parse_trust_anchors(values).unwrap_or_else(|err| crate::error::signing(err))
}
