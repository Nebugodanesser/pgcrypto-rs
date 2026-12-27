//! Random byte generation through PostgreSQL or the pure-Rust fallback in
//! tests and fuzz builds.
use pgrx::datum::Uuid;
use pgrx::prelude::*;

use crate::error;

const MIN_RANDOM_BYTES: i32 = 1;
const MAX_RANDOM_BYTES: i32 = 1024;

/// Fill a buffer with `pg_strong_random`, returning `None` on failure. Callers
/// choose the error message contrib uses for their SQL function.
#[cfg(not(any(test, feature = "fuzzing")))]
pub(crate) fn try_strong_random(len: usize) -> Option<Vec<u8>> {
    let mut out = vec![0u8; len];
    // SAFETY: `out` is a valid writable buffer of `out.len()` bytes.
    if unsafe { !pgrx::pg_sys::pg_strong_random(out.as_mut_ptr().cast(), out.len()) } {
        return None;
    }
    Some(out)
}

/// Pure-Rust unit tests and standalone fuzz targets run outside a PostgreSQL
/// backend, where `pg_strong_random` is unavailable.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn try_strong_random(len: usize) -> Option<Vec<u8>> {
    use rand::RngCore;

    let mut out = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut out);
    Some(out)
}

/// Strong random bytes for functions that report `could not generate a random
/// number` on failure.
#[cfg(not(any(test, feature = "fuzzing")))]
pub(crate) fn strong_random(len: usize) -> Vec<u8> {
    match try_strong_random(len) {
        Some(bytes) => bytes,
        None => error::random_failure(),
    }
}

#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn strong_random(len: usize) -> Vec<u8> {
    try_strong_random(len).expect("test random source")
}

/// Strong random bytes for `gen_salt()`, which reports a failure with its own
/// `gen_salt: ...` message and SQLSTATE.
#[cfg(not(any(test, feature = "fuzzing")))]
pub(crate) fn strong_random_for_salt(len: usize) -> Vec<u8> {
    match try_strong_random(len) {
        Some(bytes) => bytes,
        None => error::gen_salt_random_failure(),
    }
}

#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn strong_random_for_salt(len: usize) -> Vec<u8> {
    try_strong_random(len).expect("test random source")
}

#[pg_extern(volatile, strict, parallel_safe)]
fn gen_random_bytes(len: i32) -> Vec<u8> {
    if !(MIN_RANDOM_BYTES..=MAX_RANDOM_BYTES).contains(&len) {
        error::invalid_random_length();
    }
    strong_random(len as usize)
}

#[pg_extern(volatile, parallel_safe)]
fn gen_random_uuid() -> Uuid {
    let mut bytes: [u8; 16] = strong_random(16).try_into().expect("16 bytes");

    // RFC 4122 version 4 and variant 10xxxxxx.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// This implementation never runs in FIPS mode; OpenSSL's FIPS provider is not used.
#[pg_extern(volatile, strict, parallel_safe)]
fn fips_mode() -> bool {
    false
}
