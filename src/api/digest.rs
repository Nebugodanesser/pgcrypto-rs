//! `digest()` and `hmac()` SQL wrappers.

use pgrx::prelude::*;

use crate::{digest, mac};

#[pg_extern(name = "digest", immutable, strict, parallel_safe)]
pub(crate) fn digest_text(data: &str, algorithm: &str) -> Vec<u8> {
    digest::digest_bytes(algorithm, data.as_bytes())
}

#[pg_extern(name = "digest", immutable, strict, parallel_safe)]
pub(crate) fn digest_bytea(data: &[u8], algorithm: &str) -> Vec<u8> {
    digest::digest_bytes(algorithm, data)
}

#[pg_extern(name = "hmac", immutable, strict, parallel_safe)]
pub(crate) fn hmac_text(data: &str, key: &str, algorithm: &str) -> Vec<u8> {
    mac::hmac_bytes(algorithm, key.as_bytes(), data.as_bytes())
}

#[pg_extern(name = "hmac", immutable, strict, parallel_safe)]
pub(crate) fn hmac_bytea(data: &[u8], key: &[u8], algorithm: &str) -> Vec<u8> {
    mac::hmac_bytes(algorithm, key, data)
}
