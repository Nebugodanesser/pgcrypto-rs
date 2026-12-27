//! PGP signing, verification and lifecycle policy SQL wrappers.

use pgrx::prelude::*;

use super::{
    text_result, timestamptz_to_unix_seconds, trust_anchors_from_array,
    zeroizing_optional_password, zeroizing_password_copy,
};
use crate::{error, pgp};

// -- PGP signing and verification (extension-only SQL 2.1) ------------------

pub(crate) fn pgp_sign_inner(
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
pub(crate) fn pgp_sign(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_sign_inner(data, key, None, None)
}

#[pg_extern(name = "pgp_sign", volatile, strict, parallel_safe)]
pub(crate) fn pgp_sign_password(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_sign_inner(data, key, Some(password), None)
}

#[pg_extern(name = "pgp_sign", volatile, strict, parallel_safe)]
pub(crate) fn pgp_sign_options(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_sign_inner(data, key, Some(password), Some(options))
}

#[pg_extern(volatile, strict, parallel_safe)]
pub(crate) fn pgp_sign_bytea(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_sign_inner(data, key, None, None)
}

#[pg_extern(name = "pgp_sign_bytea", volatile, strict, parallel_safe)]
pub(crate) fn pgp_sign_bytea_password(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_sign_inner(data, key, Some(password), None)
}

#[pg_extern(name = "pgp_sign_bytea", volatile, strict, parallel_safe)]
pub(crate) fn pgp_sign_bytea_options(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_sign_inner(data, key, Some(password), Some(options))
}

#[pg_extern(immutable, strict, parallel_safe)]
pub(crate) fn pgp_verify(message: &[u8], key: &[u8]) -> Vec<u8> {
    let payload = pgp::verify_message(message, key).unwrap_or_else(|err| error::signing(err));
    text_result(payload)
}

#[pg_extern(immutable, strict, parallel_safe)]
pub(crate) fn pgp_verify_bytea(message: &[u8], key: &[u8]) -> Vec<u8> {
    pgp::verify_message(message, key).unwrap_or_else(|err| error::signing(err))
}

pub(crate) fn pgp_sign_detached_inner(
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
pub(crate) fn pgp_sign_detached(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_sign_detached_inner(data, key, None, None)
}

#[pg_extern(name = "pgp_sign_detached", volatile, strict, parallel_safe)]
pub(crate) fn pgp_sign_detached_password(data: &[u8], key: &[u8], password: &[u8]) -> Vec<u8> {
    pgp_sign_detached_inner(data, key, Some(password), None)
}

#[pg_extern(name = "pgp_sign_detached", volatile, strict, parallel_safe)]
pub(crate) fn pgp_sign_detached_options(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_sign_detached_inner(data, key, Some(password), Some(options))
}

#[pg_extern(volatile, strict, parallel_safe)]
pub(crate) fn pgp_sign_detached_bytea(data: &[u8], key: &[u8]) -> Vec<u8> {
    pgp_sign_detached_inner(data, key, None, None)
}

#[pg_extern(name = "pgp_sign_detached_bytea", volatile, strict, parallel_safe)]
pub(crate) fn pgp_sign_detached_bytea_password(
    data: &[u8],
    key: &[u8],
    password: &[u8],
) -> Vec<u8> {
    pgp_sign_detached_inner(data, key, Some(password), None)
}

#[pg_extern(name = "pgp_sign_detached_bytea", volatile, strict, parallel_safe)]
pub(crate) fn pgp_sign_detached_bytea_options(
    data: &[u8],
    key: &[u8],
    password: &[u8],
    options: &[u8],
) -> Vec<u8> {
    pgp_sign_detached_inner(data, key, Some(password), Some(options))
}

pub(crate) fn pgp_verify_detached_inner(data: &[u8], signature: &[u8], key: &[u8]) -> bool {
    pgp::verify_detached(data, signature, key).unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(immutable, strict, parallel_safe)]
pub(crate) fn pgp_verify_detached(data: &[u8], signature: &[u8], key: &[u8]) -> bool {
    pgp_verify_detached_inner(data, signature, key)
}

#[pg_extern(immutable, strict, parallel_safe)]
pub(crate) fn pgp_verify_detached_bytea(data: &[u8], signature: &[u8], key: &[u8]) -> bool {
    pgp_verify_detached_inner(data, signature, key)
}

// -- PGP lifecycle-aware signing and verification (extension-only SQL 2.2) --

#[pg_extern(name = "pgp_verify", immutable, strict, parallel_safe)]
pub(crate) fn pgp_verify_at<'a>(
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
pub(crate) fn pgp_verify_bytea_at<'a>(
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
pub(crate) fn pgp_verify_detached_at<'a>(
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
pub(crate) fn pgp_verify_detached_bytea_at<'a>(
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
pub(crate) fn pgp_verify_unified_at<'a>(
    message: &[u8],
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors: Vec<Option<&str>> = trust_anchors.iter().collect();
    let payload = pgp::verify_message_unified_at(message, key, at_time, anchors)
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
pub(crate) fn pgp_verify_bytea_unified_at<'a>(
    message: &[u8],
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> Vec<u8> {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors: Vec<Option<&str>> = trust_anchors.iter().collect();
    pgp::verify_message_unified_at(message, key, at_time, anchors)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(
    name = "pgp_verify_detached",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_verify_detached_unified_at<'a>(
    data: &[u8],
    signature: &[u8],
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> bool {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors: Vec<Option<&str>> = trust_anchors.iter().collect();
    pgp::verify_detached_unified_at(data, signature, key, at_time, anchors)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(
    name = "pgp_verify_detached_bytea",
    sql = false,
    immutable,
    strict,
    parallel_safe
)]
pub(crate) fn pgp_verify_detached_bytea_unified_at<'a>(
    data: &[u8],
    signature: &[u8],
    key: &[u8],
    at_time: pgrx::datum::TimestampWithTimeZone,
    trust_anchors: pgrx::datum::Array<'a, &'a str>,
) -> bool {
    let at_time = timestamptz_to_unix_seconds(at_time);
    let anchors: Vec<Option<&str>> = trust_anchors.iter().collect();
    pgp::verify_detached_unified_at(data, signature, key, at_time, anchors)
        .unwrap_or_else(|err| error::signing(err))
}

#[pg_extern(name = "pgp_sign", volatile, strict, parallel_safe)]
pub(crate) fn pgp_sign_at(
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
pub(crate) fn pgp_sign_bytea_at(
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
pub(crate) fn pgp_sign_detached_at(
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
pub(crate) fn pgp_sign_detached_bytea_at(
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
pub(crate) fn pgp_sign_unified_at(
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
pub(crate) fn pgp_sign_bytea_unified_at(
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
pub(crate) fn pgp_sign_detached_unified_at(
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
pub(crate) fn pgp_sign_detached_bytea_unified_at(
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
