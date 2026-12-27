//! Key ID and key-status introspection SQL wrappers.

use pgrx::prelude::*;

use super::{timestamptz_to_unix_seconds, trust_anchors_from_array, unix_seconds_to_timestamptz};
use crate::{error, pgp};

// Frozen SQL 1.3-2.3 bind `pgp_key_id` to this V4-only wrapper. Its SQL is
// suppressed so fresh SQL 2.4 installs the unified wrapper instead.
#[pg_extern(sql = false, immutable, strict, parallel_safe)]
pub(crate) fn pgp_key_id(data: &[u8]) -> String {
    pgp::key_id(data)
        .unwrap_or_else(|err| error::pgp(err))
        .as_text()
}

// SQL 2.4 binds `pgp_key_id` to this wrapper, which detects V4/V6 key packets.
#[pg_extern(name = "pgp_key_id", sql = false, immutable, strict, parallel_safe)]
pub(crate) fn pgp_key_id_unified(data: &[u8]) -> String {
    pgp::key_id_unified(data)
        .unwrap_or_else(|err| error::pgp(err))
        .as_text()
}

// -- PGP key-status introspection (extension-only SQL 2.3) ------------------

// Frozen SQL 2.3 binds `pgp_key_status` to this V4-only wrapper. Its SQL is
// suppressed so fresh SQL 2.4 installs the unified wrapper instead.
#[pg_extern(sql = false, immutable, strict, parallel_safe)]
#[allow(clippy::type_complexity)]
pub(crate) fn pgp_key_status<'a>(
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
pub(crate) fn pgp_key_status_unified<'a>(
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
