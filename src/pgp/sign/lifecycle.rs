//! Key lifecycle evaluation and SQL 2.3/2.4 key-status rows.
//!
//! Lifecycle checks use only cryptographically verified self-signatures and
//! revocations from parsed key blocks. Trust anchors, creation times,
//! expirations, revocations and unsupported revocation mechanisms are all
//! evaluated fail-closed at an explicit Unix timestamp.

use ::pgp::packet::Signature;

use super::super::key::{KeyFingerprint, KeyVersionProfile, key_version_profile};
use super::SignError;
use super::key_block::{
    RawKeyBlock, RawKeyPacket, ValidatedSubkey, VerifiedSig, parse_trust_anchors,
    parse_trust_anchors_either, parse_trust_anchors_v6, parse_verification_blocks,
    parse_verification_blocks_v6,
};

pub(crate) struct PrimaryStatus {
    pub(crate) sign_capable: bool,
    pub(crate) encrypt_capable: bool,
}

pub(crate) struct SubkeyStatus {
    pub(crate) sign_capable: bool,
    pub(crate) encrypt_capable: bool,
}

pub(super) fn collect_active_self_sigs<'a>(
    signatures: &'a [VerifiedSig],
    at_time: i64,
    saw_expired: &mut bool,
) -> Result<Vec<&'a VerifiedSig>, SignError> {
    let mut active = Vec::new();
    for signature in signatures {
        if signature.is_future(at_time)? {
            continue;
        }
        if signature.is_signature_expired(at_time)? {
            *saw_expired = true;
            continue;
        }
        active.push(signature);
    }
    Ok(active)
}

pub(super) fn newest_active(
    active: Vec<&VerifiedSig>,
) -> Result<(i64, Vec<&VerifiedSig>), SignError> {
    let mut newest_created: Option<i64> = None;
    for signature in &active {
        let created = signature.created()?;
        newest_created = Some(newest_created.map_or(created, |old| old.max(created)));
    }
    let newest_created = newest_created.ok_or(SignError::KeyNotValid)?;
    let newest = active
        .into_iter()
        .filter(|signature| signature.created == Some(newest_created))
        .collect();
    Ok((newest_created, newest))
}

pub(super) fn key_expiration_time(
    newest: &[&VerifiedSig],
    component_created: i64,
) -> Result<Option<i64>, SignError> {
    let mut earliest_expiration: Option<i64> = None;
    for signature in newest {
        if let Some(expires) = signature.key_expires_at(component_created)? {
            earliest_expiration = Some(earliest_expiration.map_or(expires, |old| old.min(expires)));
        }
    }
    Ok(earliest_expiration)
}

pub(super) fn key_expiration_check(
    newest: &[&VerifiedSig],
    component_created: i64,
    at_time: i64,
) -> Result<(), SignError> {
    if let Some(expires) = key_expiration_time(newest, component_created)?
        && at_time >= expires
    {
        return Err(SignError::KeyExpired);
    }
    Ok(())
}

pub(crate) fn evaluate_primary_lifecycle(
    block: &RawKeyBlock,
    at_time: i64,
) -> Result<PrimaryStatus, SignError> {
    if block.unsupported_revocation {
        return Err(SignError::UnsupportedRevocation);
    }
    let primary_created = i64::from(block.primary.public.created_at);
    if at_time < primary_created {
        return Err(SignError::KeyNotYetValid);
    }
    for revocation in &block.primary_revocations {
        if revocation.created()? <= at_time {
            return Err(SignError::KeyRevoked);
        }
    }

    let mut saw_expired = false;
    let mut saw_revoked = false;
    let mut active = collect_active_self_sigs(&block.primary_direct, at_time, &mut saw_expired)?;
    for user in &block.users {
        let mut revoked = false;
        for revocation in &user.revocations {
            if revocation.created()? <= at_time {
                revoked = true;
                break;
            }
        }
        if revoked {
            if !user.certifications.is_empty() {
                saw_revoked = true;
            }
            continue;
        }
        active.extend(collect_active_self_sigs(
            &user.certifications,
            at_time,
            &mut saw_expired,
        )?);
    }

    if active.is_empty() {
        if saw_revoked {
            return Err(SignError::KeyRevoked);
        }
        if saw_expired {
            return Err(SignError::KeyExpired);
        }
        return Err(SignError::KeyNotValid);
    }
    let (_, newest) = newest_active(active)?;
    key_expiration_check(&newest, primary_created, at_time)?;
    Ok(PrimaryStatus {
        sign_capable: newest.iter().any(|signature| signature.can_sign),
        encrypt_capable: newest
            .iter()
            .any(|signature| signature.can_encrypt_comms || signature.can_encrypt_storage),
    })
}

pub(crate) fn evaluate_subkey_lifecycle(
    subkey: &ValidatedSubkey,
    at_time: i64,
) -> Result<SubkeyStatus, SignError> {
    let subkey_created = i64::from(subkey.packet.public.created_at);
    if at_time < subkey_created {
        return Err(SignError::KeyNotYetValid);
    }
    for revocation in &subkey.revocations {
        if revocation.created()? <= at_time {
            return Err(SignError::KeyRevoked);
        }
    }
    let mut saw_expired = false;
    let active = collect_active_self_sigs(&subkey.bindings, at_time, &mut saw_expired)?;
    if active.is_empty() {
        return Err(if saw_expired {
            SignError::KeyExpired
        } else {
            SignError::KeyNotValid
        });
    }
    let (_, newest) = newest_active(active)?;
    key_expiration_check(&newest, subkey_created, at_time)?;
    Ok(SubkeyStatus {
        sign_capable: newest.iter().any(|signature| signature.can_sign),
        encrypt_capable: newest
            .iter()
            .any(|signature| signature.can_encrypt_comms || signature.can_encrypt_storage),
    })
}

/// One row returned by the SQL 2.3 key-status introspection helper.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct KeyStatus {
    pub(crate) fingerprint: String,
    pub(crate) key_id: String,
    pub(crate) primary_fingerprint: String,
    pub(crate) is_subkey: bool,
    pub(crate) can_certify: bool,
    pub(crate) can_sign: bool,
    pub(crate) can_encrypt: bool,
    pub(crate) can_authenticate: bool,
    pub(crate) created_at: i64,
    pub(crate) expires_at: Option<i64>,
    pub(crate) revoked_at: Option<i64>,
    pub(crate) trusted: bool,
    pub(crate) valid: bool,
    pub(crate) status: &'static str,
    pub(crate) reason: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Capabilities {
    pub(super) certify: bool,
    pub(super) sign: bool,
    pub(super) encrypt: bool,
    pub(super) authenticate: bool,
}

impl Capabilities {
    pub(super) fn from_newest(newest: &[&VerifiedSig]) -> Self {
        Self {
            certify: newest.iter().any(|signature| signature.can_certify),
            sign: newest.iter().any(|signature| signature.can_sign),
            encrypt: newest
                .iter()
                .any(|signature| signature.can_encrypt_comms || signature.can_encrypt_storage),
            authenticate: newest.iter().any(|signature| signature.can_authenticate),
        }
    }
}

pub(super) fn upper_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub(super) fn earliest_revocation_at(signatures: &[VerifiedSig]) -> Result<Option<i64>, SignError> {
    let mut earliest: Option<i64> = None;
    for signature in signatures {
        let created = signature.created()?;
        earliest = Some(earliest.map_or(created, |old| old.min(created)));
    }
    Ok(earliest)
}

pub(super) fn lifecycle_status(
    at_time: i64,
    created_at: i64,
    effective_revocation: bool,
    active_empty: bool,
    saw_revoked: bool,
    saw_expired: bool,
    expires_at: Option<i64>,
) -> (bool, &'static str, Option<&'static str>) {
    if at_time < created_at {
        return (false, "not_yet_valid", Some("Key is not yet valid"));
    }
    if effective_revocation {
        return (false, "revoked", Some("Key has been revoked"));
    }
    if active_empty {
        if saw_revoked {
            return (false, "revoked", Some("Key has been revoked"));
        }
        if saw_expired {
            return (false, "expired", Some("Key has expired"));
        }
        return (
            false,
            "no_valid_self_signature",
            Some("Key has no valid self-signature"),
        );
    }
    if expires_at.is_some_and(|expires| at_time >= expires) {
        return (false, "expired", Some("Key has expired"));
    }
    (true, "valid", None)
}

pub(super) fn evaluate_primary_status(
    block: &RawKeyBlock,
    at_time: i64,
    primary_fingerprint: &str,
    trusted: bool,
) -> Result<KeyStatus, SignError> {
    let created_at = i64::from(block.primary.public.created_at);
    let direct_revoked_at = earliest_revocation_at(&block.primary_revocations)?;
    let effective_direct_revocation = direct_revoked_at.is_some_and(|at| at <= at_time);

    let mut saw_expired = false;
    let mut saw_revoked = false;
    let mut effective_user_revoked_at: Option<i64> = None;
    let mut active = collect_active_self_sigs(&block.primary_direct, at_time, &mut saw_expired)?;
    for user in &block.users {
        let user_revoked_at = earliest_revocation_at(&user.revocations)?;
        if user_revoked_at.is_some_and(|at| at <= at_time) {
            if !user.certifications.is_empty() {
                saw_revoked = true;
                effective_user_revoked_at = Some(effective_user_revoked_at.map_or_else(
                    || user_revoked_at.expect("revoked at time"),
                    |old| old.min(user_revoked_at.expect("revoked at time")),
                ));
            }
            continue;
        }
        active.extend(collect_active_self_sigs(
            &user.certifications,
            at_time,
            &mut saw_expired,
        )?);
    }

    let (newest, expires_at) = if active.is_empty() {
        (Vec::new(), None)
    } else {
        let (_, newest) = newest_active(active)?;
        let expires_at = key_expiration_time(&newest, created_at)?;
        (newest, expires_at)
    };
    let capabilities = Capabilities::from_newest(&newest);
    let (valid, status, reason) = lifecycle_status(
        at_time,
        created_at,
        effective_direct_revocation,
        newest.is_empty(),
        saw_revoked,
        saw_expired,
        expires_at,
    );
    let user_revoked_at = if newest.is_empty() && saw_revoked {
        effective_user_revoked_at
    } else {
        None
    };
    let revoked_at = direct_revoked_at.or(user_revoked_at);

    Ok(KeyStatus {
        fingerprint: primary_fingerprint.to_owned(),
        key_id: upper_hex(&block.primary.public.key_id),
        primary_fingerprint: primary_fingerprint.to_owned(),
        is_subkey: false,
        can_certify: capabilities.certify,
        can_sign: capabilities.sign,
        can_encrypt: capabilities.encrypt,
        can_authenticate: capabilities.authenticate,
        created_at,
        expires_at,
        revoked_at,
        trusted,
        valid,
        status,
        reason,
    })
}

pub(super) fn evaluate_subkey_status(
    subkey: &ValidatedSubkey,
    at_time: i64,
    primary_fingerprint: &str,
    trusted: bool,
) -> Result<KeyStatus, SignError> {
    let created_at = i64::from(subkey.packet.public.created_at);
    let revoked_at = earliest_revocation_at(&subkey.revocations)?;
    let effective_revocation = revoked_at.is_some_and(|at| at <= at_time);
    let mut saw_expired = false;
    let active = collect_active_self_sigs(&subkey.bindings, at_time, &mut saw_expired)?;
    let (newest, expires_at) = if active.is_empty() {
        (Vec::new(), None)
    } else {
        let (_, newest) = newest_active(active)?;
        let expires_at = key_expiration_time(&newest, created_at)?;
        (newest, expires_at)
    };
    let capabilities = Capabilities::from_newest(&newest);
    let (valid, status, reason) = lifecycle_status(
        at_time,
        created_at,
        effective_revocation,
        newest.is_empty(),
        false,
        saw_expired,
        expires_at,
    );

    Ok(KeyStatus {
        fingerprint: upper_hex(subkey.packet.public.fingerprint.as_bytes()),
        key_id: upper_hex(&subkey.packet.public.key_id),
        primary_fingerprint: primary_fingerprint.to_owned(),
        is_subkey: true,
        can_certify: capabilities.certify,
        can_sign: capabilities.sign,
        can_encrypt: capabilities.encrypt,
        can_authenticate: capabilities.authenticate,
        created_at,
        expires_at,
        revoked_at,
        trusted,
        valid,
        status,
        reason,
    })
}

pub(super) fn unsupported_revocation_status(
    packet: &RawKeyPacket,
    primary_fingerprint: &str,
    is_subkey: bool,
    trusted: bool,
) -> KeyStatus {
    let fingerprint = if is_subkey {
        upper_hex(packet.public.fingerprint.as_bytes())
    } else {
        primary_fingerprint.to_owned()
    };
    KeyStatus {
        fingerprint,
        key_id: upper_hex(&packet.public.key_id),
        primary_fingerprint: primary_fingerprint.to_owned(),
        is_subkey,
        can_certify: false,
        can_sign: false,
        can_encrypt: false,
        can_authenticate: false,
        created_at: i64::from(packet.public.created_at),
        expires_at: None,
        revoked_at: None,
        trusted,
        valid: false,
        status: "unsupported_revocation",
        reason: Some("Unsupported revocation mechanism"),
    }
}

pub(super) fn earliest_optional(first: Option<i64>, second: Option<i64>) -> Option<i64> {
    match (first, second) {
        (Some(first), Some(second)) => Some(first.min(second)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

/// Evaluate a cryptographically validated key block (or keyring) at an
/// explicit time and return one row per primary key and subkey.
pub(crate) fn key_status(
    key: &[u8],
    at_time: i64,
    trust_anchors: &[[u8; 20]],
) -> Result<Vec<KeyStatus>, SignError> {
    let blocks = parse_verification_blocks(key)?;
    key_status_blocks(&blocks, at_time, |fingerprint| match fingerprint {
        KeyFingerprint::V4(bytes) => trust_anchors.contains(bytes),
        KeyFingerprint::V6(_) => false,
    })
}

/// Evaluate a cryptographically validated v6 key block (or keyring) at an
/// explicit time and return one row per primary key and subkey.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn key_status_v6(
    key: &[u8],
    at_time: i64,
    trust_anchors: &[[u8; 32]],
) -> Result<Vec<KeyStatus>, SignError> {
    let blocks = parse_verification_blocks_v6(key)?;
    key_status_blocks(&blocks, at_time, |fingerprint| match fingerprint {
        KeyFingerprint::V6(bytes) => trust_anchors.contains(bytes),
        KeyFingerprint::V4(_) => false,
    })
}

/// Unified SQL 2.4 `pgp_key_status()`: dispatch V4 and V6 keyring parsing
/// from the key packet version.
///
/// Trust anchors are validated before the key is parsed so malformed-anchor
/// errors keep precedence over corrupt-key errors. V5 keys and mixed V4/V6
/// keyrings are rejected deliberately; their anchors are still validated
/// first (as either supported width) so a malformed anchor is reported before
/// the key-version error.
pub(crate) fn key_status_unified<'a>(
    key: &[u8],
    at_time: i64,
    trust_anchors: impl IntoIterator<Item = Option<&'a str>>,
) -> Result<Vec<KeyStatus>, SignError> {
    let anchors: Vec<Option<&str>> = trust_anchors.into_iter().collect();
    match key_version_profile(key) {
        KeyVersionProfile::V4 | KeyVersionProfile::Unknown => {
            let parsed = parse_trust_anchors(anchors)?;
            let blocks = parse_verification_blocks(key)?;
            key_status_blocks(&blocks, at_time, |fingerprint| match fingerprint {
                KeyFingerprint::V4(bytes) => parsed.contains(bytes),
                KeyFingerprint::V6(_) => false,
            })
        }
        KeyVersionProfile::V6 => {
            let parsed = parse_trust_anchors_v6(anchors)?;
            let blocks = parse_verification_blocks_v6(key)?;
            key_status_blocks(&blocks, at_time, |fingerprint| match fingerprint {
                KeyFingerprint::V6(bytes) => parsed.contains(bytes),
                KeyFingerprint::V4(_) => false,
            })
        }
        KeyVersionProfile::V5 => {
            parse_trust_anchors_either(anchors)?;
            Err(SignError::UnsupportedKeyVersion)
        }
        KeyVersionProfile::MixedV4V6 => {
            parse_trust_anchors_either(anchors)?;
            Err(SignError::MixedKeyVersions)
        }
    }
}

pub(super) fn key_status_blocks(
    blocks: &[RawKeyBlock],
    at_time: i64,
    mut is_trusted: impl FnMut(&KeyFingerprint) -> bool,
) -> Result<Vec<KeyStatus>, SignError> {
    let mut rows = Vec::new();
    for block in blocks {
        let primary_fingerprint = upper_hex(block.primary.public.fingerprint.as_bytes());
        let trusted = is_trusted(&block.primary.public.fingerprint);
        if block.unsupported_revocation {
            rows.push(unsupported_revocation_status(
                &block.primary,
                &primary_fingerprint,
                false,
                trusted,
            ));
            for subkey in &block.subkeys {
                rows.push(unsupported_revocation_status(
                    &subkey.packet,
                    &primary_fingerprint,
                    true,
                    trusted,
                ));
            }
            continue;
        }

        let primary = evaluate_primary_status(block, at_time, &primary_fingerprint, trusted)?;
        rows.push(primary.clone());
        for subkey in &block.subkeys {
            let mut row = evaluate_subkey_status(subkey, at_time, &primary_fingerprint, trusted)?;
            // A subkey can only be used while its primary key is valid; SQL
            // 2.2 checks the primary first, so report the primary failure on
            // the subkey row as well (fail closed).
            if !primary.valid {
                row.valid = false;
                row.status = primary.status;
                row.reason = primary.reason;
            }
            // Both the primary and the subkey must be unexpired/unrevoked;
            // report the earliest effective boundary for the row.
            row.expires_at = earliest_optional(row.expires_at, primary.expires_at);
            row.revoked_at = earliest_optional(row.revoked_at, primary.revoked_at);
            rows.push(row);
        }
    }
    Ok(rows)
}

pub(super) fn validate_data_signature_lifecycle(
    signature: &Signature,
    at_time: i64,
) -> Result<(), SignError> {
    let created = signature
        .created()
        .map(|timestamp| i64::from(timestamp.as_secs()))
        .ok_or(SignError::SignatureMissingCreationTime)?;
    if created > at_time {
        return Err(SignError::SignatureNotYetValid);
    }
    if let Some(duration) = signature
        .signature_expiration_time()
        .and_then(|duration| duration.as_secs())
    {
        let expires = created
            .checked_add(i64::from(duration))
            .ok_or(SignError::UnsupportedSignature)?;
        if at_time >= expires {
            return Err(SignError::SignatureExpired);
        }
    }
    Ok(())
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_key_status(key: &[u8], at_time: i64) -> bool {
    key_status(key, at_time, &[]).is_ok()
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_key_status_v6(key: &[u8], at_time: i64) -> bool {
    key_status_v6(key, at_time, &[]).is_ok()
}
