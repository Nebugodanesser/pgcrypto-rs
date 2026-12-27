//! OpenPGP signed-message and detached-signature verification.

use ::pgp::composed::Message;
use ::pgp::crypto::hash::HashAlgorithm;
use ::pgp::crypto::public_key::PublicKeyAlgorithm;
use ::pgp::packet::{
    PacketHeader, PublicKey as RpgpPublicKey, PublicSubkey as RpgpPublicSubkey, Signature,
    SignatureType, SignatureVersion,
};
use ::pgp::types::{
    Fingerprint, KeyDetails, KeyId, KeyVersion, PublicParams, SignatureBytes, Tag, Timestamp,
    VerifyingKey,
};

use super::super::key::{KeyFingerprint, KeyVersionProfile, key_version_profile};
use super::super::packet::parse_packets;
use super::super::{
    TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY, TAG_SIGNATURE,
};
use super::SignError;
use super::key_block::{
    KeyPacketVersion, RawKeyBlock, RawKeyPacket, parse_trust_anchors, parse_trust_anchors_either,
    parse_trust_anchors_v6, parse_verification_blocks, parse_verification_blocks_v6,
};
use super::lifecycle::{
    evaluate_primary_lifecycle, evaluate_subkey_lifecycle, validate_data_signature_lifecycle,
};

#[derive(Debug)]
pub(super) enum VerifyKey {
    Primary(RpgpPublicKey),
    Subkey(RpgpPublicSubkey),
}

impl VerifyKey {
    pub(super) fn verifying_key(&self) -> &dyn VerifyingKey {
        match self {
            Self::Primary(key) => key,
            Self::Subkey(key) => key,
        }
    }

    pub(super) fn matches_signature(&self, signature: &Signature) -> bool {
        let issuer_key_ids = signature.issuer_key_id();
        let issuer_fingerprints = signature.issuer_fingerprint();
        if issuer_key_ids.is_empty() && issuer_fingerprints.is_empty() {
            return true;
        }
        let (key_id, fingerprint) = match self {
            Self::Primary(key) => (key.legacy_key_id(), key.fingerprint()),
            Self::Subkey(key) => (key.legacy_key_id(), key.fingerprint()),
        };
        issuer_key_ids.contains(&&key_id) || issuer_fingerprints.contains(&&fingerprint)
    }
}

impl KeyDetails for VerifyKey {
    fn version(&self) -> KeyVersion {
        self.verifying_key().version()
    }

    fn legacy_key_id(&self) -> KeyId {
        self.verifying_key().legacy_key_id()
    }

    fn fingerprint(&self) -> Fingerprint {
        self.verifying_key().fingerprint()
    }

    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.verifying_key().algorithm()
    }

    fn created_at(&self) -> Timestamp {
        self.verifying_key().created_at()
    }

    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.verifying_key().legacy_v3_expiration_days()
    }

    fn public_params(&self) -> &PublicParams {
        self.verifying_key().public_params()
    }
}

impl VerifyingKey for VerifyKey {
    fn verify(
        &self,
        hash: HashAlgorithm,
        data: &[u8],
        sig: &SignatureBytes,
    ) -> ::pgp::errors::Result<()> {
        self.verifying_key().verify(hash, data, sig)
    }
}

pub(super) fn parse_verify_key(packet: &RawKeyPacket) -> Result<VerifyKey, SignError> {
    let len = u32::try_from(packet.public.public_len).map_err(|_| SignError::CorruptKey)?;
    let public_body = packet
        .body
        .get(..packet.public.public_len)
        .ok_or(SignError::CorruptKey)?;
    match packet.tag {
        TAG_PUBLIC_KEY | TAG_SECRET_KEY => {
            let header = PacketHeader::new_fixed(Tag::PublicKey, len);
            let key = RpgpPublicKey::try_from_reader(header, public_body)
                .map_err(|_| SignError::CorruptKey)?;
            Ok(VerifyKey::Primary(key))
        }
        TAG_PUBLIC_SUBKEY | TAG_SECRET_SUBKEY => {
            let header = PacketHeader::new_fixed(Tag::PublicSubkey, len);
            let key = RpgpPublicSubkey::try_from_reader(header, public_body)
                .map_err(|_| SignError::CorruptKey)?;
            Ok(VerifyKey::Subkey(key))
        }
        _ => Err(SignError::CorruptKey),
    }
}

pub(super) struct VerificationEntry {
    pub(super) key: VerifyKey,
    pub(super) block_index: usize,
    pub(super) subkey_index: Option<usize>,
}

pub(super) fn collect_verification_entries(
    blocks: &[RawKeyBlock],
) -> Result<Vec<VerificationEntry>, SignError> {
    let mut entries = Vec::new();
    for (block_index, block) in blocks.iter().enumerate() {
        entries.push(VerificationEntry {
            key: parse_verify_key(&block.primary)?,
            block_index,
            subkey_index: None,
        });
        for (subkey_index, subkey) in block.subkeys.iter().enumerate() {
            entries.push(VerificationEntry {
                key: parse_verify_key(&subkey.packet)?,
                block_index,
                subkey_index: Some(subkey_index),
            });
        }
    }
    if entries.is_empty() {
        return Err(SignError::CorruptKey);
    }
    Ok(entries)
}

pub(super) fn map_verify_error(error: ::pgp::errors::Error) -> SignError {
    let message = error.to_string().to_ascii_lowercase();
    if message.contains("unsupported") {
        SignError::UnsupportedSignature
    } else {
        SignError::SignatureMismatch
    }
}

pub(super) fn parse_detached_signature(data: &[u8]) -> Result<Signature, SignError> {
    let packets = parse_packets(data).map_err(|_| SignError::MalformedMessage)?;
    if packets.is_empty() {
        return Err(SignError::MalformedMessage);
    }
    let mut parsed = None;
    for packet in &packets {
        if packet.tag != TAG_SIGNATURE {
            return Err(SignError::MalformedMessage);
        }
        if parsed.is_some() {
            return Err(SignError::MultipleSignatures);
        }
        let len = u32::try_from(packet.body.len()).map_err(|_| SignError::MalformedMessage)?;
        let header = PacketHeader::new_fixed(Tag::Signature, len);
        let signature = Signature::try_from_reader(header, packet.body.as_slice())
            .map_err(|_| SignError::MalformedMessage)?;
        parsed = Some(signature);
    }
    parsed.ok_or(SignError::MalformedMessage)
}

pub(super) fn validate_data_signature_for_version(
    signature: &Signature,
    key_version: KeyPacketVersion,
) -> Result<(), SignError> {
    let config = signature.config().ok_or(SignError::UnsupportedSignature)?;
    if !matches!(config.typ, SignatureType::Binary | SignatureType::Text) {
        return Err(SignError::UnsupportedSignature);
    }
    let expected_version = match key_version {
        KeyPacketVersion::V4 => SignatureVersion::V4,
        KeyPacketVersion::V6 => SignatureVersion::V6,
    };
    if signature.version() != expected_version {
        return Err(SignError::UnsupportedSignature);
    }
    let supported_hash = match key_version {
        KeyPacketVersion::V4 => matches!(
            config.hash_alg,
            HashAlgorithm::Sha1
                | HashAlgorithm::Sha256
                | HashAlgorithm::Sha384
                | HashAlgorithm::Sha512
        ),
        KeyPacketVersion::V6 => matches!(
            config.hash_alg,
            HashAlgorithm::Sha256
                | HashAlgorithm::Sha384
                | HashAlgorithm::Sha512
                | HashAlgorithm::Sha3_256
                | HashAlgorithm::Sha3_512
        ),
    };
    if !supported_hash {
        return Err(SignError::UnsupportedSignature);
    }
    Ok(())
}

pub(super) fn find_verification_entry<'a>(
    signature: &Signature,
    entries: &'a [VerificationEntry],
) -> Result<Option<&'a VerificationEntry>, SignError> {
    let mut found = None;
    let mut matches = 0usize;
    for candidate in entries {
        if candidate.key.matches_signature(signature) {
            matches += 1;
            found = Some(candidate);
        }
    }
    match matches {
        0 => Ok(None),
        1 => Ok(found),
        _ => Err(SignError::MultipleKeys),
    }
}

#[derive(Clone, Copy)]
pub(super) enum TrustAnchorSet<'a> {
    V4(&'a [[u8; 20]]),
    V6(&'a [[u8; 32]]),
}

impl TrustAnchorSet<'_> {
    pub(super) fn contains(&self, fingerprint: &KeyFingerprint) -> bool {
        match (self, fingerprint) {
            (Self::V4(anchors), KeyFingerprint::V4(fingerprint)) => anchors.contains(fingerprint),
            (Self::V6(anchors), KeyFingerprint::V6(fingerprint)) => anchors.contains(fingerprint),
            _ => false,
        }
    }
}

pub(super) fn enforce_verification_policy(
    entry: &VerificationEntry,
    blocks: &[RawKeyBlock],
    signature: &Signature,
    at_time: i64,
    trust_anchors: TrustAnchorSet<'_>,
) -> Result<(), SignError> {
    validate_data_signature_lifecycle(signature, at_time)?;
    let block = blocks.get(entry.block_index).ok_or(SignError::CorruptKey)?;
    if !trust_anchors.contains(&block.primary.public.fingerprint) {
        return Err(SignError::UntrustedKey);
    }
    let primary = evaluate_primary_lifecycle(block, at_time)?;
    match entry.subkey_index {
        None => {
            if !primary.sign_capable {
                return Err(SignError::KeyNotSigning);
            }
        }
        Some(subkey_index) => {
            let subkey = block
                .subkeys
                .get(subkey_index)
                .ok_or(SignError::CorruptKey)?;
            let status = evaluate_subkey_lifecycle(subkey, at_time)?;
            if !status.sign_capable {
                return Err(SignError::KeyNotSigning);
            }
        }
    }
    Ok(())
}

pub(super) fn verify_message_inner(
    message: &[u8],
    key: &[u8],
    key_version: KeyPacketVersion,
    policy: Option<(i64, TrustAnchorSet<'_>)>,
) -> Result<Vec<u8>, SignError> {
    let mut msg = Message::from_bytes(message).map_err(|_| SignError::MalformedMessage)?;

    let mut depth = 0usize;
    while msg.is_compressed() {
        depth += 1;
        if depth > 16 {
            return Err(SignError::MalformedMessage);
        }
        msg = msg.decompress().map_err(|_| SignError::MalformedMessage)?;
    }

    if !msg.is_signed() {
        return if msg.is_encrypted() {
            Err(SignError::UnsupportedSignature)
        } else {
            Err(SignError::UnsignedMessage)
        };
    }

    let count = match &msg {
        Message::Signed { reader, .. } => reader
            .num_signatures()
            .map_err(|_| SignError::MalformedMessage)?,
        _ => return Err(SignError::MalformedMessage),
    };
    if count == 0 {
        return Err(SignError::UnsignedMessage);
    }
    if count > 1 {
        return Err(SignError::MultipleSignatures);
    }

    let blocks = match key_version {
        KeyPacketVersion::V4 => parse_verification_blocks(key)?,
        KeyPacketVersion::V6 => parse_verification_blocks_v6(key)?,
    };
    let entries = collect_verification_entries(&blocks)?;
    let payload = msg.as_data_vec().map_err(|_| SignError::MalformedMessage)?;

    {
        let Message::Signed { reader, .. } = &msg else {
            return Err(SignError::MalformedMessage);
        };
        let signatures = reader
            .signatures()
            .map_err(|_| SignError::MalformedMessage)?
            .ok_or(SignError::MalformedMessage)?;
        if signatures.len() != 1 {
            return Err(SignError::MultipleSignatures);
        }
        let signature = signatures[0].signature();
        validate_data_signature_for_version(signature, key_version)?;
        let entry = find_verification_entry(signature, &entries)?.ok_or(SignError::WrongKey)?;
        if let Some((at_time, trust_anchors)) = policy {
            enforce_verification_policy(entry, &blocks, signature, at_time, trust_anchors)?;
        }
        msg.verify(entry.key.verifying_key())
            .map_err(map_verify_error)?;
    }
    Ok(payload)
}

/// Parse and verify a signed message, returning its payload only on success.
pub(crate) fn verify_message(message: &[u8], key: &[u8]) -> Result<Vec<u8>, SignError> {
    verify_message_inner(message, key, KeyPacketVersion::V4, None)
}

/// Verify a signed message with explicit lifecycle time and trust anchors.
pub(crate) fn verify_message_at(
    message: &[u8],
    key: &[u8],
    at_time: i64,
    trust_anchors: &[[u8; 20]],
) -> Result<Vec<u8>, SignError> {
    verify_message_inner(
        message,
        key,
        KeyPacketVersion::V4,
        Some((at_time, TrustAnchorSet::V4(trust_anchors))),
    )
}

/// Unified SQL 2.4 `pgp_verify()`: dispatch V4 and V6 signed messages from
/// the key packet version and validate version-matched trust anchors first.
pub(crate) fn verify_message_unified_at<'a>(
    message: &[u8],
    key: &[u8],
    at_time: i64,
    trust_anchors: impl IntoIterator<Item = Option<&'a str>>,
) -> Result<Vec<u8>, SignError> {
    let anchors: Vec<Option<&str>> = trust_anchors.into_iter().collect();
    match key_version_profile(key) {
        KeyVersionProfile::V4 | KeyVersionProfile::Unknown => {
            let parsed = parse_trust_anchors(anchors)?;
            verify_message_inner(
                message,
                key,
                KeyPacketVersion::V4,
                Some((at_time, TrustAnchorSet::V4(&parsed))),
            )
        }
        KeyVersionProfile::V6 => {
            let parsed = parse_trust_anchors_v6(anchors)?;
            verify_message_inner(
                message,
                key,
                KeyPacketVersion::V6,
                Some((at_time, TrustAnchorSet::V6(&parsed))),
            )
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

pub(super) fn verify_detached_inner(
    data: &[u8],
    signature: &[u8],
    key: &[u8],
    key_version: KeyPacketVersion,
    policy: Option<(i64, TrustAnchorSet<'_>)>,
) -> Result<bool, SignError> {
    let signature = parse_detached_signature(signature)?;
    let blocks = match key_version {
        KeyPacketVersion::V4 => parse_verification_blocks(key)?,
        KeyPacketVersion::V6 => parse_verification_blocks_v6(key)?,
    };
    let entries = collect_verification_entries(&blocks)?;
    validate_data_signature_for_version(&signature, key_version)?;
    let Some(entry) = find_verification_entry(&signature, &entries)? else {
        return Ok(false);
    };
    if let Some((at_time, trust_anchors)) = policy {
        enforce_verification_policy(entry, &blocks, &signature, at_time, trust_anchors)?;
    }
    match signature.verify(&entry.key, data) {
        Ok(()) => Ok(true),
        Err(err) => match map_verify_error(err) {
            SignError::UnsupportedSignature => Err(SignError::UnsupportedSignature),
            _ => Ok(false),
        },
    }
}

/// Verify a detached signature over `data`.
///
/// A valid detached signature that does not match the data or the supplied key
/// returns `Ok(false)`; malformed keys, malformed signatures and ambiguous
/// matching keys are errors.
pub(crate) fn verify_detached(
    data: &[u8],
    signature: &[u8],
    key: &[u8],
) -> Result<bool, SignError> {
    verify_detached_inner(data, signature, key, KeyPacketVersion::V4, None)
}

/// Verify a detached signature with explicit lifecycle time and trust anchors.
pub(crate) fn verify_detached_at(
    data: &[u8],
    signature: &[u8],
    key: &[u8],
    at_time: i64,
    trust_anchors: &[[u8; 20]],
) -> Result<bool, SignError> {
    verify_detached_inner(
        data,
        signature,
        key,
        KeyPacketVersion::V4,
        Some((at_time, TrustAnchorSet::V4(trust_anchors))),
    )
}

/// Unified SQL 2.4 `pgp_verify_detached()`: dispatch V4 and V6 detached
/// signatures from the key packet version and validate version-matched trust
/// anchors first.
pub(crate) fn verify_detached_unified_at<'a>(
    data: &[u8],
    signature: &[u8],
    key: &[u8],
    at_time: i64,
    trust_anchors: impl IntoIterator<Item = Option<&'a str>>,
) -> Result<bool, SignError> {
    let anchors: Vec<Option<&str>> = trust_anchors.into_iter().collect();
    match key_version_profile(key) {
        KeyVersionProfile::V4 | KeyVersionProfile::Unknown => {
            let parsed = parse_trust_anchors(anchors)?;
            verify_detached_inner(
                data,
                signature,
                key,
                KeyPacketVersion::V4,
                Some((at_time, TrustAnchorSet::V4(&parsed))),
            )
        }
        KeyVersionProfile::V6 => {
            let parsed = parse_trust_anchors_v6(anchors)?;
            verify_detached_inner(
                data,
                signature,
                key,
                KeyPacketVersion::V6,
                Some((at_time, TrustAnchorSet::V6(&parsed))),
            )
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

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_parse_detached_signature(signature: &[u8]) -> bool {
    parse_detached_signature(signature).is_ok()
}
