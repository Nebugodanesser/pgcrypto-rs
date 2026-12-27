//! Raw OpenPGP key-block parsing and cryptographic validation.
//!
//! Packet framing and key material come from the extension's own parser; the
//! self-signatures, user certifications, subkey bindings and signing-subkey
//! back-signatures are verified here. Key flags are taken only from verified
//! signatures, and unsigned or invalid components make the block corrupt.

use ::pgp::packet::{
    PacketHeader, PublicKey as RpgpPublicKey, PublicSubkey as RpgpPublicSubkey, Signature,
    SignatureType,
};
use ::pgp::types::{KeyDetails, Tag};
use zeroize::Zeroizing;

use super::super::Error;
use super::super::key::{PublicKey, parse_public, parse_public_v6};
use super::super::packet::parse_packets;
use super::super::{
    TAG_MARKER, TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY,
    TAG_SIGNATURE, TAG_TRUST, TAG_USER_ATTR, TAG_USER_ID,
};
use super::SignError;

#[derive(Clone)]
pub(crate) struct RawKeyPacket {
    pub(crate) tag: u8,
    pub(crate) body: Zeroizing<Vec<u8>>,
    pub(crate) public: PublicKey,
    pub(crate) can_sign: bool,
    /// Verified self-signature/binding key flags advertise encryption.
    pub(crate) can_encrypt: bool,
}

/// Lifecycle metadata extracted from a cryptographically verified
/// self-signature or revocation signature. All timestamps are Unix seconds.
#[derive(Clone, Debug)]
pub(super) struct VerifiedSig {
    pub(super) created: Option<i64>,
    pub(super) signature_expiration: Option<u32>,
    pub(super) key_expiration: Option<u32>,
    pub(super) can_certify: bool,
    pub(super) can_sign: bool,
    pub(super) can_encrypt_comms: bool,
    pub(super) can_encrypt_storage: bool,
    pub(super) can_authenticate: bool,
}

impl VerifiedSig {
    pub(super) fn from_signature(signature: &Signature) -> Self {
        let flags = signature.key_flags();
        Self {
            created: signature
                .created()
                .map(|timestamp| i64::from(timestamp.as_secs())),
            signature_expiration: signature
                .signature_expiration_time()
                .and_then(|duration| duration.as_secs()),
            key_expiration: signature
                .key_expiration_time()
                .and_then(|duration| duration.as_secs()),
            can_certify: flags.certify(),
            can_sign: flags.sign(),
            can_encrypt_comms: flags.encrypt_comms(),
            can_encrypt_storage: flags.encrypt_storage(),
            can_authenticate: flags.authentication(),
        }
    }

    pub(super) fn created(&self) -> Result<i64, SignError> {
        self.created.ok_or(SignError::CorruptKey)
    }

    pub(super) fn is_future(&self, at_time: i64) -> Result<bool, SignError> {
        Ok(self.created()? > at_time)
    }

    pub(super) fn is_signature_expired(&self, at_time: i64) -> Result<bool, SignError> {
        let created = self.created()?;
        let Some(duration) = self.signature_expiration else {
            return Ok(false);
        };
        let expires = created
            .checked_add(i64::from(duration))
            .ok_or(SignError::CorruptKey)?;
        Ok(at_time >= expires)
    }

    pub(super) fn key_expires_at(&self, component_created: i64) -> Result<Option<i64>, SignError> {
        match self.key_expiration {
            Some(duration) => component_created
                .checked_add(i64::from(duration))
                .map(Some)
                .ok_or(SignError::CorruptKey),
            None => Ok(None),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct ValidatedUser {
    pub(super) certifications: Vec<VerifiedSig>,
    pub(super) revocations: Vec<VerifiedSig>,
}

#[derive(Clone)]
pub(crate) struct ValidatedSubkey {
    pub(crate) packet: RawKeyPacket,
    pub(super) bindings: Vec<VerifiedSig>,
    pub(super) revocations: Vec<VerifiedSig>,
}

#[derive(Clone)]
pub(crate) struct RawKeyBlock {
    pub(crate) primary: RawKeyPacket,
    /// Verified direct-key self-signatures (`0x1F`) on the primary key.
    pub(super) primary_direct: Vec<VerifiedSig>,
    /// Verified primary-key revocations (`0x20`).
    pub(super) primary_revocations: Vec<VerifiedSig>,
    pub(super) users: Vec<ValidatedUser>,
    pub(crate) subkeys: Vec<ValidatedSubkey>,
    /// A revocation mechanism we cannot evaluate (for example a designated
    /// revoker, or a revocation signature we could not verify as self-issued).
    pub(super) unsupported_revocation: bool,
}

pub(super) struct ParsedUser {
    pub(super) tag: u8,
    pub(super) body: Zeroizing<Vec<u8>>,
    pub(super) signatures: Vec<Signature>,
}

pub(super) struct ParsedSubkey {
    pub(super) packet: RawKeyPacket,
    pub(super) signatures: Vec<Signature>,
}

pub(super) struct ParsedKeyBlock {
    pub(super) primary: RawKeyPacket,
    pub(super) primary_signatures: Vec<Signature>,
    pub(super) users: Vec<ParsedUser>,
    pub(super) subkeys: Vec<ParsedSubkey>,
}

pub(super) enum SignatureTarget {
    Primary,
    User(usize),
    Subkey(usize),
}

pub(super) fn map_key_parse_error(error: Error) -> SignError {
    match error {
        Error::UnknownPubAlgo => SignError::UnsupportedSigningAlgorithm,
        _ => SignError::CorruptKey,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum KeyPacketVersion {
    V4,
    V6,
}

pub(super) fn parse_key_packet(
    tag: u8,
    body: Zeroizing<Vec<u8>>,
    version: KeyPacketVersion,
) -> Result<RawKeyPacket, SignError> {
    let public = match version {
        KeyPacketVersion::V4 => parse_public(&body),
        KeyPacketVersion::V6 => parse_public_v6(&body),
    }
    .map_err(map_key_parse_error)?;
    if matches!(tag, TAG_PUBLIC_KEY | TAG_PUBLIC_SUBKEY) && public.public_len != body.len() {
        return Err(SignError::CorruptKey);
    }
    Ok(RawKeyPacket {
        tag,
        body,
        public,
        can_sign: false,
        can_encrypt: false,
    })
}

pub(super) fn parse_signature(body: &[u8]) -> Result<Signature, SignError> {
    let len = u32::try_from(body.len()).map_err(|_| SignError::CorruptKey)?;
    let header = PacketHeader::new_fixed(Tag::Signature, len);
    Signature::try_from_reader(header, body).map_err(|_| SignError::CorruptKey)
}

pub(super) fn parse_rpgp_primary(packet: &RawKeyPacket) -> Result<RpgpPublicKey, SignError> {
    let len = u32::try_from(packet.public.public_len).map_err(|_| SignError::CorruptKey)?;
    let public_body = packet
        .body
        .get(..packet.public.public_len)
        .ok_or(SignError::CorruptKey)?;
    let header = PacketHeader::new_fixed(Tag::PublicKey, len);
    RpgpPublicKey::try_from_reader(header, public_body).map_err(|_| SignError::CorruptKey)
}

pub(super) fn parse_rpgp_subkey(packet: &RawKeyPacket) -> Result<RpgpPublicSubkey, SignError> {
    let len = u32::try_from(packet.public.public_len).map_err(|_| SignError::CorruptKey)?;
    let public_body = packet
        .body
        .get(..packet.public.public_len)
        .ok_or(SignError::CorruptKey)?;
    let header = PacketHeader::new_fixed(Tag::PublicSubkey, len);
    RpgpPublicSubkey::try_from_reader(header, public_body).map_err(|_| SignError::CorruptKey)
}

pub(super) fn signature_has_issuer(signature: &Signature) -> bool {
    !signature.issuer_key_id().is_empty() || !signature.issuer_fingerprint().is_empty()
}

pub(super) fn signature_issuer_is_primary(signature: &Signature, primary: &RpgpPublicKey) -> bool {
    let key_id = primary.legacy_key_id();
    let fingerprint = primary.fingerprint();
    signature
        .issuer_key_id()
        .into_iter()
        .any(|id| id == &key_id)
        || signature
            .issuer_fingerprint()
            .into_iter()
            .any(|fp| fp == &fingerprint)
}

pub(super) fn signature_may_be_self(signature: &Signature, primary: &RpgpPublicKey) -> bool {
    !signature_has_issuer(signature) || signature_issuer_is_primary(signature, primary)
}

pub(super) fn check_self_signature(
    signature: &Signature,
    primary: &RpgpPublicKey,
    result: ::pgp::errors::Result<()>,
) -> Result<bool, SignError> {
    match result {
        Ok(()) => Ok(true),
        // An explicitly self-issued signature that does not verify means the
        // key block has been corrupted or forged. A signature with no issuer
        // fields may be an old third-party certification; it is ignored when
        // it does not verify and can never contribute key flags.
        Err(_) if signature_issuer_is_primary(signature, primary) => Err(SignError::CorruptKey),
        Err(_) => Ok(false),
    }
}

pub(super) fn is_positive_certification(typ: SignatureType) -> bool {
    matches!(
        typ,
        SignatureType::CertGeneric
            | SignatureType::CertPersona
            | SignatureType::CertCasual
            | SignatureType::CertPositive
    )
}

pub(super) fn validate_key_block(block: ParsedKeyBlock) -> Result<RawKeyBlock, SignError> {
    let ParsedKeyBlock {
        mut primary,
        primary_signatures,
        users,
        subkeys,
    } = block;
    let primary_key = parse_rpgp_primary(&primary)?;
    let mut primary_has_positive_self_signature = false;
    let mut primary_can_sign = false;
    let mut primary_can_encrypt = false;
    let mut primary_direct = Vec::new();
    let mut primary_revocations = Vec::new();
    let mut unsupported_revocation = false;

    for signature in &primary_signatures {
        let Some(typ) = signature.typ() else {
            continue;
        };
        if !matches!(typ, SignatureType::Key | SignatureType::KeyRevocation) {
            continue;
        }
        if !signature_may_be_self(signature, &primary_key) {
            if typ == SignatureType::KeyRevocation {
                // A revocation issued by another key can only be valid via a
                // designated revoker, which rPGP 0.22.1 does not verify for
                // us. Fail closed in lifecycle-aware verification.
                unsupported_revocation = true;
            }
            continue;
        }
        let valid =
            check_self_signature(signature, &primary_key, signature.verify_key(&primary_key))?;
        if !valid {
            if typ == SignatureType::KeyRevocation {
                unsupported_revocation = true;
            }
            continue;
        }
        if signature.revocation_key().is_some() {
            unsupported_revocation = true;
        }
        if typ == SignatureType::Key {
            primary_has_positive_self_signature = true;
            let flags = signature.key_flags();
            if flags.sign() {
                primary_can_sign = true;
            }
            if flags.encrypt_comms() || flags.encrypt_storage() {
                primary_can_encrypt = true;
            }
            primary_direct.push(VerifiedSig::from_signature(signature));
        } else {
            primary_revocations.push(VerifiedSig::from_signature(signature));
        }
    }

    let mut validated_users = Vec::with_capacity(users.len());
    for user in users {
        let tag = match user.tag {
            TAG_USER_ID => Tag::UserId,
            TAG_USER_ATTR => Tag::UserAttribute,
            _ => return Err(SignError::CorruptKey),
        };
        let len = u32::try_from(user.body.len()).map_err(|_| SignError::CorruptKey)?;
        let header = PacketHeader::new_fixed(tag, len);
        enum Identity {
            UserId(::pgp::packet::UserId),
            UserAttribute(::pgp::packet::UserAttribute),
        }
        let identity = match tag {
            Tag::UserId => Identity::UserId(
                ::pgp::packet::UserId::try_from_reader(header, user.body.as_slice())
                    .map_err(|_| SignError::CorruptKey)?,
            ),
            Tag::UserAttribute => Identity::UserAttribute(
                ::pgp::packet::UserAttribute::try_from_reader(header, user.body.as_slice())
                    .map_err(|_| SignError::CorruptKey)?,
            ),
            _ => return Err(SignError::CorruptKey),
        };
        let mut has_positive_certification = false;
        let mut validated_user = ValidatedUser::default();
        for signature in &user.signatures {
            let Some(typ) = signature.typ() else {
                continue;
            };
            if !is_positive_certification(typ) && typ != SignatureType::CertRevocation {
                continue;
            }
            if !signature_may_be_self(signature, &primary_key) {
                continue;
            }
            let result = match &identity {
                Identity::UserId(id) => {
                    signature.verify_certification(&primary_key, Tag::UserId, id)
                }
                Identity::UserAttribute(attr) => {
                    signature.verify_certification(&primary_key, Tag::UserAttribute, attr)
                }
            };
            let valid = check_self_signature(signature, &primary_key, result)?;
            if !valid {
                continue;
            }
            if signature.revocation_key().is_some() {
                unsupported_revocation = true;
            }
            if is_positive_certification(typ) {
                has_positive_certification = true;
                let flags = signature.key_flags();
                if flags.sign() {
                    primary_can_sign = true;
                }
                if flags.encrypt_comms() || flags.encrypt_storage() {
                    primary_can_encrypt = true;
                }
                validated_user
                    .certifications
                    .push(VerifiedSig::from_signature(signature));
            } else {
                validated_user
                    .revocations
                    .push(VerifiedSig::from_signature(signature));
            }
        }
        if !has_positive_certification {
            return Err(SignError::CorruptKey);
        }
        primary_has_positive_self_signature = true;
        validated_users.push(validated_user);
    }

    if !primary_has_positive_self_signature {
        return Err(SignError::CorruptKey);
    }
    primary.can_sign = primary_can_sign;
    primary.can_encrypt = primary_can_encrypt;

    let mut validated_subkeys = Vec::with_capacity(subkeys.len());
    for subkey in subkeys {
        let ParsedSubkey {
            mut packet,
            signatures,
        } = subkey;
        let subkey_key = parse_rpgp_subkey(&packet)?;
        let mut has_binding = false;
        let mut can_sign = false;
        let mut can_encrypt = false;
        let mut bindings = Vec::new();
        let mut revocations = Vec::new();
        for signature in &signatures {
            let Some(typ) = signature.typ() else {
                continue;
            };
            if !matches!(
                typ,
                SignatureType::SubkeyBinding | SignatureType::SubkeyRevocation
            ) {
                continue;
            }
            if !signature_may_be_self(signature, &primary_key) {
                if typ == SignatureType::SubkeyRevocation {
                    unsupported_revocation = true;
                }
                continue;
            }
            let result = signature.verify_subkey_binding(&primary_key, &subkey_key);
            let valid = check_self_signature(signature, &primary_key, result)?;
            if !valid {
                if typ == SignatureType::SubkeyRevocation {
                    unsupported_revocation = true;
                }
                continue;
            }
            if signature.revocation_key().is_some() {
                unsupported_revocation = true;
            }
            if typ == SignatureType::SubkeyBinding {
                has_binding = true;
                let flags = signature.key_flags();
                if flags.sign() {
                    let backsig = signature
                        .embedded_signature()
                        .ok_or(SignError::CorruptKey)?;
                    backsig
                        .verify_primary_key_binding(&subkey_key, &primary_key)
                        .map_err(|_| SignError::CorruptKey)?;
                    can_sign = true;
                }
                if flags.encrypt_comms() || flags.encrypt_storage() {
                    can_encrypt = true;
                }
                bindings.push(VerifiedSig::from_signature(signature));
            } else {
                revocations.push(VerifiedSig::from_signature(signature));
            }
        }
        if !has_binding {
            return Err(SignError::CorruptKey);
        }
        packet.can_sign = can_sign;
        packet.can_encrypt = can_encrypt;
        validated_subkeys.push(ValidatedSubkey {
            packet,
            bindings,
            revocations,
        });
    }

    Ok(RawKeyBlock {
        primary,
        primary_direct,
        primary_revocations,
        users: validated_users,
        subkeys: validated_subkeys,
        unsupported_revocation,
    })
}

/// Parse and cryptographically validate key blocks from raw packets.
///
/// The packet framing and key IDs come from our own parser, so malformed key
/// blocks are rejected instead of being silently repaired by rPGP. The
/// self-signatures, user certifications, subkey bindings and signing-subkey
/// back-signatures are verified here; key flags are taken only from verified
/// signatures. Unsigned or invalid components make the block corrupt.
pub(super) fn parse_key_blocks(data: &[u8]) -> Result<Vec<RawKeyBlock>, SignError> {
    parse_key_blocks_version(data, KeyPacketVersion::V4)
}

pub(crate) fn parse_key_blocks_v6(data: &[u8]) -> Result<Vec<RawKeyBlock>, SignError> {
    parse_key_blocks_version(data, KeyPacketVersion::V6)
}

pub(super) fn parse_key_blocks_version(
    data: &[u8],
    version: KeyPacketVersion,
) -> Result<Vec<RawKeyBlock>, SignError> {
    let packets = parse_packets(data).map_err(|_| SignError::CorruptKey)?;
    let mut blocks: Vec<ParsedKeyBlock> = Vec::new();
    let mut current: Option<ParsedKeyBlock> = None;
    let mut target = SignatureTarget::Primary;

    for packet in packets {
        match packet.tag {
            TAG_SECRET_KEY | TAG_PUBLIC_KEY => {
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                let primary = parse_key_packet(packet.tag, packet.body, version)?;
                current = Some(ParsedKeyBlock {
                    primary,
                    primary_signatures: Vec::new(),
                    users: Vec::new(),
                    subkeys: Vec::new(),
                });
                target = SignatureTarget::Primary;
            }
            TAG_SECRET_SUBKEY | TAG_PUBLIC_SUBKEY => {
                let block = current.as_mut().ok_or(SignError::CorruptKey)?;
                let subkey = parse_key_packet(packet.tag, packet.body, version)?;
                block.subkeys.push(ParsedSubkey {
                    packet: subkey,
                    signatures: Vec::new(),
                });
                target = SignatureTarget::Subkey(block.subkeys.len() - 1);
            }
            TAG_SIGNATURE => {
                let block = current.as_mut().ok_or(SignError::CorruptKey)?;
                let signature = parse_signature(&packet.body)?;
                match target {
                    SignatureTarget::Primary => block.primary_signatures.push(signature),
                    SignatureTarget::User(index) => block
                        .users
                        .get_mut(index)
                        .ok_or(SignError::CorruptKey)?
                        .signatures
                        .push(signature),
                    SignatureTarget::Subkey(index) => block
                        .subkeys
                        .get_mut(index)
                        .ok_or(SignError::CorruptKey)?
                        .signatures
                        .push(signature),
                }
            }
            TAG_USER_ID | TAG_USER_ATTR => {
                let block = current.as_mut().ok_or(SignError::CorruptKey)?;
                block.users.push(ParsedUser {
                    tag: packet.tag,
                    body: packet.body,
                    signatures: Vec::new(),
                });
                target = SignatureTarget::User(block.users.len() - 1);
            }
            TAG_TRUST | TAG_MARKER => {}
            _ => return Err(SignError::CorruptKey),
        }
    }

    if let Some(block) = current {
        blocks.push(block);
    }
    if blocks.is_empty() {
        return Err(SignError::CorruptKey);
    }
    blocks.into_iter().map(validate_key_block).collect()
}

pub(super) fn parse_trust_anchors_fixed<'a, const N: usize>(
    anchors: impl IntoIterator<Item = Option<&'a str>>,
) -> Result<Vec<[u8; N]>, SignError> {
    let mut parsed = Vec::new();
    for anchor in anchors {
        let Some(anchor) = anchor else {
            return Err(SignError::InvalidTrustAnchor(String::new()));
        };
        let trimmed = anchor.trim_matches(|c: char| c.is_ascii_whitespace());
        if trimmed.len() != N * 2 || !trimmed.is_ascii() {
            return Err(SignError::InvalidTrustAnchor(anchor.to_owned()));
        }
        let mut fingerprint = [0u8; N];
        for (index, byte) in fingerprint.iter_mut().enumerate() {
            let pair = &trimmed[index * 2..index * 2 + 2];
            if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(SignError::InvalidTrustAnchor(anchor.to_owned()));
            }
            *byte = u8::from_str_radix(pair, 16)
                .map_err(|_| SignError::InvalidTrustAnchor(anchor.to_owned()))?;
        }
        parsed.push(fingerprint);
    }
    Ok(parsed)
}

/// Parse caller-supplied trust anchors (full 40-hex-character V4 primary
/// fingerprints). Whitespace around an entry and letter case are ignored.
pub(crate) fn parse_trust_anchors<'a>(
    anchors: impl IntoIterator<Item = Option<&'a str>>,
) -> Result<Vec<[u8; 20]>, SignError> {
    parse_trust_anchors_fixed(anchors)
}

/// Parse caller-supplied v6 trust anchors (full 64-hex-character V6 primary
/// fingerprints), with the same trimming and validation rules as V4 anchors.
pub(crate) fn parse_trust_anchors_v6<'a>(
    anchors: impl IntoIterator<Item = Option<&'a str>>,
) -> Result<Vec<[u8; 32]>, SignError> {
    parse_trust_anchors_fixed(anchors)
}

/// Validate anchors without choosing a fingerprint width.
///
/// Used only for inputs whose key version is rejected anyway (V5 or a mixed
/// V4/V6 keyring). The anchors still have to be structurally valid 40-hex or
/// 64-hex fingerprints so a malformed anchor keeps its precedence over the
/// key-version error.
pub(super) fn parse_trust_anchors_either<'a>(
    anchors: impl IntoIterator<Item = Option<&'a str>>,
) -> Result<(), SignError> {
    for anchor in anchors {
        let Some(anchor) = anchor else {
            return Err(SignError::InvalidTrustAnchor(String::new()));
        };
        let trimmed = anchor.trim_matches(|c: char| c.is_ascii_whitespace());
        if !(trimmed.len() == 40 || trimmed.len() == 64)
            || !trimmed.is_ascii()
            || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(SignError::InvalidTrustAnchor(anchor.to_owned()));
        }
    }
    Ok(())
}

pub(super) fn parse_verification_blocks(data: &[u8]) -> Result<Vec<RawKeyBlock>, SignError> {
    parse_key_blocks(data).map_err(|err| match err {
        SignError::UnsupportedSigningAlgorithm => SignError::CorruptKey,
        other => other,
    })
}

pub(super) fn parse_verification_blocks_v6(data: &[u8]) -> Result<Vec<RawKeyBlock>, SignError> {
    parse_key_blocks_v6(data).map_err(|err| match err {
        SignError::UnsupportedSigningAlgorithm => SignError::CorruptKey,
        other => other,
    })
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_parse_key_block(key: &[u8]) -> bool {
    parse_key_blocks(key).is_ok()
}
