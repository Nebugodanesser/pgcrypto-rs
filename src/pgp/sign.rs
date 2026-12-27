//! OpenPGP signing and verification for the extension-only 2.1/2.2 API.
//!
//! rPGP implements the public-key operations (Ed25519, RSA and ECDSA) and
//! packet parsing. This module owns the parts that are part of the extension
//! contract: the restricted options grammar, raw key-block inspection and
//! signing-key selection, secret-key protection validation, exact signature
//! counting, issuer matching and error mapping.

use ::pgp::bytes::Bytes;
use ::pgp::composed::{DetachedSignature, Message, MessageBuilder};
use ::pgp::crypto::hash::HashAlgorithm;
use ::pgp::crypto::public_key::PublicKeyAlgorithm;
use ::pgp::packet::{
    PacketHeader, PublicKey as RpgpPublicKey, PublicSubkey as RpgpPublicSubkey,
    SecretKey as RpgpSecretKey, SecretSubkey as RpgpSecretSubkey, Signature, SignatureType,
    SignatureVersion,
};
use ::pgp::ser::Serialize;
use ::pgp::types::{
    Fingerprint, KeyDetails, KeyId, KeyVersion, Password, PublicParams, SignatureBytes, SigningKey,
    Tag, Timestamp, VerifyingKey,
};

use zeroize::Zeroizing;

use super::Error;
use super::key::{
    ALG_ECDH, ALG_ECDSA, ALG_ED448, ALG_ED25519, ALG_EDDSA, ALG_RSA_ENCRYPT, ALG_RSA_ENCRYPT_SIGN,
    ALG_RSA_SIGN, ALG_X448, ALG_X25519, KeyFingerprint, KeyVersionProfile, Material, PublicKey,
    TAG_MARKER, TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY,
    TAG_SIGNATURE, TAG_TRUST, TAG_USER_ATTR, TAG_USER_ID, key_version_profile, parse_public,
    parse_public_v6,
};
use super::packet::parse_packets;

const OID_ED25519: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
const OID_NIST_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_NIST_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_NIST_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];

/// Errors reported by the signing and verification SQL API.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SignError {
    // Options and digest selection.
    MalformedOptions,
    UnknownOption(String),
    UnsupportedDigest(String),
    DigestTooWeak {
        digest: &'static str,
        curve: &'static str,
    },

    // Key parsing, selection and protection.
    MultipleKeys,
    ExpectSecretKey,
    NoSigningKey,
    MultipleSigningKeys,
    UnsupportedSigningAlgorithm,
    NeedSecretPassword,
    WrongPassword,
    UnsupportedCipher,
    CorruptKey,
    UnsupportedKeyVersion,
    MixedKeyVersions,

    // Signed message parsing and verification.
    MalformedMessage,
    UnsignedMessage,
    UnsupportedSignature,
    MultipleSignatures,
    WrongKey,
    SignatureMismatch,
    SigningFailed,

    // Explicit lifecycle and trust policy (SQL 2.2).
    InvalidTime,
    InvalidTrustAnchor(String),
    UntrustedKey,
    KeyNotYetValid,
    KeyNotValid,
    KeyNotSigning,
    KeyExpired,
    KeyRevoked,
    UnsupportedRevocation,
    SignatureMissingCreationTime,
    SignatureNotYetValid,
    SignatureExpired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SigningAlgorithm {
    Rsa,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    Ed25519,
    Ed448,
}

impl SigningAlgorithm {
    fn default_digest(self) -> HashAlgorithm {
        match self {
            Self::Rsa | Self::EcdsaP256 | Self::Ed25519 => HashAlgorithm::Sha256,
            Self::EcdsaP384 => HashAlgorithm::Sha384,
            Self::EcdsaP521 | Self::Ed448 => HashAlgorithm::Sha512,
        }
    }

    fn curve_name(self) -> &'static str {
        match self {
            Self::Rsa => "RSA",
            Self::EcdsaP256 => "NIST P-256",
            Self::EcdsaP384 => "NIST P-384",
            Self::EcdsaP521 => "NIST P-521",
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
        }
    }

    fn accepts_digest(self, digest: HashAlgorithm) -> bool {
        match self {
            Self::EcdsaP384 => !matches!(digest, HashAlgorithm::Sha256),
            Self::EcdsaP521 => !matches!(digest, HashAlgorithm::Sha256 | HashAlgorithm::Sha384),
            Self::Ed448 => matches!(digest, HashAlgorithm::Sha512),
            Self::Rsa | Self::EcdsaP256 | Self::Ed25519 => true,
        }
    }
}

fn digest_name(digest: HashAlgorithm) -> &'static str {
    match digest {
        HashAlgorithm::Sha256 => "sha256",
        HashAlgorithm::Sha384 => "sha384",
        HashAlgorithm::Sha512 => "sha512",
        _ => "unsupported",
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ParsedOptions {
    digest: Option<HashAlgorithm>,
}

/// Parse the signing options grammar.
///
/// Only `digest-algo=sha256|sha384|sha512` is accepted. Input is lowercased as
/// ASCII and truncated at the first NUL byte; a whitespace-only string selects
/// the defaults.
fn parse_signing_options(text: Option<&[u8]>) -> Result<ParsedOptions, SignError> {
    let Some(text) = text else {
        return Ok(ParsedOptions::default());
    };

    let text = match text.iter().position(|&b| b == 0) {
        Some(nul) => &text[..nul],
        None => text,
    };
    if text.iter().all(u8::is_ascii_whitespace) {
        return Ok(ParsedOptions::default());
    }

    let lowered: Vec<u8> = text.iter().map(u8::to_ascii_lowercase).collect();
    let lowered = std::str::from_utf8(&lowered).map_err(|_| SignError::MalformedOptions)?;

    let mut parsed = ParsedOptions::default();
    for item in lowered.split(',') {
        let item = item.trim_matches(|c: char| c.is_ascii_whitespace());
        if item.is_empty() {
            return Err(SignError::MalformedOptions);
        }
        let Some((key, value)) = item.split_once('=') else {
            return Err(SignError::MalformedOptions);
        };
        let key = key.trim_matches(|c: char| c.is_ascii_whitespace());
        let value = value.trim_matches(|c: char| c.is_ascii_whitespace());
        if key.is_empty() || value.is_empty() || value.contains('=') {
            return Err(SignError::MalformedOptions);
        }
        match key {
            "digest-algo" => {
                parsed.digest = Some(match value {
                    "sha256" => HashAlgorithm::Sha256,
                    "sha384" => HashAlgorithm::Sha384,
                    "sha512" => HashAlgorithm::Sha512,
                    other => return Err(SignError::UnsupportedDigest(other.to_owned())),
                });
            }
            _ => return Err(SignError::UnknownOption(key.to_owned())),
        }
    }

    Ok(parsed)
}

#[derive(Clone)]
struct RawKeyPacket {
    tag: u8,
    body: Zeroizing<Vec<u8>>,
    public: PublicKey,
    can_sign: bool,
    /// Verified self-signature/binding key flags advertise encryption.
    can_encrypt: bool,
}

/// Lifecycle metadata extracted from a cryptographically verified
/// self-signature or revocation signature. All timestamps are Unix seconds.
#[derive(Clone, Debug)]
struct VerifiedSig {
    created: Option<i64>,
    signature_expiration: Option<u32>,
    key_expiration: Option<u32>,
    can_certify: bool,
    can_sign: bool,
    can_encrypt_comms: bool,
    can_encrypt_storage: bool,
    can_authenticate: bool,
}

impl VerifiedSig {
    fn from_signature(signature: &Signature) -> Self {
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

    fn created(&self) -> Result<i64, SignError> {
        self.created.ok_or(SignError::CorruptKey)
    }

    fn is_future(&self, at_time: i64) -> Result<bool, SignError> {
        Ok(self.created()? > at_time)
    }

    fn is_signature_expired(&self, at_time: i64) -> Result<bool, SignError> {
        let created = self.created()?;
        let Some(duration) = self.signature_expiration else {
            return Ok(false);
        };
        let expires = created
            .checked_add(i64::from(duration))
            .ok_or(SignError::CorruptKey)?;
        Ok(at_time >= expires)
    }

    fn key_expires_at(&self, component_created: i64) -> Result<Option<i64>, SignError> {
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
struct ValidatedUser {
    certifications: Vec<VerifiedSig>,
    revocations: Vec<VerifiedSig>,
}

#[derive(Clone)]
struct ValidatedSubkey {
    packet: RawKeyPacket,
    bindings: Vec<VerifiedSig>,
    revocations: Vec<VerifiedSig>,
}

#[derive(Clone)]
struct RawKeyBlock {
    primary: RawKeyPacket,
    /// Verified direct-key self-signatures (`0x1F`) on the primary key.
    primary_direct: Vec<VerifiedSig>,
    /// Verified primary-key revocations (`0x20`).
    primary_revocations: Vec<VerifiedSig>,
    users: Vec<ValidatedUser>,
    subkeys: Vec<ValidatedSubkey>,
    /// A revocation mechanism we cannot evaluate (for example a designated
    /// revoker, or a revocation signature we could not verify as self-issued).
    unsupported_revocation: bool,
}

struct ParsedUser {
    tag: u8,
    body: Zeroizing<Vec<u8>>,
    signatures: Vec<Signature>,
}

struct ParsedSubkey {
    packet: RawKeyPacket,
    signatures: Vec<Signature>,
}

struct ParsedKeyBlock {
    primary: RawKeyPacket,
    primary_signatures: Vec<Signature>,
    users: Vec<ParsedUser>,
    subkeys: Vec<ParsedSubkey>,
}

enum SignatureTarget {
    Primary,
    User(usize),
    Subkey(usize),
}

fn map_key_parse_error(error: Error) -> SignError {
    match error {
        Error::UnknownPubAlgo => SignError::UnsupportedSigningAlgorithm,
        _ => SignError::CorruptKey,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyPacketVersion {
    V4,
    V6,
}

fn parse_key_packet(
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

fn parse_signature(body: &[u8]) -> Result<Signature, SignError> {
    let len = u32::try_from(body.len()).map_err(|_| SignError::CorruptKey)?;
    let header = PacketHeader::new_fixed(Tag::Signature, len);
    Signature::try_from_reader(header, body).map_err(|_| SignError::CorruptKey)
}

fn parse_rpgp_primary(packet: &RawKeyPacket) -> Result<RpgpPublicKey, SignError> {
    let len = u32::try_from(packet.public.public_len).map_err(|_| SignError::CorruptKey)?;
    let public_body = packet
        .body
        .get(..packet.public.public_len)
        .ok_or(SignError::CorruptKey)?;
    let header = PacketHeader::new_fixed(Tag::PublicKey, len);
    RpgpPublicKey::try_from_reader(header, public_body).map_err(|_| SignError::CorruptKey)
}

fn parse_rpgp_subkey(packet: &RawKeyPacket) -> Result<RpgpPublicSubkey, SignError> {
    let len = u32::try_from(packet.public.public_len).map_err(|_| SignError::CorruptKey)?;
    let public_body = packet
        .body
        .get(..packet.public.public_len)
        .ok_or(SignError::CorruptKey)?;
    let header = PacketHeader::new_fixed(Tag::PublicSubkey, len);
    RpgpPublicSubkey::try_from_reader(header, public_body).map_err(|_| SignError::CorruptKey)
}

fn signature_has_issuer(signature: &Signature) -> bool {
    !signature.issuer_key_id().is_empty() || !signature.issuer_fingerprint().is_empty()
}

fn signature_issuer_is_primary(signature: &Signature, primary: &RpgpPublicKey) -> bool {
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

fn signature_may_be_self(signature: &Signature, primary: &RpgpPublicKey) -> bool {
    !signature_has_issuer(signature) || signature_issuer_is_primary(signature, primary)
}

fn check_self_signature(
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

fn is_positive_certification(typ: SignatureType) -> bool {
    matches!(
        typ,
        SignatureType::CertGeneric
            | SignatureType::CertPersona
            | SignatureType::CertCasual
            | SignatureType::CertPositive
    )
}

fn validate_key_block(block: ParsedKeyBlock) -> Result<RawKeyBlock, SignError> {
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
fn parse_key_blocks(data: &[u8]) -> Result<Vec<RawKeyBlock>, SignError> {
    parse_key_blocks_version(data, KeyPacketVersion::V4)
}

fn parse_key_blocks_v6(data: &[u8]) -> Result<Vec<RawKeyBlock>, SignError> {
    parse_key_blocks_version(data, KeyPacketVersion::V6)
}

fn parse_key_blocks_version(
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

fn parse_trust_anchors_fixed<'a, const N: usize>(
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
fn parse_trust_anchors_either<'a>(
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

struct PrimaryStatus {
    sign_capable: bool,
    encrypt_capable: bool,
}

struct SubkeyStatus {
    sign_capable: bool,
    encrypt_capable: bool,
}

fn collect_active_self_sigs<'a>(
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

fn newest_active(active: Vec<&VerifiedSig>) -> Result<(i64, Vec<&VerifiedSig>), SignError> {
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

fn key_expiration_time(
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

fn key_expiration_check(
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

fn evaluate_primary_lifecycle(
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

fn evaluate_subkey_lifecycle(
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
struct Capabilities {
    certify: bool,
    sign: bool,
    encrypt: bool,
    authenticate: bool,
}

impl Capabilities {
    fn from_newest(newest: &[&VerifiedSig]) -> Self {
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

fn upper_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn earliest_revocation_at(signatures: &[VerifiedSig]) -> Result<Option<i64>, SignError> {
    let mut earliest: Option<i64> = None;
    for signature in signatures {
        let created = signature.created()?;
        earliest = Some(earliest.map_or(created, |old| old.min(created)));
    }
    Ok(earliest)
}

fn lifecycle_status(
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

fn evaluate_primary_status(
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

fn evaluate_subkey_status(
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

fn unsupported_revocation_status(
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

fn earliest_optional(first: Option<i64>, second: Option<i64>) -> Option<i64> {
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

fn key_status_blocks(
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

fn validate_data_signature_lifecycle(signature: &Signature, at_time: i64) -> Result<(), SignError> {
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

fn signing_algorithm(public: &PublicKey) -> Result<SigningAlgorithm, SignError> {
    match public.algorithm {
        ALG_RSA_ENCRYPT_SIGN | ALG_RSA_SIGN => Ok(SigningAlgorithm::Rsa),
        ALG_EDDSA => match &public.material {
            Material::Eddsa { oid, .. } if oid.as_slice() == OID_ED25519 => {
                Ok(SigningAlgorithm::Ed25519)
            }
            _ => Err(SignError::UnsupportedSigningAlgorithm),
        },
        ALG_ECDSA => match &public.material {
            Material::Ecdsa { oid, .. } if oid.as_slice() == OID_NIST_P256 => {
                Ok(SigningAlgorithm::EcdsaP256)
            }
            Material::Ecdsa { oid, .. } if oid.as_slice() == OID_NIST_P384 => {
                Ok(SigningAlgorithm::EcdsaP384)
            }
            Material::Ecdsa { oid, .. } if oid.as_slice() == OID_NIST_P521 => {
                Ok(SigningAlgorithm::EcdsaP521)
            }
            _ => Err(SignError::UnsupportedSigningAlgorithm),
        },
        ALG_ED25519 => match &public.material {
            Material::Ed25519(_) => Ok(SigningAlgorithm::Ed25519),
            _ => Err(SignError::UnsupportedSigningAlgorithm),
        },
        ALG_ED448 => match &public.material {
            Material::Ed448(_) => Ok(SigningAlgorithm::Ed448),
            _ => Err(SignError::UnsupportedSigningAlgorithm),
        },
        _ => Err(SignError::UnsupportedSigningAlgorithm),
    }
}

fn effective_digest(
    algorithm: SigningAlgorithm,
    options: &ParsedOptions,
) -> Result<HashAlgorithm, SignError> {
    let digest = options.digest.unwrap_or_else(|| algorithm.default_digest());
    if !algorithm.accepts_digest(digest) {
        return Err(SignError::DigestTooWeak {
            digest: digest_name(digest),
            curve: algorithm.curve_name(),
        });
    }
    Ok(digest)
}

fn map_secret_error(error: super::key::SecretError) -> SignError {
    match error {
        super::key::SecretError::NeedPassword => SignError::NeedSecretPassword,
        super::key::SecretError::WrongPassword => SignError::WrongPassword,
        super::key::SecretError::UnsupportedCipher => SignError::UnsupportedCipher,
        super::key::SecretError::CorruptKey => SignError::CorruptKey,
    }
}

#[derive(Debug)]
enum SignerKey {
    Primary(RpgpSecretKey),
    Subkey(RpgpSecretSubkey),
}

impl SignerKey {
    fn as_signing_key(&self) -> &dyn SigningKey {
        match self {
            Self::Primary(key) => key,
            Self::Subkey(key) => key,
        }
    }
}

impl KeyDetails for SignerKey {
    fn version(&self) -> KeyVersion {
        self.as_signing_key().version()
    }

    fn legacy_key_id(&self) -> KeyId {
        self.as_signing_key().legacy_key_id()
    }

    fn fingerprint(&self) -> Fingerprint {
        self.as_signing_key().fingerprint()
    }

    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.as_signing_key().algorithm()
    }

    fn created_at(&self) -> Timestamp {
        self.as_signing_key().created_at()
    }

    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.as_signing_key().legacy_v3_expiration_days()
    }

    fn public_params(&self) -> &PublicParams {
        self.as_signing_key().public_params()
    }
}

impl SigningKey for SignerKey {
    fn sign(
        &self,
        key_pw: &Password,
        hash: HashAlgorithm,
        data: &[u8],
    ) -> ::pgp::errors::Result<SignatureBytes> {
        self.as_signing_key().sign(key_pw, hash, data)
    }

    fn hash_alg(&self) -> HashAlgorithm {
        self.as_signing_key().hash_alg()
    }
}

impl SignerKey {
    /// Unlock a protected V6 key in place once so the KDF is not repeated by
    /// rPGP during signing, and a wrong password is reported as
    /// `WrongPassword` rather than a generic signing failure.
    fn unlock(&mut self, password: &Password) -> Result<(), SignError> {
        let result = match self {
            Self::Primary(key) => key.remove_password(password),
            Self::Subkey(key) => key.remove_password(password),
        };
        result.map_err(|_| SignError::WrongPassword)
    }
}

fn parse_signer_key(packet: &RawKeyPacket) -> Result<SignerKey, SignError> {
    let len = u32::try_from(packet.body.len()).map_err(|_| SignError::CorruptKey)?;
    match packet.tag {
        TAG_SECRET_KEY => {
            let header = PacketHeader::new_fixed(Tag::SecretKey, len);
            let key = RpgpSecretKey::try_from_reader(header, packet.body.as_slice())
                .map_err(|_| SignError::CorruptKey)?;
            Ok(SignerKey::Primary(key))
        }
        TAG_SECRET_SUBKEY => {
            let header = PacketHeader::new_fixed(Tag::SecretSubkey, len);
            let key = RpgpSecretSubkey::try_from_reader(header, packet.body.as_slice())
                .map_err(|_| SignError::CorruptKey)?;
            Ok(SignerKey::Subkey(key))
        }
        TAG_PUBLIC_KEY | TAG_PUBLIC_SUBKEY => Err(SignError::ExpectSecretKey),
        _ => Err(SignError::CorruptKey),
    }
}

struct PreparedSigner {
    signer: SignerKey,
    password: Password,
    digest: HashAlgorithm,
}

fn select_signing_key_at(block: &RawKeyBlock, at_time: i64) -> Result<&RawKeyPacket, SignError> {
    let primary = evaluate_primary_lifecycle(block, at_time)?;
    if primary.sign_capable {
        return Ok(&block.primary);
    }
    let mut candidates = Vec::new();
    let mut first_lifecycle_error = None;
    for subkey in &block.subkeys {
        match evaluate_subkey_lifecycle(subkey, at_time) {
            Ok(status) if status.sign_capable => candidates.push(&subkey.packet),
            Ok(_) => {}
            Err(error) => {
                if subkey.packet.can_sign && first_lifecycle_error.is_none() {
                    first_lifecycle_error = Some(error);
                }
            }
        }
    }
    match candidates.len() {
        0 => match first_lifecycle_error {
            Some(error) => Err(error),
            None => Err(SignError::NoSigningKey),
        },
        1 => Ok(candidates[0]),
        _ => Err(SignError::MultipleSigningKeys),
    }
}

/// A validated V6 key packet selected for public-key encryption/decryption.
#[derive(Clone)]
pub(crate) struct V6EncryptionKey {
    pub(crate) tag: u8,
    pub(crate) body: Zeroizing<Vec<u8>>,
    pub(crate) public: PublicKey,
}

fn is_v6_encryption_algorithm(algorithm: u8) -> bool {
    matches!(
        algorithm,
        ALG_RSA_ENCRYPT_SIGN | ALG_RSA_ENCRYPT | ALG_ECDH | ALG_X25519 | ALG_X448
    )
}

fn packet_can_encrypt(packet: &RawKeyPacket) -> bool {
    packet.can_encrypt
        && packet.public.can_encrypt
        && is_v6_encryption_algorithm(packet.public.algorithm)
}

/// Select the single V6 encryption-capable key packet from a validated V6 key
/// block.
///
/// `secret` requires secret key packets (decryption) and rejects public keys
/// with `ExpectSecretKey`; public-key encryption rejects secret keys with
/// `ExpectPublicKey`. When `recipient` is a V6 fingerprint from a PKESK, only
/// that exact component may match (otherwise `WrongKey`). Without a recipient
/// fingerprint (anonymous PKESK) an encryption-capable primary key is
/// preferred, otherwise a single encryption-capable subkey is required.
///
/// When `at_time` is supplied, lifecycle evaluation at that explicit Unix
/// time decides encryption capability and rejects expired, revoked, not-yet-
/// valid and unsupported-revocation keys (mapped to `NoUsableKey`, preserving
/// `CorruptKey` for malformed metadata). Without `at_time`, the verified key
/// flags captured while validating the key block are used, matching the
/// lifecycle-blind signing path. Multiple primary keys report `MultipleKeys`,
/// no usable component `NoUsableKey`, and ambiguous subkeys `MultipleSubkeys`;
/// malformed or unverifiable blocks report `CorruptKey`.
pub(crate) fn select_v6_encryption_key(
    key: &[u8],
    secret: bool,
    recipient: Option<&KeyFingerprint>,
    at_time: Option<i64>,
) -> Result<V6EncryptionKey, Error> {
    let blocks = match parse_key_blocks_v6(key) {
        Ok(blocks) => blocks,
        Err(SignError::UnsupportedKeyVersion) => return Err(Error::UnsupportedKeyVersion),
        Err(SignError::MixedKeyVersions) => return Err(Error::MixedKeyVersions),
        Err(SignError::CorruptKey) => return Err(Error::CorruptKey),
        Err(_) => return Err(Error::CorruptKey),
    };
    if blocks.len() > 1 {
        return Err(Error::MultipleKeys);
    }
    let block = blocks.first().ok_or(Error::CorruptKey)?;

    let matches_recipient = |packet: &RawKeyPacket| match recipient {
        Some(fingerprint) => packet.public.fingerprint == *fingerprint,
        None => true,
    };

    let primary_encrypt_capable = match at_time {
        Some(at_time) => evaluate_primary_lifecycle(block, at_time)
            .map(|status| status.encrypt_capable)
            .map_err(|error| match error {
                SignError::CorruptKey => Error::CorruptKey,
                SignError::UnsupportedKeyVersion => Error::UnsupportedKeyVersion,
                SignError::MixedKeyVersions => Error::MixedKeyVersions,
                _ => Error::NoUsableKey,
            })?,
        None => packet_can_encrypt(&block.primary),
    };

    let subkey_encrypt_capable = |subkey: &ValidatedSubkey| -> Result<bool, Error> {
        match at_time {
            Some(at_time) => evaluate_subkey_lifecycle(subkey, at_time)
                .map(|status| status.encrypt_capable)
                .map_err(|error| match error {
                    SignError::CorruptKey => Error::CorruptKey,
                    SignError::UnsupportedKeyVersion => Error::UnsupportedKeyVersion,
                    SignError::MixedKeyVersions => Error::MixedKeyVersions,
                    _ => Error::NoUsableKey,
                }),
            None => Ok(packet_can_encrypt(&subkey.packet)),
        }
    };

    let chosen = if recipient.is_some() {
        let primary_matches = matches_recipient(&block.primary) && primary_encrypt_capable;
        if primary_matches {
            Some(&block.primary)
        } else {
            let mut candidates = Vec::new();
            for subkey in &block.subkeys {
                let capable = matches_recipient(&subkey.packet) && subkey_encrypt_capable(subkey)?;
                if capable {
                    candidates.push(&subkey.packet);
                }
            }
            match candidates.as_slice() {
                [only] => Some(*only),
                [] => return Err(Error::WrongKey),
                _ => return Err(Error::MultipleSubkeys),
            }
        }
    } else if primary_encrypt_capable {
        Some(&block.primary)
    } else {
        let mut candidates = Vec::new();
        for subkey in &block.subkeys {
            if subkey_encrypt_capable(subkey)? {
                candidates.push(&subkey.packet);
            }
        }
        match candidates.as_slice() {
            [only] => Some(*only),
            [] => return Err(Error::NoUsableKey),
            _ => return Err(Error::MultipleSubkeys),
        }
    };

    let chosen = chosen.ok_or(Error::CorruptKey)?;
    match (secret, chosen.tag) {
        (true, TAG_PUBLIC_KEY | TAG_PUBLIC_SUBKEY) => Err(Error::ExpectSecretKey),
        (false, TAG_SECRET_KEY | TAG_SECRET_SUBKEY) => Err(Error::ExpectPublicKey),
        _ => Ok(V6EncryptionKey {
            tag: chosen.tag,
            body: chosen.body.clone(),
            public: chosen.public.clone(),
        }),
    }
}

fn prepare_signer_version(
    key: &[u8],
    password: Option<&[u8]>,
    options: &ParsedOptions,
    at_time: Option<i64>,
    version: KeyPacketVersion,
) -> Result<PreparedSigner, SignError> {
    let blocks = match version {
        KeyPacketVersion::V4 => parse_key_blocks(key)?,
        KeyPacketVersion::V6 => parse_key_blocks_v6(key)?,
    };
    if blocks.len() != 1 {
        return Err(SignError::MultipleKeys);
    }
    let block = &blocks[0];

    let selected = match at_time {
        None => {
            if block.primary.can_sign {
                &block.primary
            } else {
                let mut candidates = block
                    .subkeys
                    .iter()
                    .filter(|subkey| subkey.packet.can_sign)
                    .map(|subkey| &subkey.packet);
                let first = candidates.next().ok_or(SignError::NoSigningKey)?;
                if candidates.next().is_some() {
                    return Err(SignError::MultipleSigningKeys);
                }
                first
            }
        }
        Some(at_time) => select_signing_key_at(block, at_time)?,
    };

    // Algorithm support is checked before password validation so that an
    // unsupported key always reports that error, even for a protected key.
    let algorithm = signing_algorithm(&selected.public)?;
    let digest = effective_digest(algorithm, options)?;

    if !matches!(selected.tag, TAG_SECRET_KEY | TAG_SECRET_SUBKEY) {
        return Err(SignError::ExpectSecretKey);
    }

    let password = password.filter(|pw| !pw.is_empty());
    let protected = match version {
        KeyPacketVersion::V4 => {
            super::key::validate_secret(&selected.body, password).map_err(map_secret_error)?;
            false
        }
        KeyPacketVersion::V6 => {
            let protection =
                super::key::validate_v6_secret_header(&selected.body, selected.public.public_len)
                    .map_err(map_secret_error)?;
            if protection.is_encrypted() && password.is_none() {
                return Err(SignError::NeedSecretPassword);
            }
            protection.is_encrypted()
        }
    };

    let mut signer = parse_signer_key(selected)?;
    if version == KeyPacketVersion::V6 {
        if protected {
            let key_password = Password::from(password.unwrap_or(&[]));
            signer.unlock(&key_password)?;
            drop(key_password);
        }
        return Ok(PreparedSigner {
            signer,
            password: Password::empty(),
            digest,
        });
    }
    Ok(PreparedSigner {
        signer,
        password: Password::from(password.unwrap_or(&[])),
        digest,
    })
}

fn prepare_signer_with_time(
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
    at_time: Option<i64>,
) -> Result<PreparedSigner, SignError> {
    let options = parse_signing_options(options)?;
    prepare_signer_version(key, password, &options, at_time, KeyPacketVersion::V4)
}

fn prepare_signer_unified_with_time(
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
    at_time: Option<i64>,
) -> Result<PreparedSigner, SignError> {
    let options = parse_signing_options(options)?;
    match key_version_profile(key) {
        KeyVersionProfile::V5 => Err(SignError::UnsupportedKeyVersion),
        KeyVersionProfile::MixedV4V6 => Err(SignError::MixedKeyVersions),
        KeyVersionProfile::V6 => {
            prepare_signer_version(key, password, &options, at_time, KeyPacketVersion::V6)
        }
        KeyVersionProfile::V4 | KeyVersionProfile::Unknown => {
            prepare_signer_version(key, password, &options, at_time, KeyPacketVersion::V4)
        }
    }
}

fn prepare_signer(
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
) -> Result<PreparedSigner, SignError> {
    prepare_signer_with_time(key, password, options, None)
}

fn produce_signed_message(data: &[u8], prepared: PreparedSigner) -> Result<Vec<u8>, SignError> {
    let PreparedSigner {
        signer,
        password,
        digest,
    } = prepared;
    let payload = Bytes::copy_from_slice(data);
    let mut rng = rand::thread_rng();
    let mut builder = MessageBuilder::from_bytes("", payload);
    builder.sign(signer.as_signing_key(), password, digest);
    builder
        .to_vec(&mut rng)
        .map_err(|_| SignError::SigningFailed)
}

fn produce_detached_signature(data: &[u8], prepared: PreparedSigner) -> Result<Vec<u8>, SignError> {
    let PreparedSigner {
        signer,
        password,
        digest,
    } = prepared;
    let mut rng = rand::thread_rng();
    let signature = DetachedSignature::sign_binary_data(&mut rng, &signer, &password, digest, data)
        .map_err(|_| SignError::SigningFailed)?;
    signature.to_bytes().map_err(|_| SignError::SigningFailed)
}

/// Sign `data` as a binary OpenPGP signed message.
pub(crate) fn sign_message(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
) -> Result<Vec<u8>, SignError> {
    produce_signed_message(data, prepare_signer(key, password, options)?)
}

/// Sign `data` as a binary OpenPGP signed message after checking key
/// lifecycle at the explicit Unix time `at_time`.
pub(crate) fn sign_message_at(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
    at_time: i64,
) -> Result<Vec<u8>, SignError> {
    produce_signed_message(
        data,
        prepare_signer_with_time(key, password, options, Some(at_time))?,
    )
}

/// Sign `data` as a binary OpenPGP detached signature packet.
pub(crate) fn sign_detached(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
) -> Result<Vec<u8>, SignError> {
    produce_detached_signature(data, prepare_signer(key, password, options)?)
}

/// Sign `data` as a detached signature after checking key lifecycle at the
/// explicit Unix time `at_time`.
pub(crate) fn sign_detached_at(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
    at_time: i64,
) -> Result<Vec<u8>, SignError> {
    produce_detached_signature(
        data,
        prepare_signer_with_time(key, password, options, Some(at_time))?,
    )
}

/// Unified SQL 2.4 inline signing: dispatch V4 and V6 key packets from the
/// key version while keeping the V4-only entry points above unchanged.
pub(crate) fn sign_message_unified_at(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
    at_time: i64,
) -> Result<Vec<u8>, SignError> {
    produce_signed_message(
        data,
        prepare_signer_unified_with_time(key, password, options, Some(at_time))?,
    )
}

/// Unified SQL 2.4 detached signing: dispatch V4 and V6 key packets from the
/// key version while keeping the V4-only entry points above unchanged.
pub(crate) fn sign_detached_unified_at(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
    at_time: i64,
) -> Result<Vec<u8>, SignError> {
    produce_detached_signature(
        data,
        prepare_signer_unified_with_time(key, password, options, Some(at_time))?,
    )
}

#[derive(Debug)]
enum VerifyKey {
    Primary(RpgpPublicKey),
    Subkey(RpgpPublicSubkey),
}

impl VerifyKey {
    fn verifying_key(&self) -> &dyn VerifyingKey {
        match self {
            Self::Primary(key) => key,
            Self::Subkey(key) => key,
        }
    }

    fn matches_signature(&self, signature: &Signature) -> bool {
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

fn parse_verify_key(packet: &RawKeyPacket) -> Result<VerifyKey, SignError> {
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

struct VerificationEntry {
    key: VerifyKey,
    block_index: usize,
    subkey_index: Option<usize>,
}

fn collect_verification_entries(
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

fn parse_verification_blocks(data: &[u8]) -> Result<Vec<RawKeyBlock>, SignError> {
    parse_key_blocks(data).map_err(|err| match err {
        SignError::UnsupportedSigningAlgorithm => SignError::CorruptKey,
        other => other,
    })
}

fn parse_verification_blocks_v6(data: &[u8]) -> Result<Vec<RawKeyBlock>, SignError> {
    parse_key_blocks_v6(data).map_err(|err| match err {
        SignError::UnsupportedSigningAlgorithm => SignError::CorruptKey,
        other => other,
    })
}

fn map_verify_error(error: ::pgp::errors::Error) -> SignError {
    let message = error.to_string().to_ascii_lowercase();
    if message.contains("unsupported") {
        SignError::UnsupportedSignature
    } else {
        SignError::SignatureMismatch
    }
}

fn parse_detached_signature(data: &[u8]) -> Result<Signature, SignError> {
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

fn validate_data_signature_for_version(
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

fn find_verification_entry<'a>(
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
enum TrustAnchorSet<'a> {
    V4(&'a [[u8; 20]]),
    V6(&'a [[u8; 32]]),
}

impl TrustAnchorSet<'_> {
    fn contains(&self, fingerprint: &KeyFingerprint) -> bool {
        match (self, fingerprint) {
            (Self::V4(anchors), KeyFingerprint::V4(fingerprint)) => anchors.contains(fingerprint),
            (Self::V6(anchors), KeyFingerprint::V6(fingerprint)) => anchors.contains(fingerprint),
            _ => false,
        }
    }
}

fn enforce_verification_policy(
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

fn verify_message_inner(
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
pub(crate) fn verify_message_unified<'a>(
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

fn verify_detached_inner(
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
pub(crate) fn verify_detached_unified<'a>(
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

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_parse_key_block(key: &[u8]) -> bool {
    parse_key_blocks(key).is_ok()
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_key_status(key: &[u8], at_time: i64) -> bool {
    key_status(key, at_time, &[]).is_ok()
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_key_status_v6(key: &[u8], at_time: i64) -> bool {
    key_status_v6(key, at_time, &[]).is_ok()
}

#[cfg(test)]
mod tests {
    use super::super::packet::write_packet;
    use super::*;
    use ::pgp::packet::SignatureVersionSpecific;

    const ED25519_PRIMARY_PUB: &[u8] = include_bytes!("../../tests/keys/cv25519.pub.gpg");
    const ED25519_PROT_SEC: &[u8] = include_bytes!("../../tests/keys/ed25519-prot.sec.gpg");
    const ED25519_PROT_PUB: &[u8] = include_bytes!("../../tests/keys/ed25519-prot.sec.pub.gpg");
    const ED25519_SUB_SEC: &[u8] = include_bytes!("../../tests/keys/ed25519-sub.sec.gpg");
    const ED25519_SUB_PUB: &[u8] = include_bytes!("../../tests/keys/ed25519-sub.pub.gpg");
    const ED25519_CERTONLY_SEC: &[u8] = include_bytes!("../../tests/keys/ed25519-certonly.sec.gpg");
    const RSA_SEC: &[u8] = include_bytes!("../../tests/keys/rsa2048.sec.gpg");
    const RSA_PUB: &[u8] = include_bytes!("../../tests/keys/rsa2048.pub.gpg");
    const RSA_PROT_SEC: &[u8] = include_bytes!("../../tests/keys/rsa2048-protected.sec.gpg");
    const RSA_PROT_PUB: &[u8] = include_bytes!("../../tests/keys/rsa2048-protected.pub.gpg");
    const RSA3072_SEC: &[u8] = include_bytes!("../../tests/keys/rsa3072.sec.gpg");
    const RSA3072_PUB: &[u8] = include_bytes!("../../tests/keys/rsa3072.pub.gpg");
    const RSA3072_PROT_SEC: &[u8] = include_bytes!("../../tests/keys/rsa3072-protected.sec.gpg");
    const RSA3072_PROT_PUB: &[u8] = include_bytes!("../../tests/keys/rsa3072-protected.pub.gpg");
    const RSA4096_SEC: &[u8] = include_bytes!("../../tests/keys/rsa4096.sec.gpg");
    const RSA4096_PUB: &[u8] = include_bytes!("../../tests/keys/rsa4096.pub.gpg");
    const RSA4096_PROT_SEC: &[u8] = include_bytes!("../../tests/keys/rsa4096-protected.sec.gpg");
    const RSA4096_PROT_PUB: &[u8] = include_bytes!("../../tests/keys/rsa4096-protected.pub.gpg");
    const RSA_SIGN_ONLY_PUB: &[u8] = include_bytes!("../../tests/keys/signonly.pub.gpg");
    const DSA_PUB: &[u8] = include_bytes!("../../tests/keys/dsa2048.pub.gpg");
    const DSA_VERIFY_SEC: &[u8] = include_bytes!("../../tests/keys/dsa2048-verify.sec.gpg");
    const DSA_VERIFY_PUB: &[u8] = include_bytes!("../../tests/keys/dsa2048-verify.pub.gpg");
    const ECDSA_P256_SEC: &[u8] = include_bytes!("../../tests/keys/ecdsa-p256.sec.gpg");
    const ECDSA_P256_PUB: &[u8] = include_bytes!("../../tests/keys/ecdsa-p256.sec.pub.gpg");
    const ECDSA_P256_PROT_SEC: &[u8] =
        include_bytes!("../../tests/keys/ecdsa-p256-protected.sec.gpg");
    const ECDSA_P256_PROT_PUB: &[u8] =
        include_bytes!("../../tests/keys/ecdsa-p256-protected.sec.pub.gpg");
    const ECDSA_P384_SEC: &[u8] = include_bytes!("../../tests/keys/ecdsa-p384.sec.gpg");
    const ECDSA_P384_PUB: &[u8] = include_bytes!("../../tests/keys/ecdsa-p384.sec.pub.gpg");
    const ECDSA_P521_SEC: &[u8] = include_bytes!("../../tests/keys/ecdsa-p521.sec.gpg");
    const ECDSA_P521_PUB: &[u8] = include_bytes!("../../tests/keys/ecdsa-p521.sec.pub.gpg");
    const ENCRYPT_ONLY_SEC: &[u8] = include_bytes!("../../tests/keys/encrypt-only.sec.gpg");
    const ROGUE_SUBKEY_PUB: &[u8] = include_bytes!("../../tests/keys/rogue-subkey.pub.gpg");
    const ROGUE_SUBKEY_SEC: &[u8] = include_bytes!("../../tests/keys/rogue-subkey.sec.gpg");
    const FORGED_BINDING_PUB: &[u8] = include_bytes!("../../tests/keys/forged-binding.pub.gpg");
    const UNSIGNED_SUBKEY_PUB: &[u8] = include_bytes!("../../tests/keys/unsigned-subkey.pub.gpg");
    const MISSING_BACKSIG_PUB: &[u8] = include_bytes!("../../tests/keys/missing-backsig.pub.gpg");
    const UNSIGNED_USERID_PUB: &[u8] = include_bytes!("../../tests/keys/unsigned-userid.pub.gpg");
    const INVALID_USERSIG_PUB: &[u8] = include_bytes!("../../tests/keys/invalid-usersig.pub.gpg");
    const THIRDPARTY_CERT_PUB: &[u8] = include_bytes!("../../tests/keys/thirdparty-cert.pub.gpg");
    const THIRDPARTY_CERT_SEC: &[u8] = include_bytes!("../../tests/keys/thirdparty-cert.sec.gpg");
    const LIFECYCLE_CONTROL_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-control.pub.gpg");
    const LIFECYCLE_CONTROL_SEC: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-control.sec.gpg");
    const LIFECYCLE_EXPIRED_KEY_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-expired-key.pub.gpg");
    const LIFECYCLE_EXPIRED_KEY_SEC: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-expired-key.sec.gpg");
    const LIFECYCLE_EXPIRED_SUBKEY_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-expired-subkey.pub.gpg");
    const LIFECYCLE_EXPIRED_SUBKEY_SEC: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-expired-subkey.sec.gpg");
    const LIFECYCLE_REVOKED_KEY_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-key.pub.gpg");
    const LIFECYCLE_REVOKED_KEY_OLD_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-key-old.pub.gpg");
    const LIFECYCLE_REVOKED_KEY_SEC: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-key.sec.gpg");
    const LIFECYCLE_REVOKED_SUBKEY_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-subkey.pub.gpg");
    const LIFECYCLE_REVOKED_SUBKEY_OLD_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-subkey-old.pub.gpg");
    const LIFECYCLE_REVOKED_SUBKEY_SEC: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-subkey.sec.gpg");
    const LIFECYCLE_REVOKED_UID_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-uid.pub.gpg");
    const LIFECYCLE_REVOKED_UID_ONLY_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-uid-only.pub.gpg");
    const LIFECYCLE_REVOKED_UID_OLD_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-uid-old.pub.gpg");
    const LIFECYCLE_DESIGNATED_REVOKER_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-designated-revoker.pub.gpg");
    const LIFECYCLE_MULTI_UID_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-multi-uid.pub.gpg");
    const LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-primary-subkey.pub.gpg");
    const LIFECYCLE_DOUBLE_REVOKED_KEY_PUB: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-double-revoked-key.pub.gpg");
    const LIFECYCLE_CONTROL_MESSAGE: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-control.bin");
    const LIFECYCLE_CONTROL_SIG: &[u8] = include_bytes!("../../tests/keys/lifecycle-control.sig");
    const LIFECYCLE_EXPIRED_KEY_MESSAGE: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-expired-key.bin");
    const LIFECYCLE_EXPIRED_KEY_SIG: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-expired-key.sig");
    const LIFECYCLE_EXPIRED_SUBKEY_MESSAGE: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-expired-subkey.bin");
    const LIFECYCLE_EXPIRED_SUBKEY_SIG: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-expired-subkey.sig");
    const LIFECYCLE_EXPIRED_SIGNATURE_MESSAGE: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-expired-signature.bin");
    const LIFECYCLE_EXPIRED_SIGNATURE_SIG: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-expired-signature.sig");
    const LIFECYCLE_REVOKED_KEY_MESSAGE: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-key.bin");
    const LIFECYCLE_REVOKED_KEY_SIG: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-key.sig");
    const LIFECYCLE_REVOKED_SUBKEY_MESSAGE: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-subkey.bin");
    const LIFECYCLE_REVOKED_SUBKEY_SIG: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-subkey.sig");
    const LIFECYCLE_REVOKED_UID_MESSAGE: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-uid.bin");
    const LIFECYCLE_REVOKED_UID_SIG: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-revoked-uid.sig");
    const LIFECYCLE_DESIGNATED_REVOKER_MESSAGE: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-designated-revoker.bin");
    const LIFECYCLE_DESIGNATED_REVOKER_SIG: &[u8] =
        include_bytes!("../../tests/keys/lifecycle-designated-revoker.sig");

    // Deterministic GnuPG --faked-system-time lifecycle fixtures.
    const LIFECYCLE_T0: i64 = 1_735_689_600;
    const LIFECYCLE_SIGNED_AT: i64 = LIFECYCLE_T0 + 3_600;
    const LIFECYCLE_REVOKED_AT: i64 = LIFECYCLE_T0 + 7_200;
    const LIFECYCLE_REVOKED_AT_2: i64 = LIFECYCLE_T0 + 10_800;
    const LIFECYCLE_KEY_EXPIRES: i64 = LIFECYCLE_T0 + 86_400;
    const LIFECYCLE_SIG_EXPIRES: i64 = LIFECYCLE_SIGNED_AT + 86_400;

    const V6_T0: i64 = 1_767_225_600;
    const V6_ED25519_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6.pub.gpg");
    const V6_ED25519_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6.sec.gpg");
    const V6_PROTECTED_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-protected.pub.gpg");
    const V6_PROTECTED_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-protected.sec.gpg");
    const V6_DIRECT_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-direct.pub.gpg");
    const V6_DIRECT_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-direct.sec.gpg");
    const V6_SIGNSUB_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-signsub.pub.gpg");
    const V6_SIGNSUB_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-signsub.sec.gpg");
    const V6_ED448_PUB: &[u8] = include_bytes!("../../tests/v6/generated/ed448-x448-v6.pub.gpg");
    const V6_ED448_SEC: &[u8] = include_bytes!("../../tests/v6/generated/ed448-x448-v6.sec.gpg");
    const V6_PROTECTED_ED448_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed448-x448-v6-protected.pub.gpg");
    const V6_PROTECTED_ED448_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed448-x448-v6-protected.sec.gpg");
    const V6_SIGNSUB_PROTECTED_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-signsub-protected.pub.gpg");
    const V6_SIGNSUB_PROTECTED_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-signsub-protected.sec.gpg");
    const V6_SHA384_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-sha384.pub.gpg");
    const V6_SHA384_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-sha384.sec.gpg");
    const V6_NO_SELF_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-no-active-selfsig.pub.gpg");
    const V6_NO_SELF_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-no-active-selfsig.sec.gpg");
    const V6_EXPIRED_KEY_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-expired-key.pub.gpg");
    const V6_EXPIRED_KEY_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-expired-key.sec.gpg");
    const V6_EXPIRED_SUB_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-expired-subkey.pub.gpg");
    const V6_EXPIRED_SUB_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-expired-subkey.sec.gpg");
    const V6_REVOKED_KEY_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-revoked-key.pub.gpg");
    const V6_REVOKED_KEY_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-revoked-key.sec.gpg");
    const V6_REVOKED_SUB_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-revoked-subkey.pub.gpg");
    const V6_REVOKED_SUB_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-revoked-subkey.sec.gpg");
    const V6_DESIGNATED_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-designated-revoker.pub.gpg");
    const V6_DESIGNATED_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-designated-revoker.sec.gpg");
    const V6_FOREIGN_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-foreign-revocation.pub.gpg");
    const V6_FOREIGN_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-foreign-revocation.sec.gpg");
    const V6_ED25519_FPR: &str = "D5DE8F51FE9FFD829FFA436F008FE0A8C0B0528E670FECDCB5F1C9B67BE9324D";
    const V6_ED25519_SUB_FPR: &str =
        "EF17768708971326E369ED407B4E152E3BE01FFC7B3887A3AD6AC45B19A04228";
    const V6_PROTECTED_FPR: &str =
        "0A9448FBC447D9FABDA3914792BDC7F2E51EFD3641ABD9630809F63BB0503EBA";
    const V6_PROTECTED_SUB_FPR: &str =
        "0B45E404BFD180F03C81262D6EEFB841273B9ED758F7504BDCBFF12E4548D18E";
    const V6_DIRECT_FPR: &str = "6DF312145CD8E95BEACDABE00149446FDF2610386A8CB8EC804EDC8134ABCBC2";
    const V6_DIRECT_SUB_FPR: &str =
        "D5CD6C179D09AF6C801FAB37C8C36D8F89AED8235716E7117277EA657A5E95DC";
    const V6_SIGNSUB_FPR: &str = "10ED9CF07AA2650D273E1D8FE2636AB02434FC3A348A593E72D98EBA0B58600F";
    const V6_SIGNSUB_SIGN_FPR: &str =
        "C83127AEEB89B8DCFF52A79CA45803BA8C0E446D9E0A980705AEF7E685E6E90A";
    const V6_SIGNSUB_ENC_FPR: &str =
        "46AE2BD6DD45F46E938F7C93619AA08B432061019F86415B1FE69F61996F64AC";
    const V6_ED448_FPR: &str = "7E28DE22CCEABE90999CF636A93E9D2DE2E4E62ADDA7B58B1F4E670A2B2CC314";
    const V6_ED448_SUB_FPR: &str =
        "14679FF4B0E95EFCAC65B1110A042DD230B1410AAFC5FF9C288B814DD5D5059E";
    const V6_PROTECTED_ED448_FPR: &str =
        "59193EC14644E434B33E62D7F1CAB128B0191354CE24B6E965D0C8BE5AB15E9A";
    const V6_SIGNSUB_PROTECTED_FPR: &str =
        "BE09CFBA4AFFDD1CBE0BC6D0C370C2DCFB9A7418E32078AEEA7CA0D32ECF981C";
    const V6_SIGNSUB_PROTECTED_SIGN_FPR: &str =
        "AB86ED6330E7C7D81CDB2F07C6B7DDAB3D08323672FBD3A697FCB5C6468BB00E";
    const V6_RFC_A3_FPR: &str = "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9";
    const V6_RFC_A3_SUB_FPR: &str =
        "12C83F1E706F6308FE151A417743A1F033790E93E9978488D1DB378DA9930885";
    const V6_SHA384_FPR: &str = "3226530229192AD975F914AE6F615BEB53302960EA0CC3027FC05812D4EF9FBE";
    const V6_SHA384_SUB_FPR: &str =
        "FBCE3482A635EAFF1B19AEAD7D7101A7507D4972654F8825A3E124B328A8EF77";
    const V6_NO_SELF_FPR: &str = "62996DEC1061DC67C95A0909E815B621B32BFA553468B53476F504BC2EF9DC78";
    const V6_NO_SELF_SUB_FPR: &str =
        "8E7929A0CC016429740BF8A8306F56B77AC65905692F11E968606085C2775898";
    const V6_EXPIRED_KEY_FPR: &str =
        "2DFFA7891D79B1F4D31B967EB6F8E0A9736375104ABB56D6EFB0FC0EBE7B7535";
    const V6_EXPIRED_KEY_SUB_FPR: &str =
        "B2E7B0C3AB92B06BB6C2B29F99E3CBD4C7CE9F6482BC26B576C5AA86E1CA820E";
    const V6_EXPIRED_SUB_FPR: &str =
        "D943283C8787786B10D1CDA9215ABDC01852B449E476218834E34D14E901121D";
    const V6_EXPIRED_ENC_SUB_FPR: &str =
        "840A56FAA0ECCA6DAAAF1026E602026DAA0C5E9E55F19565D7A7C00221FDEBC1";
    const V6_REVOKED_KEY_FPR: &str =
        "3B67B42645EAD141DD5A679A75A0730A5E3DF03026D0FD7D7BE511904FD6A1FA";
    const V6_REVOKED_KEY_SUB_FPR: &str =
        "66A0D17092F2E34E930124EDFD3E364AF0832ECA3BABD589302F06634A811209";
    const V6_REVOKED_SUB_FPR: &str =
        "B4AD3D7C11E02A89A444AA851D32A8D3E305C651D044DFA1A2E1209C5435D433";
    const V6_REVOKED_ENC_SUB_FPR: &str =
        "02BF6FCF5671BAC8CFBA11457C92984820B1E5FC03B58351025422846330F658";
    const V6_DESIGNATED_FPR: &str =
        "0486A7A04D93AB2F5F30DEB5EB79017CC6361C1F531FE11877FE80BD561B8496";
    const V6_DESIGNATED_SUB_FPR: &str =
        "D36D37F2A11E919ADFEACE09B61BB5BDB54E9E9E26333F264763E16495B935B5";
    const V6_FOREIGN_FPR: &str = "F33AFC40A871BB617193F4E389367E9FCA83131218E86360C67F086758EB9F61";
    const V6_FOREIGN_SUB_FPR: &str =
        "FD88A33EF74C0308FCA942F6809AB36A65C9EECB3F6C8F96E3DE59FB1493F1D5";
    const V6_EXPIRES_AT: i64 = V6_T0 + 86_400;
    const V6_REVOKED_AT: i64 = V6_T0 + 7_200;
    const V6_DETACHED_PAYLOAD: &[u8] = b"pgcrypto RFC 9580 v6 fixture\n";
    const V6_DETACHED_SHA384: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-sha384-v6.sig");
    const V6_DETACHED_SHA3_256: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-sha3-256-v6.sig");
    const V6_DETACHED_SHA3_512: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-sha3-512-v6.sig");
    const V6_DETACHED_DIRECT: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-direct-v6.sig");
    const V6_DETACHED_NOSIGN: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-nosign-v6.sig");
    const V6_DETACHED_KEYID: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-keyid-v6.sig");
    const V6_DETACHED_FUTURE: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-future-v6.sig");
    const V6_DETACHED_EXPIRING: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-expiring-v6.sig");
    const V6_DETACHED_NO_SELF: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-no-self-v6.sig");
    const V6_DETACHED_EXPIRED_KEY: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-expired-key-v6.sig");
    const V6_DETACHED_REVOKED_KEY: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-revoked-key-v6.sig");
    const V6_DETACHED_REVOKED_SUBKEY: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-revoked-subkey-v6.sig");
    const V6_DETACHED_DESIGNATED: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-designated-v6.sig");
    const V6_DETACHED_FOREIGN: &[u8] =
        include_bytes!("../../tests/v6/generated/detached-ed25519-foreign-v6.sig");
    const V6_SIGNED_ED25519: &[u8] =
        include_bytes!("../../tests/v6/generated/signed-ed25519-v6.msg");
    const V6_SIGNED_SIGNSUB: &[u8] =
        include_bytes!("../../tests/v6/generated/signed-ed25519-signsub-v6.msg");
    const V6_SIGNED_ED448: &[u8] = include_bytes!("../../tests/v6/generated/signed-ed448-v6.msg");
    const V6_SIGNED_SHA384: &[u8] =
        include_bytes!("../../tests/v6/generated/signed-ed25519-sha384-v6.msg");
    const V6_SIGNED_SHA3_256: &[u8] =
        include_bytes!("../../tests/v6/generated/signed-ed25519-sha3-256-v6.msg");
    const V6_SIGNED_FUTURE: &[u8] =
        include_bytes!("../../tests/v6/generated/signed-ed25519-future-v6.msg");
    const V6_SIGNED_EXPIRING: &[u8] =
        include_bytes!("../../tests/v6/generated/signed-ed25519-expiring-v6.msg");
    const V6_RFC_A7: &str = include_str!("../../tests/v6/rfc9580/rfc9580-a7-inline-signed.asc");
    const V6_RFC_A7_PAYLOAD: &[u8] =
        b"What we need from the grocery store:\n\n- tofu\n- vegetables\n- noodles\n";

    const CONTROL_FPR: &str = "295F44C997A36054D83CEF79F0834C7C7C189CF7";
    const EXPIRED_KEY_FPR: &str = "0A3E333C95EB3F3E2D6E1A29D7ACFF02F4CA3C9F";
    const EXPIRED_SUBKEY_PRIMARY_FPR: &str = "80ACFEC86E57B39DBAB7E394AC52E43A8B28ECDA";
    const EXPIRED_SUBKEY_FPR: &str = "8C71B8B51A20A89CB6E5E090D6282482197548FA";
    const REVOKED_KEY_FPR: &str = "B49C6F436E9826130826C762101ADF9F6C0004E7";
    const REVOKED_SUBKEY_PRIMARY_FPR: &str = "F7B5EC41968E875CE4D045A71E727920291496AB";
    const REVOKED_UID_FPR: &str = "F84C21A75F84A9C89CAF816E884ED17A870CB4F0";
    const DESIGNATED_REVOKER_FPR: &str = "7DE4679358958404FDF72A529D4BAD522C9B79C9";
    const MULTI_UID_FPR: &str = "E70C79F7337FAC3202E0580CDC8C1EF6EA4584FD";
    const MULTI_UID_SUBKEY_FPR: &str = "BEDB80229D2DCD2D46192A93EEA79F38B534E466";
    const REVOKED_PRIMARY_SUBKEY_FPR: &str = "0B74A29F0F462574FA3E99A321AAEB6748300DFF";
    const REVOKED_PRIMARY_SUBKEY_SUBKEY_FPR: &str = "14DF3365FAE61BFEC9C9C585CDAF288CE2D0D1D6";
    const DOUBLE_REVOKED_KEY_FPR: &str = "233C1BE7BA910703A01D7E541501C01DAAAFFE37";

    fn anchors(fingerprints: &[&str]) -> Vec<[u8; 20]> {
        parse_trust_anchors(fingerprints.iter().map(|fingerprint| Some(*fingerprint)))
            .expect("valid trust anchors")
    }
    const ED25519_MULTISUB_SEC: &[u8] = include_bytes!("../../tests/keys/ed25519-multisub.sec.gpg");
    const ED25519_PRIMARY_SUB_SEC: &[u8] =
        include_bytes!("../../tests/keys/ed25519-primary-sub.sec.gpg");
    const ED25519_PRIMARY_SUB_PUB: &[u8] =
        include_bytes!("../../tests/keys/ed25519-primary-sub.pub.gpg");
    const GPG_ED25519_PRIMARY: &[u8] = include_bytes!("../../tests/signed/gpg-ed25519-primary.bin");
    const GPG_ED25519_PROTECTED: &[u8] =
        include_bytes!("../../tests/signed/gpg-ed25519-protected.bin");
    const GPG_ED25519_SUBKEY: &[u8] = include_bytes!("../../tests/signed/gpg-ed25519-subkey.bin");
    const GPG_RSA2048: &[u8] = include_bytes!("../../tests/signed/gpg-rsa2048.bin");
    const GPG_RSA2048_SHA1: &[u8] = include_bytes!("../../tests/signed/gpg-rsa2048-sha1.bin");
    const GPG_RSA2048_PROTECTED: &[u8] =
        include_bytes!("../../tests/signed/gpg-rsa2048-protected.bin");
    const GPG_RSA3072: &[u8] = include_bytes!("../../tests/signed/gpg-rsa3072.bin");
    const GPG_RSA4096: &[u8] = include_bytes!("../../tests/signed/gpg-rsa4096.bin");
    const GPG_ECDSA_P256: &[u8] = include_bytes!("../../tests/signed/gpg-ecdsa-p256.bin");
    const GPG_ECDSA_P384: &[u8] = include_bytes!("../../tests/signed/gpg-ecdsa-p384.bin");
    const GPG_ECDSA_P521: &[u8] = include_bytes!("../../tests/signed/gpg-ecdsa-p521.bin");
    const GPG_DSA2048: &[u8] = include_bytes!("../../tests/signed/gpg-dsa2048.bin");
    const GPG_DETACHED_ED25519_PRIMARY: &[u8] =
        include_bytes!("../../tests/detached/gpg-ed25519-primary.sig");
    const GPG_DETACHED_ED25519_PROTECTED: &[u8] =
        include_bytes!("../../tests/detached/gpg-ed25519-protected.sig");
    const GPG_DETACHED_ED25519_SUBKEY: &[u8] =
        include_bytes!("../../tests/detached/gpg-ed25519-subkey.sig");
    const GPG_DETACHED_ED25519_TEXTMODE: &[u8] =
        include_bytes!("../../tests/detached/gpg-ed25519-textmode.sig");
    const GPG_DETACHED_RSA2048: &[u8] = include_bytes!("../../tests/detached/gpg-rsa2048.sig");
    const GPG_DETACHED_RSA2048_SHA1: &[u8] =
        include_bytes!("../../tests/detached/gpg-rsa2048-sha1.sig");
    const GPG_DETACHED_RSA2048_PROTECTED: &[u8] =
        include_bytes!("../../tests/detached/gpg-rsa2048-protected.sig");
    const GPG_DETACHED_RSA3072: &[u8] = include_bytes!("../../tests/detached/gpg-rsa3072.sig");
    const GPG_DETACHED_RSA4096: &[u8] = include_bytes!("../../tests/detached/gpg-rsa4096.sig");
    const GPG_DETACHED_ECDSA_P256: &[u8] =
        include_bytes!("../../tests/detached/gpg-ecdsa-p256.sig");
    const GPG_DETACHED_ECDSA_P384: &[u8] =
        include_bytes!("../../tests/detached/gpg-ecdsa-p384.sig");
    const GPG_DETACHED_ECDSA_P521: &[u8] =
        include_bytes!("../../tests/detached/gpg-ecdsa-p521.sig");
    const GPG_DETACHED_DSA2048: &[u8] = include_bytes!("../../tests/detached/gpg-dsa2048.sig");

    #[test]
    fn options_only_accept_digest_algo() {
        assert_eq!(parse_signing_options(None), Ok(ParsedOptions::default()));
        assert_eq!(
            parse_signing_options(Some(b"  \t\n")),
            Ok(ParsedOptions::default())
        );
        assert_eq!(
            parse_signing_options(Some(b" DIGEST-ALGO=SHA256 ")),
            Ok(ParsedOptions {
                digest: Some(HashAlgorithm::Sha256)
            })
        );
        assert_eq!(
            parse_signing_options(Some(b"digest-algo=sha384\0junk")),
            Ok(ParsedOptions {
                digest: Some(HashAlgorithm::Sha384)
            })
        );
        assert_eq!(
            parse_signing_options(Some(b"text-mode=1")),
            Err(SignError::UnknownOption("text-mode".to_owned()))
        );
        assert_eq!(
            parse_signing_options(Some(b"digest-algo=sha1")),
            Err(SignError::UnsupportedDigest("sha1".to_owned()))
        );
        assert_eq!(
            parse_signing_options(Some(b"digest-algo")),
            Err(SignError::MalformedOptions)
        );
        assert_eq!(
            parse_signing_options(Some(b"digest-algo=sha256,")),
            Err(SignError::MalformedOptions)
        );
        assert_eq!(
            parse_signing_options(Some(b"digest-algo=sha256=1")),
            Err(SignError::MalformedOptions)
        );
        assert_eq!(
            parse_signing_options(Some(b"digest-algo=sha512")),
            Ok(ParsedOptions {
                digest: Some(HashAlgorithm::Sha512)
            })
        );
    }

    fn signed_digest(message: &[u8]) -> HashAlgorithm {
        let packets = parse_packets(message).expect("signed message packets");
        let signature = packets
            .iter()
            .find(|packet| packet.tag == TAG_SIGNATURE)
            .expect("signature packet");
        parse_signature(&signature.body)
            .expect("signature")
            .config()
            .expect("signature config")
            .hash_alg
    }

    fn assert_digest(algorithm: &str) -> HashAlgorithm {
        match algorithm {
            "sha256" => HashAlgorithm::Sha256,
            "sha384" => HashAlgorithm::Sha384,
            "sha512" => HashAlgorithm::Sha512,
            other => panic!("unexpected digest {other}"),
        }
    }

    #[test]
    fn rsa_round_trip_all_digests_and_protected_key() {
        for digest in ["sha256", "sha384", "sha512"] {
            let options = format!("digest-algo={digest}");
            let signed = sign_message(b"rsa data", RSA_SEC, None, Some(options.as_bytes()))
                .expect("rsa sign");
            assert_eq!(signed_digest(&signed), assert_digest(digest));
            assert_eq!(
                verify_message(&signed, RSA_PUB).expect("rsa verify"),
                b"rsa data"
            );
        }

        let signed = sign_message(b"rsa default", RSA_SEC, None, None).expect("rsa default");
        assert_eq!(signed_digest(&signed), HashAlgorithm::Sha256);

        let signed = sign_message(b"rsa protected", RSA_PROT_SEC, Some(b"secret"), None)
            .expect("protected rsa sign");
        assert_eq!(
            verify_message(&signed, RSA_PROT_PUB).expect("protected rsa verify"),
            b"rsa protected"
        );
        assert_eq!(
            sign_message(b"data", RSA_PROT_SEC, None, None),
            Err(SignError::NeedSecretPassword)
        );
        assert_eq!(
            sign_message(b"data", RSA_PROT_SEC, Some(b"wrong"), None),
            Err(SignError::WrongPassword)
        );

        let mut tampered = sign_message(b"rsa tamper", RSA_SEC, None, None).expect("sign");
        let pos = tampered
            .windows(b"rsa tamper".len())
            .position(|window| window == b"rsa tamper")
            .expect("payload in message");
        tampered[pos] ^= 1;
        assert_eq!(
            verify_message(&tampered, RSA_PUB),
            Err(SignError::SignatureMismatch)
        );
    }

    #[test]
    fn ecdsa_round_trip_and_digest_minimums() {
        for (secret, public, default) in [
            (ECDSA_P256_SEC, ECDSA_P256_PUB, HashAlgorithm::Sha256),
            (ECDSA_P384_SEC, ECDSA_P384_PUB, HashAlgorithm::Sha384),
            (ECDSA_P521_SEC, ECDSA_P521_PUB, HashAlgorithm::Sha512),
        ] {
            let signed = sign_message(b"ecdsa default", secret, None, None).expect("ecdsa sign");
            assert_eq!(signed_digest(&signed), default);
            assert_eq!(
                verify_message(&signed, public).expect("ecdsa verify"),
                b"ecdsa default"
            );
        }

        for digest in ["sha256", "sha384", "sha512"] {
            let options = format!("digest-algo={digest}");
            let signed = sign_message(b"p256", ECDSA_P256_SEC, None, Some(options.as_bytes()))
                .expect("p256 sign");
            assert_eq!(signed_digest(&signed), assert_digest(digest));
            assert_eq!(
                verify_message(&signed, ECDSA_P256_PUB).expect("p256 verify"),
                b"p256"
            );
        }
        for digest in ["sha384", "sha512"] {
            let options = format!("digest-algo={digest}");
            let signed = sign_message(b"p384", ECDSA_P384_SEC, None, Some(options.as_bytes()))
                .expect("p384 sign");
            assert_eq!(signed_digest(&signed), assert_digest(digest));
            assert_eq!(
                verify_message(&signed, ECDSA_P384_PUB).expect("p384 verify"),
                b"p384"
            );
        }
        assert_eq!(
            sign_message(b"data", ECDSA_P384_SEC, None, Some(b"digest-algo=sha256")),
            Err(SignError::DigestTooWeak {
                digest: "sha256",
                curve: "NIST P-384",
            })
        );
        for digest in ["sha256", "sha384"] {
            let options = format!("digest-algo={digest}");
            assert_eq!(
                sign_message(b"data", ECDSA_P521_SEC, None, Some(options.as_bytes())),
                Err(SignError::DigestTooWeak {
                    digest: if digest == "sha256" {
                        "sha256"
                    } else {
                        "sha384"
                    },
                    curve: "NIST P-521",
                })
            );
        }
        let mut signed = sign_message(b"p521", ECDSA_P521_SEC, None, Some(b"digest-algo=sha512"))
            .expect("p521 sign");
        assert_eq!(
            verify_message(&signed, ECDSA_P521_PUB).expect("p521 verify"),
            b"p521"
        );
        *signed.last_mut().expect("signature byte") ^= 1;
        assert_eq!(
            verify_message(&signed, ECDSA_P521_PUB),
            Err(SignError::SignatureMismatch)
        );
    }

    #[test]
    fn unsupported_and_non_secret_keys_are_rejected() {
        assert_eq!(
            sign_message(b"data", DSA_PUB, None, None),
            Err(SignError::UnsupportedSigningAlgorithm)
        );
        // DSA is verify-only in 2.1: even a secret DSA key cannot sign.
        assert_eq!(
            sign_message(b"data", DSA_VERIFY_SEC, None, None),
            Err(SignError::UnsupportedSigningAlgorithm)
        );
        assert_eq!(
            sign_message(b"data", RSA_SIGN_ONLY_PUB, None, None),
            Err(SignError::ExpectSecretKey)
        );
    }

    #[test]
    fn keyring_with_distinct_keys_selects_the_signer() {
        let signed = sign_message(b"keyring", RSA_SEC, None, None).expect("rsa sign");
        let mut keyring = ED25519_PRIMARY_PUB.to_vec();
        keyring.extend_from_slice(RSA_PUB);
        assert_eq!(
            verify_message(&signed, &keyring).expect("verify with keyring"),
            b"keyring"
        );
        let mut keyring = ED25519_PRIMARY_PUB.to_vec();
        keyring.extend_from_slice(RSA_PROT_PUB);
        assert_eq!(verify_message(&signed, &keyring), Err(SignError::WrongKey));
    }

    #[test]
    fn rsa_key_sizes_and_protection_round_trip() {
        for (secret, public, password, label) in [
            (RSA3072_SEC, RSA3072_PUB, None, "rsa3072"),
            (
                RSA3072_PROT_SEC,
                RSA3072_PROT_PUB,
                Some(b"secret".as_slice()),
                "rsa3072-prot",
            ),
            (RSA4096_SEC, RSA4096_PUB, None, "rsa4096"),
            (
                RSA4096_PROT_SEC,
                RSA4096_PROT_PUB,
                Some(b"secret".as_slice()),
                "rsa4096-prot",
            ),
        ] {
            for digest in ["sha256", "sha384", "sha512"] {
                let options = format!("digest-algo={digest}");
                let signed =
                    sign_message(label.as_bytes(), secret, password, Some(options.as_bytes()))
                        .unwrap_or_else(|err| panic!("{label} sign ({digest}): {err:?}"));
                assert_eq!(signed_digest(&signed), assert_digest(digest));
                assert_eq!(
                    verify_message(&signed, public)
                        .unwrap_or_else(|err| panic!("{label} verify ({digest}): {err:?}")),
                    label.as_bytes()
                );
            }
        }
        assert_eq!(
            sign_message(b"data", RSA4096_PROT_SEC, None, None),
            Err(SignError::NeedSecretPassword)
        );
        assert_eq!(
            sign_message(b"data", RSA4096_PROT_SEC, Some(b"wrong"), None),
            Err(SignError::WrongPassword)
        );
    }

    #[test]
    fn protected_ecdsa_round_trip_and_password_errors() {
        let signed = sign_message(
            b"protected p256",
            ECDSA_P256_PROT_SEC,
            Some(b"secret"),
            None,
        )
        .expect("protected p256 sign");
        assert_eq!(signed_digest(&signed), HashAlgorithm::Sha256);
        assert_eq!(
            verify_message(&signed, ECDSA_P256_PROT_PUB).expect("protected p256 verify"),
            b"protected p256"
        );
        assert_eq!(
            sign_message(b"data", ECDSA_P256_PROT_SEC, None, None),
            Err(SignError::NeedSecretPassword)
        );
        assert_eq!(
            sign_message(b"data", ECDSA_P256_PROT_SEC, Some(b"wrong"), None),
            Err(SignError::WrongPassword)
        );
    }

    #[test]
    fn signing_key_selection_cases() {
        assert_eq!(
            sign_message(b"data", ENCRYPT_ONLY_SEC, None, None),
            Err(SignError::NoSigningKey)
        );
        assert_eq!(
            sign_message(b"data", ED25519_MULTISUB_SEC, None, None),
            Err(SignError::MultipleSigningKeys)
        );

        let signed = sign_message(b"primary wins", ED25519_PRIMARY_SUB_SEC, None, None)
            .expect("primary with signing subkey signs");
        assert!(
            signed
                .windows(8)
                .any(|window| window == [0xFC, 0x67, 0xB8, 0x69, 0xAE, 0x56, 0x4F, 0xA1])
        );
        assert!(
            !signed
                .windows(8)
                .any(|window| window == [0xD6, 0x47, 0xAB, 0xA4, 0x14, 0xA3, 0x82, 0x2D])
        );
        assert_eq!(
            verify_message(&signed, ED25519_PRIMARY_SUB_PUB).expect("verify primary-sub"),
            b"primary wins"
        );
    }

    #[test]
    fn gpg_rsa_and_ecdsa_signed_messages_verify() {
        for (message, public, expected) in [
            (GPG_RSA2048, RSA_PUB, b"GnuPG RSA2048\n".as_slice()),
            (
                GPG_RSA2048_SHA1,
                RSA_PUB,
                b"GnuPG RSA2048 SHA1\n".as_slice(),
            ),
            (
                GPG_RSA2048_PROTECTED,
                RSA_PROT_PUB,
                b"GnuPG RSA2048 protected\n".as_slice(),
            ),
            (GPG_RSA3072, RSA3072_PUB, b"GnuPG RSA3072\n".as_slice()),
            (GPG_RSA4096, RSA4096_PUB, b"GnuPG RSA4096\n".as_slice()),
            (
                GPG_ECDSA_P256,
                ECDSA_P256_PUB,
                b"GnuPG ECDSA P-256\n".as_slice(),
            ),
            (
                GPG_ECDSA_P384,
                ECDSA_P384_PUB,
                b"GnuPG ECDSA P-384\n".as_slice(),
            ),
            (
                GPG_ECDSA_P521,
                ECDSA_P521_PUB,
                b"GnuPG ECDSA P-521\n".as_slice(),
            ),
            (
                GPG_DSA2048,
                DSA_VERIFY_PUB,
                b"GnuPG DSA verify\n".as_slice(),
            ),
        ] {
            assert_eq!(verify_message(message, public), Ok(expected.to_vec()));
        }
    }

    #[test]
    fn ed25519_protected_round_trip() {
        let signed = sign_message(b"hello protected", ED25519_PROT_SEC, Some(b"secret"), None)
            .expect("sign");
        let payload = verify_message(&signed, ED25519_PROT_PUB).expect("verify");
        assert_eq!(payload, b"hello protected");
    }

    #[test]
    fn digest_must_meet_curve_minimum() {
        assert_eq!(
            sign_message(b"data", ECDSA_P384_SEC, None, Some(b"digest-algo=sha256")),
            Err(SignError::DigestTooWeak {
                digest: "sha256",
                curve: "NIST P-384",
            })
        );
    }

    #[test]
    fn multiple_key_blocks_are_rejected() {
        let mut two_blocks = ED25519_PROT_SEC.to_vec();
        two_blocks.extend_from_slice(ED25519_SUB_SEC);
        assert_eq!(
            sign_message(b"data", &two_blocks, Some(b"secret"), None),
            Err(SignError::MultipleKeys)
        );
    }

    #[test]
    fn ed25519_protected_password_errors() {
        assert_eq!(
            sign_message(b"data", ED25519_PROT_SEC, None, None),
            Err(SignError::NeedSecretPassword)
        );
        assert_eq!(
            sign_message(b"data", ED25519_PROT_SEC, Some(b""), None),
            Err(SignError::NeedSecretPassword)
        );
        assert_eq!(
            sign_message(b"data", ED25519_PROT_SEC, Some(b"wrong"), None),
            Err(SignError::WrongPassword)
        );
    }

    #[test]
    fn protected_key_reports_unsupported_cipher_and_corrupt_packet() {
        // The protected fixture uses S2K usage 254 and AES-128 (cipher 7);
        // offsets are relative to the key block start (two-byte packet header).
        let mut unsupported_cipher = ED25519_PROT_SEC.to_vec();
        assert_eq!(unsupported_cipher[53], 254);
        assert_eq!(unsupported_cipher[54], 7);
        unsupported_cipher[54] = 99;
        assert_eq!(
            sign_message(b"data", &unsupported_cipher, None, None),
            Err(SignError::UnsupportedCipher)
        );
        assert_eq!(
            sign_message(b"data", &unsupported_cipher, Some(b"secret"), None),
            Err(SignError::UnsupportedCipher)
        );

        let mut corrupt_usage = ED25519_PROT_SEC.to_vec();
        corrupt_usage[53] = 1;
        assert_eq!(
            sign_message(b"data", &corrupt_usage, Some(b"secret"), None),
            Err(SignError::CorruptKey)
        );
        assert_eq!(
            sign_message(b"data", &ED25519_PROT_SEC[..10], Some(b"secret"), None),
            Err(SignError::CorruptKey)
        );
    }

    #[test]
    fn ed25519_signing_subkey_round_trip() {
        let signed = sign_message(b"hello subkey", ED25519_SUB_SEC, None, None).expect("sign");
        // The primary key is certify-only; the signature must come from the
        // signing subkey (key ID C591D95199EB9B60).
        assert!(
            signed
                .windows(8)
                .any(|window| window == [0xC5, 0x91, 0xD9, 0x51, 0x99, 0xEB, 0x9B, 0x60])
        );
        assert!(
            !signed
                .windows(8)
                .any(|window| window == [0xAB, 0x65, 0x40, 0x79, 0x9E, 0x66, 0x11, 0xA7])
        );
        let payload = verify_message(&signed, ED25519_SUB_PUB).expect("verify");
        assert_eq!(payload, b"hello subkey");
    }

    #[test]
    fn key_without_signing_capability_is_rejected() {
        assert_eq!(
            sign_message(b"data", ED25519_CERTONLY_SEC, None, None),
            Err(SignError::NoSigningKey)
        );
    }

    #[test]
    fn gpg_ed25519_signed_messages_verify() {
        assert_eq!(
            verify_message(GPG_ED25519_PRIMARY, ED25519_PRIMARY_PUB),
            Ok(b"GnuPG Ed25519 primary\n".to_vec())
        );
        assert_eq!(
            verify_message(GPG_ED25519_PROTECTED, ED25519_PROT_PUB),
            Ok("GnuPG Ed25519 protected: привет\n".as_bytes().to_vec())
        );
        // Verification accepts a secret key block and only needs its public
        // part, without unlocking the secret material.
        assert_eq!(
            verify_message(GPG_ED25519_PROTECTED, ED25519_PROT_SEC),
            Ok("GnuPG Ed25519 protected: привет\n".as_bytes().to_vec())
        );
        assert_eq!(
            verify_message(GPG_ED25519_SUBKEY, ED25519_SUB_PUB),
            Ok(b"GnuPG Ed25519 subkey\n".to_vec())
        );
    }

    #[test]
    fn ed25519_public_key_rejected_and_wrong_key_detected() {
        assert_eq!(
            sign_message(b"data", ED25519_PROT_PUB, None, None),
            Err(SignError::ExpectSecretKey)
        );
        let signed = sign_message(b"data", ED25519_SUB_SEC, None, None).expect("sign");
        assert_eq!(
            verify_message(&signed, ED25519_PROT_PUB),
            Err(SignError::WrongKey)
        );
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let mut signed = sign_message(b"hello protected", ED25519_PROT_SEC, Some(b"secret"), None)
            .expect("sign");
        let pos = signed
            .windows(b"hello protected".len())
            .position(|window| window == b"hello protected")
            .expect("payload in message");
        signed[pos] ^= 1;
        assert_eq!(
            verify_message(&signed, ED25519_PROT_PUB),
            Err(SignError::SignatureMismatch)
        );
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let mut signed = sign_message(b"hello subkey", ED25519_SUB_SEC, None, None).expect("sign");
        *signed.last_mut().expect("signature byte") ^= 1;
        assert_eq!(
            verify_message(&signed, ED25519_SUB_PUB),
            Err(SignError::SignatureMismatch)
        );
    }

    #[test]
    fn malformed_and_unsigned_messages_are_rejected() {
        assert_eq!(
            verify_message(b"not an OpenPGP message", ED25519_SUB_PUB),
            Err(SignError::MalformedMessage)
        );
        // Literal data packet containing "hi" and no signature packets.
        let literal = [0xCB, 0x08, b'b', 0x00, 0, 0, 0, 0, b'h', b'i'];
        assert_eq!(
            verify_message(&literal, ED25519_SUB_PUB),
            Err(SignError::UnsignedMessage)
        );
    }

    #[test]
    fn multiple_matching_keys_are_rejected() {
        let signed = sign_message(b"hello subkey", ED25519_SUB_SEC, None, None).expect("sign");
        let mut two_blocks = ED25519_SUB_PUB.to_vec();
        two_blocks.extend_from_slice(ED25519_SUB_PUB);
        assert_eq!(
            verify_message(&signed, &two_blocks),
            Err(SignError::MultipleKeys)
        );
    }

    #[test]
    fn multiple_signatures_are_rejected() {
        let blocks = parse_key_blocks(ED25519_SUB_SEC).expect("key block");
        let signer = parse_signer_key(&blocks[0].subkeys[0].packet).expect("signer");
        let mut builder = MessageBuilder::from_bytes("", b"two signatures".as_slice());
        builder.sign(
            signer.as_signing_key(),
            Password::empty(),
            HashAlgorithm::Sha256,
        );
        builder.sign(
            signer.as_signing_key(),
            Password::empty(),
            HashAlgorithm::Sha256,
        );
        let signed = builder
            .to_vec(rand::thread_rng())
            .expect("two-signature message");
        assert_eq!(
            verify_message(&signed, ED25519_SUB_PUB),
            Err(SignError::MultipleSignatures)
        );
    }

    fn detached_config(signature: &[u8]) -> ::pgp::packet::SignatureConfig {
        let packets = parse_packets(signature).expect("detached packets");
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].tag, TAG_SIGNATURE);
        parse_signature(&packets[0].body)
            .expect("signature packet")
            .config()
            .expect("signature config")
            .clone()
    }

    #[test]
    fn detached_signatures_round_trip_all_algorithms() {
        for (secret, public, password, label) in [
            (ED25519_SUB_SEC, ED25519_SUB_PUB, None, "ed25519-sub"),
            (
                ED25519_PROT_SEC,
                ED25519_PROT_PUB,
                Some(b"secret".as_slice()),
                "ed25519-prot",
            ),
            (RSA_SEC, RSA_PUB, None, "rsa2048"),
            (
                RSA_PROT_SEC,
                RSA_PROT_PUB,
                Some(b"secret".as_slice()),
                "rsa2048-prot",
            ),
            (ECDSA_P256_SEC, ECDSA_P256_PUB, None, "p256"),
            (ECDSA_P384_SEC, ECDSA_P384_PUB, None, "p384"),
            (ECDSA_P521_SEC, ECDSA_P521_PUB, None, "p521"),
        ] {
            let data = format!("detached {label}").into_bytes();
            let signature = sign_detached(&data, secret, password, None)
                .unwrap_or_else(|err| panic!("{label} detached sign: {err:?}"));
            assert_eq!(
                detached_config(&signature).typ,
                SignatureType::Binary,
                "{label} signature type"
            );
            assert_eq!(
                verify_detached(&data, &signature, public),
                Ok(true),
                "{label} verify"
            );
            assert_eq!(
                verify_detached(b"different data", &signature, public),
                Ok(false),
                "{label} mismatching data"
            );
            assert_eq!(
                verify_detached(&data, &signature, ED25519_PRIMARY_PUB),
                Ok(false),
                "{label} mismatching key"
            );
        }
    }

    #[test]
    fn detached_signatures_use_options_and_curve_digests() {
        for (secret, public, digest, default) in [
            (RSA_SEC, RSA_PUB, HashAlgorithm::Sha512, false),
            (ECDSA_P256_SEC, ECDSA_P256_PUB, HashAlgorithm::Sha384, false),
            (ECDSA_P384_SEC, ECDSA_P384_PUB, HashAlgorithm::Sha384, true),
            (ECDSA_P521_SEC, ECDSA_P521_PUB, HashAlgorithm::Sha512, true),
        ] {
            let options = if default {
                None
            } else {
                Some(match digest {
                    HashAlgorithm::Sha384 => b"digest-algo=sha384".as_slice(),
                    HashAlgorithm::Sha512 => b"digest-algo=sha512".as_slice(),
                    _ => unreachable!(),
                })
            };
            let signature = sign_detached(b"detached options", secret, None, options)
                .expect("detached sign with options");
            assert_eq!(detached_config(&signature).hash_alg, digest);
            assert_eq!(
                verify_detached(b"detached options", &signature, public),
                Ok(true)
            );
        }
        assert_eq!(
            sign_detached(b"data", ECDSA_P384_SEC, None, Some(b"digest-algo=sha256"),),
            Err(SignError::DigestTooWeak {
                digest: "sha256",
                curve: "NIST P-384",
            })
        );
    }

    #[test]
    fn detached_signing_errors_match_message_signing() {
        assert_eq!(
            sign_detached(b"data", ED25519_PROT_SEC, None, None),
            Err(SignError::NeedSecretPassword)
        );
        assert_eq!(
            sign_detached(b"data", ED25519_PROT_SEC, Some(b"wrong"), None),
            Err(SignError::WrongPassword)
        );
        assert_eq!(
            sign_detached(b"data", ED25519_SUB_PUB, None, None),
            Err(SignError::ExpectSecretKey)
        );
        assert_eq!(
            sign_detached(b"data", DSA_VERIFY_SEC, None, None),
            Err(SignError::UnsupportedSigningAlgorithm)
        );
        assert_eq!(
            sign_detached(b"data", ED25519_CERTONLY_SEC, None, None),
            Err(SignError::NoSigningKey)
        );
        assert_eq!(
            sign_detached(b"data", ED25519_MULTISUB_SEC, None, None),
            Err(SignError::MultipleSigningKeys)
        );
        assert_eq!(
            sign_detached(b"data", ED25519_SUB_SEC, None, Some(b"text-mode=1")),
            Err(SignError::UnknownOption("text-mode".to_owned()))
        );
        assert_eq!(
            sign_detached(b"data", ED25519_SUB_SEC, None, Some(b"digest-algo=sha1")),
            Err(SignError::UnsupportedDigest("sha1".to_owned()))
        );
        assert_eq!(
            sign_detached(b"data", ED25519_SUB_SEC, None, Some(b"digest-algo")),
            Err(SignError::MalformedOptions)
        );
        let mut two_blocks = ED25519_PROT_SEC.to_vec();
        two_blocks.extend_from_slice(ED25519_SUB_SEC);
        assert_eq!(
            sign_detached(b"data", &two_blocks, Some(b"secret"), None),
            Err(SignError::MultipleKeys)
        );
    }

    #[test]
    fn gpg_detached_fixtures_verify() {
        for (signature, public, payload) in [
            (
                GPG_DETACHED_ED25519_PRIMARY,
                ED25519_PRIMARY_PUB,
                b"GnuPG Ed25519 primary
"
                .as_slice(),
            ),
            (
                GPG_DETACHED_ED25519_PROTECTED,
                ED25519_PROT_PUB,
                "GnuPG Ed25519 protected: привет
"
                .as_bytes(),
            ),
            (
                GPG_DETACHED_ED25519_SUBKEY,
                ED25519_SUB_PUB,
                b"GnuPG Ed25519 subkey
"
                .as_slice(),
            ),
            (
                GPG_DETACHED_RSA2048,
                RSA_PUB,
                b"GnuPG RSA2048
"
                .as_slice(),
            ),
            (
                GPG_DETACHED_RSA2048_SHA1,
                RSA_PUB,
                b"GnuPG RSA2048 SHA1
"
                .as_slice(),
            ),
            (
                GPG_DETACHED_RSA2048_PROTECTED,
                RSA_PROT_PUB,
                b"GnuPG RSA2048 protected
"
                .as_slice(),
            ),
            (
                GPG_DETACHED_RSA3072,
                RSA3072_PUB,
                b"GnuPG RSA3072
"
                .as_slice(),
            ),
            (
                GPG_DETACHED_RSA4096,
                RSA4096_PUB,
                b"GnuPG RSA4096
"
                .as_slice(),
            ),
            (
                GPG_DETACHED_ECDSA_P256,
                ECDSA_P256_PUB,
                b"GnuPG ECDSA P-256
"
                .as_slice(),
            ),
            (
                GPG_DETACHED_ECDSA_P384,
                ECDSA_P384_PUB,
                b"GnuPG ECDSA P-384
"
                .as_slice(),
            ),
            (
                GPG_DETACHED_ECDSA_P521,
                ECDSA_P521_PUB,
                b"GnuPG ECDSA P-521
"
                .as_slice(),
            ),
            (
                GPG_DETACHED_DSA2048,
                DSA_VERIFY_PUB,
                b"GnuPG DSA verify
"
                .as_slice(),
            ),
        ] {
            assert_eq!(verify_detached(payload, signature, public), Ok(true));
            assert_eq!(
                verify_detached(b"wrong payload", signature, public),
                Ok(false)
            );
        }

        // Verification accepts a secret key block and does not need the password.
        assert_eq!(
            verify_detached(
                "GnuPG Ed25519 protected: привет
"
                .as_bytes(),
                GPG_DETACHED_ED25519_PROTECTED,
                ED25519_PROT_SEC,
            ),
            Ok(true)
        );

        // GnuPG --textmode signatures canonicalize LF/CRLF line endings.
        assert_eq!(
            detached_config(GPG_DETACHED_ED25519_TEXTMODE).typ,
            SignatureType::Text
        );
        for payload in [
            b"GnuPG Ed25519 text
",
            b"GnuPG Ed25519 text
",
        ] {
            assert_eq!(
                verify_detached(payload, GPG_DETACHED_ED25519_TEXTMODE, ED25519_PRIMARY_PUB),
                Ok(true)
            );
        }
        assert_eq!(
            verify_detached(
                b"GnuPG Ed25519 text",
                GPG_DETACHED_ED25519_TEXTMODE,
                ED25519_PRIMARY_PUB
            ),
            Ok(false)
        );
    }

    #[test]
    fn key_bindings_are_verified_and_flags_come_from_valid_signatures() {
        let signed = sign_message(b"rogue payload", ED25519_SUB_SEC, None, None)
            .expect("sign with attacker subkey");
        let detached = sign_detached(b"rogue payload", ED25519_SUB_SEC, None, None)
            .expect("detached sign with attacker subkey");

        // A victim primary key with an attacker-controlled subkey and binding
        // signature (or a forged issuer claim) must be rejected. Verification
        // must not accept the attacker's subkey as belonging to the victim.
        for corrupt in [ROGUE_SUBKEY_PUB, FORGED_BINDING_PUB] {
            assert_eq!(verify_message(&signed, corrupt), Err(SignError::CorruptKey));
            assert_eq!(
                verify_detached(b"rogue payload", &detached, corrupt),
                Err(SignError::CorruptKey)
            );
        }
        assert_eq!(
            sign_message(b"data", ROGUE_SUBKEY_SEC, None, None),
            Err(SignError::CorruptKey)
        );

        // Unsigned subkeys, unsigned user IDs and tampered self-signatures are
        // corrupt key blocks rather than valid keys with ignored components.
        for corrupt in [
            UNSIGNED_SUBKEY_PUB,
            MISSING_BACKSIG_PUB,
            UNSIGNED_USERID_PUB,
            INVALID_USERSIG_PUB,
        ] {
            assert_eq!(verify_message(&signed, corrupt), Err(SignError::CorruptKey));
            assert_eq!(
                verify_detached(b"rogue payload", &detached, corrupt),
                Err(SignError::CorruptKey)
            );
        }

        // A third-party certification carrying a signing key flag must be
        // ignored: it neither invalidates the block nor grants signing
        // capability to the encryption-only primary key.
        let valid = parse_key_blocks(THIRDPARTY_CERT_PUB).expect("valid block");
        assert!(!valid[0].primary.can_sign);
        assert!(!valid[0].subkeys[0].packet.can_sign);
        assert_eq!(
            sign_message(b"data", THIRDPARTY_CERT_SEC, None, None),
            Err(SignError::NoSigningKey)
        );

        // The legitimate signing-subkey block still validates and verifies.
        assert_eq!(
            verify_message(&signed, ED25519_SUB_PUB),
            Ok(b"rogue payload".to_vec())
        );
    }

    #[test]
    fn detached_keyring_matching_and_errors() {
        let data = b"detached keyring";
        let signature = sign_detached(data, RSA_SEC, None, None).expect("rsa detached sign");

        let mut keyring = ED25519_PRIMARY_PUB.to_vec();
        keyring.extend_from_slice(RSA_PUB);
        assert_eq!(verify_detached(data, &signature, &keyring), Ok(true));

        let mut wrong_keyring = ED25519_PRIMARY_PUB.to_vec();
        wrong_keyring.extend_from_slice(RSA_PROT_PUB);
        assert_eq!(verify_detached(data, &signature, &wrong_keyring), Ok(false));

        let mut duplicate = RSA_PUB.to_vec();
        duplicate.extend_from_slice(RSA_PUB);
        assert_eq!(
            verify_detached(data, &signature, &duplicate),
            Err(SignError::MultipleKeys)
        );

        assert_eq!(
            verify_detached(data, b"not a signature", RSA_PUB),
            Err(SignError::MalformedMessage)
        );
        assert_eq!(
            verify_detached(data, b"", RSA_PUB),
            Err(SignError::MalformedMessage)
        );
        assert_eq!(
            verify_detached(data, &signature[..signature.len() - 1], RSA_PUB),
            Err(SignError::MalformedMessage)
        );
        let signed_message = sign_message(data, RSA_SEC, None, None).expect("signed message");
        assert_eq!(
            verify_detached(data, &signed_message, RSA_PUB),
            Err(SignError::MalformedMessage)
        );

        let mut two_signatures = signature.clone();
        two_signatures.extend_from_slice(&signature);
        assert_eq!(
            verify_detached(data, &two_signatures, RSA_PUB),
            Err(SignError::MultipleSignatures)
        );

        let mut tampered = signature.clone();
        *tampered.last_mut().expect("signature byte") ^= 1;
        assert_eq!(verify_detached(data, &tampered, RSA_PUB), Ok(false));

        assert_eq!(
            verify_detached(data, &signature, b"not a key"),
            Err(SignError::CorruptKey)
        );
    }
    #[test]
    fn trust_anchors_are_full_v4_primary_fingerprints() {
        let upper = anchors(&[CONTROL_FPR]);
        let lower = anchors(&["295f44c997a36054d83cef79f0834c7c7c189cf7"]);
        let padded = anchors(&["  295F44C997A36054D83CEF79F0834C7C7C189CF7\t\n"]);
        assert_eq!(upper, lower);
        assert_eq!(upper, padded);
        assert_eq!(upper.len(), 1);
        assert_eq!(upper[0][0], 0x29);
        assert_eq!(upper[0][19], 0xF7);

        for invalid in [
            "",
            "295F44C997A36054D83CEF79F0834C7C7C189CF",
            "295F44C997A36054D83CEF79F0834C7C7C189CF70",
            "295F44C997A36054D83CEF79F0834C7C7C189CFG",
            "295F 44C997A36054D83CEF79F0834C7C7C189CF7",
        ] {
            assert_eq!(
                parse_trust_anchors([Some(invalid)]),
                Err(SignError::InvalidTrustAnchor(invalid.to_owned()))
            );
        }
        assert_eq!(
            parse_trust_anchors([None]),
            Err(SignError::InvalidTrustAnchor(String::new()))
        );
        assert_eq!(parse_trust_anchors([]), Ok(Vec::new()));
    }

    #[test]
    fn lifecycle_control_requires_explicit_trust_anchor_and_time() {
        let payload = b"lifecycle payload lifecycle-control\n";
        let good = anchors(&[CONTROL_FPR]);
        assert_eq!(
            verify_message_at(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &good
            ),
            Ok(payload.to_vec())
        );
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &good
            ),
            Ok(true)
        );
        // Exact creation time is valid; one second earlier is not yet valid.
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT - 1,
                &good
            ),
            Err(SignError::SignatureNotYetValid)
        );
        // Explicit trust policy: an empty list, another key, or the subkey
        // fingerprint of a different key is not trusted.
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &[]
            ),
            Err(SignError::UntrustedKey)
        );
        assert_eq!(
            verify_message_at(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &anchors(&[EXPIRED_KEY_FPR])
            ),
            Err(SignError::UntrustedKey)
        );

        // Signing has an explicit lifecycle check too, but never backdates
        // the generated signature.
        assert_eq!(
            sign_detached_at(payload, LIFECYCLE_CONTROL_SEC, None, None, LIFECYCLE_T0 - 1),
            Err(SignError::KeyNotYetValid)
        );
        let detached = sign_detached_at(
            payload,
            LIFECYCLE_CONTROL_SEC,
            None,
            None,
            LIFECYCLE_SIGNED_AT,
        )
        .expect("sign control at explicit time");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("now")
            .as_secs() as i64;
        assert_eq!(
            verify_detached_at(payload, &detached, LIFECYCLE_CONTROL_PUB, now + 1, &good),
            Ok(true)
        );
        let message = sign_message_at(
            payload,
            LIFECYCLE_CONTROL_SEC,
            None,
            None,
            LIFECYCLE_SIGNED_AT,
        )
        .expect("sign message at explicit time");
        assert_eq!(
            verify_message_at(&message, LIFECYCLE_CONTROL_PUB, now + 1, &good),
            Ok(payload.to_vec())
        );
    }

    #[test]
    fn expired_primary_key_boundary() {
        let payload = b"lifecycle payload lifecycle-expired-key\n";
        let good = anchors(&[EXPIRED_KEY_FPR]);
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_EXPIRED_KEY_SIG,
                LIFECYCLE_EXPIRED_KEY_PUB,
                LIFECYCLE_KEY_EXPIRES - 1,
                &good
            ),
            Ok(true)
        );
        for at_time in [LIFECYCLE_KEY_EXPIRES, LIFECYCLE_KEY_EXPIRES + 1] {
            assert_eq!(
                verify_detached_at(
                    payload,
                    LIFECYCLE_EXPIRED_KEY_SIG,
                    LIFECYCLE_EXPIRED_KEY_PUB,
                    at_time,
                    &good
                ),
                Err(SignError::KeyExpired)
            );
            assert_eq!(
                verify_message_at(
                    LIFECYCLE_EXPIRED_KEY_MESSAGE,
                    LIFECYCLE_EXPIRED_KEY_PUB,
                    at_time,
                    &good
                ),
                Err(SignError::KeyExpired)
            );
        }
        assert_eq!(
            verify_message_at(
                LIFECYCLE_EXPIRED_KEY_MESSAGE,
                LIFECYCLE_EXPIRED_KEY_PUB,
                LIFECYCLE_KEY_EXPIRES - 1,
                &good
            ),
            Ok(payload.to_vec())
        );
        assert_eq!(
            sign_detached_at(
                payload,
                LIFECYCLE_EXPIRED_KEY_SEC,
                None,
                None,
                LIFECYCLE_KEY_EXPIRES - 1
            )
            .map(|_| ()),
            Ok(())
        );
        assert_eq!(
            sign_detached_at(
                payload,
                LIFECYCLE_EXPIRED_KEY_SEC,
                None,
                None,
                LIFECYCLE_KEY_EXPIRES
            ),
            Err(SignError::KeyExpired)
        );
        assert_eq!(
            sign_message_at(
                payload,
                LIFECYCLE_EXPIRED_KEY_SEC,
                None,
                None,
                LIFECYCLE_KEY_EXPIRES
            ),
            Err(SignError::KeyExpired)
        );

        // The SQL 2.1 API keeps its lifecycle-blind contract.
        assert_eq!(
            verify_detached(
                payload,
                LIFECYCLE_EXPIRED_KEY_SIG,
                LIFECYCLE_EXPIRED_KEY_PUB
            ),
            Ok(true)
        );
        assert_eq!(
            verify_message(LIFECYCLE_EXPIRED_KEY_MESSAGE, LIFECYCLE_EXPIRED_KEY_PUB),
            Ok(payload.to_vec())
        );
    }

    #[test]
    fn expired_signing_subkey_boundary() {
        let payload = b"lifecycle payload lifecycle-expired-subkey\n";
        let good = anchors(&[EXPIRED_SUBKEY_PRIMARY_FPR]);
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_EXPIRED_SUBKEY_SIG,
                LIFECYCLE_EXPIRED_SUBKEY_PUB,
                LIFECYCLE_KEY_EXPIRES - 1,
                &good
            ),
            Ok(true)
        );
        assert_eq!(
            verify_message_at(
                LIFECYCLE_EXPIRED_SUBKEY_MESSAGE,
                LIFECYCLE_EXPIRED_SUBKEY_PUB,
                LIFECYCLE_KEY_EXPIRES - 1,
                &good
            ),
            Ok(payload.to_vec())
        );
        for at_time in [LIFECYCLE_KEY_EXPIRES, LIFECYCLE_KEY_EXPIRES + 1] {
            assert_eq!(
                verify_detached_at(
                    payload,
                    LIFECYCLE_EXPIRED_SUBKEY_SIG,
                    LIFECYCLE_EXPIRED_SUBKEY_PUB,
                    at_time,
                    &good
                ),
                Err(SignError::KeyExpired)
            );
            assert_eq!(
                verify_message_at(
                    LIFECYCLE_EXPIRED_SUBKEY_MESSAGE,
                    LIFECYCLE_EXPIRED_SUBKEY_PUB,
                    at_time,
                    &good
                ),
                Err(SignError::KeyExpired)
            );
        }
        // Trust anchors are primary fingerprints; the subkey fingerprint is
        // not a trust anchor and does not grant trust.
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_EXPIRED_SUBKEY_SIG,
                LIFECYCLE_EXPIRED_SUBKEY_PUB,
                LIFECYCLE_KEY_EXPIRES - 1,
                &anchors(&[EXPIRED_SUBKEY_FPR])
            ),
            Err(SignError::UntrustedKey)
        );
        assert_eq!(
            sign_detached_at(
                payload,
                LIFECYCLE_EXPIRED_SUBKEY_SEC,
                None,
                None,
                LIFECYCLE_KEY_EXPIRES - 1
            )
            .map(|_| ()),
            Ok(())
        );
        assert_eq!(
            sign_detached_at(
                payload,
                LIFECYCLE_EXPIRED_SUBKEY_SEC,
                None,
                None,
                LIFECYCLE_KEY_EXPIRES
            ),
            Err(SignError::KeyExpired)
        );
        assert_eq!(
            sign_detached_at(
                payload,
                LIFECYCLE_EXPIRED_SUBKEY_SEC,
                None,
                None,
                LIFECYCLE_T0 - 1
            ),
            Err(SignError::KeyNotYetValid)
        );
    }

    #[test]
    fn expired_signature_boundary() {
        let payload = b"lifecycle payload expired-signature\n";
        let good = anchors(&[CONTROL_FPR]);
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_EXPIRED_SIGNATURE_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                &good
            ),
            Ok(true)
        );
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_EXPIRED_SIGNATURE_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIG_EXPIRES - 1,
                &good
            ),
            Ok(true)
        );
        for at_time in [LIFECYCLE_SIG_EXPIRES, LIFECYCLE_SIG_EXPIRES + 1] {
            assert_eq!(
                verify_detached_at(
                    payload,
                    LIFECYCLE_EXPIRED_SIGNATURE_SIG,
                    LIFECYCLE_CONTROL_PUB,
                    at_time,
                    &good
                ),
                Err(SignError::SignatureExpired)
            );
            assert_eq!(
                verify_message_at(
                    LIFECYCLE_EXPIRED_SIGNATURE_MESSAGE,
                    LIFECYCLE_CONTROL_PUB,
                    at_time,
                    &good
                ),
                Err(SignError::SignatureExpired)
            );
        }
        assert_eq!(
            verify_message_at(
                LIFECYCLE_EXPIRED_SIGNATURE_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIG_EXPIRES - 1,
                &good
            ),
            Ok(payload.to_vec())
        );
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_EXPIRED_SIGNATURE_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT - 1,
                &good
            ),
            Err(SignError::SignatureNotYetValid)
        );
    }

    #[test]
    fn revoked_primary_key_boundary_and_old_key_block_caveat() {
        let payload = b"lifecycle payload lifecycle-revoked-key\n";
        let good = anchors(&[REVOKED_KEY_FPR]);
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_REVOKED_KEY_SIG,
                LIFECYCLE_REVOKED_KEY_PUB,
                LIFECYCLE_SIGNED_AT,
                &good
            ),
            Ok(true)
        );
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_REVOKED_KEY_SIG,
                LIFECYCLE_REVOKED_KEY_PUB,
                LIFECYCLE_REVOKED_AT - 1,
                &good
            ),
            Ok(true)
        );
        for at_time in [LIFECYCLE_REVOKED_AT, LIFECYCLE_REVOKED_AT + 1] {
            assert_eq!(
                verify_detached_at(
                    payload,
                    LIFECYCLE_REVOKED_KEY_SIG,
                    LIFECYCLE_REVOKED_KEY_PUB,
                    at_time,
                    &good
                ),
                Err(SignError::KeyRevoked)
            );
            assert_eq!(
                verify_message_at(
                    LIFECYCLE_REVOKED_KEY_MESSAGE,
                    LIFECYCLE_REVOKED_KEY_PUB,
                    at_time,
                    &good
                ),
                Err(SignError::KeyRevoked)
            );
        }
        // An old exported key block cannot reveal a later revocation.
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_REVOKED_KEY_SIG,
                LIFECYCLE_REVOKED_KEY_OLD_PUB,
                LIFECYCLE_REVOKED_AT + 1_000,
                &good
            ),
            Ok(true)
        );
        assert_eq!(
            verify_message_at(
                LIFECYCLE_REVOKED_KEY_MESSAGE,
                LIFECYCLE_REVOKED_KEY_OLD_PUB,
                LIFECYCLE_REVOKED_AT + 1_000,
                &good
            ),
            Ok(payload.to_vec())
        );
        assert_eq!(
            sign_detached_at(
                payload,
                LIFECYCLE_REVOKED_KEY_SEC,
                None,
                None,
                LIFECYCLE_REVOKED_AT - 1
            )
            .map(|_| ()),
            Ok(())
        );
        assert_eq!(
            sign_detached_at(
                payload,
                LIFECYCLE_REVOKED_KEY_SEC,
                None,
                None,
                LIFECYCLE_REVOKED_AT
            ),
            Err(SignError::KeyRevoked)
        );
        assert_eq!(
            sign_message_at(
                payload,
                LIFECYCLE_REVOKED_KEY_SEC,
                None,
                None,
                LIFECYCLE_REVOKED_AT
            ),
            Err(SignError::KeyRevoked)
        );
    }

    #[test]
    fn revoked_signing_subkey_boundary_and_old_key_block_caveat() {
        let payload = b"lifecycle payload lifecycle-revoked-subkey\n";
        let good = anchors(&[REVOKED_SUBKEY_PRIMARY_FPR]);
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_REVOKED_SUBKEY_SIG,
                LIFECYCLE_REVOKED_SUBKEY_PUB,
                LIFECYCLE_REVOKED_AT - 1,
                &good
            ),
            Ok(true)
        );
        assert_eq!(
            verify_message_at(
                LIFECYCLE_REVOKED_SUBKEY_MESSAGE,
                LIFECYCLE_REVOKED_SUBKEY_PUB,
                LIFECYCLE_REVOKED_AT - 1,
                &good
            ),
            Ok(payload.to_vec())
        );
        for at_time in [LIFECYCLE_REVOKED_AT, LIFECYCLE_REVOKED_AT + 1] {
            assert_eq!(
                verify_detached_at(
                    payload,
                    LIFECYCLE_REVOKED_SUBKEY_SIG,
                    LIFECYCLE_REVOKED_SUBKEY_PUB,
                    at_time,
                    &good
                ),
                Err(SignError::KeyRevoked)
            );
            assert_eq!(
                verify_message_at(
                    LIFECYCLE_REVOKED_SUBKEY_MESSAGE,
                    LIFECYCLE_REVOKED_SUBKEY_PUB,
                    at_time,
                    &good
                ),
                Err(SignError::KeyRevoked)
            );
        }
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_REVOKED_SUBKEY_SIG,
                LIFECYCLE_REVOKED_SUBKEY_OLD_PUB,
                LIFECYCLE_REVOKED_AT + 1_000,
                &good
            ),
            Ok(true)
        );
        assert_eq!(
            sign_detached_at(
                payload,
                LIFECYCLE_REVOKED_SUBKEY_SEC,
                None,
                None,
                LIFECYCLE_REVOKED_AT - 1
            )
            .map(|_| ()),
            Ok(())
        );
        assert_eq!(
            sign_detached_at(
                payload,
                LIFECYCLE_REVOKED_SUBKEY_SEC,
                None,
                None,
                LIFECYCLE_REVOKED_AT
            ),
            Err(SignError::KeyRevoked)
        );
    }

    #[test]
    fn revoked_user_id_certification_is_evaluated() {
        let payload = b"lifecycle payload lifecycle-revoked-uid\n";
        let good = anchors(&[REVOKED_UID_FPR]);
        // Revoking a non-primary user ID leaves the key usable through the
        // other certified user ID.
        let block = parse_key_blocks(LIFECYCLE_REVOKED_UID_PUB).expect("valid block");
        assert_eq!(block[0].users.len(), 2);
        assert!(
            block[0]
                .users
                .iter()
                .any(|user| !user.revocations.is_empty())
        );
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_REVOKED_UID_SIG,
                LIFECYCLE_REVOKED_UID_PUB,
                LIFECYCLE_REVOKED_AT,
                &good
            ),
            Ok(true)
        );

        assert_eq!(
            verify_message_at(
                LIFECYCLE_REVOKED_UID_MESSAGE,
                LIFECYCLE_REVOKED_UID_PUB,
                LIFECYCLE_REVOKED_AT,
                &good
            ),
            Ok(payload.to_vec())
        );

        // A key block whose only user ID is revoked has no valid
        // certification at or after the revocation time.
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_REVOKED_UID_SIG,
                LIFECYCLE_REVOKED_UID_ONLY_PUB,
                LIFECYCLE_REVOKED_AT - 1,
                &good
            ),
            Ok(true)
        );
        for at_time in [LIFECYCLE_REVOKED_AT, LIFECYCLE_REVOKED_AT + 1] {
            assert_eq!(
                verify_detached_at(
                    payload,
                    LIFECYCLE_REVOKED_UID_SIG,
                    LIFECYCLE_REVOKED_UID_ONLY_PUB,
                    at_time,
                    &good
                ),
                Err(SignError::KeyRevoked)
            );
            assert_eq!(
                verify_message_at(
                    LIFECYCLE_REVOKED_UID_MESSAGE,
                    LIFECYCLE_REVOKED_UID_ONLY_PUB,
                    at_time,
                    &good
                ),
                Err(SignError::KeyRevoked)
            );
        }
        // Without the revocation packet in the supplied key block, the old
        // snapshot still verifies (the caller did not supply the revocation).
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_REVOKED_UID_SIG,
                LIFECYCLE_REVOKED_UID_OLD_PUB,
                LIFECYCLE_REVOKED_AT + 1_000,
                &good
            ),
            Ok(true)
        );
        assert_eq!(
            verify_message_at(
                LIFECYCLE_REVOKED_UID_MESSAGE,
                LIFECYCLE_REVOKED_UID_OLD_PUB,
                LIFECYCLE_REVOKED_AT + 1_000,
                &good
            ),
            Ok(payload.to_vec())
        );
    }

    #[test]
    fn key_status_capabilities_and_trust() {
        let good = anchors(&[CONTROL_FPR]);
        let rows = key_status(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &good).expect("status");
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.fingerprint, CONTROL_FPR);
        assert_eq!(row.key_id, "F0834C7C7C189CF7");
        assert_eq!(row.primary_fingerprint, CONTROL_FPR);
        assert!(!row.is_subkey);
        assert!(row.can_certify);
        assert!(row.can_sign);
        assert!(!row.can_encrypt);
        assert!(!row.can_authenticate);
        assert_eq!(row.created_at, LIFECYCLE_T0);
        assert_eq!(row.expires_at, None);
        assert_eq!(row.revoked_at, None);
        assert!(row.trusted);
        assert!(row.valid);
        assert_eq!(row.status, "valid");
        assert_eq!(row.reason, None);

        // Trust does not change lifecycle validity and accepts case/whitespace
        // through the shared anchor parser.
        let padded = anchors(&[" 295f44c997a36054d83cef79f0834c7c7c189cf7\t"]);
        let rows = key_status(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &padded).expect("status");
        assert!(rows[0].trusted && rows[0].valid);
        let untrusted = key_status(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &[]).expect("status");
        assert!(!untrusted[0].trusted && untrusted[0].valid);
        let subkey_anchor = anchors(&[EXPIRED_SUBKEY_FPR]);
        let subkey_untrusted =
            key_status(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &subkey_anchor).expect("status");
        assert!(!subkey_untrusted[0].trusted && subkey_untrusted[0].valid);

        // Exact creation is valid; one second early is not yet valid. The
        // conversion helper floors fractional/negative times, so the same
        // boundary holds for arbitrary signed Unix seconds.
        let before = key_status(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0 - 1, &good).expect("status");
        assert!(!before[0].valid);
        assert_eq!(before[0].status, "not_yet_valid");
        assert_eq!(before[0].reason, Some("Key is not yet valid"));
        let negative =
            key_status(LIFECYCLE_CONTROL_PUB, -1, &good).expect("status before Unix epoch");
        assert_eq!(negative[0].status, "not_yet_valid");

        assert_eq!(
            key_status(b"not a key", LIFECYCLE_T0, &good),
            Err(SignError::CorruptKey)
        );
        assert_eq!(
            key_status(b"", LIFECYCLE_T0, &good),
            Err(SignError::CorruptKey)
        );
    }

    #[test]
    fn key_status_expiration_and_component_rows() {
        let early =
            key_status(LIFECYCLE_EXPIRED_KEY_PUB, LIFECYCLE_KEY_EXPIRES - 1, &[]).expect("status");
        assert!(early[0].valid && early[0].status == "valid");
        assert_eq!(early[0].expires_at, Some(LIFECYCLE_KEY_EXPIRES));

        for at_time in [LIFECYCLE_KEY_EXPIRES, LIFECYCLE_KEY_EXPIRES + 1] {
            let expired = key_status(LIFECYCLE_EXPIRED_KEY_PUB, at_time, &[]).expect("status");
            assert!(!expired[0].valid);
            assert_eq!(expired[0].status, "expired");
            assert_eq!(expired[0].reason, Some("Key has expired"));
            assert_eq!(expired[0].expires_at, Some(LIFECYCLE_KEY_EXPIRES));
        }

        let rows = key_status(LIFECYCLE_EXPIRED_SUBKEY_PUB, LIFECYCLE_KEY_EXPIRES - 1, &[])
            .expect("status");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].fingerprint, EXPIRED_SUBKEY_PRIMARY_FPR);
        assert!(!rows[0].is_subkey);
        assert!(rows[0].valid && rows[0].can_certify && !rows[0].can_sign);
        assert_eq!(rows[0].expires_at, None);
        assert_eq!(rows[1].fingerprint, EXPIRED_SUBKEY_FPR);
        assert_eq!(rows[1].key_id, "D6282482197548FA");
        assert_eq!(rows[1].primary_fingerprint, EXPIRED_SUBKEY_PRIMARY_FPR);
        assert!(rows[1].is_subkey && rows[1].valid && rows[1].can_sign);
        assert_eq!(rows[1].expires_at, Some(LIFECYCLE_KEY_EXPIRES));

        let expired =
            key_status(LIFECYCLE_EXPIRED_SUBKEY_PUB, LIFECYCLE_KEY_EXPIRES, &[]).expect("status");
        assert!(expired[0].valid, "the primary key itself has no expiry");
        assert!(!expired[1].valid);
        assert_eq!(expired[1].status, "expired");
        assert_eq!(expired[1].reason, Some("Key has expired"));
    }

    #[test]
    fn key_status_revocation_multiple_revocations_and_cascade() {
        let before =
            key_status(LIFECYCLE_REVOKED_KEY_PUB, LIFECYCLE_REVOKED_AT - 1, &[]).expect("status");
        assert!(before[0].valid);
        // A verified future revocation is already reported, but only becomes
        // effective at its creation time.
        assert_eq!(before[0].revoked_at, Some(LIFECYCLE_REVOKED_AT));

        for at_time in [LIFECYCLE_REVOKED_AT, LIFECYCLE_REVOKED_AT + 1] {
            let revoked = key_status(LIFECYCLE_REVOKED_KEY_PUB, at_time, &[]).expect("status");
            assert!(!revoked[0].valid);
            assert_eq!(revoked[0].status, "revoked");
            assert_eq!(revoked[0].reason, Some("Key has been revoked"));
            assert_eq!(revoked[0].revoked_at, Some(LIFECYCLE_REVOKED_AT));
        }
        let old = key_status(
            LIFECYCLE_REVOKED_KEY_OLD_PUB,
            LIFECYCLE_REVOKED_AT + 1_000,
            &[],
        )
        .expect("status");
        assert!(old[0].valid);
        assert_eq!(old[0].revoked_at, None);

        // Multiple verified revocations select the earliest timestamp.
        let double = key_status(LIFECYCLE_DOUBLE_REVOKED_KEY_PUB, LIFECYCLE_REVOKED_AT, &[])
            .expect("status");
        assert_eq!(double[0].fingerprint, DOUBLE_REVOKED_KEY_FPR);
        assert_eq!(double[0].status, "revoked");
        assert_eq!(double[0].revoked_at, Some(LIFECYCLE_REVOKED_AT));
        let double_later = key_status(
            LIFECYCLE_DOUBLE_REVOKED_KEY_PUB,
            LIFECYCLE_REVOKED_AT_2,
            &[],
        )
        .expect("status");
        assert_eq!(double_later[0].revoked_at, Some(LIFECYCLE_REVOKED_AT));

        // Revoked signing subkey leaves the primary valid, then fails itself.
        let primary_valid = key_status(LIFECYCLE_REVOKED_SUBKEY_PUB, LIFECYCLE_REVOKED_AT - 1, &[])
            .expect("status");
        assert_eq!(primary_valid.len(), 2);
        assert!(primary_valid[0].valid && primary_valid[1].valid);
        let subkey_revoked =
            key_status(LIFECYCLE_REVOKED_SUBKEY_PUB, LIFECYCLE_REVOKED_AT, &[]).expect("status");
        assert!(subkey_revoked[0].valid);
        assert!(!subkey_revoked[1].valid);
        assert_eq!(subkey_revoked[1].status, "revoked");
        assert_eq!(subkey_revoked[1].revoked_at, Some(LIFECYCLE_REVOKED_AT));

        // Revoking the primary key makes every subkey row invalid too
        // (primary-first, fail-closed), even though the subkey itself has no
        // revocation packet.
        let cascade_before = key_status(
            LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
            LIFECYCLE_REVOKED_AT - 1,
            &[],
        )
        .expect("status");
        assert_eq!(cascade_before.len(), 2);
        assert!(cascade_before[0].valid && cascade_before[1].valid);
        let cascade = key_status(
            LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
            LIFECYCLE_REVOKED_AT,
            &[],
        )
        .expect("status");
        assert_eq!(cascade[0].fingerprint, REVOKED_PRIMARY_SUBKEY_FPR);
        assert_eq!(cascade[1].fingerprint, REVOKED_PRIMARY_SUBKEY_SUBKEY_FPR);
        assert!(!cascade[0].valid && cascade[0].status == "revoked");
        assert!(!cascade[1].valid);
        assert_eq!(cascade[1].status, "revoked");
        assert_eq!(cascade[1].reason, Some("Key has been revoked"));
        assert_eq!(cascade[1].revoked_at, Some(LIFECYCLE_REVOKED_AT));
        assert!(
            cascade[1].can_sign,
            "capabilities still come from the subkey"
        );
    }

    #[test]
    fn key_status_future_self_signature_and_uid_revocation() {
        let rows = key_status(LIFECYCLE_MULTI_UID_PUB, LIFECYCLE_T0, &[]).expect("status");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].fingerprint, MULTI_UID_FPR);
        assert!(rows[0].valid && rows[0].can_certify && !rows[0].can_sign);
        assert_eq!(rows[1].fingerprint, MULTI_UID_SUBKEY_FPR);
        assert!(rows[1].is_subkey && rows[1].valid && rows[1].can_sign);

        let later = key_status(LIFECYCLE_MULTI_UID_PUB, LIFECYCLE_SIGNED_AT, &[]).expect("status");
        assert!(later[0].valid && later[1].valid);
        let not_yet = key_status(LIFECYCLE_MULTI_UID_PUB, LIFECYCLE_T0 - 1, &[]).expect("status");
        assert!(!not_yet[0].valid && !not_yet[1].valid);
        assert_eq!(not_yet[0].status, "not_yet_valid");
        assert_eq!(not_yet[1].status, "not_yet_valid");

        // Revoking a non-primary UID leaves the primary valid; a block whose
        // only UID is revoked becomes revoked at the revocation time.
        let uid_normal =
            key_status(LIFECYCLE_REVOKED_UID_PUB, LIFECYCLE_REVOKED_AT, &[]).expect("status");
        assert!(uid_normal[0].valid);
        assert_eq!(uid_normal[0].revoked_at, None);
        let uid_only =
            key_status(LIFECYCLE_REVOKED_UID_ONLY_PUB, LIFECYCLE_REVOKED_AT, &[]).expect("status");
        assert!(!uid_only[0].valid);
        assert_eq!(uid_only[0].status, "revoked");
        assert_eq!(uid_only[0].revoked_at, Some(LIFECYCLE_REVOKED_AT));
        let uid_only_before = key_status(
            LIFECYCLE_REVOKED_UID_ONLY_PUB,
            LIFECYCLE_REVOKED_AT - 1,
            &[],
        )
        .expect("status");
        assert!(uid_only_before[0].valid);
    }

    #[test]
    fn key_status_unsupported_revocation_is_fail_closed() {
        let good = anchors(&[DESIGNATED_REVOKER_FPR]);
        let rows = key_status(LIFECYCLE_DESIGNATED_REVOKER_PUB, LIFECYCLE_SIGNED_AT, &good)
            .expect("status");
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.fingerprint, DESIGNATED_REVOKER_FPR);
        assert!(row.trusted);
        assert!(!row.valid);
        assert_eq!(row.status, "unsupported_revocation");
        assert_eq!(row.reason, Some("Unsupported revocation mechanism"));
        assert!(!row.can_certify && !row.can_sign);
        assert!(!row.can_encrypt && !row.can_authenticate);
        assert_eq!(row.expires_at, None);
        assert_eq!(row.revoked_at, None);
    }

    #[test]
    fn key_status_keyring_order_and_trust_per_block() {
        let mut keyring = LIFECYCLE_CONTROL_PUB.to_vec();
        keyring.extend_from_slice(LIFECYCLE_EXPIRED_SUBKEY_PUB);
        let good = anchors(&[EXPIRED_KEY_FPR]);
        let rows = key_status(&keyring, LIFECYCLE_KEY_EXPIRES, &good).expect("status");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].fingerprint, CONTROL_FPR);
        assert!(!rows[0].trusted && rows[0].valid);
        assert_eq!(rows[1].fingerprint, EXPIRED_SUBKEY_PRIMARY_FPR);
        assert!(!rows[1].trusted && rows[1].valid);
        assert_eq!(rows[2].fingerprint, EXPIRED_SUBKEY_FPR);
        assert!(!rows[2].trusted && !rows[2].valid);
        assert_eq!(rows[2].status, "expired");
    }

    #[test]
    fn key_status_large_keyring_soak() {
        const REPEATS: usize = 64;
        let mixed_keys: [&[u8]; 9] = [
            LIFECYCLE_EXPIRED_KEY_PUB,
            LIFECYCLE_EXPIRED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_KEY_PUB,
            LIFECYCLE_REVOKED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_UID_ONLY_PUB,
            LIFECYCLE_DESIGNATED_REVOKER_PUB,
            LIFECYCLE_MULTI_UID_PUB,
            LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
            LIFECYCLE_DOUBLE_REVOKED_KEY_PUB,
        ];
        let mut keyring = Vec::new();
        for _ in 0..REPEATS {
            keyring.extend_from_slice(LIFECYCLE_CONTROL_PUB);
        }
        for key in mixed_keys {
            keyring.extend_from_slice(key);
        }

        let good = anchors(&[CONTROL_FPR]);
        let rows = key_status(&keyring, LIFECYCLE_T0, &good).expect("status");
        const MIXED_ROWS: usize = 13;
        assert_eq!(rows.len(), REPEATS + MIXED_ROWS);

        for row in &rows[..REPEATS] {
            assert_eq!(row.fingerprint, CONTROL_FPR);
            assert_eq!(row.primary_fingerprint, CONTROL_FPR);
            assert!(!row.is_subkey);
            assert!(row.can_certify && row.can_sign);
            assert!(row.trusted && row.valid);
            assert_eq!(row.status, "valid");
            assert_eq!(row.reason, None);
        }

        let mixed = &rows[REPEATS..];
        for row in mixed {
            assert!(!row.trusted, "only the control block is anchored");
        }
        assert_eq!(mixed[0].fingerprint, EXPIRED_KEY_FPR);
        assert!(mixed[0].valid);
        assert_eq!(mixed[1].fingerprint, EXPIRED_SUBKEY_PRIMARY_FPR);
        assert!(!mixed[1].is_subkey && mixed[1].valid);
        assert_eq!(mixed[2].fingerprint, EXPIRED_SUBKEY_FPR);
        assert!(mixed[2].is_subkey && mixed[2].valid);
        assert_eq!(mixed[3].fingerprint, REVOKED_KEY_FPR);
        assert!(mixed[3].valid);
        assert_eq!(mixed[3].revoked_at, Some(LIFECYCLE_REVOKED_AT));
        assert_eq!(mixed[4].fingerprint, REVOKED_SUBKEY_PRIMARY_FPR);
        assert!(!mixed[4].is_subkey && mixed[4].valid);
        assert!(mixed[5].is_subkey && mixed[5].valid);
        assert_eq!(mixed[5].revoked_at, Some(LIFECYCLE_REVOKED_AT));
        assert_eq!(mixed[6].fingerprint, REVOKED_UID_FPR);
        assert!(mixed[6].valid);
        assert_eq!(mixed[7].fingerprint, DESIGNATED_REVOKER_FPR);
        assert!(!mixed[7].valid);
        assert_eq!(mixed[7].status, "unsupported_revocation");
        assert_eq!(mixed[8].fingerprint, MULTI_UID_FPR);
        assert!(!mixed[8].is_subkey && mixed[8].valid);
        assert_eq!(mixed[9].fingerprint, MULTI_UID_SUBKEY_FPR);
        assert!(mixed[9].is_subkey && mixed[9].valid);
        assert_eq!(mixed[10].fingerprint, REVOKED_PRIMARY_SUBKEY_FPR);
        assert!(!mixed[10].is_subkey && mixed[10].valid);
        assert_eq!(mixed[10].revoked_at, Some(LIFECYCLE_REVOKED_AT));
        assert_eq!(mixed[11].fingerprint, REVOKED_PRIMARY_SUBKEY_SUBKEY_FPR);
        assert!(mixed[11].is_subkey && mixed[11].valid);
        assert_eq!(mixed[11].revoked_at, Some(LIFECYCLE_REVOKED_AT));
        assert_eq!(mixed[12].fingerprint, DOUBLE_REVOKED_KEY_FPR);
        assert!(mixed[12].valid);
        assert_eq!(mixed[12].revoked_at, Some(LIFECYCLE_REVOKED_AT));

        // Every block keeps its primary row before its subkey rows, and each
        // subkey names the primary row immediately governing it.
        let mut current_primary = "";
        for row in &rows {
            if row.is_subkey {
                assert_eq!(row.primary_fingerprint, current_primary);
            } else {
                assert_eq!(row.primary_fingerprint, row.fingerprint);
                current_primary = row.fingerprint.as_str();
            }
            assert_eq!(row.valid, row.status == "valid");
            assert_eq!(row.reason.is_none(), row.valid);
        }
    }

    #[test]
    fn key_status_time_boundaries_and_extremes_soak() {
        let fixtures: [&[u8]; 10] = [
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_EXPIRED_KEY_PUB,
            LIFECYCLE_EXPIRED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_KEY_PUB,
            LIFECYCLE_REVOKED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_UID_ONLY_PUB,
            LIFECYCLE_DESIGNATED_REVOKER_PUB,
            LIFECYCLE_MULTI_UID_PUB,
            LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
            LIFECYCLE_DOUBLE_REVOKED_KEY_PUB,
        ];
        let times = [
            i64::MIN,
            LIFECYCLE_T0 - 1,
            LIFECYCLE_T0,
            LIFECYCLE_SIGNED_AT - 1,
            LIFECYCLE_SIGNED_AT,
            LIFECYCLE_REVOKED_AT - 1,
            LIFECYCLE_REVOKED_AT,
            LIFECYCLE_KEY_EXPIRES - 1,
            LIFECYCLE_KEY_EXPIRES,
            LIFECYCLE_KEY_EXPIRES + 1,
            i64::MAX,
        ];
        let good = anchors(&[CONTROL_FPR]);
        for key in fixtures {
            for at_time in times {
                let rows = key_status(key, at_time, &good).expect("valid key block");
                assert!(!rows.is_empty());
                for row in &rows {
                    assert_eq!(row.valid, row.status == "valid");
                    assert_eq!(row.reason.is_none(), row.valid);
                    if row.is_subkey {
                        assert_ne!(row.primary_fingerprint, row.fingerprint);
                    } else {
                        assert_eq!(row.primary_fingerprint, row.fingerprint);
                    }
                    if at_time < row.created_at && row.status != "unsupported_revocation" {
                        assert_eq!(row.status, "not_yet_valid");
                    }
                    if row.revoked_at.is_some_and(|at| at <= at_time)
                        && at_time >= row.created_at
                        && row.status != "unsupported_revocation"
                    {
                        assert_eq!(row.status, "revoked");
                        assert!(!row.valid);
                    }
                }
            }
        }
    }

    #[test]
    fn key_status_malformed_prefixes_and_mutations_soak() {
        let fixtures: [&[u8]; 10] = [
            LIFECYCLE_CONTROL_PUB,
            LIFECYCLE_EXPIRED_KEY_PUB,
            LIFECYCLE_EXPIRED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_KEY_PUB,
            LIFECYCLE_REVOKED_SUBKEY_PUB,
            LIFECYCLE_REVOKED_UID_ONLY_PUB,
            LIFECYCLE_DESIGNATED_REVOKER_PUB,
            LIFECYCLE_MULTI_UID_PUB,
            LIFECYCLE_REVOKED_PRIMARY_SUBKEY_PUB,
            LIFECYCLE_DOUBLE_REVOKED_KEY_PUB,
        ];
        assert_eq!(
            key_status(b"", LIFECYCLE_T0, &[]),
            Err(SignError::CorruptKey)
        );
        for key in fixtures {
            assert_eq!(
                key_status(&key[..key.len() - 1], LIFECYCLE_T0, &[]),
                Err(SignError::CorruptKey)
            );
            for len in 0..key.len() {
                if let Ok(rows) = key_status(&key[..len], LIFECYCLE_T0, &[]) {
                    assert!(!rows.is_empty());
                }
            }
            let stride = (key.len() / 12).max(1);
            for pos in (0..key.len()).step_by(stride) {
                let mut mutated = key.to_vec();
                mutated[pos] ^= 0x01;
                if let Ok(rows) = key_status(&mutated, LIFECYCLE_T0, &[]) {
                    assert!(!rows.is_empty());
                }
            }
        }
        // A corrupt trailing block rejects the entire keyring, including the
        // already valid prefix block.
        let mut mixed = LIFECYCLE_CONTROL_PUB.to_vec();
        mixed.extend_from_slice(&LIFECYCLE_EXPIRED_KEY_PUB[..LIFECYCLE_EXPIRED_KEY_PUB.len() - 1]);
        assert_eq!(
            key_status(&mixed, LIFECYCLE_T0, &[]),
            Err(SignError::CorruptKey)
        );
    }

    #[test]
    fn lifecycle_status_helpers_cover_all_statuses_and_precedence() {
        assert_eq!(
            lifecycle_status(10, 20, false, false, false, false, None),
            (false, "not_yet_valid", Some("Key is not yet valid"))
        );
        // Not-yet-valid takes precedence over revocation.
        assert_eq!(
            lifecycle_status(10, 20, true, true, true, true, None),
            (false, "not_yet_valid", Some("Key is not yet valid"))
        );
        assert_eq!(
            lifecycle_status(20, 20, true, true, true, true, None),
            (false, "revoked", Some("Key has been revoked"))
        );
        assert_eq!(
            lifecycle_status(20, 20, false, true, true, true, None),
            (false, "revoked", Some("Key has been revoked"))
        );
        assert_eq!(
            lifecycle_status(20, 20, false, true, false, true, None),
            (false, "expired", Some("Key has expired"))
        );
        assert_eq!(
            lifecycle_status(20, 20, false, true, false, false, None),
            (
                false,
                "no_valid_self_signature",
                Some("Key has no valid self-signature")
            )
        );
        assert_eq!(
            lifecycle_status(20, 10, false, false, false, false, Some(20)),
            (false, "expired", Some("Key has expired"))
        );
        assert_eq!(
            lifecycle_status(19, 10, false, false, false, false, Some(20)),
            (true, "valid", None)
        );
        assert_eq!(
            lifecycle_status(21, 10, false, false, false, false, Some(20)),
            (false, "expired", Some("Key has expired"))
        );
    }

    #[test]
    fn revocation_and_expiry_helpers_select_earliest() {
        fn sig(created: Option<i64>) -> VerifiedSig {
            VerifiedSig {
                created,
                signature_expiration: None,
                key_expiration: None,
                can_certify: false,
                can_sign: false,
                can_encrypt_comms: false,
                can_encrypt_storage: false,
                can_authenticate: false,
            }
        }
        assert_eq!(earliest_revocation_at(&[]), Ok(None));
        assert_eq!(
            earliest_revocation_at(&[sig(Some(100)), sig(Some(50)), sig(Some(75))]),
            Ok(Some(50))
        );
        assert_eq!(
            earliest_revocation_at(&[sig(Some(100)), sig(None)]),
            Err(SignError::CorruptKey)
        );
        assert_eq!(earliest_optional(None, None), None);
        assert_eq!(earliest_optional(Some(100), None), Some(100));
        assert_eq!(earliest_optional(None, Some(100)), Some(100));
        assert_eq!(earliest_optional(Some(100), Some(50)), Some(50));
        assert_eq!(earliest_optional(Some(50), Some(100)), Some(50));

        let capability = |certify, sign, comms, storage, auth| VerifiedSig {
            created: Some(100),
            signature_expiration: None,
            key_expiration: None,
            can_certify: certify,
            can_sign: sign,
            can_encrypt_comms: comms,
            can_encrypt_storage: storage,
            can_authenticate: auth,
        };
        let first = capability(false, true, false, false, false);
        let second = capability(true, false, false, true, true);
        let combined = Capabilities::from_newest(&[&first, &second]);
        assert_eq!(
            combined,
            Capabilities {
                certify: true,
                sign: true,
                encrypt: true,
                authenticate: true,
            }
        );
        let normal = Capabilities::from_newest(&[&first]);
        assert!(!normal.certify && normal.sign && !normal.encrypt && !normal.authenticate);
        let encrypt_comms = capability(false, false, true, false, false);
        assert!(Capabilities::from_newest(&[&encrypt_comms]).encrypt);
        let empty = Capabilities::from_newest(&[]);
        assert_eq!(empty, Capabilities::default());
    }

    #[test]
    fn designated_revoker_fails_closed() {
        let payload = b"lifecycle payload lifecycle-designated-revoker\n";
        let good = anchors(&[DESIGNATED_REVOKER_FPR]);
        let block = parse_key_blocks(LIFECYCLE_DESIGNATED_REVOKER_PUB).expect("valid block");
        assert!(block[0].unsupported_revocation);
        assert_eq!(
            verify_detached_at(
                payload,
                LIFECYCLE_DESIGNATED_REVOKER_SIG,
                LIFECYCLE_DESIGNATED_REVOKER_PUB,
                LIFECYCLE_SIGNED_AT,
                &good
            ),
            Err(SignError::UnsupportedRevocation)
        );
        assert_eq!(
            verify_message_at(
                LIFECYCLE_DESIGNATED_REVOKER_MESSAGE,
                LIFECYCLE_DESIGNATED_REVOKER_PUB,
                LIFECYCLE_SIGNED_AT,
                &good
            ),
            Err(SignError::UnsupportedRevocation)
        );
        // The 2.1 API remains lifecycle-blind and keeps verifying it.
        assert_eq!(
            verify_detached(
                payload,
                LIFECYCLE_DESIGNATED_REVOKER_SIG,
                LIFECYCLE_DESIGNATED_REVOKER_PUB
            ),
            Ok(true)
        );
    }

    fn v6_anchors(fingerprints: &[&str]) -> Vec<[u8; 32]> {
        parse_trust_anchors_v6(fingerprints.iter().copied().map(Some)).expect("v6 anchors")
    }

    fn v6_dearmor(text: &str) -> Vec<u8> {
        let mut dearmor = ::pgp::armor::Dearmor::new(text.as_bytes());
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut dearmor, &mut bytes).expect("v6 armor");
        bytes
    }

    fn assert_caps(row: &KeyStatus, certify: bool, sign: bool, encrypt: bool, auth: bool) {
        assert_eq!(
            (
                row.can_certify,
                row.can_sign,
                row.can_encrypt,
                row.can_authenticate
            ),
            (certify, sign, encrypt, auth),
            "capabilities for {}",
            row.fingerprint
        );
    }

    fn assert_valid(row: &KeyStatus, trusted: bool) {
        assert!(row.valid, "{} should be valid: {row:?}", row.fingerprint);
        assert_eq!(row.status, "valid");
        assert_eq!(row.reason, None);
        assert_eq!(row.trusted, trusted);
    }

    #[test]
    fn v6_status_fixture_capabilities_and_order() {
        let now = V6_T0;
        // Ed25519 + X25519, with and without a User ID, and the protected
        // variant all have the same primary/subkey capability split.
        for (name, pubkey, sec, primary, primary_id, sub, sub_id) in [
            (
                "ed25519",
                V6_ED25519_PUB,
                V6_ED25519_SEC,
                V6_ED25519_FPR,
                "D5DE8F51FE9FFD82",
                V6_ED25519_SUB_FPR,
                "EF17768708971326",
            ),
            (
                "protected",
                V6_PROTECTED_PUB,
                V6_PROTECTED_SEC,
                V6_PROTECTED_FPR,
                "0A9448FBC447D9FA",
                V6_PROTECTED_SUB_FPR,
                "0B45E404BFD180F0",
            ),
            (
                "direct",
                V6_DIRECT_PUB,
                V6_DIRECT_SEC,
                V6_DIRECT_FPR,
                "6DF312145CD8E95B",
                V6_DIRECT_SUB_FPR,
                "D5CD6C179D09AF6C",
            ),
            (
                "ed448",
                V6_ED448_PUB,
                V6_ED448_SEC,
                V6_ED448_FPR,
                "7E28DE22CCEABE90",
                V6_ED448_SUB_FPR,
                "14679FF4B0E95EFC",
            ),
            (
                "sha384",
                V6_SHA384_PUB,
                V6_SHA384_SEC,
                V6_SHA384_FPR,
                "3226530229192AD9",
                V6_SHA384_SUB_FPR,
                "FBCE3482A635EAFF",
            ),
        ] {
            let anchors = v6_anchors(&[primary]);
            let rows = key_status_v6(pubkey, now, &anchors)
                .unwrap_or_else(|err| panic!("{name} public: {err:?}"));
            let rows_sec = key_status_v6(sec, now, &anchors)
                .unwrap_or_else(|err| panic!("{name} secret: {err:?}"));
            assert_eq!(rows, rows_sec, "{name}: public and secret rows differ");
            assert_eq!(rows.len(), 2, "{name}");
            assert_eq!(rows[0].fingerprint, primary);
            assert_eq!(rows[0].key_id, primary_id);
            assert_eq!(rows[0].primary_fingerprint, primary);
            assert!(!rows[0].is_subkey);
            assert_eq!(rows[0].created_at, V6_T0);
            assert_eq!(rows[0].expires_at, None);
            assert_eq!(rows[0].revoked_at, None);
            assert_caps(&rows[0], true, true, false, false);
            assert_valid(&rows[0], true);
            assert_eq!(rows[1].fingerprint, sub);
            assert_eq!(rows[1].key_id, sub_id);
            assert_eq!(rows[1].primary_fingerprint, primary);
            assert!(rows[1].is_subkey);
            assert_eq!(rows[1].created_at, V6_T0);
            assert_eq!(rows[1].expires_at, None);
            assert_eq!(rows[1].revoked_at, None);
            assert_caps(&rows[1], false, false, true, false);
            assert_valid(&rows[1], true);
        }

        // Signing subkey first, then encryption subkey in packet order.
        let anchors = v6_anchors(&[V6_SIGNSUB_FPR]);
        let rows = key_status_v6(V6_SIGNSUB_PUB, now, &anchors).expect("signsub");
        assert_eq!(rows.len(), 3);
        let expected = [
            (V6_SIGNSUB_FPR, "10ED9CF07AA2650D", false),
            (V6_SIGNSUB_SIGN_FPR, "C83127AEEB89B8DC", true),
            (V6_SIGNSUB_ENC_FPR, "46AE2BD6DD45F46E", true),
        ];
        for (index, (fingerprint, key_id, is_subkey)) in expected.into_iter().enumerate() {
            assert_eq!(rows[index].fingerprint, fingerprint);
            assert_eq!(rows[index].key_id, key_id);
            assert_eq!(rows[index].primary_fingerprint, V6_SIGNSUB_FPR);
            assert_eq!(rows[index].is_subkey, is_subkey);
            assert_valid(&rows[index], true);
        }
        assert_caps(&rows[0], true, false, false, false);
        assert_caps(&rows[1], false, true, false, false);
        assert_caps(&rows[2], false, false, true, false);
        assert_eq!(
            key_status_v6(V6_SIGNSUB_SEC, now, &anchors).expect("signsub secret"),
            rows
        );

        // RFC 9580 Appendix A.3 certificate, A.4 secret key and A.5 locked
        // secret key all yield identical status rows at the same time.
        let a3 = v6_dearmor(include_str!(
            "../../tests/v6/rfc9580/rfc9580-a3-v6-cert.asc"
        ));
        let a4 = v6_dearmor(include_str!(
            "../../tests/v6/rfc9580/rfc9580-a4-v6-secret.asc"
        ));
        let a5 = v6_dearmor(include_str!(
            "../../tests/v6/rfc9580/rfc9580-a5-v6-secret-locked.asc"
        ));
        let anchors = v6_anchors(&[V6_RFC_A3_FPR]);
        let rows = key_status_v6(&a3, now, &anchors).expect("rfc a3");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].fingerprint, V6_RFC_A3_FPR);
        assert_eq!(rows[0].key_id, "CB186C4F0609A697");
        assert_eq!(rows[1].fingerprint, V6_RFC_A3_SUB_FPR);
        assert_eq!(rows[1].key_id, "12C83F1E706F6308");
        assert_eq!(rows[0].created_at, 1_669_824_483);
        assert_eq!(rows[1].created_at, 1_669_824_483);
        assert_caps(&rows[0], true, true, false, false);
        assert_caps(&rows[1], false, false, true, false);
        assert_valid(&rows[0], true);
        assert_valid(&rows[1], true);
        assert_eq!(key_status_v6(&a4, now, &anchors).expect("rfc a4"), rows);
        assert_eq!(key_status_v6(&a5, now, &anchors).expect("rfc a5"), rows);
    }

    #[test]
    fn v6_status_trust_anchors_are_strict_and_never_change_lifecycle() {
        // 64-hex anchors ignore surrounding ASCII whitespace and case.
        let padded = format!("  {}  ", V6_ED25519_FPR.to_ascii_lowercase());
        let anchors = parse_trust_anchors_v6([Some(padded.as_str()), Some(V6_ED25519_FPR)])
            .expect("padded v6 anchors");
        assert_eq!(anchors.len(), 2);
        assert_eq!(anchors[0], anchors[1]);
        assert_eq!(anchors[0], v6_anchors(&[V6_ED25519_FPR])[0]);

        let trusted = key_status_v6(V6_ED25519_PUB, V6_T0, &anchors).expect("trusted rows");
        assert!(trusted.iter().all(|row| row.trusted));
        let untrusted = key_status_v6(V6_ED25519_PUB, V6_T0, &[]).expect("untrusted rows");
        assert!(untrusted.iter().all(|row| !row.trusted));
        for (a, b) in trusted.iter().zip(&untrusted) {
            assert_eq!(a.fingerprint, b.fingerprint);
            assert_eq!(a.valid, b.valid);
            assert_eq!(a.status, b.status);
            assert_eq!(a.reason, b.reason);
            assert_eq!(a.expires_at, b.expires_at);
            assert_eq!(a.revoked_at, b.revoked_at);
            assert_eq!(a.can_certify, b.can_certify);
            assert_eq!(a.can_sign, b.can_sign);
            assert_eq!(a.can_encrypt, b.can_encrypt);
            assert_eq!(a.can_authenticate, b.can_authenticate);
        }

        // A subkey fingerprint or another primary fingerprint never trusts
        // the block, including its subkey rows.
        for wrong in [V6_ED25519_SUB_FPR, V6_DIRECT_FPR] {
            let rows = key_status_v6(V6_ED25519_PUB, V6_T0, &v6_anchors(&[wrong]))
                .expect("untrusted rows");
            assert!(rows.iter().all(|row| !row.trusted));
            assert!(rows.iter().all(|row| row.valid && row.status == "valid"));
        }

        // Strict 64-hex parsing: empty input is valid and trusts nothing,
        // malformed entries preserve the caller's original text in the error.
        assert_eq!(
            parse_trust_anchors_v6([]).expect("empty"),
            Vec::<[u8; 32]>::new()
        );
        assert_eq!(
            parse_trust_anchors_v6([None]),
            Err(SignError::InvalidTrustAnchor(String::new()))
        );
        for bad in [
            " ".to_owned(),
            "0".repeat(63),
            "0".repeat(65),
            format!("G{}", "0".repeat(63)),
            "00 00".to_owned(),
            "ff\u{00e9}".to_owned(),
            V6_ED25519_FPR.chars().take(40).collect(),
        ] {
            assert_eq!(
                parse_trust_anchors_v6([Some(bad.as_str())]),
                Err(SignError::InvalidTrustAnchor(bad.clone())),
                "anchor {bad:?} must be rejected"
            );
        }
        // The frozen V4 parser accepts only 40-hex anchors, not 64-hex ones.
        assert_eq!(
            parse_trust_anchors([Some(V6_ED25519_FPR)]),
            Err(SignError::InvalidTrustAnchor(V6_ED25519_FPR.to_owned()))
        );
        assert_eq!(
            parse_trust_anchors_v6([Some(CONTROL_FPR)]),
            Err(SignError::InvalidTrustAnchor(CONTROL_FPR.to_owned()))
        );
    }

    #[test]
    fn v6_status_lifecycle_expiry_and_revocation() {
        // A direct-key self-signature dated after `at_time` does not count:
        // at the key creation time there is no active self-signature.
        let rows = key_status_v6(V6_NO_SELF_PUB, V6_T0, &[]).expect("no active selfsig");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].fingerprint, V6_NO_SELF_FPR);
        assert_eq!(rows[1].fingerprint, V6_NO_SELF_SUB_FPR);
        assert_eq!(
            key_status_v6(V6_NO_SELF_SEC, V6_T0, &[]).expect("no active selfsig secret"),
            rows
        );
        for row in &rows {
            assert!(!row.valid);
            assert_eq!(row.status, "no_valid_self_signature");
            assert_eq!(row.reason, Some("Key has no valid self-signature"));
            assert_eq!(row.expires_at, None);
            assert_eq!(row.revoked_at, None);
        }
        assert_caps(&rows[0], false, false, false, false);
        assert_caps(&rows[1], false, false, true, false);
        let rows = key_status_v6(V6_NO_SELF_PUB, V6_T0 + 3_600, &[]).expect("selfsig active");
        assert!(rows.iter().all(|row| row.valid && row.status == "valid"));

        // Expired primary: both rows report the primary's expiry boundary and
        // fail closed once it is reached, while the subkey keeps its own
        // capability flags.
        let rows = key_status_v6(V6_EXPIRED_KEY_PUB, V6_EXPIRES_AT - 1, &[]).expect("before");
        assert_eq!(rows[0].fingerprint, V6_EXPIRED_KEY_FPR);
        assert_eq!(rows[1].fingerprint, V6_EXPIRED_KEY_SUB_FPR);
        assert_eq!(
            key_status_v6(V6_EXPIRED_KEY_SEC, V6_EXPIRES_AT - 1, &[]).expect("expired key secret"),
            rows
        );
        assert_eq!(rows[0].expires_at, Some(V6_EXPIRES_AT));
        assert_eq!(rows[1].expires_at, Some(V6_EXPIRES_AT));
        assert!(rows.iter().all(|row| row.valid && row.status == "valid"));
        let rows = key_status_v6(V6_EXPIRED_KEY_PUB, V6_EXPIRES_AT, &[]).expect("expired");
        for row in &rows {
            assert!(!row.valid);
            assert_eq!(row.status, "expired");
            assert_eq!(row.reason, Some("Key has expired"));
            assert_eq!(row.expires_at, Some(V6_EXPIRES_AT));
        }
        assert_caps(&rows[0], true, true, false, false);
        assert_caps(&rows[1], false, false, true, false);

        // Expired subkey leaves the primary valid.
        let rows = key_status_v6(V6_EXPIRED_SUB_PUB, V6_EXPIRES_AT - 1, &[]).expect("before");
        assert_eq!(rows[0].fingerprint, V6_EXPIRED_SUB_FPR);
        assert_eq!(rows[1].fingerprint, V6_EXPIRED_ENC_SUB_FPR);
        assert_eq!(
            key_status_v6(V6_EXPIRED_SUB_SEC, V6_EXPIRES_AT - 1, &[])
                .expect("expired subkey secret"),
            rows
        );
        assert_eq!(rows[0].expires_at, None);
        assert_eq!(rows[1].expires_at, Some(V6_EXPIRES_AT));
        assert!(rows.iter().all(|row| row.valid));
        let rows = key_status_v6(V6_EXPIRED_SUB_PUB, V6_EXPIRES_AT, &[]).expect("expired");
        assert_valid(&rows[0], false);
        assert_eq!(rows[0].expires_at, None);
        assert!(!rows[1].valid);
        assert_eq!(rows[1].status, "expired");
        assert_eq!(rows[1].reason, Some("Key has expired"));
        assert_eq!(rows[1].expires_at, Some(V6_EXPIRES_AT));
        assert_caps(&rows[1], false, false, true, false);

        // Primary revocation: future revocation is visible in revoked_at but
        // only takes effect at its timestamp; subkey rows cascade.
        let rows = key_status_v6(V6_REVOKED_KEY_PUB, V6_REVOKED_AT - 1, &[]).expect("before");
        assert_eq!(rows[0].fingerprint, V6_REVOKED_KEY_FPR);
        assert_eq!(rows[1].fingerprint, V6_REVOKED_KEY_SUB_FPR);
        assert_eq!(
            key_status_v6(V6_REVOKED_KEY_SEC, V6_REVOKED_AT - 1, &[]).expect("revoked key secret"),
            rows
        );
        assert!(rows.iter().all(|row| row.valid && row.status == "valid"));
        assert_eq!(rows[0].revoked_at, Some(V6_REVOKED_AT));
        assert_eq!(rows[1].revoked_at, Some(V6_REVOKED_AT));
        let rows = key_status_v6(V6_REVOKED_KEY_PUB, V6_REVOKED_AT, &[]).expect("revoked");
        for row in &rows {
            assert!(!row.valid);
            assert_eq!(row.status, "revoked");
            assert_eq!(row.reason, Some("Key has been revoked"));
            assert_eq!(row.revoked_at, Some(V6_REVOKED_AT));
        }
        assert_caps(&rows[0], true, true, false, false);
        assert_caps(&rows[1], false, false, true, false);

        // Subkey revocation leaves the primary valid.
        let rows = key_status_v6(V6_REVOKED_SUB_PUB, V6_REVOKED_AT - 1, &[]).expect("before");
        assert_eq!(rows[0].fingerprint, V6_REVOKED_SUB_FPR);
        assert_eq!(rows[1].fingerprint, V6_REVOKED_ENC_SUB_FPR);
        assert_eq!(
            key_status_v6(V6_REVOKED_SUB_SEC, V6_REVOKED_AT - 1, &[])
                .expect("revoked subkey secret"),
            rows
        );
        assert_eq!(rows[0].revoked_at, None);
        assert_eq!(rows[1].revoked_at, Some(V6_REVOKED_AT));
        assert!(rows.iter().all(|row| row.valid && row.status == "valid"));
        let rows = key_status_v6(V6_REVOKED_SUB_PUB, V6_REVOKED_AT, &[]).expect("revoked");
        assert_valid(&rows[0], false);
        assert_eq!(rows[0].revoked_at, None);
        assert!(!rows[1].valid);
        assert_eq!(rows[1].status, "revoked");
        assert_eq!(rows[1].reason, Some("Key has been revoked"));
        assert_eq!(rows[1].revoked_at, Some(V6_REVOKED_AT));
        assert_caps(&rows[1], false, false, true, false);

        // Not-yet-valid applies at the component creation boundary.
        let rows = key_status_v6(V6_ED25519_PUB, V6_T0 - 1, &[]).expect("not yet valid");
        for row in &rows {
            assert!(!row.valid);
            assert_eq!(row.status, "not_yet_valid");
            assert_eq!(row.reason, Some("Key is not yet valid"));
        }
    }

    #[test]
    fn v6_status_unsupported_revocation_fails_closed() {
        for (name, pubkey, sec, primary, sub) in [
            (
                "designated revoker",
                V6_DESIGNATED_PUB,
                V6_DESIGNATED_SEC,
                V6_DESIGNATED_FPR,
                V6_DESIGNATED_SUB_FPR,
            ),
            (
                "foreign revocation",
                V6_FOREIGN_PUB,
                V6_FOREIGN_SEC,
                V6_FOREIGN_FPR,
                V6_FOREIGN_SUB_FPR,
            ),
        ] {
            let anchors = v6_anchors(&[primary]);
            for (label, key, trusted) in [(name, pubkey, true), (name, sec, true)] {
                let rows = key_status_v6(key, V6_T0, &anchors).expect("unsupported rows");
                assert_eq!(rows.len(), 2, "{label}");
                assert_eq!(rows[0].fingerprint, primary);
                assert_eq!(rows[1].fingerprint, sub);
                for row in &rows {
                    assert!(!row.valid, "{label}");
                    assert_eq!(row.status, "unsupported_revocation");
                    assert_eq!(row.reason, Some("Unsupported revocation mechanism"));
                    assert_eq!(row.expires_at, None);
                    assert_eq!(row.revoked_at, None);
                    assert_eq!(row.created_at, V6_T0);
                    assert_eq!(row.trusted, trusted);
                    assert_caps(row, false, false, false, false);
                }
            }
            let untrusted = key_status_v6(pubkey, V6_T0, &[]).expect("untrusted rows");
            assert!(untrusted.iter().all(|row| !row.trusted));
            assert!(
                untrusted
                    .iter()
                    .all(|row| row.status == "unsupported_revocation")
            );
            // The status is fail-closed at every time, including the far
            // future.
            let later = key_status_v6(pubkey, V6_T0 + 1_000_000, &anchors)
                .expect("unsupported future rows");
            assert!(
                later
                    .iter()
                    .all(|row| row.status == "unsupported_revocation" && !row.valid)
            );
        }
    }

    #[test]
    fn unified_status_dispatches_and_checks_anchors_before_version_errors() {
        let v6 = key_status_unified(V6_ED25519_PUB, V6_T0, [Some(V6_ED25519_FPR)])
            .expect("unified v6 rows");
        assert_eq!(v6.len(), 2);
        assert_eq!(v6[0].fingerprint, V6_ED25519_FPR);
        assert!(v6.iter().all(|row| row.trusted && row.valid));

        let v4 = key_status_unified(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, [Some(CONTROL_FPR)])
            .expect("unified v4 rows");
        assert_eq!(v4.len(), 1);
        assert_eq!(v4[0].fingerprint, CONTROL_FPR);
        assert!(v4[0].trusted && v4[0].valid);

        // Each version uses its own strict anchor width.
        assert_eq!(
            key_status_unified(V6_ED25519_PUB, V6_T0, [Some(CONTROL_FPR)],),
            Err(SignError::InvalidTrustAnchor(CONTROL_FPR.to_owned()))
        );
        assert_eq!(
            key_status_unified(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, [Some(V6_ED25519_FPR)],),
            Err(SignError::InvalidTrustAnchor(V6_ED25519_FPR.to_owned()))
        );

        // V5 is rejected, but malformed anchors still win over the
        // key-version error.
        let mut v5 = V6_ED25519_PUB.to_vec();
        v5[2] = 5;
        for anchor in [CONTROL_FPR, V6_ED25519_FPR] {
            assert_eq!(
                key_status_unified(&v5, V6_T0, [Some(anchor)]),
                Err(SignError::UnsupportedKeyVersion)
            );
        }
        assert_eq!(
            key_status_unified(&v5, V6_T0, [Some("not-a-fingerprint")]),
            Err(SignError::InvalidTrustAnchor(
                "not-a-fingerprint".to_owned()
            ))
        );

        // Mixed V4/V6 keyrings are rejected; anchors are validated first.
        let mut mixed = V6_ED25519_PUB.to_vec();
        mixed.extend_from_slice(LIFECYCLE_CONTROL_PUB);
        for anchor in [CONTROL_FPR, V6_ED25519_FPR] {
            assert_eq!(
                key_status_unified(&mixed, V6_T0, [Some(anchor)]),
                Err(SignError::MixedKeyVersions)
            );
        }
        assert_eq!(
            key_status_unified(&mixed, V6_T0, [Some("not-a-fingerprint")]),
            Err(SignError::InvalidTrustAnchor(
                "not-a-fingerprint".to_owned()
            ))
        );
    }

    #[test]
    fn v6_status_rejects_v4_v5_and_malformed_inputs() {
        // V4 key blocks, including the frozen lifecycle fixtures, are
        // rejected by the v6-only API, and root keys are corrupt. The V4 API
        // mirrors that and rejects V6 blocks.
        assert_eq!(
            key_status_v6(LIFECYCLE_CONTROL_PUB, V6_T0, &[]),
            Err(SignError::CorruptKey)
        );
        assert!(key_status(LIFECYCLE_CONTROL_PUB, LIFECYCLE_T0, &[]).is_ok());
        assert_eq!(
            key_status(V6_ED25519_PUB, V6_T0, &[]),
            Err(SignError::CorruptKey)
        );
        assert_eq!(key_status_v6(b"", V6_T0, &[]), Err(SignError::CorruptKey));
        assert_eq!(
            key_status_v6(b"not a key", V6_T0, &[]),
            Err(SignError::CorruptKey)
        );

        // Truncated key material or tampered signature bytes fail closed.
        let truncated = &V6_ED25519_PUB[..V6_ED25519_PUB.len() - 1];
        assert_eq!(
            key_status_v6(truncated, V6_T0, &[]),
            Err(SignError::CorruptKey)
        );
        let mut tampered = V6_ED25519_PUB.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            key_status_v6(&tampered, V6_T0, &[]),
            Err(SignError::CorruptKey)
        );
        assert_eq!(
            key_status_v6(&tampered, V6_T0, &v6_anchors(&[V6_ED25519_FPR])),
            Err(SignError::CorruptKey)
        );

        // Public-key packets with trailing bytes after the declared material
        // are malformed, as in the ID parser.
        let mut trailing = vec![0xc6, 0x2a];
        trailing.extend_from_slice(&[6]);
        trailing.extend_from_slice(&0u32.to_be_bytes());
        trailing.push(27);
        trailing.extend_from_slice(&32u32.to_be_bytes());
        trailing.extend_from_slice(&[0u8; 32]);
        assert_eq!(
            key_status_v6(&trailing, V6_T0, &[]),
            Err(SignError::CorruptKey)
        );
        trailing[1] += 1;
        trailing.push(0);
        assert_eq!(
            key_status_v6(&trailing, V6_T0, &[]),
            Err(SignError::CorruptKey)
        );
    }

    #[test]
    fn v6_status_keyring_order_and_trust_per_block() {
        let mut keyring = V6_DIRECT_PUB.to_vec();
        keyring.extend_from_slice(V6_ED25519_PUB);
        keyring.extend_from_slice(V6_SIGNSUB_PUB);
        let anchors = v6_anchors(&[V6_DIRECT_FPR, V6_SIGNSUB_FPR]);
        let rows = key_status_v6(&keyring, V6_T0, &anchors).expect("v6 keyring");
        let fingerprints: Vec<&str> = rows.iter().map(|row| row.fingerprint.as_str()).collect();
        assert_eq!(
            fingerprints,
            vec![
                V6_DIRECT_FPR,
                V6_DIRECT_SUB_FPR,
                V6_ED25519_FPR,
                V6_ED25519_SUB_FPR,
                V6_SIGNSUB_FPR,
                V6_SIGNSUB_SIGN_FPR,
                V6_SIGNSUB_ENC_FPR,
            ]
        );
        assert_eq!(
            rows.iter().map(|row| row.trusted).collect::<Vec<_>>(),
            vec![true, true, false, false, true, true, true]
        );
        assert!(rows.iter().all(|row| row.valid && row.status == "valid"));
        assert_eq!(rows[0].primary_fingerprint, V6_DIRECT_FPR);
        assert_eq!(rows[1].primary_fingerprint, V6_DIRECT_FPR);
        assert_eq!(rows[2].primary_fingerprint, V6_ED25519_FPR);
        assert_eq!(rows[3].primary_fingerprint, V6_ED25519_FPR);
        assert_eq!(rows[4].primary_fingerprint, V6_SIGNSUB_FPR);
        assert_eq!(rows[5].primary_fingerprint, V6_SIGNSUB_FPR);
        assert_eq!(rows[6].primary_fingerprint, V6_SIGNSUB_FPR);

        // A keyring containing an unsupported revocation block reports it
        // fail-closed while leaving other blocks untouched.
        let mut mixed = V6_DESIGNATED_PUB.to_vec();
        mixed.extend_from_slice(V6_ED25519_PUB);
        let rows = key_status_v6(
            &mixed,
            V6_T0,
            &v6_anchors(&[V6_DESIGNATED_FPR, V6_ED25519_FPR]),
        )
        .expect("mixed keyring");
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].status, "unsupported_revocation");
        assert_eq!(rows[1].status, "unsupported_revocation");
        assert_valid(&rows[2], true);
        assert_valid(&rows[3], true);

        // A trailing malformed block rejects the entire keyring.
        let mut corrupt = keyring.clone();
        corrupt.extend_from_slice(&V6_ED25519_PUB[..V6_ED25519_PUB.len() - 1]);
        assert_eq!(
            key_status_v6(&corrupt, V6_T0, &anchors),
            Err(SignError::CorruptKey)
        );
    }

    #[test]
    fn v6_unified_detached_verification_fixtures() {
        let payload = V6_DETACHED_PAYLOAD;
        let ed25519_anchor = [Some(V6_ED25519_FPR)];
        for (signature, public, anchor) in [
            (V6_DETACHED_SHA384, V6_SHA384_PUB, [Some(V6_SHA384_FPR)]),
            (V6_DETACHED_SHA3_256, V6_ED25519_PUB, ed25519_anchor),
            (V6_DETACHED_SHA3_512, V6_ED25519_PUB, ed25519_anchor),
            (V6_DETACHED_DIRECT, V6_DIRECT_PUB, [Some(V6_DIRECT_FPR)]),
            (V6_DETACHED_KEYID, V6_ED25519_PUB, ed25519_anchor),
        ] {
            assert_eq!(
                verify_detached_unified(payload, signature, public, V6_T0, anchor),
                Ok(true)
            );
            assert_eq!(
                verify_detached_unified(b"wrong payload", signature, public, V6_T0, anchor),
                Ok(false)
            );
        }

        let signsub_anchor = [Some(V6_SIGNSUB_FPR)];
        assert_eq!(
            verify_detached_unified(
                payload,
                include_bytes!("../../tests/v6/generated/detached-ed25519-signsub-v6.sig"),
                V6_SIGNSUB_PUB,
                V6_T0,
                signsub_anchor
            ),
            Ok(true)
        );
        assert_eq!(
            verify_detached_unified(
                payload,
                include_bytes!("../../tests/v6/generated/detached-ed448-v6.sig"),
                V6_ED448_PUB,
                V6_T0,
                [Some(V6_ED448_FPR)]
            ),
            Ok(true)
        );
        // The primary key of the signing-subkey fixture is certify-only, so
        // the signing-subkey fixture's primary-key signature is not signable.
        assert_eq!(
            verify_detached_unified(
                payload,
                V6_DETACHED_NOSIGN,
                V6_SIGNSUB_PUB,
                V6_T0,
                signsub_anchor
            ),
            Err(SignError::KeyNotSigning)
        );

        // Trust anchors are primary fingerprints only; unrelated or subkey
        // fingerprints do not establish trust, while additional valid anchors
        // are ignored.
        let sha384_sig = include_bytes!("../../tests/v6/generated/detached-ed25519-sha384-v6.sig");
        assert_eq!(
            verify_detached_unified(
                payload,
                sha384_sig,
                V6_SHA384_PUB,
                V6_T0,
                [Some(V6_ED25519_FPR), Some(V6_SHA384_FPR)]
            ),
            Ok(true)
        );
        for anchors in [
            vec![Some(V6_DIRECT_FPR)],
            vec![Some(V6_SHA384_SUB_FPR)],
            Vec::<Option<&str>>::new(),
        ] {
            assert_eq!(
                verify_detached_unified(payload, sha384_sig, V6_SHA384_PUB, V6_T0, anchors),
                Err(SignError::UntrustedKey)
            );
        }
        let padded = format!("  {}  ", V6_SHA384_FPR.to_ascii_lowercase());
        assert_eq!(
            verify_detached_unified(
                payload,
                sha384_sig,
                V6_SHA384_PUB,
                V6_T0,
                [Some(padded.as_str()), Some(V6_SHA384_FPR)]
            ),
            Ok(true)
        );
    }

    #[test]
    fn v6_unified_message_verification_fixtures() {
        let payload = V6_DETACHED_PAYLOAD;
        for (message, key, anchor) in [
            (V6_SIGNED_ED25519, V6_ED25519_PUB, V6_ED25519_FPR),
            (V6_SIGNED_SIGNSUB, V6_SIGNSUB_PUB, V6_SIGNSUB_FPR),
            (V6_SIGNED_ED448, V6_ED448_PUB, V6_ED448_FPR),
            (V6_SIGNED_SHA384, V6_SHA384_PUB, V6_SHA384_FPR),
            (V6_SIGNED_SHA3_256, V6_ED25519_PUB, V6_ED25519_FPR),
        ] {
            assert_eq!(
                verify_message_unified(message, key, V6_T0, [Some(anchor)]),
                Ok(payload.to_vec())
            );
        }
        // RFC 9580 Appendix A.7 inline-signed message, verified with the A.3
        // certificate and its 64-hex primary fingerprint.
        let a3 = v6_dearmor(include_str!(
            "../../tests/v6/rfc9580/rfc9580-a3-v6-cert.asc"
        ));
        let a7 = v6_dearmor(V6_RFC_A7);
        assert_eq!(
            verify_message_unified(&a7, &a3, 1_700_000_000, [Some(V6_RFC_A3_FPR)]),
            Ok(V6_RFC_A7_PAYLOAD.to_vec())
        );
        assert_eq!(
            verify_message_unified(&a7, &a3, 1_700_000_000, [Some(V6_RFC_A3_SUB_FPR)]),
            Err(SignError::UntrustedKey)
        );

        // Tampering the inline message payload is rejected.
        let mut tampered = V6_SIGNED_ED25519.to_vec();
        let pos = tampered
            .windows(payload.len())
            .position(|window| window == payload)
            .expect("v6 payload in message");
        tampered[pos] ^= 1;
        assert_eq!(
            verify_message_unified(&tampered, V6_ED25519_PUB, V6_T0, [Some(V6_ED25519_FPR)]),
            Err(SignError::SignatureMismatch)
        );
    }

    #[test]
    fn v6_unified_lifecycle_boundaries_and_unsupported_revocation() {
        let payload = V6_DETACHED_PAYLOAD;
        let ed25519 = [Some(V6_ED25519_FPR)];
        let sha384 = [Some(V6_SHA384_FPR)];

        // Signature creation / expiration boundaries (fixtures are created at
        // T0, with future created at T0 + 1h and expiring at T0 + 1h).
        for at_time in [V6_T0, V6_T0 + 3_599] {
            assert_eq!(
                verify_detached_unified(
                    payload,
                    V6_DETACHED_FUTURE,
                    V6_ED25519_PUB,
                    at_time,
                    ed25519
                ),
                Err(SignError::SignatureNotYetValid)
            );
            assert_eq!(
                verify_detached_unified(
                    payload,
                    V6_DETACHED_EXPIRING,
                    V6_ED25519_PUB,
                    at_time,
                    ed25519
                ),
                Ok(true)
            );
        }
        assert_eq!(
            verify_detached_unified(
                payload,
                V6_DETACHED_FUTURE,
                V6_ED25519_PUB,
                V6_T0 + 3_600,
                ed25519
            ),
            Ok(true)
        );
        assert_eq!(
            verify_detached_unified(
                payload,
                V6_DETACHED_EXPIRING,
                V6_ED25519_PUB,
                V6_T0 + 3_600,
                ed25519
            ),
            Err(SignError::SignatureExpired)
        );
        for (message, at_time, expected) in [
            (
                V6_SIGNED_FUTURE,
                V6_T0,
                Err(SignError::SignatureNotYetValid),
            ),
            (V6_SIGNED_FUTURE, V6_T0 + 3_600, Ok(payload.to_vec())),
            (V6_SIGNED_EXPIRING, V6_T0, Ok(payload.to_vec())),
            (
                V6_SIGNED_EXPIRING,
                V6_T0 + 3_600,
                Err(SignError::SignatureExpired),
            ),
        ] {
            assert_eq!(
                verify_message_unified(message, V6_ED25519_PUB, at_time, ed25519),
                expected
            );
        }

        // A key with only a future direct-key self-signature is not valid at
        // T0, then becomes valid when that self-signature is active.
        assert_eq!(
            verify_detached_unified(
                payload,
                V6_DETACHED_NO_SELF,
                V6_NO_SELF_PUB,
                V6_T0,
                [Some(V6_NO_SELF_FPR)]
            ),
            Err(SignError::KeyNotValid)
        );
        assert_eq!(
            verify_detached_unified(
                payload,
                V6_DETACHED_NO_SELF,
                V6_NO_SELF_PUB,
                V6_T0 + 3_600,
                [Some(V6_NO_SELF_FPR)]
            ),
            Ok(true)
        );

        // Expired primary key and revoked primary key fail closed at their
        // boundaries while the signature itself is valid.
        assert_eq!(
            verify_detached_unified(
                payload,
                V6_DETACHED_EXPIRED_KEY,
                V6_EXPIRED_KEY_PUB,
                V6_EXPIRES_AT - 1,
                [Some(V6_EXPIRED_KEY_FPR)]
            ),
            Ok(true)
        );
        assert_eq!(
            verify_detached_unified(
                payload,
                V6_DETACHED_EXPIRED_KEY,
                V6_EXPIRED_KEY_PUB,
                V6_EXPIRES_AT,
                [Some(V6_EXPIRED_KEY_FPR)]
            ),
            Err(SignError::KeyExpired)
        );
        assert_eq!(
            verify_detached_unified(
                payload,
                V6_DETACHED_REVOKED_KEY,
                V6_REVOKED_KEY_PUB,
                V6_REVOKED_AT - 1,
                [Some(V6_REVOKED_KEY_FPR)]
            ),
            Ok(true)
        );
        assert_eq!(
            verify_detached_unified(
                payload,
                V6_DETACHED_REVOKED_KEY,
                V6_REVOKED_KEY_PUB,
                V6_REVOKED_AT,
                [Some(V6_REVOKED_KEY_FPR)]
            ),
            Err(SignError::KeyRevoked)
        );
        // The primary of the revoked-subkey fixture is unaffected by the
        // subkey revocation and still verifies at and after the boundary.
        for at_time in [V6_T0, V6_REVOKED_AT] {
            assert_eq!(
                verify_detached_unified(
                    payload,
                    V6_DETACHED_REVOKED_SUBKEY,
                    V6_REVOKED_SUB_PUB,
                    at_time,
                    [Some(V6_REVOKED_SUB_FPR)]
                ),
                Ok(true)
            );
        }

        // Unsupported revocation mechanisms fail closed even when trusted.
        for (signature, public, primary) in [
            (V6_DETACHED_DESIGNATED, V6_DESIGNATED_PUB, V6_DESIGNATED_FPR),
            (V6_DETACHED_FOREIGN, V6_FOREIGN_PUB, V6_FOREIGN_FPR),
        ] {
            assert_eq!(
                verify_detached_unified(payload, signature, public, V6_T0, [Some(primary)]),
                Err(SignError::UnsupportedRevocation)
            );
            // Untrusted check wins over key lifecycle evaluation, preserving
            // the 2.2 policy ordering.
            assert_eq!(
                verify_detached_unified(
                    payload,
                    signature,
                    public,
                    V6_T0,
                    Vec::<Option<&str>>::new()
                ),
                Err(SignError::UntrustedKey)
            );
        }

        // The SHA-384 fixture is signed at T0 with no signature expiration.
        assert_eq!(
            verify_detached_unified(
                payload,
                V6_DETACHED_SHA384,
                V6_SHA384_PUB,
                V6_T0 + 86_400,
                sha384
            ),
            Ok(true)
        );
    }

    #[test]
    fn v6_unified_verification_rejects_version_mismatch() {
        // V4 key + V6 signature, and V6 key + V4 signature.
        let v6_sig = include_bytes!("../../tests/v6/generated/detached-ed25519-v6.sig");
        assert_eq!(
            verify_detached_unified(
                V6_DETACHED_PAYLOAD,
                v6_sig,
                ED25519_PRIMARY_PUB,
                LIFECYCLE_SIGNED_AT,
                [Some(CONTROL_FPR)]
            ),
            Err(SignError::UnsupportedSignature)
        );
        let v4_sig = LIFECYCLE_CONTROL_SIG;
        assert_eq!(
            verify_detached_unified(
                b"lifecycle payload lifecycle-control\n",
                v4_sig,
                V6_ED25519_PUB,
                V6_T0,
                [Some(V6_ED25519_FPR)]
            ),
            Err(SignError::UnsupportedSignature)
        );
        // Inline signed messages enforce the same key/signature version
        // matching before cryptographic verification.
        assert_eq!(
            verify_message_unified(
                V6_SIGNED_ED25519,
                ED25519_PRIMARY_PUB,
                LIFECYCLE_SIGNED_AT,
                [Some(CONTROL_FPR)]
            ),
            Err(SignError::UnsupportedSignature)
        );
        assert_eq!(
            verify_message_unified(
                LIFECYCLE_CONTROL_MESSAGE,
                V6_ED25519_PUB,
                V6_T0,
                [Some(V6_ED25519_FPR)]
            ),
            Err(SignError::UnsupportedSignature)
        );
        // Frozen V4 helpers and lifecycle-blind helpers reject V6 keys.
        assert_eq!(
            verify_message(V6_SIGNED_ED25519, V6_ED25519_PUB),
            Err(SignError::CorruptKey)
        );
        assert_eq!(
            verify_detached(V6_DETACHED_PAYLOAD, v6_sig, V6_ED25519_PUB),
            Err(SignError::CorruptKey)
        );
        assert_eq!(
            verify_message_at(
                V6_SIGNED_ED25519,
                V6_ED25519_PUB,
                V6_T0,
                &anchors(&[CONTROL_FPR])
            ),
            Err(SignError::CorruptKey)
        );
        assert_eq!(
            verify_detached_at(
                V6_DETACHED_PAYLOAD,
                v6_sig,
                V6_ED25519_PUB,
                V6_T0,
                &anchors(&[CONTROL_FPR])
            ),
            Err(SignError::CorruptKey)
        );
    }

    #[test]
    fn v6_unified_verification_v4_dispatch_and_anchor_widths() {
        let payload = b"lifecycle payload lifecycle-control\n";
        let good = [Some(CONTROL_FPR)];
        assert_eq!(
            verify_detached_unified(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                good
            ),
            Ok(true)
        );
        assert_eq!(
            verify_message_unified(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                good
            ),
            Ok(payload.to_vec())
        );
        // V4 anchor parsing keeps strict 40-hex width and precedence.
        assert_eq!(
            verify_detached_unified(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                [Some(V6_ED25519_FPR)]
            ),
            Err(SignError::InvalidTrustAnchor(V6_ED25519_FPR.to_owned()))
        );
        assert_eq!(
            verify_message_unified(
                LIFECYCLE_CONTROL_MESSAGE,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                [Some(V6_ED25519_FPR)]
            ),
            Err(SignError::InvalidTrustAnchor(V6_ED25519_FPR.to_owned()))
        );
        assert_eq!(
            verify_detached_unified(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                [None]
            ),
            Err(SignError::InvalidTrustAnchor(String::new()))
        );
        // V4 lifecycle parity through the unified entry point.
        assert_eq!(
            verify_detached_unified(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT - 1,
                good
            ),
            Err(SignError::SignatureNotYetValid)
        );
        assert_eq!(
            verify_detached_unified(
                payload,
                LIFECYCLE_CONTROL_SIG,
                LIFECYCLE_CONTROL_PUB,
                LIFECYCLE_SIGNED_AT,
                Vec::<Option<&str>>::new()
            ),
            Err(SignError::UntrustedKey)
        );
    }

    #[test]
    fn unified_verification_rejects_v5_mixed_and_bad_anchor_precedence() {
        fn minimal_v6_key(version: u8) -> Vec<u8> {
            let mut body = vec![version];
            body.extend_from_slice(&0u32.to_be_bytes());
            body.push(27);
            body.extend_from_slice(&32u32.to_be_bytes());
            body.extend_from_slice(&[0u8; 32]);
            let mut packet = vec![0xc0 | 6, body.len() as u8];
            packet.extend_from_slice(&body);
            packet
        }
        let v5 = minimal_v6_key(5);
        let mut mixed = ED25519_PRIMARY_PUB.to_vec();
        mixed.extend_from_slice(V6_ED25519_PUB);
        let signature = include_bytes!("../../tests/v6/generated/detached-ed25519-v6.sig");
        let v6_anchor = V6_ED25519_FPR;
        let v4_anchor = CONTROL_FPR;

        for key in [&v5, &mixed] {
            let expected = if key == &v5 {
                SignError::UnsupportedKeyVersion
            } else {
                SignError::MixedKeyVersions
            };
            // Malformed anchors take precedence over key-version rejection.
            for bad in ["", "not-a-fingerprint", "0", "G000"] {
                assert_eq!(
                    verify_detached_unified(
                        V6_DETACHED_PAYLOAD,
                        signature,
                        key,
                        V6_T0,
                        [Some(bad)]
                    ),
                    Err(SignError::InvalidTrustAnchor(bad.to_owned()))
                );
                assert_eq!(
                    verify_message_unified(V6_SIGNED_ED25519, key, V6_T0, [Some(bad)]),
                    Err(SignError::InvalidTrustAnchor(bad.to_owned()))
                );
            }
            // Both 40-hex and 64-hex anchors are syntactically accepted before
            // the explicit key-version error, even with corrupt message/signature
            // inputs.
            for anchor in [v4_anchor, v6_anchor] {
                assert_eq!(
                    verify_detached_unified(
                        b"not a message",
                        b"not a signature",
                        key,
                        V6_T0,
                        [Some(anchor)]
                    ),
                    Err(expected.clone())
                );
                assert_eq!(
                    verify_message_unified(b"not a message", key, V6_T0, [Some(anchor)]),
                    Err(expected.clone())
                );
            }
        }

        // Anchor errors precede key, message and signature errors for V6 and
        // V4/unknown input as well.
        for (key, bad) in [
            (V6_ED25519_PUB, v4_anchor),
            (V6_ED25519_PUB, "bad"),
            (ED25519_PRIMARY_PUB, v6_anchor),
            (ED25519_PRIMARY_PUB, "bad"),
            (b"not a key".as_slice(), v6_anchor),
            (b"not a key".as_slice(), "bad"),
        ] {
            assert_eq!(
                verify_detached_unified(b"not data", b"not a signature", key, V6_T0, [Some(bad)]),
                Err(SignError::InvalidTrustAnchor(bad.to_owned()))
            );
            assert_eq!(
                verify_message_unified(b"not a message", key, V6_T0, [Some(bad)]),
                Err(SignError::InvalidTrustAnchor(bad.to_owned()))
            );
        }
        // Valid anchors then surface key/message/signature errors.
        assert_eq!(
            verify_detached_unified(
                V6_DETACHED_PAYLOAD,
                signature,
                b"not a key",
                V6_T0,
                [Some(v4_anchor)]
            ),
            Err(SignError::CorruptKey)
        );
        assert_eq!(
            verify_message_unified(b"not a message", V6_ED25519_PUB, V6_T0, [Some(v6_anchor)]),
            Err(SignError::MalformedMessage)
        );
        assert_eq!(
            verify_detached_unified(
                V6_DETACHED_PAYLOAD,
                b"not a signature",
                V6_ED25519_PUB,
                V6_T0,
                [Some(v6_anchor)]
            ),
            Err(SignError::MalformedMessage)
        );
        // Anchors ignore case and surrounding ASCII whitespace.
        let padded = format!("  {}  ", V6_ED25519_FPR.to_ascii_lowercase());
        assert_eq!(
            verify_detached_unified(
                V6_DETACHED_PAYLOAD,
                signature,
                V6_ED25519_PUB,
                V6_T0,
                [Some(padded.as_str()), Some(V6_ED25519_FPR)]
            ),
            Ok(true)
        );
    }

    #[test]
    fn v6_unified_verification_handles_keyrings_and_missing_issuer() {
        let payload = V6_DETACHED_PAYLOAD;
        let mut keyring = V6_DIRECT_PUB.to_vec();
        keyring.extend_from_slice(V6_ED25519_PUB);
        let signature = include_bytes!("../../tests/v6/generated/detached-ed25519-v6.sig");
        assert_eq!(
            verify_detached_unified(payload, signature, &keyring, V6_T0, [Some(V6_ED25519_FPR)]),
            Ok(true)
        );
        assert_eq!(
            verify_detached_unified(
                payload,
                signature,
                &keyring,
                V6_T0,
                Vec::<Option<&str>>::new()
            ),
            Err(SignError::UntrustedKey)
        );
        // Duplicate key blocks matching the same signature are ambiguous.
        let mut duplicate = V6_ED25519_PUB.to_vec();
        duplicate.extend_from_slice(V6_ED25519_PUB);
        assert_eq!(
            verify_detached_unified(
                payload,
                signature,
                &duplicate,
                V6_T0,
                [Some(V6_ED25519_FPR)]
            ),
            Err(SignError::MultipleKeys)
        );
    }

    fn v6_now_plus(seconds: u64) -> i64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after Unix epoch")
            .as_secs() as i64;
        now + seconds as i64
    }

    fn signed_signature_config(message: &[u8]) -> ::pgp::packet::SignatureConfig {
        let packets = parse_packets(message).expect("signed message packets");
        let signature = packets
            .iter()
            .find(|packet| packet.tag == TAG_SIGNATURE)
            .expect("signature packet");
        parse_signature(&signature.body)
            .expect("signature")
            .config()
            .expect("signature config")
            .clone()
    }

    fn config_salt(config: &::pgp::packet::SignatureConfig) -> Vec<u8> {
        match &config.version_specific {
            SignatureVersionSpecific::V6 { salt } => salt.clone(),
            other => panic!("expected a V6 signature, got {other:?}"),
        }
    }

    fn config_issuer_fingerprint(config: &::pgp::packet::SignatureConfig) -> String {
        let fingerprints = config.issuer_fingerprint();
        assert_eq!(fingerprints.len(), 1, "one Issuer Fingerprint subpacket");
        fingerprints[0].to_string().to_ascii_uppercase()
    }

    fn minimal_key_packet(version: u8) -> Vec<u8> {
        let mut body = vec![version];
        body.extend_from_slice(&0u32.to_be_bytes());
        body.push(27);
        body.extend_from_slice(&32u32.to_be_bytes());
        body.extend_from_slice(&[0u8; 32]);
        let mut packet = vec![0xc0 | 6, body.len() as u8];
        packet.extend_from_slice(&body);
        packet
    }

    fn rewrite_first_v6_secret(key: &[u8], mutate: impl FnOnce(&mut [u8], usize)) -> Vec<u8> {
        let packets = parse_packets(key).expect("key packets");
        let mut out = Vec::new();
        let mut mutate = Some(mutate);
        for packet in packets {
            let mut body = packet.body.to_vec();
            if matches!(packet.tag, TAG_SECRET_KEY | TAG_SECRET_SUBKEY)
                && let Some(mutate) = mutate.take()
            {
                let public = parse_public_v6(&body).expect("v6 public part");
                mutate(&mut body, public.public_len);
            }
            write_packet(&mut out, packet.tag, &body);
        }
        assert!(mutate.is_none(), "key has a secret packet");
        out
    }

    #[test]
    fn v6_unified_signing_round_trips_and_uses_salted_v6_packets() {
        type Case<'a> = (
            &'a str,
            &'a [u8],
            &'a [u8],
            Option<&'a [u8]>,
            &'a str,
            &'a str,
            HashAlgorithm,
        );
        let verify_at = v6_now_plus(60);
        let cases: &[Case<'_>] = &[
            (
                "ed25519",
                V6_ED25519_SEC,
                V6_ED25519_PUB,
                None,
                V6_ED25519_FPR,
                V6_ED25519_FPR,
                HashAlgorithm::Sha256,
            ),
            (
                "protected-ed25519",
                V6_PROTECTED_SEC,
                V6_PROTECTED_PUB,
                Some(b"secret"),
                V6_PROTECTED_FPR,
                V6_PROTECTED_FPR,
                HashAlgorithm::Sha256,
            ),
            (
                "direct",
                V6_DIRECT_SEC,
                V6_DIRECT_PUB,
                None,
                V6_DIRECT_FPR,
                V6_DIRECT_FPR,
                HashAlgorithm::Sha256,
            ),
            (
                "signsub",
                V6_SIGNSUB_SEC,
                V6_SIGNSUB_PUB,
                None,
                V6_SIGNSUB_SIGN_FPR,
                V6_SIGNSUB_FPR,
                HashAlgorithm::Sha256,
            ),
            (
                "ed448",
                V6_ED448_SEC,
                V6_ED448_PUB,
                None,
                V6_ED448_FPR,
                V6_ED448_FPR,
                HashAlgorithm::Sha512,
            ),
            (
                "protected-ed448",
                V6_PROTECTED_ED448_SEC,
                V6_PROTECTED_ED448_PUB,
                Some(b"secret"),
                V6_PROTECTED_ED448_FPR,
                V6_PROTECTED_ED448_FPR,
                HashAlgorithm::Sha512,
            ),
            (
                "protected-signsub",
                V6_SIGNSUB_PROTECTED_SEC,
                V6_SIGNSUB_PROTECTED_PUB,
                Some(b"secret"),
                V6_SIGNSUB_PROTECTED_SIGN_FPR,
                V6_SIGNSUB_PROTECTED_FPR,
                HashAlgorithm::Sha256,
            ),
        ];

        for (label, secret, public, password, issuer_fpr, anchor_fpr, digest) in cases {
            let data = format!("pgcrypto unified v6 signing {label}").into_bytes();
            let message = sign_message_unified_at(&data, secret, *password, None, V6_T0)
                .unwrap_or_else(|err| panic!("{label} inline sign: {err:?}"));
            let detached = sign_detached_unified_at(&data, secret, *password, None, V6_T0)
                .unwrap_or_else(|err| panic!("{label} detached sign: {err:?}"));

            let inline_config = signed_signature_config(&message);
            assert_eq!(inline_config.version(), SignatureVersion::V6, "{label}");
            assert_eq!(inline_config.hash_alg, *digest, "{label}");
            assert!(!config_salt(&inline_config).is_empty(), "{label}");
            assert_eq!(
                config_issuer_fingerprint(&inline_config),
                *issuer_fpr,
                "{label}"
            );
            assert!(
                inline_config.issuer_key_id().is_empty(),
                "{label}: V6 signatures omit the legacy issuer key ID"
            );

            let detached_sig_config = detached_config(&detached);
            assert_eq!(detached_sig_config.typ, SignatureType::Binary, "{label}");
            assert_eq!(
                detached_sig_config.version(),
                SignatureVersion::V6,
                "{label}"
            );
            assert_eq!(detached_sig_config.hash_alg, *digest, "{label}");
            assert!(!config_salt(&detached_sig_config).is_empty(), "{label}");
            assert_eq!(
                config_issuer_fingerprint(&detached_sig_config),
                *issuer_fpr,
                "{label}"
            );
            assert!(
                detached_sig_config.issuer_key_id().is_empty(),
                "{label}: V6 signatures omit the legacy issuer key ID"
            );

            assert_eq!(
                verify_message_unified(&message, public, verify_at, [Some(*anchor_fpr)])
                    .unwrap_or_else(|err| panic!("{label} inline verify: {err:?}")),
                data,
                "{label}"
            );
            assert!(
                verify_detached_unified(&data, &detached, public, verify_at, [Some(*anchor_fpr)])
                    .unwrap_or_else(|err| panic!("{label} detached verify: {err:?}")),
                "{label}"
            );
            assert_eq!(
                verify_detached_unified(
                    b"different data",
                    &detached,
                    public,
                    verify_at,
                    [Some(*anchor_fpr)]
                ),
                Ok(false),
                "{label}"
            );

            // V6 signatures carry a random salt and are non-deterministic, so
            // each signature has a fresh salt and verifies independently.
            let detached_again = sign_detached_unified_at(&data, secret, *password, None, V6_T0)
                .unwrap_or_else(|err| panic!("{label} second detached sign: {err:?}"));
            let salt_again = config_salt(&detached_config(&detached_again));
            assert_ne!(config_salt(&detached_sig_config), salt_again, "{label}");
            assert_ne!(detached, detached_again, "{label}");
            assert_eq!(
                verify_detached_unified(
                    &data,
                    &detached_again,
                    public,
                    verify_at,
                    [Some(*anchor_fpr)]
                ),
                Ok(true),
                "{label} second detached verify"
            );
        }
    }

    #[test]
    fn v6_unified_signing_digest_selection_and_ed448_rules() {
        let verify_at = v6_now_plus(60);
        for (options, digest) in [
            ("digest-algo=sha256", HashAlgorithm::Sha256),
            ("digest-algo=sha384", HashAlgorithm::Sha384),
            ("digest-algo=sha512", HashAlgorithm::Sha512),
        ] {
            let message = sign_message_unified_at(
                b"ed25519 digest",
                V6_ED25519_SEC,
                None,
                Some(options.as_bytes()),
                V6_T0,
            )
            .expect("ed25519 inline digest");
            assert_eq!(signed_signature_config(&message).hash_alg, digest);
            let detached = sign_detached_unified_at(
                b"ed25519 digest",
                V6_ED25519_SEC,
                None,
                Some(options.as_bytes()),
                V6_T0,
            )
            .expect("ed25519 detached digest");
            assert_eq!(detached_config(&detached).hash_alg, digest);
            assert_eq!(
                verify_detached_unified(
                    b"ed25519 digest",
                    &detached,
                    V6_ED25519_PUB,
                    verify_at,
                    [Some(V6_ED25519_FPR)]
                ),
                Ok(true),
                "{options}"
            );
        }

        // Ed448 signs only with SHA-512; the default and explicit SHA-512
        // succeed, while SHA-256 and SHA-384 are rejected before signing.
        let ed448_default =
            sign_detached_unified_at(b"ed448 default", V6_ED448_SEC, None, None, V6_T0)
                .expect("ed448 default digest");
        assert_eq!(
            detached_config(&ed448_default).hash_alg,
            HashAlgorithm::Sha512
        );
        let ed448_sha512 = sign_message_unified_at(
            b"ed448 sha512",
            V6_ED448_SEC,
            None,
            Some(b"digest-algo=sha512"),
            V6_T0,
        )
        .expect("ed448 explicit sha512");
        assert_eq!(
            signed_signature_config(&ed448_sha512).hash_alg,
            HashAlgorithm::Sha512
        );
        assert_eq!(
            verify_message_unified(&ed448_sha512, V6_ED448_PUB, verify_at, [Some(V6_ED448_FPR)])
                .expect("ed448 sha512 verify"),
            b"ed448 sha512"
        );
        for digest in ["sha256", "sha384"] {
            let options = format!("digest-algo={digest}");
            let expected = Err(SignError::DigestTooWeak {
                digest,
                curve: "Ed448",
            });
            assert_eq!(
                sign_message_unified_at(
                    b"ed448 weak",
                    V6_ED448_SEC,
                    None,
                    Some(options.as_bytes()),
                    V6_T0,
                ),
                expected.clone(),
                "{digest} inline"
            );
            assert_eq!(
                sign_detached_unified_at(
                    b"ed448 weak",
                    V6_ED448_SEC,
                    None,
                    Some(options.as_bytes()),
                    V6_T0,
                ),
                expected,
                "{digest} detached"
            );
        }

        for (options, expected) in [
            (
                "text-mode=1",
                SignError::UnknownOption("text-mode".to_owned()),
            ),
            (
                "digest-algo=sha1",
                SignError::UnsupportedDigest("sha1".to_owned()),
            ),
            ("digest-algo", SignError::MalformedOptions),
        ] {
            assert_eq!(
                sign_message_unified_at(
                    b"options",
                    V6_ED25519_SEC,
                    None,
                    Some(options.as_bytes()),
                    V6_T0,
                ),
                Err(expected.clone()),
                "{options} inline"
            );
            assert_eq!(
                sign_detached_unified_at(
                    b"options",
                    V6_ED25519_SEC,
                    None,
                    Some(options.as_bytes()),
                    V6_T0,
                ),
                Err(expected),
                "{options} detached"
            );
        }
    }

    #[test]
    fn v6_unified_signing_lifecycle_boundaries_and_signing_subkeys() {
        let data = b"v6 signing lifecycle";
        let verify_at = v6_now_plus(60);

        // Creation time itself is valid; one second before is not.
        assert!(sign_message_unified_at(data, V6_ED25519_SEC, None, None, V6_T0).is_ok());
        assert_eq!(
            sign_message_unified_at(data, V6_ED25519_SEC, None, None, V6_T0 - 1),
            Err(SignError::KeyNotYetValid)
        );
        assert_eq!(
            sign_detached_unified_at(data, V6_ED25519_SEC, None, None, V6_T0 - 1),
            Err(SignError::KeyNotYetValid)
        );

        // Expiry is checked at the supplied lifecycle time, independent of
        // the signature creation timestamp stamped by rPGP.
        let before_expiry = V6_T0 + 3_600;
        let expired_message =
            sign_message_unified_at(data, V6_EXPIRED_KEY_SEC, None, None, before_expiry)
                .expect("sign before expiry");
        assert_eq!(
            verify_message_inner(
                &expired_message,
                V6_EXPIRED_KEY_PUB,
                KeyPacketVersion::V6,
                None
            )
            .expect("verify cryptographic signature"),
            data
        );
        let expired_detached =
            sign_detached_unified_at(data, V6_EXPIRED_KEY_SEC, None, None, before_expiry)
                .expect("detached sign before expiry");
        assert_eq!(
            verify_detached_inner(
                data,
                &expired_detached,
                V6_EXPIRED_KEY_PUB,
                KeyPacketVersion::V6,
                None
            ),
            Ok(true)
        );
        for at_time in [V6_T0 + 86_400, V6_T0 + 86_401] {
            assert_eq!(
                sign_message_unified_at(data, V6_EXPIRED_KEY_SEC, None, None, at_time),
                Err(SignError::KeyExpired),
                "{at_time}"
            );
            assert_eq!(
                sign_detached_unified_at(data, V6_EXPIRED_KEY_SEC, None, None, at_time),
                Err(SignError::KeyExpired),
                "{at_time}"
            );
        }

        // Revocation takes effect at its exact creation time.
        assert!(
            sign_message_unified_at(data, V6_REVOKED_KEY_SEC, None, None, V6_REVOKED_AT - 1)
                .is_ok()
        );
        assert_eq!(
            sign_message_unified_at(data, V6_REVOKED_KEY_SEC, None, None, V6_REVOKED_AT),
            Err(SignError::KeyRevoked)
        );
        assert_eq!(
            sign_detached_unified_at(data, V6_REVOKED_KEY_SEC, None, None, V6_REVOKED_AT),
            Err(SignError::KeyRevoked)
        );

        // No active self-signature at T0 and unsupported revocations fail
        // closed.
        assert_eq!(
            sign_message_unified_at(data, V6_NO_SELF_SEC, None, None, V6_T0),
            Err(SignError::KeyNotValid)
        );
        for secret in [V6_DESIGNATED_SEC, V6_FOREIGN_SEC] {
            assert_eq!(
                sign_message_unified_at(data, secret, None, None, V6_T0),
                Err(SignError::UnsupportedRevocation)
            );
            assert_eq!(
                sign_detached_unified_at(data, secret, None, None, V6_T0),
                Err(SignError::UnsupportedRevocation)
            );
        }

        // A cert-only primary with one signing subkey selects that subkey;
        // the issuer fingerprint identifies the subkey, not the primary.
        for (secret, public, primary_fpr, signer_fpr, password) in [
            (
                V6_SIGNSUB_SEC,
                V6_SIGNSUB_PUB,
                V6_SIGNSUB_FPR,
                V6_SIGNSUB_SIGN_FPR,
                None,
            ),
            (
                V6_SIGNSUB_PROTECTED_SEC,
                V6_SIGNSUB_PROTECTED_PUB,
                V6_SIGNSUB_PROTECTED_FPR,
                V6_SIGNSUB_PROTECTED_SIGN_FPR,
                Some(b"secret".as_slice()),
            ),
        ] {
            let message = sign_message_unified_at(data, secret, password, None, V6_T0)
                .expect("signing-subkey inline sign");
            let inline_fpr = config_issuer_fingerprint(&signed_signature_config(&message));
            assert_eq!(inline_fpr, signer_fpr);
            assert_ne!(inline_fpr, primary_fpr);
            assert_eq!(
                verify_message_unified(&message, public, verify_at, [Some(primary_fpr)])
                    .expect("signing-subkey inline verify"),
                data
            );

            let detached = sign_detached_unified_at(data, secret, password, None, V6_T0)
                .expect("signing-subkey detached sign");
            let detached_fpr = config_issuer_fingerprint(&detached_config(&detached));
            assert_eq!(detached_fpr, signer_fpr);
            assert_ne!(detached_fpr, primary_fpr);
            assert_eq!(
                verify_detached_unified(data, &detached, public, verify_at, [Some(primary_fpr)]),
                Ok(true)
            );
        }
    }

    #[test]
    fn v6_unified_signing_password_protection_and_version_errors() {
        let data = b"v6 protected signing";
        let verify_at = v6_now_plus(60);
        let protected = [
            (
                "ed25519-protected",
                V6_PROTECTED_SEC,
                V6_PROTECTED_PUB,
                V6_PROTECTED_FPR,
            ),
            (
                "ed448-protected",
                V6_PROTECTED_ED448_SEC,
                V6_PROTECTED_ED448_PUB,
                V6_PROTECTED_ED448_FPR,
            ),
            (
                "signsub-protected",
                V6_SIGNSUB_PROTECTED_SEC,
                V6_SIGNSUB_PROTECTED_PUB,
                V6_SIGNSUB_PROTECTED_FPR,
            ),
        ];
        for (label, secret, public, anchor) in protected {
            for password in [None, Some(b"".as_slice())] {
                assert_eq!(
                    sign_message_unified_at(data, secret, password, None, V6_T0),
                    Err(SignError::NeedSecretPassword),
                    "{label} inline {password:?}"
                );
                assert_eq!(
                    sign_detached_unified_at(data, secret, password, None, V6_T0),
                    Err(SignError::NeedSecretPassword),
                    "{label} detached {password:?}"
                );
            }
            assert_eq!(
                sign_message_unified_at(data, secret, Some(b"wrong"), None, V6_T0),
                Err(SignError::WrongPassword),
                "{label} inline wrong password"
            );
            assert_eq!(
                sign_detached_unified_at(data, secret, Some(b"wrong"), None, V6_T0),
                Err(SignError::WrongPassword),
                "{label} detached wrong password"
            );

            let message = sign_message_unified_at(data, secret, Some(b"secret"), None, V6_T0)
                .unwrap_or_else(|err| panic!("{label} inline sign: {err:?}"));
            assert_eq!(
                verify_message_unified(&message, public, verify_at, [Some(anchor)])
                    .unwrap_or_else(|err| panic!("{label} inline verify: {err:?}")),
                data
            );
            let detached = sign_detached_unified_at(data, secret, Some(b"secret"), None, V6_T0)
                .unwrap_or_else(|err| panic!("{label} detached sign: {err:?}"));
            assert!(
                verify_detached_unified(data, &detached, public, verify_at, [Some(anchor)])
                    .unwrap_or_else(|err| panic!("{label} detached verify: {err:?}"))
            );
        }

        // Public V6 keys cannot sign.
        assert_eq!(
            sign_message_unified_at(data, V6_ED25519_PUB, None, None, V6_T0),
            Err(SignError::ExpectSecretKey)
        );
        assert_eq!(
            sign_detached_unified_at(data, V6_ED25519_PUB, None, None, V6_T0),
            Err(SignError::ExpectSecretKey)
        );

        // Multiple key blocks are rejected before password or signing.
        let mut multiple = V6_ED25519_SEC.to_vec();
        multiple.extend_from_slice(V6_PROTECTED_SEC);
        assert_eq!(
            sign_message_unified_at(data, &multiple, Some(b"secret"), None, V6_T0),
            Err(SignError::MultipleKeys)
        );
        assert_eq!(
            sign_detached_unified_at(data, &multiple, Some(b"secret"), None, V6_T0),
            Err(SignError::MultipleKeys)
        );

        // V5 keys and mixed V4/V6 keyrings are rejected explicitly, after
        // option parsing.
        let v5 = minimal_key_packet(5);
        let mut mixed = ED25519_SUB_SEC.to_vec();
        mixed.extend_from_slice(V6_ED25519_SEC);
        for (key, expected) in [
            (&v5, SignError::UnsupportedKeyVersion),
            (&mixed, SignError::MixedKeyVersions),
        ] {
            assert_eq!(
                sign_message_unified_at(data, key, None, None, V6_T0),
                Err(expected.clone())
            );
            assert_eq!(
                sign_detached_unified_at(data, key, None, None, V6_T0),
                Err(expected.clone())
            );
            assert_eq!(
                sign_message_unified_at(data, key, None, Some(b"digest-algo=sha1"), V6_T0),
                Err(SignError::UnsupportedDigest("sha1".to_owned()))
            );
            assert_eq!(
                sign_detached_unified_at(data, key, None, Some(b"text-mode=1"), V6_T0),
                Err(SignError::UnknownOption("text-mode".to_owned()))
            );
        }

        // Header validation maps an invalid cipher/AEAD to UnsupportedCipher
        // and an inconsistent/truncated protection header to CorruptKey before
        // the password is checked.
        let bad_cipher = rewrite_first_v6_secret(V6_PROTECTED_SEC, |body, public_len| {
            assert_eq!(body[public_len], 0xfd);
            body[public_len + 2] = 6;
        });
        let bad_aead = rewrite_first_v6_secret(V6_PROTECTED_SEC, |body, public_len| {
            body[public_len + 3] = 99;
        });
        let bad_outer_len = rewrite_first_v6_secret(V6_PROTECTED_SEC, |body, public_len| {
            body[public_len + 1] -= 1;
        });
        for (key, expected) in [
            (&bad_cipher, SignError::UnsupportedCipher),
            (&bad_aead, SignError::UnsupportedCipher),
            (&bad_outer_len, SignError::CorruptKey),
        ] {
            assert_eq!(
                sign_message_unified_at(data, key, Some(b"secret"), None, V6_T0),
                Err(expected.clone())
            );
            assert_eq!(
                sign_detached_unified_at(data, key, Some(b"secret"), None, V6_T0),
                Err(expected.clone())
            );
        }

        // An unprotected V6 key ignores a supplied password and still signs.
        let message = sign_message_unified_at(data, V6_ED25519_SEC, Some(b"unused"), None, V6_T0)
            .expect("unprotected key ignores password");
        assert_eq!(
            verify_message_unified(&message, V6_ED25519_PUB, verify_at, [Some(V6_ED25519_FPR)])
                .expect("unprotected verify"),
            data
        );

        // The frozen V4-only signing entry points stay V4-only and reject V6
        // keys even though the unified entry points accept both versions.
        for result in [
            sign_message(data, V6_ED25519_SEC, None, None),
            sign_message_at(data, V6_ED25519_SEC, None, None, V6_T0),
            sign_detached(data, V6_ED25519_SEC, None, None),
            sign_detached_at(data, V6_ED25519_SEC, None, None, V6_T0),
        ] {
            assert_eq!(result, Err(SignError::CorruptKey));
        }
    }

    #[test]
    fn v6_unified_signing_protected_header_tampering_and_precedence() {
        let data = b"v6 protected signing hardening";
        for (fixture, secret) in [
            ("ed25519", V6_PROTECTED_SEC),
            ("ed448", V6_PROTECTED_ED448_SEC),
        ] {
            let tampered = [
                (
                    "usage",
                    rewrite_first_v6_secret(secret, |body, public_len| {
                        assert_eq!(body[public_len], 0xfd);
                        body[public_len] = 0xff;
                    }),
                    SignError::CorruptKey,
                ),
                (
                    "cipher",
                    rewrite_first_v6_secret(secret, |body, public_len| {
                        assert_eq!(body[public_len + 2], 9);
                        body[public_len + 2] = 6;
                    }),
                    SignError::UnsupportedCipher,
                ),
                (
                    "aead",
                    rewrite_first_v6_secret(secret, |body, public_len| {
                        assert_eq!(body[public_len + 3], 2);
                        body[public_len + 3] = 99;
                    }),
                    SignError::UnsupportedCipher,
                ),
                (
                    "outer-length",
                    rewrite_first_v6_secret(secret, |body, public_len| {
                        body[public_len + 1] -= 1;
                    }),
                    SignError::CorruptKey,
                ),
                (
                    "s2k-length",
                    rewrite_first_v6_secret(secret, |body, public_len| {
                        body[public_len + 4] += 1;
                    }),
                    SignError::CorruptKey,
                ),
                (
                    "s2k-type",
                    rewrite_first_v6_secret(secret, |body, public_len| {
                        assert_eq!(body[public_len + 5], 4);
                        body[public_len + 5] = 1;
                    }),
                    SignError::CorruptKey,
                ),
                (
                    "argon2-t",
                    rewrite_first_v6_secret(secret, |body, public_len| {
                        body[public_len + 22] = 0;
                    }),
                    SignError::CorruptKey,
                ),
                (
                    "argon2-p",
                    rewrite_first_v6_secret(secret, |body, public_len| {
                        body[public_len + 23] = 33;
                    }),
                    SignError::CorruptKey,
                ),
                (
                    "argon2-m",
                    rewrite_first_v6_secret(secret, |body, public_len| {
                        body[public_len + 24] = 22;
                    }),
                    SignError::CorruptKey,
                ),
            ];
            for (label, key, expected) in &tampered {
                // The protection header is validated before the password check,
                // so missing, empty, wrong and correct passwords all report the
                // same structural error without running Argon2.
                for password in [
                    None,
                    Some(&b""[..]),
                    Some(&b"wrong"[..]),
                    Some(&b"secret"[..]),
                ] {
                    assert_eq!(
                        sign_message_unified_at(data, key, password, None, V6_T0),
                        Err(expected.clone()),
                        "{fixture} {label} inline {password:?}"
                    );
                    assert_eq!(
                        sign_detached_unified_at(data, key, password, None, V6_T0),
                        Err(expected.clone()),
                        "{fixture} {label} detached {password:?}"
                    );
                }
            }

            // Tampering with the AEAD nonce or encrypted private key material
            // fails the unlock check as WrongPassword instead of leaking or
            // panicking.
            for (label, key) in [
                (
                    "nonce",
                    rewrite_first_v6_secret(secret, |body, public_len| {
                        body[public_len + 25] ^= 1;
                    }),
                ),
                (
                    "secret-ciphertext",
                    rewrite_first_v6_secret(secret, |body, public_len| {
                        body[public_len + 40] ^= 1;
                    }),
                ),
            ] {
                for password in [Some(&b"wrong"[..]), Some(&b"secret"[..])] {
                    assert_eq!(
                        sign_message_unified_at(data, &key, password, None, V6_T0),
                        Err(SignError::WrongPassword),
                        "{fixture} {label} inline {password:?}"
                    );
                    assert_eq!(
                        sign_detached_unified_at(data, &key, password, None, V6_T0),
                        Err(SignError::WrongPassword),
                        "{fixture} {label} detached {password:?}"
                    );
                }
            }
        }
    }
}
