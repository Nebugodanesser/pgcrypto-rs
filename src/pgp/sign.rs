//! OpenPGP signing and verification for the extension-only 2.1 API.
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
    ALG_ECDSA, ALG_EDDSA, ALG_RSA_ENCRYPT_SIGN, ALG_RSA_SIGN, Material, PublicKey, TAG_MARKER,
    TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY, TAG_SIGNATURE, TAG_TRUST,
    TAG_USER_ATTR, TAG_USER_ID, parse_public,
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

    // Signed message parsing and verification.
    MalformedMessage,
    UnsignedMessage,
    UnsupportedSignature,
    MultipleSignatures,
    WrongKey,
    SignatureMismatch,
    SigningFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SigningAlgorithm {
    Rsa,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    Ed25519,
}

impl SigningAlgorithm {
    fn default_digest(self) -> HashAlgorithm {
        match self {
            Self::Rsa | Self::EcdsaP256 | Self::Ed25519 => HashAlgorithm::Sha256,
            Self::EcdsaP384 => HashAlgorithm::Sha384,
            Self::EcdsaP521 => HashAlgorithm::Sha512,
        }
    }

    fn curve_name(self) -> &'static str {
        match self {
            Self::Rsa => "RSA",
            Self::EcdsaP256 => "NIST P-256",
            Self::EcdsaP384 => "NIST P-384",
            Self::EcdsaP521 => "NIST P-521",
            Self::Ed25519 => "Ed25519",
        }
    }

    fn accepts_digest(self, digest: HashAlgorithm) -> bool {
        match self {
            Self::EcdsaP384 => !matches!(digest, HashAlgorithm::Sha256),
            Self::EcdsaP521 => !matches!(digest, HashAlgorithm::Sha256 | HashAlgorithm::Sha384),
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
}

#[derive(Clone)]
struct RawKeyBlock {
    primary: RawKeyPacket,
    subkeys: Vec<RawKeyPacket>,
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

fn parse_key_packet(tag: u8, body: Zeroizing<Vec<u8>>) -> Result<RawKeyPacket, SignError> {
    let public = parse_public(&body).map_err(map_key_parse_error)?;
    if matches!(tag, TAG_PUBLIC_KEY | TAG_PUBLIC_SUBKEY) && public.public_len != body.len() {
        return Err(SignError::CorruptKey);
    }
    Ok(RawKeyPacket {
        tag,
        body,
        public,
        can_sign: false,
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

    for signature in &primary_signatures {
        let Some(typ) = signature.typ() else {
            continue;
        };
        if !matches!(typ, SignatureType::Key | SignatureType::KeyRevocation) {
            continue;
        }
        if !signature_may_be_self(signature, &primary_key) {
            continue;
        }
        let valid =
            check_self_signature(signature, &primary_key, signature.verify_key(&primary_key))?;
        if valid && typ == SignatureType::Key {
            primary_has_positive_self_signature = true;
            if signature.key_flags().sign() {
                primary_can_sign = true;
            }
        }
    }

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
            if valid && is_positive_certification(typ) {
                has_positive_certification = true;
                if signature.key_flags().sign() {
                    primary_can_sign = true;
                }
            }
        }
        if !has_positive_certification {
            return Err(SignError::CorruptKey);
        }
        primary_has_positive_self_signature = true;
    }

    if !primary_has_positive_self_signature {
        return Err(SignError::CorruptKey);
    }
    primary.can_sign = primary_can_sign;

    let mut validated_subkeys = Vec::with_capacity(subkeys.len());
    for subkey in subkeys {
        let ParsedSubkey {
            mut packet,
            signatures,
        } = subkey;
        let subkey_key = parse_rpgp_subkey(&packet)?;
        let mut has_binding = false;
        let mut can_sign = false;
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
                continue;
            }
            let result = signature.verify_subkey_binding(&primary_key, &subkey_key);
            let valid = check_self_signature(signature, &primary_key, result)?;
            if !valid {
                continue;
            }
            if typ == SignatureType::SubkeyBinding {
                has_binding = true;
                if signature.key_flags().sign() {
                    let backsig = signature
                        .embedded_signature()
                        .ok_or(SignError::CorruptKey)?;
                    backsig
                        .verify_primary_key_binding(&subkey_key, &primary_key)
                        .map_err(|_| SignError::CorruptKey)?;
                    can_sign = true;
                }
            }
        }
        if !has_binding {
            return Err(SignError::CorruptKey);
        }
        packet.can_sign = can_sign;
        validated_subkeys.push(packet);
    }

    Ok(RawKeyBlock {
        primary,
        subkeys: validated_subkeys,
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
                let primary = parse_key_packet(packet.tag, packet.body)?;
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
                let subkey = parse_key_packet(packet.tag, packet.body)?;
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

fn prepare_signer(
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
) -> Result<PreparedSigner, SignError> {
    let options = parse_signing_options(options)?;
    let blocks = parse_key_blocks(key)?;
    if blocks.len() != 1 {
        return Err(SignError::MultipleKeys);
    }
    let block = &blocks[0];

    let selected = if block.primary.can_sign {
        &block.primary
    } else {
        let mut candidates = block.subkeys.iter().filter(|subkey| subkey.can_sign);
        let first = candidates.next().ok_or(SignError::NoSigningKey)?;
        if candidates.next().is_some() {
            return Err(SignError::MultipleSigningKeys);
        }
        first
    };

    // Algorithm support is checked before password validation so that an
    // unsupported key always reports that error, even for a protected key.
    let algorithm = signing_algorithm(&selected.public)?;
    let digest = effective_digest(algorithm, &options)?;

    if !matches!(selected.tag, TAG_SECRET_KEY | TAG_SECRET_SUBKEY) {
        return Err(SignError::ExpectSecretKey);
    }

    let password = password.filter(|pw| !pw.is_empty());
    super::key::validate_secret(&selected.body, password).map_err(map_secret_error)?;

    let signer = parse_signer_key(selected)?;
    let key_password = Password::from(password.unwrap_or(&[]));
    Ok(PreparedSigner {
        signer,
        password: key_password,
        digest,
    })
}

/// Sign `data` as a binary OpenPGP signed message.
pub(crate) fn sign_message(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
) -> Result<Vec<u8>, SignError> {
    let PreparedSigner {
        signer,
        password,
        digest,
    } = prepare_signer(key, password, options)?;
    let payload = Bytes::copy_from_slice(data);
    let mut rng = rand::thread_rng();
    let mut builder = MessageBuilder::from_bytes("", payload);
    builder.sign(signer.as_signing_key(), password, digest);
    builder
        .to_vec(&mut rng)
        .map_err(|_| SignError::SigningFailed)
}

/// Sign `data` as a binary OpenPGP detached signature packet.
pub(crate) fn sign_detached(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
) -> Result<Vec<u8>, SignError> {
    let PreparedSigner {
        signer,
        password,
        digest,
    } = prepare_signer(key, password, options)?;
    let mut rng = rand::thread_rng();
    let signature = DetachedSignature::sign_binary_data(&mut rng, &signer, &password, digest, data)
        .map_err(|_| SignError::SigningFailed)?;
    signature.to_bytes().map_err(|_| SignError::SigningFailed)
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

fn collect_verification_keys(data: &[u8]) -> Result<Vec<VerifyKey>, SignError> {
    let blocks = parse_key_blocks(data).map_err(|err| match err {
        SignError::UnsupportedSigningAlgorithm => SignError::CorruptKey,
        other => other,
    })?;
    let mut keys = Vec::new();
    for block in &blocks {
        keys.push(parse_verify_key(&block.primary)?);
        for subkey in &block.subkeys {
            keys.push(parse_verify_key(subkey)?);
        }
    }
    if keys.is_empty() {
        return Err(SignError::CorruptKey);
    }
    Ok(keys)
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

fn validate_data_signature(signature: &Signature) -> Result<(), SignError> {
    let config = signature.config().ok_or(SignError::UnsupportedSignature)?;
    if !matches!(config.typ, SignatureType::Binary | SignatureType::Text) {
        return Err(SignError::UnsupportedSignature);
    }
    if signature.version() != SignatureVersion::V4 {
        return Err(SignError::UnsupportedSignature);
    }
    if !matches!(
        config.hash_alg,
        HashAlgorithm::Sha1 | HashAlgorithm::Sha256 | HashAlgorithm::Sha384 | HashAlgorithm::Sha512
    ) {
        return Err(SignError::UnsupportedSignature);
    }
    Ok(())
}

fn find_verification_key<'a>(
    signature: &Signature,
    keys: &'a [VerifyKey],
) -> Result<Option<&'a VerifyKey>, SignError> {
    let mut found = None;
    let mut matches = 0usize;
    for candidate in keys {
        if candidate.matches_signature(signature) {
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

/// Parse and verify a signed message, returning its payload only on success.
pub(crate) fn verify_message(message: &[u8], key: &[u8]) -> Result<Vec<u8>, SignError> {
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

    let keys = collect_verification_keys(key)?;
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
        validate_data_signature(signature)?;
        let key = find_verification_key(signature, &keys)?.ok_or(SignError::WrongKey)?;
        msg.verify(key.verifying_key()).map_err(map_verify_error)?;
    }
    Ok(payload)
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
    let signature = parse_detached_signature(signature)?;
    let keys = collect_verification_keys(key)?;
    validate_data_signature(&signature)?;
    let Some(key) = find_verification_key(&signature, &keys)? else {
        return Ok(false);
    };
    match signature.verify(key, data) {
        Ok(()) => Ok(true),
        Err(err) => match map_verify_error(err) {
            SignError::UnsupportedSignature => Err(SignError::UnsupportedSignature),
            _ => Ok(false),
        },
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let signer = parse_signer_key(&blocks[0].subkeys[0]).expect("signer");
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
        assert!(!valid[0].subkeys[0].can_sign);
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
}
