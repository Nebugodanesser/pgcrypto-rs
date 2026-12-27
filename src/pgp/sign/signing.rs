//! OpenPGP signing: options, key selection, secret-key unlocking and packet
//! generation for the extension-only 2.1/2.2/2.4 APIs.

use ::pgp::bytes::Bytes;
use ::pgp::composed::{DetachedSignature, MessageBuilder};
use ::pgp::crypto::hash::HashAlgorithm;
use ::pgp::crypto::public_key::PublicKeyAlgorithm;
use ::pgp::packet::{PacketHeader, SecretKey as RpgpSecretKey, SecretSubkey as RpgpSecretSubkey};
use ::pgp::ser::Serialize;
use ::pgp::types::{
    Fingerprint, KeyDetails, KeyId, KeyVersion, Password, PublicParams, SignatureBytes, SigningKey,
    Tag, Timestamp,
};

use super::super::key::{
    ALG_ECDSA, ALG_ED448, ALG_ED25519, ALG_EDDSA, ALG_RSA_ENCRYPT_SIGN, ALG_RSA_SIGN,
    KeyVersionProfile, Material, PublicKey, key_version_profile,
};
use super::super::{TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY};
use super::SignError;
use super::key_block::{
    KeyPacketVersion, RawKeyBlock, RawKeyPacket, parse_key_blocks, parse_key_blocks_v6,
};
use super::lifecycle::{evaluate_primary_lifecycle, evaluate_subkey_lifecycle};

pub(super) const OID_ED25519: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];

pub(super) const OID_NIST_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

pub(super) const OID_NIST_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];

pub(super) const OID_NIST_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SigningAlgorithm {
    Rsa,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    Ed25519,
    Ed448,
}

impl SigningAlgorithm {
    pub(super) fn default_digest(self) -> HashAlgorithm {
        match self {
            Self::Rsa | Self::EcdsaP256 | Self::Ed25519 => HashAlgorithm::Sha256,
            Self::EcdsaP384 => HashAlgorithm::Sha384,
            Self::EcdsaP521 | Self::Ed448 => HashAlgorithm::Sha512,
        }
    }

    pub(super) fn curve_name(self) -> &'static str {
        match self {
            Self::Rsa => "RSA",
            Self::EcdsaP256 => "NIST P-256",
            Self::EcdsaP384 => "NIST P-384",
            Self::EcdsaP521 => "NIST P-521",
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
        }
    }

    pub(super) fn accepts_digest(self, digest: HashAlgorithm) -> bool {
        match self {
            Self::EcdsaP384 => !matches!(digest, HashAlgorithm::Sha256),
            Self::EcdsaP521 => !matches!(digest, HashAlgorithm::Sha256 | HashAlgorithm::Sha384),
            Self::Ed448 => matches!(digest, HashAlgorithm::Sha512),
            Self::Rsa | Self::EcdsaP256 | Self::Ed25519 => true,
        }
    }
}

pub(super) fn digest_name(digest: HashAlgorithm) -> &'static str {
    match digest {
        HashAlgorithm::Sha256 => "sha256",
        HashAlgorithm::Sha384 => "sha384",
        HashAlgorithm::Sha512 => "sha512",
        _ => "unsupported",
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct ParsedOptions {
    pub(super) digest: Option<HashAlgorithm>,
}

/// Parse the signing options grammar.
///
/// Only `digest-algo=sha256|sha384|sha512` is accepted. Input is lowercased as
/// ASCII and truncated at the first NUL byte; a whitespace-only string selects
/// the defaults.
pub(super) fn parse_signing_options(text: Option<&[u8]>) -> Result<ParsedOptions, SignError> {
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

pub(super) fn signing_algorithm(public: &PublicKey) -> Result<SigningAlgorithm, SignError> {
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

pub(super) fn effective_digest(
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

impl From<super::super::key::SecretError> for SignError {
    fn from(error: super::super::key::SecretError) -> Self {
        match error {
            super::super::key::SecretError::NeedPassword => Self::NeedSecretPassword,
            super::super::key::SecretError::WrongPassword => Self::WrongPassword,
            super::super::key::SecretError::UnsupportedCipher => Self::UnsupportedCipher,
            super::super::key::SecretError::CorruptKey => Self::CorruptKey,
        }
    }
}

#[derive(Debug)]
pub(super) enum SignerKey {
    Primary(RpgpSecretKey),
    Subkey(RpgpSecretSubkey),
}

impl SignerKey {
    pub(super) fn as_signing_key(&self) -> &dyn SigningKey {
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
    pub(super) fn unlock(&mut self, password: &Password) -> Result<(), SignError> {
        let result = match self {
            Self::Primary(key) => key.remove_password(password),
            Self::Subkey(key) => key.remove_password(password),
        };
        result.map_err(|_| SignError::WrongPassword)
    }
}

pub(super) fn parse_signer_key(packet: &RawKeyPacket) -> Result<SignerKey, SignError> {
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

pub(super) struct PreparedSigner {
    pub(super) signer: SignerKey,
    pub(super) password: Password,
    pub(super) digest: HashAlgorithm,
}

pub(super) fn select_signing_key_at(
    block: &RawKeyBlock,
    at_time: i64,
) -> Result<&RawKeyPacket, SignError> {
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

pub(super) fn prepare_signer_version(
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
            super::super::key::validate_secret(&selected.body, password)
                .map_err(SignError::from)?;
            false
        }
        KeyPacketVersion::V6 => {
            let protection = super::super::key::validate_v6_secret_header(
                &selected.body,
                selected.public.public_len,
            )
            .map_err(SignError::from)?;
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

pub(super) fn prepare_signer_with_time(
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
    at_time: Option<i64>,
) -> Result<PreparedSigner, SignError> {
    let options = parse_signing_options(options)?;
    prepare_signer_version(key, password, &options, at_time, KeyPacketVersion::V4)
}

pub(super) fn prepare_signer_unified_with_time(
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

pub(super) fn prepare_signer(
    key: &[u8],
    password: Option<&[u8]>,
    options: Option<&[u8]>,
) -> Result<PreparedSigner, SignError> {
    prepare_signer_with_time(key, password, options, None)
}

pub(super) fn produce_signed_message(
    data: &[u8],
    prepared: PreparedSigner,
) -> Result<Vec<u8>, SignError> {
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

pub(super) fn produce_detached_signature(
    data: &[u8],
    prepared: PreparedSigner,
) -> Result<Vec<u8>, SignError> {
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
