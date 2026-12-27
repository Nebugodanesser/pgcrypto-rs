//! RFC 9580 v6 public-key encryption and decryption.
//!
//! V6 recipient keys encrypt with PKESK v6 packets and SEIPDv2
//! (AEAD/HKDF) packets. The V4 contrib-compatible path in `pubkey.rs` stays
//! untouched; this module is only reached through the unified SQL 2.4
//! dispatch when the recipient key is a V6 key.
//!
//! AEAD policy: generated V6 messages use OCB with the default 4 KiB chunk
//! size, matching rPGP 0.22.1. Decryption accepts EAX, OCB and GCM as required
//! by RFC 9580 Appendix A.9–A.11. SEIPDv1, PKESK v3 and SKESK v5 packets are
//! rejected on this path rather than mixed with V6 framing.

use std::io::Cursor;

use ::pgp::composed::PlainSessionKey;
use ::pgp::crypto::aead::ChunkSize;
use ::pgp::crypto::sym::SymmetricKeyAlgorithm;
use ::pgp::packet::{
    PacketHeader, PublicKey as RpgpPublicKey, PublicKeyEncryptedSessionKey,
    PublicSubkey as RpgpPublicSubkey, SecretKey as RpgpSecretKey, SecretSubkey as RpgpSecretSubkey,
    SymEncryptedProtectedData,
};
use ::pgp::ser::Serialize;
use ::pgp::types::{DecryptionKey, EskType, KeyVersion, Password, Tag};
use zeroize::Zeroizing;

use super::SignError;
use super::cipher::Cipher;
use super::key::{
    self, ALG_ECDH, ALG_RSA_ENCRYPT, ALG_RSA_ENCRYPT_SIGN, ALG_X448, ALG_X25519, KeyFingerprint,
    KeyVersionProfile, PublicKey, key_version_profile,
};
use super::packet;
use super::sign::{
    RawKeyPacket, ValidatedSubkey, evaluate_primary_lifecycle, evaluate_subkey_lifecycle,
    parse_key_blocks_v6,
};
use super::v6::{
    V6_PUBKEY_S2K_COUNT, V6_PUBKEY_S2K_DIGEST, V6_PUBKEY_S2K_MODE, decrypt_seipd_v2, fixed_header,
};
use super::{
    Decrypted, Error, Inner, Session, TAG_MARKER, TAG_PUBENCRYPTED_SESSKEY, TAG_PUBLIC_KEY,
    TAG_PUBLIC_SUBKEY, TAG_SECRET_KEY, TAG_SECRET_SUBKEY, TAG_SEIPD, current_unix_seconds,
};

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

fn ensure_v6_key_profile(key: &[u8]) -> Result<(), Error> {
    match key_version_profile(key) {
        KeyVersionProfile::V6 => Ok(()),
        KeyVersionProfile::V5 => Err(Error::UnsupportedKeyVersion),
        KeyVersionProfile::MixedV4V6 => Err(Error::MixedKeyVersions),
        KeyVersionProfile::V4 | KeyVersionProfile::Unknown => Err(Error::NotV6Key),
    }
}

/// SEIPDv2 only supports the AES family in rPGP 0.22.1; other ciphers are
/// rejected before any packet is written.
fn v6_aead_cipher(cipher: Cipher) -> Result<SymmetricKeyAlgorithm, Error> {
    match cipher.code() {
        7..=9 => Ok(SymmetricKeyAlgorithm::from(cipher.code())),
        _ => Err(Error::UnsupportedCipher),
    }
}

fn public_part(selected: &V6EncryptionKey) -> Result<&[u8], Error> {
    selected
        .body
        .get(..selected.public.public_len)
        .ok_or(Error::CorruptKey)
}

/// `pgp_pub_encrypt*()` for a V6 recipient key.
pub(crate) fn encrypt(
    data: &[u8],
    key: &[u8],
    options_text: Option<&[u8]>,
    text_mode: bool,
) -> Result<Vec<u8>, Error> {
    let (options, _) = super::parse_options(options_text)?;
    ensure_v6_key_profile(key)?;
    let symmetric = v6_aead_cipher(options.cipher)?;
    let selected = select_v6_encryption_key(key, false, None, Some(current_unix_seconds()))?;

    let session_key = Zeroizing::new(crate::random::strong_random(options.cipher.key_size()));
    let raw = ::pgp::composed::RawSessionKey::from(session_key.clone());

    let public_body = public_part(&selected)?;
    let pkesk = match selected.tag {
        TAG_PUBLIC_KEY => {
            let header = fixed_header(Tag::PublicKey, public_body.len())?;
            let public = RpgpPublicKey::try_from_reader(header, public_body)
                .map_err(|_| Error::CorruptKey)?;
            PublicKeyEncryptedSessionKey::from_session_key_v6(
                rand::thread_rng(),
                &raw,
                &public,
                false,
            )
        }
        TAG_PUBLIC_SUBKEY => {
            let header = fixed_header(Tag::PublicSubkey, public_body.len())?;
            let public = RpgpPublicSubkey::try_from_reader(header, public_body)
                .map_err(|_| Error::CorruptKey)?;
            PublicKeyEncryptedSessionKey::from_session_key_v6(
                rand::thread_rng(),
                &raw,
                &public,
                false,
            )
        }
        _ => return Err(Error::CorruptKey),
    }
    .map_err(|_| Error::CorruptData)?;
    let pkesk_body = pkesk.to_bytes().map_err(|_| Error::CorruptData)?;

    let inner = super::build_inner_data(data, &options, text_mode)?;
    let seipd = SymEncryptedProtectedData::encrypt_seipdv2(
        rand::thread_rng(),
        symmetric,
        ::pgp::crypto::aead::AeadAlgorithm::Ocb,
        ChunkSize::default(),
        &session_key,
        &inner,
    )
    .map_err(|_| Error::CorruptData)?;
    let seipd_body = seipd.to_bytes().map_err(|_| Error::CorruptData)?;

    let mut out = Vec::with_capacity(pkesk_body.len() + seipd_body.len() + 32);
    packet::write_packet(&mut out, TAG_PUBENCRYPTED_SESSKEY, &pkesk_body);
    packet::write_packet(&mut out, TAG_SEIPD, &seipd_body);
    drop(inner);
    Ok(out)
}

enum SecretKeyPacket {
    Primary(RpgpSecretKey),
    Subkey(RpgpSecretSubkey),
}

impl SecretKeyPacket {
    fn parse(selected: &V6EncryptionKey) -> Result<Self, Error> {
        let len = u32::try_from(selected.body.len()).map_err(|_| Error::CorruptKey)?;
        match selected.tag {
            TAG_SECRET_KEY => {
                let header = PacketHeader::new_fixed(Tag::SecretKey, len);
                let key = RpgpSecretKey::try_from_reader(header, selected.body.as_slice())
                    .map_err(|_| Error::CorruptKey)?;
                Ok(Self::Primary(key))
            }
            TAG_SECRET_SUBKEY => {
                let header = PacketHeader::new_fixed(Tag::SecretSubkey, len);
                let key = RpgpSecretSubkey::try_from_reader(header, selected.body.as_slice())
                    .map_err(|_| Error::CorruptKey)?;
                Ok(Self::Subkey(key))
            }
            _ => Err(Error::ExpectSecretKey),
        }
    }

    /// Unlock a protected packet in place once so PKESK decryption does not
    /// run the KDF again inside rPGP's `DecryptionKey::decrypt`.
    fn unlock(&mut self, password: &Password) -> Result<(), Error> {
        let result = match self {
            Self::Primary(key) => key.remove_password(password),
            Self::Subkey(key) => key.remove_password(password),
        };
        result.map_err(|_| Error::WrongPassword)
    }

    fn decrypt(
        &self,
        password: &Password,
        values: &::pgp::types::PkeskBytes,
    ) -> Result<PlainSessionKey, Error> {
        let result = match self {
            Self::Primary(key) => key.decrypt(password, values, EskType::V6),
            Self::Subkey(key) => key.decrypt(password, values, EskType::V6),
        };
        let plain = result
            .map_err(|error| match error {
                ::pgp::errors::Error::ChecksumMissmatch { .. }
                | ::pgp::errors::Error::Sha1HashCollision { .. } => Error::CorruptKey,
                _ => Error::CorruptData,
            })?
            .map_err(|_| Error::WrongKey)?;
        Ok(plain)
    }
}

/// Parse and validate a PKESK v6 body, returning the parsed packet.
fn parse_pkesk_v6(body: &[u8]) -> Result<PublicKeyEncryptedSessionKey, Error> {
    if body.first() != Some(&6) {
        return Err(Error::CorruptData);
    }
    // Validate the v6 header and algorithm before handing the body to rPGP so
    // unknown algorithms are reported deterministically even when their
    // algorithm-specific fields are malformed. The size octet covers the key
    // version and fingerprint fields: 0 for an anonymous recipient, otherwise
    // 1 + 32 for a v6 fingerprint.
    let fp_len = usize::from(*body.get(1).ok_or(Error::CorruptData)?);
    let algorithm_offset = match fp_len {
        0 => 2,
        33 => {
            if body.get(2) != Some(&6) {
                return Err(Error::CorruptData);
            }
            35
        }
        _ => return Err(Error::CorruptData),
    };
    let algorithm = *body.get(algorithm_offset).ok_or(Error::CorruptData)?;
    if !matches!(algorithm, 1 | 2 | 18 | 25 | 26) {
        return Err(Error::UnknownPubAlgo);
    }

    let header = fixed_header(Tag::PublicKeyEncryptedSessionKey, body.len())?;
    let mut cursor = Cursor::new(body);
    let packet = PublicKeyEncryptedSessionKey::try_from_reader(header, &mut cursor)
        .map_err(|_| Error::CorruptData)?;
    if cursor.position() as usize != body.len() {
        return Err(Error::CorruptData);
    }
    let PublicKeyEncryptedSessionKey::V6 {
        fingerprint,
        pk_algo,
        ..
    } = &packet
    else {
        return Err(Error::CorruptData);
    };
    let parsed_algorithm = u8::from(*pk_algo);
    if parsed_algorithm != algorithm {
        return Err(Error::CorruptData);
    }
    if let Some(fingerprint) = fingerprint
        && (fingerprint.version() != Some(KeyVersion::V6) || fingerprint.as_bytes().len() != 32)
    {
        return Err(Error::CorruptData);
    }
    Ok(packet)
}

fn pkesk_recipient(pkesk: &PublicKeyEncryptedSessionKey) -> Result<Option<KeyFingerprint>, Error> {
    let PublicKeyEncryptedSessionKey::V6 { fingerprint, .. } = pkesk else {
        return Err(Error::CorruptData);
    };
    match fingerprint {
        None => Ok(None),
        Some(fingerprint) => {
            if fingerprint.version() != Some(KeyVersion::V6) || fingerprint.as_bytes().len() != 32 {
                return Err(Error::CorruptData);
            }
            let bytes: [u8; 32] = fingerprint
                .as_bytes()
                .try_into()
                .map_err(|_| Error::CorruptData)?;
            Ok(Some(KeyFingerprint::V6(bytes)))
        }
    }
}

/// Decrypt a V6 PKESK to the raw session key.
fn decrypt_session_key(
    pkesk: &PublicKeyEncryptedSessionKey,
    key: &[u8],
    password: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let PublicKeyEncryptedSessionKey::V6 {
        pk_algo, values, ..
    } = pkesk
    else {
        return Err(Error::CorruptData);
    };
    let algorithm = u8::from(*pk_algo);
    if !matches!(algorithm, 1 | 2 | 18 | 25 | 26) {
        return Err(Error::UnknownPubAlgo);
    }
    let recipient = pkesk_recipient(pkesk)?;
    let selected = select_v6_encryption_key(key, true, recipient.as_ref(), None)?;

    // RSA encrypt-or-sign and RSA encrypt-only keys are interchangeable for
    // PKESK purposes, matching the frozen V4 path and rPGP's RSA decryption.
    let algorithm_matches = match algorithm {
        1 | 2 => matches!(selected.public.algorithm, 1 | 2),
        other => selected.public.algorithm == other,
    };
    if !algorithm_matches {
        return Err(Error::WrongKey);
    }

    let protection = key::validate_v6_secret_header(&selected.body, selected.public.public_len)
        .map_err(Error::from)?;
    let password = password.filter(|pw| !pw.is_empty());
    if protection.is_encrypted() && password.is_none() {
        return Err(Error::NeedSecretPassword);
    }

    let mut secret = SecretKeyPacket::parse(&selected)?;
    if protection.is_encrypted() {
        let password = Password::from(password.unwrap_or(&[]));
        secret.unlock(&password)?;
        drop(password);
    }
    let plain = secret.decrypt(&Password::empty(), values)?;
    let PlainSessionKey::V6 { ref key } = plain else {
        return Err(Error::CorruptData);
    };
    Ok(Zeroizing::new(key.as_ref().to_vec()))
}

fn decrypt_seipd_v2_session(
    body: &[u8],
    session_key: &[u8],
    text_mode: bool,
    convert_crlf: bool,
    debug_enabled: bool,
    notice: &mut dyn FnMut(&str),
) -> Result<(Inner, Session), Error> {
    let (inner, cipher, _) = decrypt_seipd_v2(
        body,
        session_key,
        text_mode,
        convert_crlf,
        debug_enabled,
        notice,
    )?;
    let session = Session {
        cipher,
        key: Zeroizing::new(session_key.to_vec()),
        s2k_mode: V6_PUBKEY_S2K_MODE,
        s2k_count: V6_PUBKEY_S2K_COUNT,
        s2k_cipher: Cipher::Aes128,
        s2k_digest: V6_PUBKEY_S2K_DIGEST,
        use_sess_key: false,
    };
    Ok((inner, session))
}

/// `pgp_pub_decrypt*()` for a V6 recipient key.
pub(crate) fn decrypt(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options_text: Option<&[u8]>,
    text_mode: bool,
    notice: &mut dyn FnMut(&str),
) -> Result<Decrypted, Error> {
    let (options, expect) = super::parse_options(options_text)?;
    ensure_v6_key_profile(key)?;

    let packets = packet::parse_packets(data)?;
    let mut session_key: Option<Zeroizing<Vec<u8>>> = None;
    let mut result: Option<Inner> = None;
    let mut session_meta: Option<Session> = None;

    for packet in packets {
        match packet.tag {
            TAG_MARKER => {}
            TAG_PUBENCRYPTED_SESSKEY => {
                // V6 messages carry exactly one recipient packet; a second
                // PKESK (whether before or after the data packet) is corrupt.
                if session_key.is_some() || result.is_some() {
                    return Err(Error::CorruptData);
                }
                let pkesk = parse_pkesk_v6(&packet.body)?;
                session_key = Some(decrypt_session_key(&pkesk, key, password)?);
            }
            TAG_SEIPD => {
                let Some(key_bytes) = session_key.as_ref() else {
                    return Err(Error::CorruptData);
                };
                if result.is_some() {
                    return Err(Error::CorruptData);
                }
                let (inner, session) = decrypt_seipd_v2_session(
                    &packet.body,
                    key_bytes,
                    text_mode,
                    options.convert_crlf,
                    expect.debug,
                    notice,
                )?;
                result = Some(inner);
                session_meta = Some(session);
            }
            _ => return Err(Error::CorruptData),
        }
    }

    let Some(result) = result else {
        return Err(Error::CorruptData);
    };
    let Some(session) = session_meta.as_ref() else {
        return Err(Error::CorruptData);
    };
    super::finish_decrypt(&options, &expect, session, result, false, notice)
}

#[cfg(test)]
mod tests;
