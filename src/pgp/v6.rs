//! Shared helpers for the RFC 9580 v6 packet readers.
//!
//! Both the symmetric (SKESK/SEIPDv2) and public-key (PKESK/SEIPDv2) paths
//! parse fixed headers and decrypt SEIPDv2 packets with the same strict
//! validation and error precedence.

use ::pgp::crypto::aead::AeadAlgorithm;
use ::pgp::packet::{
    PacketHeader, SymEncryptedProtectedData, SymEncryptedProtectedDataConfig as RpgpProtectedConfig,
};
use ::pgp::types::{Seipdv1ReadMode, Tag};
use zeroize::Zeroizing;

use super::cipher::Cipher;
use super::{Error, Inner};

/// S2K metadata reported by `expect-*` options for public-key messages,
/// which do not carry an SKESK S2K specifier.
pub(crate) const V6_PUBKEY_S2K_MODE: u8 = 3;
pub(crate) const V6_PUBKEY_S2K_COUNT: i32 = -1;
pub(crate) const V6_PUBKEY_S2K_DIGEST: u8 = 2;

pub(crate) fn fixed_header(tag: Tag, len: usize) -> Result<PacketHeader, Error> {
    let len = u32::try_from(len).map_err(|_| Error::CorruptData)?;
    Ok(PacketHeader::new_fixed(tag, len))
}

pub(crate) fn decrypt_seipd_v2(
    body: &[u8],
    session_key: &[u8],
    text_mode: bool,
    convert_crlf: bool,
    debug_enabled: bool,
    notice: &mut dyn FnMut(&str),
) -> Result<(Inner, Cipher, u8), Error> {
    let header = fixed_header(Tag::SymEncryptedProtectedData, body.len())?;
    let packet =
        SymEncryptedProtectedData::try_from_reader(header, body).map_err(|_| Error::CorruptData)?;
    let RpgpProtectedConfig::V2 {
        sym_alg,
        aead,
        chunk_size: _,
        salt: _,
    } = packet.config()
    else {
        return Err(Error::CorruptData);
    };
    let sym_code = u8::from(*sym_alg);
    if !matches!(sym_code, 7..=9) {
        return Err(Error::UnsupportedCipher);
    }
    if !matches!(
        aead,
        AeadAlgorithm::Eax | AeadAlgorithm::Ocb | AeadAlgorithm::Gcm
    ) {
        return Err(Error::CorruptData);
    }
    if session_key.len() != sym_alg.key_size() {
        return Err(Error::CorruptData);
    }

    let plain = Zeroizing::new(
        packet
            .decrypt(session_key, None, Seipdv1ReadMode::Streaming)
            .map_err(|_| Error::CorruptData)?,
    );
    let inner = super::process_inner(
        &plain,
        text_mode,
        convert_crlf,
        true,
        true,
        debug_enabled,
        notice,
    )?;
    let cipher = Cipher::from_code(sym_code)?;
    Ok((inner, cipher, sym_code))
}
