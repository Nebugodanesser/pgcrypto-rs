//! Additive RFC 9580 symmetric decryption paths for the unified SQL 2.4 API.
//!
//! The frozen V4 contrib-compatible implementation in `mod.rs` is untouched.
//! This module adds two strictly validated packet shapes:
//!
//! - v6 SKESK (EAX/OCB/GCM + HKDF, AES-128/192/256) followed by SEIPDv2;
//! - v4 SKESK using the Argon2 S2K specifier (type 4), followed by a v1
//!   SEIPD or legacy SED packet, as used by RFC 9580 Appendix A.12.
//!
//! V5 SKESK packets and mixed v4/v5/v6 framing are rejected explicitly.

use ::pgp::composed::PlainSessionKey;
use ::pgp::crypto::aead::AeadAlgorithm;
use ::pgp::crypto::sym::SymmetricKeyAlgorithm;
#[cfg(test)]
use ::pgp::packet::SymEncryptedProtectedData;
use ::pgp::packet::SymKeyEncryptedSessionKey;
use ::pgp::types::{Password, Tag};
use zeroize::Zeroizing;

use super::cipher::Cipher;
use super::packet;
use super::v6::{decrypt_seipd_v2, fixed_header};
use super::{
    Decrypted, Error, Expect, Inner, Options, Session, TAG_MARKER, TAG_SED, TAG_SEIPD, TAG_SKESK,
};

const AEAD_TAG_SIZE: usize = 16;

/// Strict Argon2 S2K parameter bounds, matching rPGP and protected-key
/// validation so malformed packets are rejected before any KDF work. RFC
/// 9580 encodes memory as 2^m_enc KiB with m_enc from 3 + ceil(log2(p))
/// (8*p KiB) to 21 (2 GiB, rPGP's cap).
fn validate_argon2(t: u8, p: u8, m_enc: u8) -> Result<(), Error> {
    if super::key::v6_argon2_params_valid(t, p, m_enc) {
        Ok(())
    } else {
        Err(Error::CorruptData)
    }
}

/// V6 packets must not use MD5, SHA-1 or RIPEMD-160 in an S2K KDF.
fn validate_v6_hash(code: u8) -> Result<(), Error> {
    if super::key::v6_s2k_hash_supported(code) {
        Ok(())
    } else {
        Err(Error::CorruptData)
    }
}

/// One parsed S2K specifier with the metadata reported by `expect-*` options.
#[derive(Debug)]
struct S2kInfo {
    mode: u8,
    count: i32,
    digest: u8,
}

fn validate_s2k_v6(bytes: &[u8]) -> Result<S2kInfo, Error> {
    let (&typ, rest) = bytes.split_first().ok_or(Error::CorruptData)?;
    let expected = match typ {
        0 => 2usize,
        1 => 10,
        3 => 11,
        4 => 20,
        // Reserved (2), private/experimental (100..=110) and unknown types
        // are not valid V6 S2K specifiers.
        _ => return Err(Error::CorruptData),
    };
    if bytes.len() != expected {
        return Err(Error::CorruptData);
    }
    match typ {
        0 | 1 | 3 => {
            let hash = *rest.first().ok_or(Error::CorruptData)?;
            validate_v6_hash(hash)?;
            let count = if typ == 3 {
                let encoded = *rest.get(9).ok_or(Error::CorruptData)?;
                super::s2k::decode_count(encoded) as i32
            } else {
                0
            };
            Ok(S2kInfo {
                mode: typ,
                count,
                digest: hash,
            })
        }
        4 => {
            if rest.len() != 19 {
                return Err(Error::CorruptData);
            }
            validate_argon2(rest[16], rest[17], rest[18])?;
            Ok(S2kInfo {
                mode: 4,
                count: 0,
                digest: 0,
            })
        }
        _ => Err(Error::CorruptData),
    }
}

fn skesk_cipher(code: u8) -> Result<(Cipher, SymmetricKeyAlgorithm), Error> {
    if !matches!(code, 2 | 3 | 4 | 7 | 8 | 9) {
        return Err(Error::UnsupportedCipher);
    }
    let cipher = Cipher::from_code(code)?;
    Ok((cipher, SymmetricKeyAlgorithm::from(code)))
}

fn aead_from_code(code: u8) -> Result<(AeadAlgorithm, usize), Error> {
    let aead = match code {
        1 => AeadAlgorithm::Eax,
        2 => AeadAlgorithm::Ocb,
        3 => AeadAlgorithm::Gcm,
        _ => return Err(Error::CorruptData),
    };
    let nonce_len = super::key::v6_aead_nonce_size(code).ok_or(Error::CorruptData)?;
    Ok((aead, nonce_len))
}

struct SkeskMeta {
    s2k: S2kInfo,
    s2k_cipher: Cipher,
    use_sess_key: bool,
}

/// Strictly parse and decrypt a v6 SKESK packet, returning the session key
/// and the metadata for `expect-*` NOTICEs.
fn parse_and_decrypt_skesk_v6(
    body: &[u8],
    passphrase: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, SkeskMeta), Error> {
    let Some(&version) = body.first() else {
        return Err(Error::CorruptData);
    };
    if version == 5 {
        return Err(Error::UnsupportedKeyVersion);
    }
    if version != 6 {
        return Err(Error::CorruptData);
    }
    let Some(&count) = body.get(1) else {
        return Err(Error::CorruptData);
    };
    let count = usize::from(count);
    let fields_len = count.checked_add(2).ok_or(Error::CorruptData)?;
    if count < 3 || fields_len > body.len() {
        return Err(Error::CorruptData);
    }

    let fields = &body[2..fields_len];
    let encrypted_key = &body[fields_len..];

    let sym_code = fields[0];
    if !matches!(sym_code, 7..=9) {
        return Err(Error::UnsupportedCipher);
    }
    let (s2k_cipher, sym_alg) = skesk_cipher(sym_code)?;
    let (aead, nonce_len) = aead_from_code(fields[1])?;

    let s2k_len = usize::from(fields[2]);
    if s2k_len == 0 {
        return Err(Error::CorruptData);
    }
    let nonce_start = 3usize.checked_add(s2k_len).ok_or(Error::CorruptData)?;
    if nonce_start + nonce_len != fields.len() {
        return Err(Error::CorruptData);
    }
    let s2k_info = validate_s2k_v6(&fields[3..nonce_start])?;

    // The encrypted session key is an AES-128/192/256 key followed by the
    // AEAD tag. Its length is independent of the SKESK wrapping cipher, which
    // may differ from the SEIPDv2 data cipher.
    cipher_key_size(sym_code)?;
    let session_key_len = encrypted_key
        .len()
        .checked_sub(AEAD_TAG_SIZE)
        .ok_or(Error::CorruptData)?;
    if !matches!(session_key_len, 16 | 24 | 32) {
        return Err(Error::CorruptData);
    }

    let header = fixed_header(Tag::SymKeyEncryptedSessionKey, body.len())?;
    let packet =
        SymKeyEncryptedSessionKey::try_from_reader(header, body).map_err(|_| Error::CorruptData)?;
    let SymKeyEncryptedSessionKey::V6 {
        sym_algorithm,
        aead: aead_props,
        s2k,
        encrypted_key: parsed_key,
        ..
    } = &packet
    else {
        return Err(Error::CorruptData);
    };
    // Cross-check the rPGP view against our strict outer validation so a
    // parser discrepancy cannot silently change the interpreted packet.
    if u8::from(*sym_algorithm) != sym_code
        || AeadAlgorithm::from(aead_props) != aead
        || parsed_key.len() != encrypted_key.len()
        || s2k.id() != s2k_info.mode
    {
        return Err(Error::CorruptData);
    }

    let derived = s2k
        .derive_key(passphrase, sym_alg.key_size())
        .map_err(|_| Error::CorruptData)?;
    let session_key = packet
        .decrypt(derived.as_ref())
        .map_err(|_| Error::CorruptData)?;
    let PlainSessionKey::V6 { ref key } = session_key else {
        return Err(Error::CorruptData);
    };
    if key.len() != session_key_len {
        return Err(Error::CorruptData);
    }

    Ok((
        Zeroizing::new(key.as_ref().to_vec()),
        SkeskMeta {
            s2k: s2k_info,
            s2k_cipher,
            use_sess_key: true,
        },
    ))
}

fn cipher_key_size(code: u8) -> Result<usize, Error> {
    Ok(match code {
        7 => 16,
        8 => 24,
        9 => 32,
        _ => return Err(Error::UnsupportedCipher),
    })
}

fn decrypt_v6(
    data: &[u8],
    passphrase: &[u8],
    text_mode: bool,
    options: &Options,
    expect: &Expect,
    notice: &mut dyn FnMut(&str),
) -> Result<Decrypted, Error> {
    let packets = packet::parse_packets(data)?;
    let mut session: Option<(Zeroizing<Vec<u8>>, SkeskMeta)> = None;
    let mut got_data = false;
    let mut result: Option<Inner> = None;
    let mut data_cipher: Option<Cipher> = None;

    for packet in packets {
        match packet.tag {
            TAG_MARKER => {}
            TAG_SKESK => {
                if session.is_some() || got_data {
                    return Err(Error::CorruptData);
                }
                session = Some(parse_and_decrypt_skesk_v6(&packet.body, passphrase)?);
            }
            TAG_SEIPD => {
                let Some((session_key, _)) = session.as_ref() else {
                    return Err(Error::CorruptData);
                };
                if got_data {
                    return Err(Error::CorruptData);
                }
                got_data = true;
                let (inner, cipher, _) = decrypt_seipd_v2(
                    &packet.body,
                    session_key,
                    text_mode,
                    options.convert_crlf,
                    expect.debug,
                    notice,
                )?;
                data_cipher = Some(cipher);
                result = Some(inner);
            }
            _ => return Err(Error::CorruptData),
        }
    }

    let Some((session_key, meta)) = session else {
        return Err(Error::CorruptData);
    };
    let Some(result) = result else {
        return Err(Error::CorruptData);
    };
    let Some(cipher) = data_cipher else {
        return Err(Error::CorruptData);
    };
    let session = Session {
        cipher,
        key: session_key,
        s2k_mode: meta.s2k.mode,
        s2k_count: meta.s2k.count,
        s2k_cipher: meta.s2k_cipher,
        s2k_digest: meta.s2k.digest,
        use_sess_key: meta.use_sess_key,
    };
    super::finish_decrypt(options, expect, &session, result, false, notice)
}

/// Strictly parse and decrypt a v4 SKESK using the Argon2 S2K type.
fn parse_and_decrypt_v4_argon2(body: &[u8], passphrase: &[u8]) -> Result<Session, Error> {
    if body.first() != Some(&4) {
        return Err(Error::CorruptData);
    }
    let sym_code = *body.get(1).ok_or(Error::CorruptData)?;
    let (s2k_cipher, _) = skesk_cipher(sym_code)?;
    if body.get(2) != Some(&4) {
        return Err(Error::CorruptData);
    }
    // Type (1) + salt (16) + t/p/m (3).
    let s2k_end = 2 + 20;
    if body.len() < s2k_end {
        return Err(Error::CorruptData);
    }
    validate_argon2(body[19], body[20], body[21])?;
    let encrypted_key = &body[s2k_end..];
    if !encrypted_key.is_empty() && !(17..=33).contains(&encrypted_key.len()) {
        return Err(Error::CorruptData);
    }

    let header = fixed_header(Tag::SymKeyEncryptedSessionKey, body.len())?;
    let packet =
        SymKeyEncryptedSessionKey::try_from_reader(header, body).map_err(|_| Error::CorruptData)?;
    let SymKeyEncryptedSessionKey::V4 { sym_algorithm, .. } = packet else {
        return Err(Error::CorruptData);
    };
    if u8::from(sym_algorithm) != sym_code {
        return Err(Error::CorruptData);
    }

    let password = Password::from(passphrase);
    let plain = ::pgp::composed::decrypt_session_key_with_password(&packet, &password)
        .map_err(|_| Error::CorruptData)?;
    let PlainSessionKey::V3_4 { sym_alg, ref key } = plain else {
        return Err(Error::CorruptData);
    };
    let cipher = Cipher::from_code(u8::from(sym_alg)).map_err(|_| Error::CorruptData)?;
    if key.len() != cipher.key_size() {
        return Err(Error::CorruptData);
    }

    Ok(Session {
        cipher,
        key: Zeroizing::new(key.as_ref().to_vec()),
        s2k_mode: 4,
        s2k_count: 0,
        s2k_cipher,
        s2k_digest: 0,
        use_sess_key: !encrypted_key.is_empty(),
    })
}

fn decrypt_v4_argon2(
    data: &[u8],
    passphrase: &[u8],
    text_mode: bool,
    options: &Options,
    expect: &Expect,
    notice: &mut dyn FnMut(&str),
) -> Result<Decrypted, Error> {
    let packets = packet::parse_packets(data)?;
    let mut session: Option<Session> = None;
    let mut got_data = false;
    let mut data_was_sed = false;
    let mut result: Option<Inner> = None;

    for packet in packets {
        match packet.tag {
            TAG_MARKER => {}
            TAG_SKESK => {
                if session.is_some() || got_data {
                    return Err(Error::CorruptData);
                }
                session = Some(parse_and_decrypt_v4_argon2(&packet.body, passphrase)?);
            }
            TAG_SEIPD | TAG_SED => {
                let Some(session) = session.as_ref() else {
                    return Err(Error::CorruptData);
                };
                if got_data {
                    return Err(Error::CorruptData);
                }
                got_data = true;
                data_was_sed = packet.tag == TAG_SED;
                result = Some(super::decrypt_data(
                    session,
                    packet.tag,
                    &packet.body,
                    text_mode,
                    options.convert_crlf,
                    expect.debug,
                    notice,
                )?);
            }
            _ => return Err(Error::CorruptData),
        }
    }

    let Some(session) = session else {
        return Err(Error::CorruptData);
    };
    let Some(result) = result else {
        return Err(Error::CorruptData);
    };
    if !got_data {
        return Err(Error::CorruptData);
    }
    super::finish_decrypt(options, expect, &session, result, data_was_sed, notice)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Shape {
    Legacy,
    V6,
    V4Argon2,
}

fn inspect_shape(data: &[u8]) -> Shape {
    let Ok(packets) = packet::parse_packets(data) else {
        return Shape::Legacy;
    };
    for packet in packets {
        if packet.tag == TAG_MARKER {
            continue;
        }
        if packet.tag != TAG_SKESK {
            return Shape::Legacy;
        }
        let Some(&version) = packet.body.first() else {
            return Shape::Legacy;
        };
        return match version {
            5 | 6 => Shape::V6,
            4 if packet.body.get(2) == Some(&4) => Shape::V4Argon2,
            _ => Shape::Legacy,
        };
    }
    Shape::Legacy
}

/// Unified SQL 2.4 symmetric decryption: V4 messages keep the frozen path,
/// while v6 SKESK/SEIPDv2 and v4 SKESK with Argon2 S2K use the additive
/// validated paths.
pub(crate) fn sym_decrypt_unified(
    data: &[u8],
    passphrase: &[u8],
    options_text: Option<&[u8]>,
    text_mode: bool,
    notice: &mut dyn FnMut(&str),
) -> Result<Decrypted, Error> {
    let (options, expect) = super::parse_options(options_text)?;
    if passphrase.is_empty() {
        return Err(Error::Argument);
    }

    match inspect_shape(data) {
        Shape::V6 => decrypt_v6(data, passphrase, text_mode, &options, &expect, notice),
        Shape::V4Argon2 => {
            decrypt_v4_argon2(data, passphrase, text_mode, &options, &expect, notice)
        }
        Shape::Legacy => super::sym_decrypt(data, passphrase, options_text, text_mode, notice),
    }
}

/// Fuzzing builds cap Argon2 memory so arbitrary parameter mutations cannot
/// trigger multi-gigabyte allocations or long KDF runs. Normal builds keep
/// the full RFC 9580 bound (`m_enc <= 21`) validated by `validate_argon2`.
#[cfg(feature = "fuzzing")]
const FUZZ_MAX_ARGON2_M_ENC: u8 = 8;

/// Cheap pre-scan used only by the libFuzzer entry point: reject an input
/// whose first SKESK asks for an Argon2 memory exponent above the fuzz cap
/// before rPGP can allocate the buffer.
#[cfg(feature = "fuzzing")]
fn fuzz_argon2_too_large(data: &[u8]) -> bool {
    let Ok(packets) = packet::parse_packets(data) else {
        return false;
    };
    for packet in packets {
        if packet.tag == TAG_MARKER {
            continue;
        }
        if packet.tag != TAG_SKESK {
            return false;
        }
        let body = &packet.body;
        return match body.first().copied() {
            Some(6) => {
                let count = usize::from(body.get(1).copied().unwrap_or(0));
                let Some(fields_len) = count.checked_add(2) else {
                    return false;
                };
                if count < 3 || fields_len > body.len() {
                    return false;
                }
                let s2k_len = usize::from(body.get(4).copied().unwrap_or(0));
                let start = 5usize;
                let Some(end) = start.checked_add(s2k_len) else {
                    return false;
                };
                if s2k_len == 0 || end > fields_len {
                    return false;
                }
                let s2k = &body[start..end];
                s2k.first() == Some(&4) && s2k.len() == 20 && s2k[19] > FUZZ_MAX_ARGON2_M_ENC
            }
            Some(4) if body.get(2) == Some(&4) => {
                body.get(21).is_some_and(|&m| m > FUZZ_MAX_ARGON2_M_ENC)
            }
            _ => false,
        };
    }
    false
}

/// Feature-gated libFuzzer entry point for the unified SQL 2.4 symmetric
/// decryption path.
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_sym_decrypt_unified(
    data: &[u8],
    passphrase: &[u8],
    options_text: Option<&[u8]>,
    text_mode: bool,
    notice: &mut dyn FnMut(&str),
) -> Result<Decrypted, Error> {
    if fuzz_argon2_too_large(data) {
        return Err(Error::CorruptData);
    }
    sym_decrypt_unified(data, passphrase, options_text, text_mode, notice)
}

#[cfg(test)]
mod tests;
