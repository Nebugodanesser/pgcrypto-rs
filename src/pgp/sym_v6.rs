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
use ::pgp::packet::{
    PacketHeader, SymEncryptedProtectedData,
    SymEncryptedProtectedDataConfig as RpgpProtectedConfig, SymKeyEncryptedSessionKey,
};
use ::pgp::types::{Password, Tag};
use zeroize::Zeroizing;

use super::cipher::Cipher;
use super::packet;
use super::{Decrypted, Error, Expect, Inner, Options, Session};

const AEAD_TAG_SIZE: usize = 16;
const TAG_SEIPD: u8 = 18;
const TAG_SED: u8 = 9;
const TAG_MARKER: u8 = 10;
const TAG_SKESK: u8 = 3;

fn fixed_header(tag: Tag, len: usize) -> Result<PacketHeader, Error> {
    let len = u32::try_from(len).map_err(|_| Error::CorruptData)?;
    Ok(PacketHeader::new_fixed(tag, len))
}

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

fn decrypt_seipd_v2(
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
            .decrypt(session_key, None, ::pgp::types::Seipdv1ReadMode::Streaming)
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
mod tests {
    use super::*;
    use ::pgp::composed::RawSessionKey;
    use ::pgp::crypto::aead::ChunkSize;
    use ::pgp::crypto::hash::HashAlgorithm;
    use ::pgp::ser::Serialize;
    use ::pgp::types::StringToKey;

    fn dearmor(text: &str) -> Vec<u8> {
        let mut dearmor = ::pgp::armor::Dearmor::new(text.as_bytes());
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut dearmor, &mut bytes).expect("armor");
        bytes
    }

    fn decrypt(data: &[u8], passphrase: &[u8], text_mode: bool) -> Result<Decrypted, Error> {
        decrypt_with_options(data, passphrase, None, text_mode).0
    }

    fn decrypt_with_options(
        data: &[u8],
        passphrase: &[u8],
        options: Option<&[u8]>,
        text_mode: bool,
    ) -> (Result<Decrypted, Error>, Vec<String>) {
        let mut notices = Vec::new();
        let mut notice = |message: &str| notices.push(message.to_string());
        let result = sym_decrypt_unified(data, passphrase, options, text_mode, &mut notice);
        (result, notices)
    }

    fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        packet::write_packet(&mut out, tag, body);
        out
    }

    fn repackage(parts: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (tag, body) in parts {
            packet::write_packet(&mut out, *tag, body);
        }
        out
    }

    fn literal_inner(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut body = vec![kind, 0, 0, 0, 0, 0];
        body.extend_from_slice(payload);
        packet(TAG_LITERAL_TAG, &body)
    }

    const TAG_LITERAL_TAG: u8 = 11;
    const TAG_PADDING: u8 = super::super::TAG_PADDING;
    const TAG_PUBENCRYPTED_SESSKEY: u8 = 1;

    fn salted_s2k() -> StringToKey {
        StringToKey::Salted {
            hash_alg: HashAlgorithm::Sha256,
            salt: [0x22; 8],
        }
    }

    fn iterated_s2k() -> StringToKey {
        StringToKey::IteratedAndSalted {
            hash_alg: HashAlgorithm::Sha256,
            salt: [0x33; 8],
            count: 4,
        }
    }

    fn argon2_s2k() -> StringToKey {
        // Lowest permitted Argon2 memory exponent (8 KiB), so tests stay fast.
        StringToKey::Argon2 {
            salt: [0x44; 16],
            t: 1,
            p: 1,
            m_enc: 3,
        }
    }

    fn v6_parts_with(
        passphrase: &[u8],
        skesk_alg: SymmetricKeyAlgorithm,
        data_alg: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
        s2k: StringToKey,
        inner: &[u8],
    ) -> Vec<(u8, Vec<u8>)> {
        let session_key = vec![0x5a; data_alg.key_size()];
        let raw = RawSessionKey::from(session_key.clone());
        let skesk = SymKeyEncryptedSessionKey::encrypt_v6(
            rand::thread_rng(),
            &Password::from(passphrase),
            &raw,
            s2k,
            skesk_alg,
            aead,
        )
        .expect("encrypt v6 SKESK");
        let skesk_body = skesk.to_bytes().expect("serialize SKESK");
        let seipd = SymEncryptedProtectedData::encrypt_seipdv2(
            rand::thread_rng(),
            data_alg,
            aead,
            ChunkSize::default(),
            &session_key,
            inner,
        )
        .expect("encrypt SEIPDv2");
        let seipd_body = seipd.to_bytes().expect("serialize SEIPDv2");
        vec![(TAG_SKESK, skesk_body), (TAG_SEIPD, seipd_body)]
    }

    fn v6_message_with(
        passphrase: &[u8],
        skesk_alg: SymmetricKeyAlgorithm,
        data_alg: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
        s2k: StringToKey,
        kind: u8,
        payload: &[u8],
    ) -> Vec<(u8, Vec<u8>)> {
        let inner = literal_inner(kind, payload);
        v6_parts_with(passphrase, skesk_alg, data_alg, aead, s2k, &inner)
    }

    fn v6_message(payload: &[u8]) -> Vec<(u8, Vec<u8>)> {
        v6_message_with(
            b"password",
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            salted_s2k(),
            b'b',
            payload,
        )
    }

    fn v4_argon2_parts(
        passphrase: &[u8],
        alg: SymmetricKeyAlgorithm,
        use_esk: bool,
        inner: &[u8],
    ) -> Vec<(u8, Vec<u8>)> {
        let s2k = argon2_s2k();
        let (skesk_body, session_key) = if use_esk {
            let session_key = vec![0x5a; alg.key_size()];
            let raw = RawSessionKey::from(session_key.clone());
            let skesk =
                SymKeyEncryptedSessionKey::encrypt_v4(&Password::from(passphrase), &raw, s2k, alg)
                    .expect("encrypt v4 Argon2 SKESK");
            (skesk.to_bytes().expect("serialize SKESK"), session_key)
        } else {
            let derived = s2k
                .derive_key(passphrase, alg.key_size())
                .expect("derive Argon2 key");
            let mut s2k_bytes = Vec::new();
            s2k.to_writer(&mut s2k_bytes).expect("serialize S2K");
            let mut body = vec![4, u8::from(alg)];
            body.extend_from_slice(&s2k_bytes);
            (body, derived.as_ref().to_vec())
        };
        let seipd = SymEncryptedProtectedData::encrypt_seipdv1(
            rand::thread_rng(),
            alg,
            &session_key,
            inner,
        )
        .expect("encrypt SEIPDv1");
        vec![
            (TAG_SKESK, skesk_body),
            (TAG_SEIPD, seipd.to_bytes().expect("serialize SEIPDv1")),
        ]
    }

    #[test]
    fn rfc_a9_a12_vectors_decrypt() {
        for (name, armor) in [
            (
                "A.9",
                include_str!("../../tests/v6/rfc9580/rfc9580-a9-eax.asc"),
            ),
            (
                "A.10",
                include_str!("../../tests/v6/rfc9580/rfc9580-a10-ocb.asc"),
            ),
            (
                "A.11",
                include_str!("../../tests/v6/rfc9580/rfc9580-a11-gcm.asc"),
            ),
            (
                "A.12.1",
                include_str!("../../tests/v6/rfc9580/rfc9580-a12-argon2-aes128.asc"),
            ),
            (
                "A.12.2",
                include_str!("../../tests/v6/rfc9580/rfc9580-a12-argon2-aes192.asc"),
            ),
            (
                "A.12.3",
                include_str!("../../tests/v6/rfc9580/rfc9580-a12-argon2-aes256.asc"),
            ),
        ] {
            let bytes = dearmor(armor);
            let out = decrypt(&bytes, b"password", false)
                .unwrap_or_else(|error| panic!("{name}: {error:?}"));
            assert_eq!(out.data, b"Hello, world!", "{name}");
            // All Appendix A.9-A.12 payloads are binary literal packets.
            assert!(!out.unicode, "{name}");
            assert_eq!(
                decrypt(&bytes, b"password", true).unwrap_err(),
                Error::NotText,
                "{name}"
            );
            assert_eq!(
                decrypt(&bytes, b"wrong", false).unwrap_err(),
                Error::CorruptData,
                "{name}"
            );
            assert_eq!(
                decrypt(&bytes, b"", false).unwrap_err(),
                Error::Argument,
                "{name}"
            );
        }
    }

    #[test]
    fn v6_skesk_ciphers_aead_and_s2k_round_trip() {
        for alg in [
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES192,
            SymmetricKeyAlgorithm::AES256,
        ] {
            for aead in [AeadAlgorithm::Eax, AeadAlgorithm::Ocb, AeadAlgorithm::Gcm] {
                let parts =
                    v6_message_with(b"password", alg, alg, aead, salted_s2k(), b'b', b"payload");
                let out = decrypt(&repackage(&parts), b"password", false)
                    .unwrap_or_else(|error| panic!("{alg:?}/{aead:?}: {error:?}"));
                assert_eq!(out.data, b"payload");
                assert!(!out.unicode);
            }
        }

        // The v6 SKESK cipher protects the session key only and need not be
        // the same algorithm as the SEIPDv2 data cipher.
        let parts = v6_message_with(
            b"password",
            SymmetricKeyAlgorithm::AES256,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            salted_s2k(),
            b'b',
            b"cross-cipher",
        );
        let out = decrypt(&repackage(&parts), b"password", false).expect("cross-cipher");
        assert_eq!(out.data, b"cross-cipher");

        // Every V6-approved S2K hash is accepted; MD5/SHA-1/RIPEMD-160 are
        // covered by the malformed-S2K test below.
        for hash in [
            HashAlgorithm::Sha256,
            HashAlgorithm::Sha384,
            HashAlgorithm::Sha512,
            HashAlgorithm::Sha224,
            HashAlgorithm::Sha3_256,
            HashAlgorithm::Sha3_512,
        ] {
            let s2k = StringToKey::Salted {
                hash_alg: hash,
                salt: [0x7b; 8],
            };
            let parts = v6_message_with(
                b"password",
                SymmetricKeyAlgorithm::AES128,
                SymmetricKeyAlgorithm::AES128,
                AeadAlgorithm::Ocb,
                s2k,
                b'b',
                b"hash",
            );
            let out = decrypt(&repackage(&parts), b"password", false)
                .unwrap_or_else(|error| panic!("{hash:?}: {error:?}"));
            assert_eq!(out.data, b"hash");
        }

        // Salted, iterated-and-salted and low-cost Argon2 S2K specifiers.
        for (label, s2k) in [
            ("salted", salted_s2k()),
            ("iterated", iterated_s2k()),
            ("argon2", argon2_s2k()),
        ] {
            let parts = v6_message_with(
                b"password",
                SymmetricKeyAlgorithm::AES192,
                SymmetricKeyAlgorithm::AES192,
                AeadAlgorithm::Eax,
                s2k,
                b'b',
                b"s2k",
            );
            let out = decrypt(&repackage(&parts), b"password", false)
                .unwrap_or_else(|error| panic!("{label}: {error:?}"));
            assert_eq!(out.data, b"s2k", "{label}");
        }
    }

    #[test]
    fn v6_skesk_inner_text_unicode_crlf_compression_and_padding() {
        // Binary literal data is rejected in text mode.
        let binary = v6_message_with(
            b"password",
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            salted_s2k(),
            b'b',
            b"binary\x00payload",
        );
        assert_eq!(
            decrypt(&repackage(&binary), b"password", true).unwrap_err(),
            Error::NotText
        );

        // Text mode, unicode literal marker, CRLF conversion and compression.
        let text = v6_message_with(
            b"password",
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            salted_s2k(),
            b't',
            b"text\npayload",
        );
        assert_eq!(
            decrypt(&repackage(&text), b"password", true)
                .expect("text")
                .data,
            b"text\npayload"
        );

        let unicode = v6_message_with(
            b"password",
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            salted_s2k(),
            b'u',
            "привет\n".as_bytes(),
        );
        let out = decrypt(&repackage(&unicode), b"password", true).expect("unicode");
        assert_eq!(out.data, "привет\n".as_bytes());
        assert!(out.unicode);

        let crlf = v6_message_with(
            b"password",
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            salted_s2k(),
            b't',
            b"line one\r\nline two\r\n",
        );
        let (out, _) = decrypt_with_options(
            &repackage(&crlf),
            b"password",
            Some(b"convert-crlf=1"),
            true,
        );
        assert_eq!(out.expect("crlf").data, b"line one\nline two\n");

        let literal = literal_inner(b'b', b"compressed payload");
        let compressed_bytes =
            super::super::compress::compress(super::super::Compression::Zip, 6, &literal)
                .expect("compress");
        let mut compressed_body = vec![1];
        compressed_body.extend_from_slice(&compressed_bytes);
        let mut inner = packet(TAG_COMPRESSED_TAG, &compressed_body);
        // Trailing RFC 9580 padding is accepted in the V6 inner stream.
        inner.extend_from_slice(&packet(TAG_PADDING, &[0xaa, 0xbb]));
        let parts = v6_parts_with(
            b"password",
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            salted_s2k(),
            &inner,
        );
        assert_eq!(
            decrypt(&repackage(&parts), b"password", false)
                .expect("compressed")
                .data,
            b"compressed payload"
        );

        // Padding before the literal data is also ignored.
        let mut inner = packet(TAG_PADDING, &[0xcc]);
        inner.extend_from_slice(&literal_inner(b'b', b"padded"));
        let parts = v6_parts_with(
            b"password",
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            salted_s2k(),
            &inner,
        );
        assert_eq!(
            decrypt(&repackage(&parts), b"password", false)
                .expect("leading padding")
                .data,
            b"padded"
        );
    }

    const TAG_COMPRESSED_TAG: u8 = 8;

    #[test]
    fn v6_symmetric_decryption_soak() {
        let algs = [
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES192,
            SymmetricKeyAlgorithm::AES256,
        ];
        let aeafs = [AeadAlgorithm::Eax, AeadAlgorithm::Ocb, AeadAlgorithm::Gcm];
        let lengths = [0usize, 1, 15, 128, 4096, 8192, 12288];
        for round in 0..36 {
            let alg = algs[round % algs.len()];
            let aead = aeafs[(round / 3) % aeafs.len()];
            let len = lengths[round % lengths.len()];
            let payload: Vec<u8> = (0..len)
                .map(|index| (index as u8).wrapping_mul(19).wrapping_add(3))
                .collect();
            let s2k = match round % 3 {
                0 => salted_s2k(),
                1 => iterated_s2k(),
                _ => argon2_s2k(),
            };
            let parts = v6_message_with(b"password", alg, alg, aead, s2k, b'b', &payload);
            let message = repackage(&parts);
            let out = decrypt_with_options(&message, b"password", None, false)
                .0
                .unwrap_or_else(|error| panic!("round {round}: {error:?}"));
            assert_eq!(out.data, payload, "round {round}");
            assert!(!out.unicode, "round {round}");
            let options = b"debug=1,expect-cipher-algo=aes256,expect-s2k-mode=3";
            let out = decrypt_with_options(&message, b"password", Some(options), false)
                .0
                .unwrap_or_else(|error| panic!("round {round} options: {error:?}"));
            assert_eq!(out.data, payload, "round {round} options");
        }

        // Low-cost v4 Argon2 (m_enc = 3) soak with and without ESK.
        for round in 0..12 {
            let alg = algs[round % algs.len()];
            let use_esk = round % 2 == 0;
            let payload = format!("argon2 soak round {round}\n");
            let inner = literal_inner(b'b', payload.as_bytes());
            let parts = v4_argon2_parts(b"password", alg, use_esk, &inner);
            let message = repackage(&parts);
            let out = decrypt_with_options(&message, b"password", None, false)
                .0
                .unwrap_or_else(|error| panic!("argon2 round {round}: {error:?}"));
            assert_eq!(out.data, payload.as_bytes(), "argon2 round {round}");
            assert_eq!(
                decrypt_with_options(&message, b"wrong", None, false)
                    .0
                    .unwrap_err(),
                Error::CorruptData
            );
        }
    }

    #[test]
    fn v6_symmetric_message_mutation_soak() {
        let message = repackage(&v6_message_with(
            b"password",
            SymmetricKeyAlgorithm::AES256,
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            salted_s2k(),
            b'b',
            b"symmetric mutation soak payload\n",
        ));
        for len in 0..message.len() {
            assert!(
                decrypt(&message[..len], b"password", false).is_err(),
                "truncation to {len} bytes was accepted"
            );
        }
        for index in 0..message.len() {
            for mask in [0x01u8, 0x80] {
                let mut mutated = message.clone();
                mutated[index] ^= mask;
                assert!(
                    decrypt(&mutated, b"password", false).is_err(),
                    "byte {index} xor {mask:#04x} was accepted"
                );
            }
        }
        // Wrong passphrase and trailing garbage are rejected.
        assert_eq!(
            decrypt(&message, b"password1", false).unwrap_err(),
            Error::CorruptData
        );
        let mut trailing = message.clone();
        trailing.push(0);
        assert!(decrypt(&trailing, b"password", false).is_err());
    }

    #[test]
    fn v6_skesk_rejects_malformed_headers_s2k_and_ciphertext() {
        let parts = v6_message(b"payload");
        let message = repackage(&parts);

        // Wrong password, empty password, missing packets and malformed options.
        assert_eq!(
            decrypt(&message, b"wrong", false).unwrap_err(),
            Error::CorruptData
        );
        assert_eq!(decrypt(&message, b"", false).unwrap_err(), Error::Argument);
        assert_eq!(
            decrypt_with_options(&message, b"password", Some(b"bogus=1"), false)
                .0
                .unwrap_err(),
            Error::Argument
        );

        let with_skesk = |mutate: &dyn Fn(&mut Vec<u8>)| {
            let mut parts = parts.clone();
            mutate(&mut parts[0].1);
            repackage(&parts)
        };

        // Versions: v5 is explicitly unsupported; unknown versions fall back
        // to the frozen V4 path and fail as corrupt data.
        assert_eq!(
            decrypt(&with_skesk(&|body| body[0] = 5), b"password", false).unwrap_err(),
            Error::UnsupportedKeyVersion
        );
        for version in [0, 3, 7, 255] {
            assert_eq!(
                decrypt(&with_skesk(&|body| body[0] = version), b"password", false).unwrap_err(),
                Error::CorruptData,
                "version {version}"
            );
        }
        // Count must cover at least three fields and stay within the packet.
        for count in [0, 1, 2, 255] {
            assert_eq!(
                decrypt(&with_skesk(&|body| body[1] = count), b"password", false).unwrap_err(),
                Error::CorruptData,
                "count {count}"
            );
        }
        // Existing count does not match a shifted S2K length.
        assert_eq!(
            decrypt(&with_skesk(&|body| body[4] = 0), b"password", false).unwrap_err(),
            Error::CorruptData
        );
        assert_eq!(
            decrypt(&with_skesk(&|body| body[4] = 11), b"password", false).unwrap_err(),
            Error::CorruptData
        );
        assert_eq!(
            decrypt(&with_skesk(&|body| body[1] -= 1), b"password", false).unwrap_err(),
            Error::CorruptData
        );

        // V6 SKESK and SEIPDv2 are AES-only; unknown AEAD codes and unsupported
        // algorithms are rejected before any KDF work.
        for cipher in [0, 1, 2, 3, 4, 5, 6, 10, 99] {
            assert_eq!(
                decrypt(&with_skesk(&|body| body[2] = cipher), b"password", false).unwrap_err(),
                Error::UnsupportedCipher,
                "cipher {cipher}"
            );
        }
        for aead in [0, 4, 5, 99, 255] {
            assert_eq!(
                decrypt(&with_skesk(&|body| body[3] = aead), b"password", false).unwrap_err(),
                Error::CorruptData,
                "aead {aead}"
            );
        }

        // S2K types: reserved (2), private/unknown and wrong length are
        // corrupt; V6 forbids weak hashes in any S2K specifier.
        for typ in [2, 5, 99, 100, 110] {
            assert_eq!(
                decrypt(&with_skesk(&|body| body[5] = typ), b"password", false).unwrap_err(),
                Error::CorruptData,
                "s2k type {typ}"
            );
        }
        for hash in [0, 1, 2, 3, 4, 5, 6, 7, 13, 15, 255] {
            assert_eq!(
                decrypt(&with_skesk(&|body| body[6] = hash), b"password", false).unwrap_err(),
                Error::CorruptData,
                "s2k hash {hash}"
            );
        }

        // Encrypted session key must be exactly cipher key size + AEAD tag.
        for mutate in [
            (|body: &mut Vec<u8>| {
                body.pop();
            }) as fn(&mut Vec<u8>),
            |body| {
                body.push(0);
            },
            |body| {
                let len = body.len();
                body[len - 1] ^= 1;
            },
            |body| {
                let len = body.len();
                body[len - 32] ^= 1;
            },
        ] {
            assert_eq!(
                decrypt(&with_skesk(&mutate), b"password", false).unwrap_err(),
                Error::CorruptData
            );
        }

        // Truncated packets/headers are corrupt rather than panics.
        for len in [0, 1, 2, 3, 4, 5, 15, 20, len_body(&parts[0].1)] {
            let mut truncated = parts.clone();
            truncated[0].1.truncate(len);
            assert_eq!(
                decrypt(&repackage(&truncated), b"password", false).unwrap_err(),
                Error::CorruptData,
                "truncated SKESK at {len}"
            );
        }
    }

    fn len_body(body: &[u8]) -> usize {
        body.len().saturating_sub(1)
    }

    #[test]
    fn v6_message_framing_and_seipdv2_errors() {
        let parts = v6_message(b"payload");
        let message = repackage(&parts);
        assert_eq!(
            decrypt(&message, b"password", false)
                .expect("baseline")
                .data,
            b"payload"
        );

        // Missing or reordered session/data packets.
        assert_eq!(
            decrypt(&repackage(&parts[1..]), b"password", false).unwrap_err(),
            Error::CorruptData
        );
        assert_eq!(
            decrypt(&repackage(&parts[..1]), b"password", false).unwrap_err(),
            Error::CorruptData
        );
        assert_eq!(
            decrypt(
                &repackage(&[parts[1].clone(), parts[0].clone()]),
                b"password",
                false
            )
            .unwrap_err(),
            Error::CorruptData
        );
        for duplicate in [
            vec![parts[0].clone(), parts[0].clone(), parts[1].clone()],
            vec![parts[0].clone(), parts[1].clone(), parts[1].clone()],
            vec![parts[0].clone(), parts[1].clone(), parts[0].clone()],
        ] {
            assert_eq!(
                decrypt(&repackage(&duplicate), b"password", false).unwrap_err(),
                Error::CorruptData
            );
        }
        for tag in [
            TAG_PUBENCRYPTED_SESSKEY,
            TAG_SED,
            TAG_LITERAL_TAG,
            TAG_PADDING,
            99,
        ] {
            let mut extra = parts.clone();
            extra.insert(0, (tag, vec![6, 0]));
            assert_eq!(
                decrypt(&repackage(&extra), b"password", false).unwrap_err(),
                Error::CorruptData,
                "outer tag {tag}"
            );
        }
        // Marker packets are tolerated before the SKESK.
        let mut marker = vec![(TAG_MARKER, b"PGP".to_vec())];
        marker.extend(parts.clone());
        assert_eq!(
            decrypt(&repackage(&marker), b"password", false)
                .expect("marker")
                .data,
            b"payload"
        );

        let with_seipd = |mutate: &dyn Fn(&mut Vec<u8>)| {
            let mut parts = parts.clone();
            mutate(&mut parts[1].1);
            repackage(&parts)
        };

        // SEIPDv1 and non-AES or unknown AEAD algorithms are not valid in a
        // V6 SKESK message.
        assert_eq!(
            decrypt(
                &with_seipd(&|body| {
                    let mut v1 = vec![1];
                    v1.extend_from_slice(&body[1..]);
                    *body = v1;
                }),
                b"password",
                false
            )
            .unwrap_err(),
            Error::CorruptData
        );
        assert_eq!(
            decrypt(&with_seipd(&|body| body[1] = 3), b"password", false).unwrap_err(),
            Error::UnsupportedCipher
        );
        for aead in [0, 4, 99] {
            assert_eq!(
                decrypt(&with_seipd(&|body| body[2] = aead), b"password", false).unwrap_err(),
                Error::CorruptData,
                "SEIPD aead {aead}"
            );
        }
        for chunk in [0, 57, 255] {
            assert_eq!(
                decrypt(&with_seipd(&|body| body[3] = chunk), b"password", false).unwrap_err(),
                Error::CorruptData,
                "chunk {chunk}"
            );
        }
        // Truncated header/salt/ciphertext/tag and tampered salt/ciphertext/tag.
        for mutate in [
            (|body: &mut Vec<u8>| body.clear()) as fn(&mut Vec<u8>),
            |body| body.truncate(1),
            |body| body.truncate(4),
            |body| body.truncate(35),
            |body| {
                body.pop();
            },
            |body| {
                body[4] ^= 1;
            },
            |body| {
                body[36] ^= 1;
            },
            |body| {
                let len = body.len();
                body[len - 1] ^= 1;
            },
        ] {
            assert_eq!(
                decrypt(&with_seipd(&mutate), b"password", false).unwrap_err(),
                Error::CorruptData
            );
        }

        // Malformed inner plaintext: no literal packet, unexpected packet and
        // padding in the frozen V4 path.
        let empty_inner = v6_parts_with(
            b"password",
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            salted_s2k(),
            &[],
        );
        assert_eq!(
            decrypt(&repackage(&empty_inner), b"password", false).unwrap_err(),
            Error::CorruptData
        );
        let invalid_inner = packet(99, b"unknown");
        let parts_invalid = v6_parts_with(
            b"password",
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            salted_s2k(),
            &invalid_inner,
        );
        assert_eq!(
            decrypt(&repackage(&parts_invalid), b"password", false).unwrap_err(),
            Error::CorruptData
        );

        // Malformed outer framing is rejected.
        let mut bad_framing = message.clone();
        bad_framing.pop();
        assert_eq!(
            decrypt(&bad_framing, b"password", false).unwrap_err(),
            Error::CorruptData
        );
        assert_eq!(
            decrypt(&[0xff, 0xff], b"password", false).unwrap_err(),
            Error::CorruptData
        );
    }

    #[test]
    fn v6_skesk_expect_notices_use_packet_metadata() {
        let parts = v6_message(b"payload");
        let message = repackage(&parts);
        let wrong = b"expect-cipher-algo=aes128,expect-s2k-mode=3,\
expect-s2k-count=0,expect-s2k-digest-algo=sha256,expect-sess-key=0,\
expect-s2k-cipher-algo=aes128,expect-disable-mdc=0,\
expect-compress-algo=0,expect-unicode-mode=0";
        let (out, notices) = decrypt_with_options(&message, b"password", Some(wrong), false);
        assert_eq!(out.expect("decrypt").data, b"payload");
        assert_eq!(
            notices,
            [
                "pgp_decrypt: unexpected s2k_mode: expected 3 got 1",
                "pgp_decrypt: unexpected use_sess_key: expected 0 got 1",
            ]
        );
        let matching = b"expect-cipher-algo=aes128,expect-s2k-mode=1,\
expect-s2k-count=0,expect-s2k-digest-algo=sha256,expect-sess-key=1,\
expect-s2k-cipher-algo=aes128,expect-disable-mdc=0,\
expect-compress-algo=0,expect-unicode-mode=0";
        let (out, notices) = decrypt_with_options(&message, b"password", Some(matching), false);
        assert_eq!(out.expect("decrypt").data, b"payload");
        assert!(notices.is_empty(), "{notices:?}");
    }

    #[test]
    fn v4_argon2_skesk_round_trips_with_esk_and_without() {
        let inner = literal_inner(b'b', b"argon2 payload");
        for alg in [
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES192,
            SymmetricKeyAlgorithm::AES256,
        ] {
            for use_esk in [true, false] {
                let parts = v4_argon2_parts(b"password", alg, use_esk, &inner);
                let out = decrypt(&repackage(&parts), b"password", false)
                    .unwrap_or_else(|error| panic!("{alg:?} esk={use_esk}: {error:?}"));
                assert_eq!(out.data, b"argon2 payload");
                assert_eq!(
                    decrypt(&repackage(&parts), b"wrong", false).unwrap_err(),
                    Error::CorruptData
                );
            }
        }

        // A v4 Argon2 SKESK also accepts the deprecated SED packet transparently
        // through the frozen V4 data decryptor.
        let s2k = argon2_s2k();
        let derived = s2k
            .derive_key(b"password", SymmetricKeyAlgorithm::AES128.key_size())
            .expect("derive");
        let mut s2k_bytes = Vec::new();
        s2k.to_writer(&mut s2k_bytes).expect("serialize S2K");
        let mut skesk_body = vec![4, 7];
        skesk_body.extend_from_slice(&s2k_bytes);
        let options = super::super::Options {
            cipher: Cipher::Aes128,
            disable_mdc: true,
            ..Default::default()
        };
        let (tag, encrypted) =
            super::super::encrypt_data(b"sed payload", derived.as_ref(), &options, false)
                .expect("encrypt SED");
        assert_eq!(tag, TAG_SED);
        let message = repackage(&[(TAG_SKESK, skesk_body), (TAG_SED, encrypted)]);
        assert_eq!(
            decrypt(&message, b"password", false).expect("SED").data,
            b"sed payload"
        );

        // Argon2 metadata is exposed to expect-* NOTICEs and use_sess_key
        // reflects whether an encrypted session key is present.
        for use_esk in [true, false] {
            let parts =
                v4_argon2_parts(b"password", SymmetricKeyAlgorithm::AES128, use_esk, &inner);
            let message = repackage(&parts);
            let options = if use_esk {
                &b"expect-s2k-mode=4,expect-s2k-count=0,expect-sess-key=1,expect-s2k-cipher-algo=aes128,expect-disable-mdc=0"[..]
            } else {
                &b"expect-s2k-mode=4,expect-s2k-count=0,expect-sess-key=0,expect-s2k-cipher-algo=aes128,expect-disable-mdc=0"[..]
            };
            let (out, notices) = decrypt_with_options(&message, b"password", Some(options), false);
            assert_eq!(out.expect("decrypt").data, b"argon2 payload");
            assert!(notices.is_empty(), "esk={use_esk}: {notices:?}");
            let wrong = if use_esk {
                b"expect-sess-key=0"
            } else {
                b"expect-sess-key=1"
            };
            let (out, notices) = decrypt_with_options(&message, b"password", Some(wrong), false);
            assert_eq!(out.expect("decrypt").data, b"argon2 payload");
            assert_eq!(notices.len(), 1, "{notices:?}");
        }
    }

    #[test]
    fn v4_argon2_rejects_malformed_packets_and_parameters() {
        let inner = literal_inner(b'b', b"payload");
        let parts = v4_argon2_parts(b"password", SymmetricKeyAlgorithm::AES128, true, &inner);
        let message = repackage(&parts);
        assert_eq!(
            decrypt(&message, b"password", false)
                .expect("baseline")
                .data,
            b"payload"
        );

        let with_skesk = |mutate: &dyn Fn(&mut Vec<u8>)| {
            let mut parts = parts.clone();
            mutate(&mut parts[0].1);
            repackage(&parts)
        };

        // Argon2 bounds: t/p 1..=32, m_enc between 3+ceil(log2(p)) and 21.
        for (t, p, m_enc) in [
            (0, 1, 16),
            (1, 0, 16),
            (33, 1, 16),
            (1, 33, 16),
            (1, 1, 2),
            (1, 2, 3),
            (1, 2, 32),
            (1, 32, 7),
            (1, 32, 8),
            (1, 1, 22),
            (1, 1, 255),
        ] {
            let valid = !(t == 0
                || p == 0
                || t > 32
                || p > 32
                || m_enc < 3 + (f32::from(p)).log2().ceil() as u8
                || m_enc > 21);
            if valid {
                continue;
            }
            assert_eq!(
                decrypt(
                    &with_skesk(&|body| {
                        body[19] = t;
                        body[20] = p;
                        body[21] = m_enc;
                    }),
                    b"password",
                    false
                )
                .unwrap_err(),
                Error::CorruptData,
                "t={t} p={p} m={m_enc}"
            );
        }

        // Unsupported SKESK cipher algorithms and truncated Argon2 headers.
        for cipher in [0, 1, 5, 6, 10, 99] {
            assert_eq!(
                decrypt(&with_skesk(&|body| body[1] = cipher), b"password", false).unwrap_err(),
                Error::UnsupportedCipher,
                "cipher {cipher}"
            );
        }
        for len in [0, 1, 2, 3, 4, 15, 21, 22] {
            let mut truncated = parts.clone();
            truncated[0].1.truncate(len);
            let result = decrypt(&repackage(&truncated), b"password", false);
            assert!(
                matches!(
                    result,
                    Err(Error::CorruptData) | Err(Error::UnsupportedCipher)
                ),
                "truncate {len}: {result:?}"
            );
        }
        // Encrypted session key lengths 1..=16 and >=34 are rejected (length
        // zero is the valid no-ESK form and is covered above).
        for extra in [1usize, 2, 16, 17, 33] {
            let mut body = parts[0].1.clone();
            body.truncate(22);
            body.extend(std::iter::repeat_n(0u8, extra));
            let mut bad = parts.clone();
            bad[0].1 = body;
            assert_eq!(
                decrypt(&repackage(&bad), b"password", false).unwrap_err(),
                Error::CorruptData,
                "ESK length {extra}"
            );
        }
        let mut body = parts[0].1.clone();
        body.push(0);
        let mut bad = parts.clone();
        bad[0].1 = body;
        assert_eq!(
            decrypt(&repackage(&bad), b"password", false).unwrap_err(),
            Error::CorruptData
        );

        // Packet order, duplicates, unexpected outer tags and SEIPDv2 are
        // rejected on the v4 Argon2 path; marker packets stay tolerated.
        assert_eq!(
            decrypt(&repackage(&parts[1..]), b"password", false).unwrap_err(),
            Error::CorruptData
        );
        assert_eq!(
            decrypt(&repackage(&parts[..1]), b"password", false).unwrap_err(),
            Error::CorruptData
        );
        assert_eq!(
            decrypt(
                &repackage(&[parts[1].clone(), parts[0].clone()]),
                b"password",
                false
            )
            .unwrap_err(),
            Error::CorruptData
        );
        for tags in [
            vec![parts[0].clone(), parts[0].clone(), parts[1].clone()],
            vec![parts[0].clone(), parts[1].clone(), parts[1].clone()],
        ] {
            assert_eq!(
                decrypt(&repackage(&tags), b"password", false).unwrap_err(),
                Error::CorruptData
            );
        }
        let mut extra = parts.clone();
        extra.insert(0, (TAG_PADDING, vec![0]));
        assert_eq!(
            decrypt(&repackage(&extra), b"password", false).unwrap_err(),
            Error::CorruptData
        );
        let mut marker = vec![(TAG_MARKER, b"PGP".to_vec())];
        marker.extend(parts.clone());
        assert_eq!(
            decrypt(&repackage(&marker), b"password", false)
                .expect("marker")
                .data,
            b"payload"
        );
        // Inner RFC 9580 padding remains rejected on the frozen v4 path.
        let mut padded_inner = inner.clone();
        padded_inner.extend_from_slice(&packet(TAG_PADDING, &[0]));
        let padded = v4_argon2_parts(
            b"password",
            SymmetricKeyAlgorithm::AES128,
            true,
            &padded_inner,
        );
        assert_eq!(
            decrypt(&repackage(&padded), b"password", false).unwrap_err(),
            Error::CorruptData
        );

        // V5 SKESK is explicitly unsupported.
        let mut v5 = parts.clone();
        v5[0].1[0] = 5;
        assert_eq!(
            decrypt(&repackage(&v5), b"password", false).unwrap_err(),
            Error::UnsupportedKeyVersion
        );
    }

    #[test]
    fn v6_skesk_and_v4_argon2_error_precedence_and_bounds() {
        let parts = v6_message(b"payload");
        let with_skesk = |mutate: &dyn Fn(&mut Vec<u8>)| {
            let mut parts = parts.clone();
            mutate(&mut parts[0].1);
            repackage(&parts)
        };

        // Options parsing precedes packet/password validation.
        let mut malformed = v6_message(b"payload");
        malformed[0].1[2] = 6;
        let malformed = repackage(&malformed);
        for password in [&b"password"[..], &b"wrong"[..]] {
            assert_eq!(
                decrypt_with_options(&malformed, password, Some(b"bogus=1"), false)
                    .0
                    .unwrap_err(),
                Error::Argument
            );
            assert_eq!(
                decrypt(&malformed, password, false).unwrap_err(),
                Error::UnsupportedCipher
            );
        }

        // Header validation order: cipher before AEAD/S2K, then AEAD, then S2K
        // length/type/hash/bounds. None of these run the KDF or depend on the
        // supplied passphrase.
        let cipher_first = with_skesk(&|body| {
            body[2] = 6;
            body[3] = 99;
            body[4] = 0;
            body[5] = 2;
            body[6] = 0;
        });
        let aead_before_s2k = with_skesk(&|body| {
            body[2] = 7;
            body[3] = 99;
            body[4] = 0;
            body[5] = 2;
            body[6] = 0;
        });
        let bad_s2k_len = with_skesk(&|body| {
            body[4] = 0;
            body[5] = 2;
        });
        for key in [&cipher_first, &aead_before_s2k, &bad_s2k_len] {
            for password in [&b"password"[..], &b"wrong"[..]] {
                let expected = if std::ptr::eq(key, &cipher_first) {
                    Error::UnsupportedCipher
                } else {
                    Error::CorruptData
                };
                assert_eq!(decrypt(key, password, false).unwrap_err(), expected);
            }
        }
        for (offset, value) in [
            (5usize, 2u8),
            (5, 255),
            (6, 0),
            (6, 2),
            (6, 7),
            (6, 13),
            (6, 15),
        ] {
            let key = with_skesk(&|body| body[offset] = value);
            for password in [&b"password"[..], &b"wrong"[..]] {
                assert_eq!(
                    decrypt(&key, password, false).unwrap_err(),
                    Error::CorruptData,
                    "offset {offset} value {value}"
                );
            }
        }

        // Argon2 SKESK bounds (t/p 1..=32, m_enc in
        // 3+ceil(log2(p))..=21) are checked before key derivation.
        let argon_parts = v6_message_with(
            b"password",
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            argon2_s2k(),
            b'b',
            b"argon2 payload",
        );
        assert_eq!(argon_parts[0].1[4], 20);
        assert_eq!(argon_parts[0].1[5], 4);
        assert_eq!(&argon_parts[0].1[22..25], &[1, 1, 3]);
        let argon_message = repackage(&argon_parts);
        assert_eq!(
            decrypt(&argon_message, b"password", false)
                .expect("argon2 baseline")
                .data,
            b"argon2 payload"
        );
        let with_argon = |mutate: &dyn Fn(&mut Vec<u8>)| {
            let mut parts = argon_parts.clone();
            mutate(&mut parts[0].1);
            repackage(&parts)
        };
        for (offset, value) in [
            (22usize, 0u8),
            (22, 33),
            (23, 0),
            (23, 33),
            (24, 2),
            (24, 22),
            (24, 255),
        ] {
            let key = with_argon(&|body| body[offset] = value);
            for password in [&b"password"[..], &b"wrong"[..]] {
                assert_eq!(
                    decrypt(&key, password, false).unwrap_err(),
                    Error::CorruptData,
                    "Argon2 offset {offset} value {value}"
                );
            }
        }

        // Exact lower memory bound for p=2: m_enc=4 is accepted, m_enc=3 is
        // rejected before the KDF.
        let p2_parts = v6_message_with(
            b"password",
            SymmetricKeyAlgorithm::AES128,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            StringToKey::Argon2 {
                salt: [0x44; 16],
                t: 1,
                p: 2,
                m_enc: 4,
            },
            b'b',
            b"p2 payload",
        );
        assert_eq!(
            decrypt(&repackage(&p2_parts), b"password", false)
                .expect("p=2 m_enc=4")
                .data,
            b"p2 payload"
        );
        let mut too_little_memory = p2_parts;
        too_little_memory[0].1[24] = 3;
        assert_eq!(
            decrypt(&repackage(&too_little_memory), b"password", false).unwrap_err(),
            Error::CorruptData
        );

        // v4 SKESK Argon2 follows the same checks and precedence without
        // changing the frozen v4 parser.
        let inner = literal_inner(b'b', b"payload");
        let v4_parts = v4_argon2_parts(b"password", SymmetricKeyAlgorithm::AES128, true, &inner);
        assert_eq!(&v4_parts[0].1[19..22], &[1, 1, 3]);
        assert_eq!(
            decrypt(&repackage(&v4_parts), b"password", false)
                .expect("v4 argon2 baseline")
                .data,
            b"payload"
        );
        let with_v4 = |mutate: &dyn Fn(&mut Vec<u8>)| {
            let mut parts = v4_parts.clone();
            mutate(&mut parts[0].1);
            repackage(&parts)
        };
        let bad_cipher = with_v4(&|body| {
            body[1] = 5;
            body[19] = 0;
        });
        for password in [&b"password"[..], &b"wrong"[..]] {
            assert_eq!(
                decrypt(&bad_cipher, password, false).unwrap_err(),
                Error::UnsupportedCipher
            );
        }
        let bad_type = with_v4(&|body| {
            body[2] = 3;
            body[19] = 0;
        });
        for password in [&b"password"[..], &b"wrong"[..]] {
            assert_eq!(
                decrypt(&bad_type, password, false).unwrap_err(),
                Error::CorruptData
            );
        }
        for (offset, value) in [
            (19usize, 0u8),
            (19, 33),
            (20, 0),
            (20, 33),
            (21, 2),
            (21, 22),
            (21, 255),
        ] {
            let key = with_v4(&|body| body[offset] = value);
            for password in [&b"password"[..], &b"wrong"[..]] {
                assert_eq!(
                    decrypt(&key, password, false).unwrap_err(),
                    Error::CorruptData,
                    "v4 Argon2 offset {offset} value {value}"
                );
            }
        }
    }

    #[test]
    fn validate_s2k_v6_checks_lengths_hashes_and_argon2_bounds() {
        assert_eq!(validate_s2k_v6(&[0, 8]).unwrap().mode, 0);
        assert_eq!(validate_s2k_v6(&[1, 8]).unwrap_err(), Error::CorruptData);
        assert_eq!(
            validate_s2k_v6(&[1, 8, 1, 2, 3, 4, 5, 6, 7, 8])
                .unwrap()
                .mode,
            1
        );
        let mut iterated = vec![3, 8];
        iterated.extend_from_slice(&[0x11; 8]);
        iterated.push(4);
        let info = validate_s2k_v6(&iterated).unwrap();
        assert_eq!(info.mode, 3);
        assert_eq!(info.digest, 8);
        assert_eq!(info.count, super::super::s2k::decode_count(4) as i32);

        for typ in [2, 5, 99, 100, 110, 255] {
            assert_eq!(
                validate_s2k_v6(&[typ, 8]).unwrap_err(),
                Error::CorruptData,
                "type {typ}"
            );
        }
        for hash in [0, 1, 2, 3, 4, 7, 13, 15, 255] {
            assert_eq!(
                validate_s2k_v6(&[1, hash, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap_err(),
                Error::CorruptData,
                "hash {hash}"
            );
        }
        for short in [0usize, 1, 9] {
            let mut bytes = vec![1, 8, 0, 0, 0, 0, 0, 0, 0, 0];
            bytes.truncate(short);
            assert_eq!(validate_s2k_v6(&bytes).unwrap_err(), Error::CorruptData);
        }
        // Simple S2K is accepted for reading (RFC only forbids generating it).
        assert_eq!(validate_s2k_v6(&[0, 8]).unwrap().count, 0);
        for (t, p, m_enc) in [
            (0, 1, 16),
            (1, 0, 16),
            (33, 1, 16),
            (1, 33, 16),
            (1, 1, 2),
            (1, 2, 3),
            (1, 2, 32),
            (1, 32, 7),
            (1, 32, 8),
        ] {
            if t == 0
                || p == 0
                || t > 32
                || p > 32
                || m_enc < 3 + (f32::from(p)).log2().ceil() as u8
                || m_enc > 21
            {
                let mut spec = vec![4];
                spec.extend_from_slice(&[0x55; 16]);
                spec.extend_from_slice(&[t, p, m_enc]);
                assert_eq!(
                    validate_s2k_v6(&spec).unwrap_err(),
                    Error::CorruptData,
                    "t={t} p={p} m={m_enc}"
                );
            }
        }
        let mut argon = vec![4];
        argon.extend_from_slice(&[0x55; 16]);
        argon.extend_from_slice(&[1, 1, 3]);
        let info = validate_s2k_v6(&argon).unwrap();
        assert_eq!((info.mode, info.count, info.digest), (4, 0, 0));
        argon.push(0);
        assert_eq!(validate_s2k_v6(&argon).unwrap_err(), Error::CorruptData);
    }
}
