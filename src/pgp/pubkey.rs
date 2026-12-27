//! OpenPGP public-key encryption and decryption.
//!
//! contrib's `pgp_pub_encrypt*` / `pgp_pub_decrypt*` only understand RSA and
//! ElGamal. The session-key packet layer here is the same one contrib writes
//! (v3 PKESK, RFC 4880 padding), so messages interoperate in both directions,
//! while the public-key primitives come from rPGP: RSA, ElGamal and the modern
//! ECDH curves (Curve25519, NIST P-256/384/521, brainpool) are supported as a
//! superset.

use ::pgp::composed::{PlainSessionKey, RawSessionKey};
use ::pgp::crypto::sym::SymmetricKeyAlgorithm;
use ::pgp::packet::{PacketHeader, PublicKeyEncryptedSessionKey, PublicSubkey, SecretSubkey};
use ::pgp::ser::Serialize;
use ::pgp::types::{DecryptionKey, EskType, Password, Tag};
use zeroize::Zeroizing;

use super::TAG_PUBENCRYPTED_SESSKEY;
use super::cipher::Cipher;
use super::elgamal;
use super::key::{self, Material, Subkey};
use super::packet;
use super::{Decrypted, Error, Inner, Session};
use crate::random;

/// `S2K` defaults retained by contrib's context for public-key messages.
const DEFAULT_S2K_MODE: u8 = 3;
const DEFAULT_S2K_DIGEST: u8 = 2;

fn public_subkey(body: &[u8]) -> Result<PublicSubkey, Error> {
    let header = PacketHeader::new_fixed(Tag::PublicSubkey, body.len() as u32);
    PublicSubkey::try_from_reader(header, body).map_err(|_| Error::CorruptKey)
}

fn secret_subkey(body: &[u8]) -> Result<SecretSubkey, Error> {
    let header = PacketHeader::new_fixed(Tag::SecretSubkey, body.len() as u32);
    SecretSubkey::try_from_reader(header, body).map_err(|_| Error::CorruptKey)
}

/// `pgp_pub_encrypt*()`.
pub(crate) fn encrypt(
    data: &[u8],
    key: &[u8],
    options_text: Option<&[u8]>,
    text_mode: bool,
) -> Result<Vec<u8>, Error> {
    let (options, _) = super::parse_options(options_text)?;
    let subkey = key::encryption_subkey(key, false)?;

    let session_key = Zeroizing::new(random::strong_random(options.cipher.key_size()));
    let body = match &subkey.key.material {
        Material::Elgamal { p, g, y } => elgamal::encrypt_pkesk(
            &subkey.key.key_id,
            p,
            g,
            y,
            options.cipher.code(),
            &session_key,
        )?,
        _ => {
            let public = public_subkey(&subkey.body)?;
            let raw = RawSessionKey::from(session_key.clone());
            let algorithm = SymmetricKeyAlgorithm::from(options.cipher.code());
            let pkesk = PublicKeyEncryptedSessionKey::from_session_key_v3(
                rand::thread_rng(),
                &raw,
                algorithm,
                &public,
                false,
            )
            .map_err(|_| Error::CorruptData)?;

            // `Serialize::to_bytes()` writes the packet body; re-frame it with
            // contrib's writer so the length encoding matches the rest.
            pkesk.to_bytes().map_err(|_| Error::CorruptData)?
        }
    };

    let (tag, encrypted) = super::encrypt_data(data, &session_key, &options, text_mode)?;

    let mut out = Vec::with_capacity(body.len() + encrypted.len() + 16);
    packet::write_packet(&mut out, TAG_PUBENCRYPTED_SESSKEY, &body);
    packet::write_packet(&mut out, tag, &encrypted);
    Ok(out)
}

/// The key ID and algorithm of a v3 PKESK packet.
fn pkesk_header(body: &[u8]) -> Result<([u8; 8], u8), Error> {
    if body.first() != Some(&3) {
        return Err(Error::CorruptData);
    }
    let key_id = body
        .get(1..9)
        .ok_or(Error::CorruptData)?
        .try_into()
        .expect("8 bytes");
    let algorithm = *body.get(9).ok_or(Error::CorruptData)?;
    Ok((key_id, algorithm))
}

fn algorithm_matches_key(pkesk: u8, key: u8) -> bool {
    match pkesk {
        1 | 2 => key == 1 || key == 2,
        key::ALG_ELGAMAL_ENCRYPT => key == key::ALG_ELGAMAL_ENCRYPT,
        key::ALG_ECDH => key == key::ALG_ECDH,
        _ => false,
    }
}

/// `pgp_expect_packet_end()`: the PKESK body must end right after the
/// algorithm-specific MPI(s) (and, for ECDH, the wrapped session key).
///
/// rPGP's parser tolerates trailing bytes, contrib's does not.
fn expect_pkesk_end(body: &[u8], algorithm: u8) -> Result<(), Error> {
    fn mpi_size(rest: &[u8]) -> Result<usize, Error> {
        let bits = u16::from_be_bytes(
            rest.get(..2)
                .ok_or(Error::CorruptData)?
                .try_into()
                .expect("2 bytes"),
        ) as usize;
        Ok(2 + bits.div_ceil(8))
    }

    // Version, key ID and algorithm.
    let mut pos = 10;
    let mpis = match algorithm {
        16 => 2,
        1 | 2 | 18 => 1,
        _ => return Err(Error::UnknownPubAlgo),
    };
    for _ in 0..mpis {
        let rest = body.get(pos..).ok_or(Error::CorruptData)?;
        pos += mpi_size(rest)?;
    }
    if algorithm == key::ALG_ECDH {
        let len = usize::from(*body.get(pos).ok_or(Error::CorruptData)?);
        pos += 1 + len;
    }
    if pos == body.len() {
        Ok(())
    } else {
        Err(Error::CorruptData)
    }
}

fn decrypt_session_key(
    body: &[u8],
    subkey: &Subkey,
    password: Option<&[u8]>,
) -> Result<(Cipher, Zeroizing<Vec<u8>>), Error> {
    let (key_id, algorithm) = pkesk_header(body)?;
    if key_id != [0u8; 8] && key_id != subkey.key.key_id {
        return Err(Error::WrongKey);
    }

    match algorithm {
        // contrib's `pgp_parse_pubenc_sesskey()` switch: ElGamal, RSA encrypt
        // and RSA encrypt+sign. Algorithm 3 (RSA sign) is rejected there even
        // though it is a valid key algorithm. ECDH is our extension.
        1 | 2 | 16 | 18 => {}
        _ => return Err(Error::UnknownPubAlgo),
    }
    if !algorithm_matches_key(algorithm, subkey.key.algorithm) {
        return Err(Error::WrongKey);
    }

    // rPGP intentionally leaves ElGamal unimplemented, so the two MPIs are
    // decrypted with our own arithmetic and EME-PKCS1-v1_5 handling.
    if algorithm == key::ALG_ELGAMAL_ENCRYPT {
        let secret = key::elgamal_secret(&subkey.body, password)?;
        let (cipher_code, key) = elgamal::decrypt_pkesk(&secret.p, &secret.x, body)?;
        let cipher = Cipher::from_code(cipher_code)?;
        return Ok((cipher, key));
    }

    // RSA is decrypted here too: contrib allows any session key up to 32
    // bytes, while rPGP insists that its length matches the cipher and would
    // reject a crafted message contrib reports as `Session key too big`.
    if matches!(algorithm, key::ALG_RSA_ENCRYPT_SIGN | key::ALG_RSA_ENCRYPT) {
        let secret = key::rsa_secret(&subkey.body, password)?;
        let (cipher_code, key) = elgamal::decrypt_rsa_pkesk(&secret.n, &secret.d, body)?;
        let cipher = Cipher::from_code(cipher_code)?;
        return Ok((cipher, key));
    }

    // ECDH (algorithm 18) goes through rPGP.
    let header = PacketHeader::new_fixed(Tag::PublicKeyEncryptedSessionKey, body.len() as u32);
    let pkesk = PublicKeyEncryptedSessionKey::try_from_reader(header, body)
        .map_err(|_| Error::CorruptData)?;
    let values = match &pkesk {
        PublicKeyEncryptedSessionKey::V3 { values, .. } => values,
        _ => return Err(Error::CorruptData),
    };
    if pkesk.algorithm().ok().map(u8::from) != Some(algorithm) {
        return Err(Error::CorruptData);
    }

    let secret = secret_subkey(&subkey.body)?;
    if secret.secret_params().is_encrypted() && password.is_none() {
        return Err(Error::NeedSecretPassword);
    }
    let password = Password::from(password.unwrap_or_default());
    let plain = secret
        .decrypt(&password, values, EskType::V3_4)
        .map_err(|err| match err {
            // A wrong password that still parses as key material fails the
            // checksum; contrib reports that as a corrupt key packet, while
            // unparsable garbage is plain corrupt data.
            ::pgp::errors::Error::ChecksumMissmatch { .. }
            | ::pgp::errors::Error::Sha1HashCollision { .. } => Error::CorruptKey,
            _ => Error::CorruptData,
        })?
        .map_err(|_| Error::WrongKey)?;

    let PlainSessionKey::V3_4 { sym_alg, ref key } = plain else {
        return Err(Error::CorruptData);
    };
    let cipher = Cipher::from_code(u8::from(sym_alg)).map_err(|_| Error::UnsupportedCipher)?;
    let key = Zeroizing::new(key.as_ref().to_vec());
    if key.len() > 32 {
        return Err(Error::PgpKeyTooBig);
    }
    expect_pkesk_end(body, algorithm)?;
    Ok((cipher, key))
}

/// `pgp_pub_decrypt*()`.
pub(crate) fn decrypt(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options_text: Option<&[u8]>,
    text_mode: bool,
    notice: &mut dyn FnMut(&str),
) -> Result<Decrypted, Error> {
    let (options, expect) = super::parse_options(options_text)?;
    let subkey = key::encryption_subkey(key, true)?;

    let packets = packet::parse_packets(data)?;
    let mut session: Option<Session> = None;
    let mut result: Option<Inner> = None;
    let mut data_was_sed = false;

    for packet in packets {
        match packet.tag {
            super::TAG_MARKER => {}
            TAG_PUBENCRYPTED_SESSKEY => {
                // contrib tries every PKESK it sees; the last one wins.
                let (cipher, key) = decrypt_session_key(&packet.body, &subkey, password)?;
                session = Some(Session {
                    cipher,
                    key,
                    s2k_mode: DEFAULT_S2K_MODE,
                    s2k_count: -1,
                    s2k_cipher: Cipher::Aes128,
                    s2k_digest: DEFAULT_S2K_DIGEST,
                    use_sess_key: false,
                });
            }
            super::TAG_SKESK => {
                if session.is_some() {
                    // contrib skips the packet without consuming its body, so
                    // the next header is read from inside it and fails.
                    return Err(Error::CorruptData);
                }
                // A symmetric session key before the public-key one is parsed
                // with the empty passphrase contrib has in this code path.
                session = Some(super::parse_skesk(&packet.body, b"")?);
            }
            super::TAG_SEIPD | super::TAG_SED => {
                if session.is_none() || result.is_some() {
                    return Err(Error::CorruptData);
                }
                data_was_sed = packet.tag == super::TAG_SED;
                let session = session.as_ref().expect("checked above");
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

    let Some(session) = session.as_ref() else {
        return Err(Error::CorruptData);
    };
    let Some(result) = result else {
        return Err(Error::CorruptData);
    };

    super::finish_decrypt(&options, &expect, session, result, data_was_sed, notice)
}
