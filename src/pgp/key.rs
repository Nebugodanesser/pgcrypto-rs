//! OpenPGP key packets: parsing and key IDs.
//!
//! This is a port of the parts of contrib's `pgp-pubkey.c` and `pgp-info.c`
//! that do not need public-key cryptography: locating the encryption subkey in
//! a key block, parsing the RSA/ElGamal/DSA public parameters, and computing
//! the V4 key ID (the low 64 bits of the SHA-1 fingerprint).
//!
//! The ECDH/ECDSA/EdDSA key material is parsed too, so that modern keys can be
//! used as a superset of contrib, which only understands RSA, ElGamal and DSA.

use sha1::{Digest, Sha1};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::Error;
use super::cipher::{Cfb, Cipher};
use super::packet::{Packet, parse_packets};
use super::s2k::{self, Hash, Mode};

pub(crate) const TAG_PUBENCRYPTED_SESSKEY: u8 = 1;
pub(crate) const TAG_SIGNATURE: u8 = 2;
pub(crate) const TAG_SYMENCRYPTED_SESSKEY: u8 = 3;
pub(crate) const TAG_SECRET_KEY: u8 = 5;
pub(crate) const TAG_PUBLIC_KEY: u8 = 6;
pub(crate) const TAG_SECRET_SUBKEY: u8 = 7;
pub(crate) const TAG_SYMENCRYPTED_DATA: u8 = 9;
pub(crate) const TAG_MARKER: u8 = 10;
pub(crate) const TAG_TRUST: u8 = 12;
pub(crate) const TAG_USER_ID: u8 = 13;
pub(crate) const TAG_PUBLIC_SUBKEY: u8 = 14;
pub(crate) const TAG_USER_ATTR: u8 = 17;
pub(crate) const TAG_SYMENCRYPTED_DATA_MDC: u8 = 18;
pub(crate) const TAG_PRIV_61: u8 = 61;

pub(crate) const ALG_RSA_ENCRYPT_SIGN: u8 = 1;
pub(crate) const ALG_RSA_ENCRYPT: u8 = 2;
pub(crate) const ALG_RSA_SIGN: u8 = 3;
pub(crate) const ALG_ELGAMAL_ENCRYPT: u8 = 16;
pub(crate) const ALG_DSA: u8 = 17;
pub(crate) const ALG_ECDH: u8 = 18;
pub(crate) const ALG_ECDSA: u8 = 19;
pub(crate) const ALG_EDDSA: u8 = 22;
pub(crate) const ALG_X25519: u8 = 25;
pub(crate) const ALG_X448: u8 = 26;
pub(crate) const ALG_ED25519: u8 = 27;
pub(crate) const ALG_ED448: u8 = 28;

const ALG_ED25519_KEY_LEN: usize = 32;
const ALG_X25519_KEY_LEN: usize = 32;
const ALG_ED448_KEY_LEN: usize = 57;
const ALG_X448_KEY_LEN: usize = 56;

/// Public parameters of an encryption-capable key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Material {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Elgamal {
        p: Vec<u8>,
        g: Vec<u8>,
        y: Vec<u8>,
    },
    Ecdh {
        oid: Vec<u8>,
        point: Vec<u8>,
        kdf_hash: u8,
        kdf_cipher: u8,
    },
    /// Signing-only material; parsed so that key IDs work, never used to
    /// encrypt.
    Dsa {
        p: Vec<u8>,
        q: Vec<u8>,
        g: Vec<u8>,
        y: Vec<u8>,
    },
    Ecdsa {
        oid: Vec<u8>,
        point: Vec<u8>,
    },
    Eddsa {
        oid: Vec<u8>,
        point: Vec<u8>,
    },
    /// RFC 9580 v6 raw curve keys.
    X25519(Vec<u8>),
    X448(Vec<u8>),
    Ed25519(Vec<u8>),
    Ed448(Vec<u8>),
}

/// Fingerprint bytes; the variant identifies the key version (V4 = SHA-1,
/// V6 = SHA-256). Frozen V4 callers only ever see `V4`, the internal V6-only
/// helpers only ever see `V6`, and the unified SQL 2.4 API selects the parser
/// from the input key version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KeyFingerprint {
    V4([u8; 20]),
    V6([u8; 32]),
}

impl KeyFingerprint {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::V4(bytes) => bytes,
            Self::V6(bytes) => bytes,
        }
    }

    pub(crate) fn as_v4(&self) -> Option<&[u8; 20]> {
        match self {
            Self::V4(bytes) => Some(bytes),
            Self::V6(_) => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PublicKey {
    pub(crate) algorithm: u8,
    pub(crate) key_id: [u8; 8],
    pub(crate) fingerprint: KeyFingerprint,
    /// Key creation timestamp (seconds since the Unix epoch).
    pub(crate) created_at: u32,
    /// Length of the public part inside the packet body. Used to rebuild a
    /// public key packet from a secret key packet for verification.
    pub(crate) public_len: usize,
    pub(crate) can_encrypt: bool,
    pub(crate) material: Material,
}

/// The value `pgp_key_id()` reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KeyId {
    /// A concrete key ID; all zeroes means "any key" and is rendered ANYKEY.
    Key([u8; 8]),
    /// The data is encrypted to a symmetric key (SKESK packet).
    Symmetric,
}

impl KeyId {
    /// `print_key()` and the ANYKEY/SYMKEY constants from `pgp-info.c`.
    pub(crate) fn as_text(self) -> String {
        match self {
            Self::Key(bytes) if bytes == [0; 8] => "ANYKEY".to_owned(),
            Self::Key(bytes) => bytes.iter().map(|b| format!("{b:02X}")).collect(),
            Self::Symmetric => "SYMKEY".to_owned(),
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn byte(&mut self) -> Result<u8, Error> {
        let byte = *self.data.get(self.pos).ok_or(Error::CorruptData)?;
        self.pos += 1;
        Ok(byte)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(len).ok_or(Error::CorruptData)?;
        let slice = self.data.get(self.pos..end).ok_or(Error::CorruptData)?;
        self.pos = end;
        Ok(slice)
    }

    /// `pgp_mpi_read()`: a 2-byte bit count followed by that many bits.
    fn mpi(&mut self) -> Result<Vec<u8>, Error> {
        let bits = u16::from_be_bytes(self.bytes(2)?.try_into().expect("2 bytes")) as usize;
        Ok(self.bytes(bits.div_ceil(8))?.to_vec())
    }

    fn oid(&mut self) -> Result<Vec<u8>, Error> {
        let len = self.byte()? as usize;
        Ok(self.bytes(len)?.to_vec())
    }

    fn rest(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }
}

fn parse_material(
    reader: &mut Reader<'_>,
    algorithm: u8,
    allow_v6_curves: bool,
) -> Result<(Material, bool), Error> {
    Ok(match algorithm {
        ALG_RSA_ENCRYPT_SIGN | ALG_RSA_ENCRYPT | ALG_RSA_SIGN => {
            let n = reader.mpi()?;
            let e = reader.mpi()?;
            (Material::Rsa { n, e }, algorithm != ALG_RSA_SIGN)
        }
        ALG_ELGAMAL_ENCRYPT => {
            let p = reader.mpi()?;
            let g = reader.mpi()?;
            let y = reader.mpi()?;
            (Material::Elgamal { p, g, y }, true)
        }
        ALG_DSA => {
            let p = reader.mpi()?;
            let q = reader.mpi()?;
            let g = reader.mpi()?;
            let y = reader.mpi()?;
            (Material::Dsa { p, q, g, y }, false)
        }
        ALG_ECDH => {
            let oid = reader.oid()?;
            let point = reader.mpi()?;
            let kdf_len = reader.byte()? as usize;
            if kdf_len != 3 {
                return Err(Error::CorruptData);
            }
            let kdf = reader.bytes(3)?;
            if kdf[0] != 1 {
                return Err(Error::CorruptData);
            }
            (
                Material::Ecdh {
                    oid,
                    point,
                    kdf_hash: kdf[1],
                    kdf_cipher: kdf[2],
                },
                true,
            )
        }
        ALG_ECDSA => {
            let oid = reader.oid()?;
            let point = reader.mpi()?;
            (Material::Ecdsa { oid, point }, false)
        }
        ALG_EDDSA => {
            let oid = reader.oid()?;
            let point = reader.mpi()?;
            (Material::Eddsa { oid, point }, false)
        }
        ALG_X25519 if allow_v6_curves => (
            Material::X25519(reader.bytes(ALG_X25519_KEY_LEN)?.to_vec()),
            true,
        ),
        ALG_X448 if allow_v6_curves => (
            Material::X448(reader.bytes(ALG_X448_KEY_LEN)?.to_vec()),
            true,
        ),
        ALG_ED25519 if allow_v6_curves => (
            Material::Ed25519(reader.bytes(ALG_ED25519_KEY_LEN)?.to_vec()),
            false,
        ),
        ALG_ED448 if allow_v6_curves => (
            Material::Ed448(reader.bytes(ALG_ED448_KEY_LEN)?.to_vec()),
            false,
        ),
        _ => return Err(Error::UnknownPubAlgo),
    })
}

/// Parse the public part of a V4 key or subkey packet body.
///
/// The secret part, if any, is ignored: the caller only needs the public
/// parameters and the key ID.
pub(crate) fn parse_public(body: &[u8]) -> Result<PublicKey, Error> {
    let mut reader = Reader::new(body);

    if reader.byte()? != 4 {
        return Err(Error::NotV4Key);
    }
    // Creation time; included in the fingerprint material.
    let created_at = u32::from_be_bytes(
        reader
            .bytes(4)?
            .try_into()
            .expect("4-byte key creation timestamp"),
    );
    let algorithm = reader.byte()?;

    let (material, can_encrypt) = parse_material(&mut reader, algorithm, false)?;

    let public_len = reader.pos;
    let fingerprint = compute_fingerprint(body, public_len);
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&fingerprint[12..20]);

    Ok(PublicKey {
        algorithm,
        key_id,
        fingerprint: KeyFingerprint::V4(fingerprint),
        created_at,
        public_len,
        can_encrypt,
        material,
    })
}

/// Parse the public part of an RFC 9580 v6 key or subkey packet body.
///
/// A v6 key carries an explicit four-octet public-material length after the
/// algorithm identifier. The secret part of a secret key packet, if any, is
/// ignored.
pub(crate) fn parse_public_v6(body: &[u8]) -> Result<PublicKey, Error> {
    let mut reader = Reader::new(body);

    if reader.byte()? != 6 {
        return Err(Error::NotV6Key);
    }
    let created_at = u32::from_be_bytes(
        reader
            .bytes(4)?
            .try_into()
            .expect("4-byte key creation timestamp"),
    );
    let algorithm = reader.byte()?;
    let material_len = u32::from_be_bytes(
        reader
            .bytes(4)?
            .try_into()
            .expect("4-byte v6 material length"),
    ) as usize;
    if material_len == 0 {
        return Err(Error::CorruptData);
    }
    let material_bytes = reader.bytes(material_len)?;
    let public_len = reader.pos;
    u32::try_from(public_len).map_err(|_| Error::CorruptData)?;

    let mut material_reader = Reader::new(material_bytes);
    let (material, can_encrypt) = parse_material(&mut material_reader, algorithm, true)?;
    if !material_reader.rest().is_empty() {
        return Err(Error::CorruptData);
    }

    let fingerprint = compute_fingerprint_v6(body, public_len)?;
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&fingerprint[..8]);

    Ok(PublicKey {
        algorithm,
        key_id,
        fingerprint: KeyFingerprint::V6(fingerprint),
        created_at,
        public_len,
        can_encrypt,
        material,
    })
}

/// The V4 fingerprint: `0x99 || len16` over the public packet body, then
/// SHA-1. `calc_key_id()` is its last eight bytes.
fn compute_fingerprint(body: &[u8], public_len: usize) -> [u8; 20] {
    let len = public_len as u16;
    let mut digest = Sha1::new();
    digest.update([0x99, (len >> 8) as u8, (len & 0xff) as u8]);
    digest.update(&body[..public_len]);
    digest.finalize().into()
}

/// The V6 fingerprint: SHA-256 over `0x9B || len32 || public key packet
/// body`. The V6 key ID is its high 64 bits.
fn compute_fingerprint_v6(body: &[u8], public_len: usize) -> Result<[u8; 32], Error> {
    let len = u32::try_from(public_len).map_err(|_| Error::CorruptData)?;
    let mut digest = Sha256::new();
    digest.update([0x9b]);
    digest.update(len.to_be_bytes());
    digest.update(body.get(..public_len).ok_or(Error::CorruptData)?);
    Ok(digest.finalize().into())
}

fn read_pubenc_keyid(body: &[u8]) -> Result<[u8; 8], Error> {
    body.strip_prefix(&[3])
        .ok_or(Error::CorruptData)?
        .get(..8)
        .map(|bytes| bytes.try_into().expect("8 bytes"))
        .ok_or(Error::CorruptData)
}

/// `pgp_get_keyid()`: locate a key ID in either a key block or an encrypted
/// message.
pub(crate) fn key_id(data: &[u8]) -> Result<KeyId, Error> {
    let packets = parse_packets(data)?;
    let mut got_main_key = false;
    let mut got_pub_key = 0usize;
    let mut got_pubenc_key = 0usize;
    let mut got_symenc_key = 0usize;
    let mut found = None;

    for Packet { tag, body } in packets {
        match tag {
            TAG_SECRET_KEY | TAG_PUBLIC_KEY => {
                if got_main_key {
                    return Err(Error::MultipleKeys);
                }
                got_main_key = true;
            }
            TAG_SECRET_SUBKEY | TAG_PUBLIC_SUBKEY => {
                let key = parse_public(&body)?;
                if key.can_encrypt {
                    got_pub_key += 1;
                    found = Some(KeyId::Key(key.key_id));
                }
            }
            TAG_PUBENCRYPTED_SESSKEY => {
                got_pubenc_key += 1;
                found = Some(KeyId::Key(read_pubenc_keyid(&body)?));
            }
            TAG_SYMENCRYPTED_SESSKEY => {
                got_symenc_key += 1;
            }
            TAG_SYMENCRYPTED_DATA | TAG_SYMENCRYPTED_DATA_MDC => break,
            TAG_SIGNATURE | TAG_MARKER | TAG_TRUST | TAG_USER_ID | TAG_USER_ATTR | TAG_PRIV_61 => {}
            _ => return Err(Error::CorruptData),
        }
    }

    if got_pub_key > 0 && got_pubenc_key > 0 {
        return Err(Error::CorruptData);
    }
    if got_pub_key > 1 || got_pubenc_key > 1 {
        return Err(Error::MultipleKeys);
    }
    if got_pubenc_key > 0 || got_pub_key > 0 {
        return Ok(found.expect("a key was found"));
    }
    if got_symenc_key > 0 {
        return Ok(KeyId::Symmetric);
    }
    Err(Error::NoUsableKey)
}

/// The key packet versions seen while scanning a key block or keyring.
///
/// The scan is deliberately lenient: packet framing errors and missing body
/// bytes leave the profile `Unknown` so callers can preserve their existing
/// error precedence (for example, parsing trust anchors before reporting a
/// corrupt key).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KeyVersionProfile {
    V4,
    V6,
    V5,
    MixedV4V6,
    Unknown,
}

pub(crate) fn key_version_profile(data: &[u8]) -> KeyVersionProfile {
    let Ok(packets) = parse_packets(data) else {
        return KeyVersionProfile::Unknown;
    };
    let mut saw_v4 = false;
    let mut saw_v6 = false;
    let mut saw_v5 = false;
    for packet in &packets {
        if !matches!(
            packet.tag,
            TAG_SECRET_KEY | TAG_PUBLIC_KEY | TAG_SECRET_SUBKEY | TAG_PUBLIC_SUBKEY
        ) {
            continue;
        }
        match packet.body.first() {
            Some(4) => saw_v4 = true,
            Some(6) => saw_v6 = true,
            Some(5) => saw_v5 = true,
            _ => {}
        }
    }
    if saw_v5 {
        KeyVersionProfile::V5
    } else if saw_v4 && saw_v6 {
        KeyVersionProfile::MixedV4V6
    } else if saw_v6 {
        KeyVersionProfile::V6
    } else if saw_v4 {
        KeyVersionProfile::V4
    } else {
        KeyVersionProfile::Unknown
    }
}

/// Unified SQL 2.4 `pgp_key_id()`: dispatch V4 and V6 key blocks by inspecting
/// the key packet version.
///
/// V5 keys are rejected explicitly, mixed V4/V6 keyrings are rejected as
/// ambiguous, and every other input keeps the frozen V4 path (including
/// PKESK/SKESK message inspection and the existing V3 error semantics).
pub(crate) fn key_id_unified(data: &[u8]) -> Result<KeyId, Error> {
    match key_version_profile(data) {
        KeyVersionProfile::V6 => key_id_v6(data),
        KeyVersionProfile::V5 => Err(Error::UnsupportedKeyVersion),
        KeyVersionProfile::MixedV4V6 => Err(Error::MixedKeyVersions),
        KeyVersionProfile::V4 | KeyVersionProfile::Unknown => key_id(data),
    }
}

/// Internal V6-only `key_id` helper used by the unified SQL 2.4 dispatcher.
///
/// Message inspection (PKESK/SKESK) is deliberately not part of SQL 2.4:
/// those packet types are rejected rather than interpreted when the input is
/// dispatched to V6. V4 and V5 key blocks are rejected with `NotV6Key`.
pub(crate) fn key_id_v6(data: &[u8]) -> Result<KeyId, Error> {
    let packets = parse_packets(data)?;
    let mut got_main_key = false;
    let mut got_pub_key = 0usize;
    let mut found = None;

    for Packet { tag, body } in packets {
        match tag {
            TAG_SECRET_KEY | TAG_PUBLIC_KEY => {
                if got_main_key {
                    return Err(Error::MultipleKeys);
                }
                got_main_key = true;
                let key = parse_public_v6(&body)?;
                if tag == TAG_PUBLIC_KEY && key.public_len != body.len() {
                    return Err(Error::CorruptData);
                }
            }
            TAG_SECRET_SUBKEY | TAG_PUBLIC_SUBKEY => {
                let key = parse_public_v6(&body)?;
                if tag == TAG_PUBLIC_SUBKEY && key.public_len != body.len() {
                    return Err(Error::CorruptData);
                }
                if key.can_encrypt {
                    got_pub_key += 1;
                    found = Some(KeyId::Key(key.key_id));
                }
            }
            TAG_SIGNATURE | TAG_MARKER | TAG_TRUST | TAG_USER_ID | TAG_USER_ATTR | TAG_PRIV_61 => {}
            TAG_PUBENCRYPTED_SESSKEY
            | TAG_SYMENCRYPTED_SESSKEY
            | TAG_SYMENCRYPTED_DATA
            | TAG_SYMENCRYPTED_DATA_MDC => return Err(Error::UnexpectedPacket),
            _ => return Err(Error::CorruptData),
        }
    }

    if got_pub_key > 1 {
        return Err(Error::MultipleKeys);
    }
    if got_pub_key > 0 {
        return Ok(found.expect("a key was found"));
    }
    Err(Error::NoUsableKey)
}

/// A subkey packet selected for public-key encryption or decryption.
pub(crate) struct Subkey {
    pub(crate) body: Zeroizing<Vec<u8>>,
    pub(crate) key: PublicKey,
}

/// `internal_read_key()`: find the single encryption subkey.
///
/// `secret` selects the mode contrib uses for `pgp_pub_encrypt` (public
/// subkeys only) or `pgp_pub_decrypt` (secret subkeys only). The main key is
/// skipped, matching contrib: it is assumed to be for signing.
pub(crate) fn encryption_subkey(data: &[u8], secret: bool) -> Result<Subkey, Error> {
    let packets = parse_packets(data)?;
    let mut got_main_key = false;
    let mut found: Option<Subkey> = None;

    for Packet { tag, body } in packets {
        match tag {
            TAG_SECRET_KEY | TAG_PUBLIC_KEY => {
                if got_main_key {
                    return Err(Error::MultipleKeys);
                }
                got_main_key = true;
                continue;
            }
            TAG_PUBLIC_SUBKEY | TAG_SECRET_SUBKEY => {
                let is_secret = tag == TAG_SECRET_SUBKEY;
                if is_secret != secret {
                    return Err(if secret {
                        Error::ExpectSecretKey
                    } else {
                        Error::ExpectPublicKey
                    });
                }
                let key = parse_public(&body)?;
                if key.can_encrypt {
                    if found.is_some() {
                        return Err(Error::MultipleSubkeys);
                    }
                    found = Some(Subkey { body, key });
                }
            }
            TAG_SIGNATURE | TAG_MARKER | TAG_TRUST | TAG_USER_ID | TAG_USER_ATTR | TAG_PRIV_61 => {}
            _ => return Err(Error::UnexpectedPacket),
        }
    }

    found.ok_or(Error::NoUsableKey)
}

/// An unlocked ElGamal secret key.
pub(crate) struct ElgamalSecret {
    pub(crate) p: Vec<u8>,
    pub(crate) x: Zeroizing<Vec<u8>>,
}

/// An unlocked RSA secret key.
pub(crate) struct RsaSecret {
    pub(crate) n: Vec<u8>,
    pub(crate) d: Zeroizing<Vec<u8>>,
}

/// The secret-key bytes after the hide-type byte: borrowed from the packet for
/// clear keys, decrypted into a fresh buffer for S2K-protected keys.
enum SecretPlain<'a> {
    Borrowed(&'a [u8]),
    Owned(Zeroizing<Vec<u8>>),
}

impl AsRef<[u8]> for SecretPlain<'_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

/// `pgp_mpi_read()` keeping the packet's bit count, which the secret-key
/// checksums cover verbatim.
fn mpi_with_bits(reader: &mut Reader) -> Result<(u16, Zeroizing<Vec<u8>>), Error> {
    let bits = u16::from_be_bytes(reader.bytes(2)?.try_into().expect("2 bytes"));
    let bytes = Zeroizing::new(reader.bytes(bits.div_ceil(8) as usize)?.to_vec());
    Ok((bits, bytes))
}

/// `pgp_mpi_cksum()`: the two bit-count bytes and the value bytes, all
/// summed modulo 2^16.
fn mpi_checksum(bits: u16, value: &[u8]) -> u32 {
    let mut sum = u32::from(bits >> 8) + u32::from(bits & 0xff);
    for &byte in value {
        sum += u32::from(byte);
    }
    sum & 0xffff
}

/// A V4 secret key packet with its protection removed.
struct UnwrappedSecret<'a> {
    algorithm: u8,
    hide_type: u8,
    public: Vec<Vec<u8>>,
    secret: SecretPlain<'a>,
}

/// Skip the public part of a V4 secret key packet, then unwrap its protection.
fn unwrap_secret<'a>(
    body: &'a [u8],
    password: Option<&[u8]>,
) -> Result<UnwrappedSecret<'a>, Error> {
    unwrap_secret_with(body, password, false)
}

/// Like [`unwrap_secret`]. With `cipher_first`, the cipher and S2K header are
/// parsed before checking for a password, so that an unsupported cipher is
/// reported as such even when no password was supplied. Contrib's paths keep
/// the original order (password check first).
fn unwrap_secret_with<'a>(
    body: &'a [u8],
    password: Option<&[u8]>,
    cipher_first: bool,
) -> Result<UnwrappedSecret<'a>, Error> {
    let mut reader = Reader::new(body);
    if reader.byte()? != 4 {
        return Err(Error::NotV4Key);
    }
    reader.bytes(4)?;
    let algorithm = reader.byte()?;
    let public = match algorithm {
        ALG_RSA_ENCRYPT_SIGN | ALG_RSA_ENCRYPT | ALG_RSA_SIGN => (0..2)
            .map(|_| reader.mpi())
            .collect::<Result<Vec<_>, _>>()?,
        ALG_ELGAMAL_ENCRYPT => (0..3)
            .map(|_| reader.mpi())
            .collect::<Result<Vec<_>, _>>()?,
        ALG_DSA => (0..4)
            .map(|_| reader.mpi())
            .collect::<Result<Vec<_>, _>>()?,
        ALG_ECDSA | ALG_EDDSA => vec![reader.oid()?, reader.mpi()?],
        ALG_ECDH => {
            let oid = reader.oid()?;
            let point = reader.mpi()?;
            let kdf_len = reader.byte()? as usize;
            if kdf_len != 3 {
                return Err(Error::CorruptKey);
            }
            let kdf = reader.bytes(3)?;
            if kdf[0] != 1 {
                return Err(Error::CorruptKey);
            }
            vec![oid, point]
        }
        _ => return Err(Error::CorruptKey),
    };

    let hide_type = reader.byte()?;
    let secret = match hide_type {
        0 => SecretPlain::Borrowed(reader.rest()),
        254 | 255 => {
            // Parse the S2K header either before or after the password check.
            // Contrib checks for the password first; the signing validation
            // checks the cipher first so an unsupported cipher is reported
            // even when no password was supplied.
            if cipher_first {
                let cipher = Cipher::from_code(reader.byte()?)?;
                let mode = Mode::from_code(reader.byte()?)?;
                let hash = Hash::from_code(reader.byte()?)?;
                let mut salt = [0u8; 8];
                if mode != Mode::Simple {
                    salt.copy_from_slice(reader.bytes(8)?);
                }
                let count = if mode == Mode::IteratedAndSalted {
                    reader.byte()?
                } else {
                    0
                };
                let Some(password) = password else {
                    return Err(Error::NeedSecretPassword);
                };
                let params = s2k::Params {
                    mode,
                    hash,
                    salt,
                    count,
                };
                let key = s2k::derive(&params, password, cipher.key_size());
                let iv = reader.bytes(cipher.block_size())?.to_vec();
                let mut cfb = Cfb::new_with_iv(cipher, &key, &iv, false)?;
                SecretPlain::Owned(Zeroizing::new(cfb.decrypt(reader.rest())))
            } else {
                let Some(password) = password else {
                    return Err(Error::NeedSecretPassword);
                };
                let cipher = Cipher::from_code(reader.byte()?)?;
                let mode = Mode::from_code(reader.byte()?)?;
                let hash = Hash::from_code(reader.byte()?)?;
                let mut salt = [0u8; 8];
                if mode != Mode::Simple {
                    salt.copy_from_slice(reader.bytes(8)?);
                }
                let count = if mode == Mode::IteratedAndSalted {
                    reader.byte()?
                } else {
                    0
                };

                let params = s2k::Params {
                    mode,
                    hash,
                    salt,
                    count,
                };
                let key = s2k::derive(&params, password, cipher.key_size());
                let iv = reader.bytes(cipher.block_size())?.to_vec();
                let mut cfb = Cfb::new_with_iv(cipher, &key, &iv, false)?;
                SecretPlain::Owned(Zeroizing::new(cfb.decrypt(reader.rest())))
            }
        }
        _ => return Err(Error::CorruptKey),
    };
    Ok(UnwrappedSecret {
        algorithm,
        hide_type,
        public,
        secret,
    })
}

type SecretMpis = Vec<(u16, Zeroizing<Vec<u8>>)>;

fn read_secret_mpis(reader: &mut Reader<'_>, count: usize) -> Result<SecretMpis, Error> {
    (0..count).map(|_| mpi_with_bits(reader)).collect()
}

/// `check_key_cksum()` / `check_key_sha1()`: the digest or 16-bit checksum
/// covers every secret MPI's bit count and value, in packet order.
fn verify_secret(hide_type: u8, reader: &mut Reader<'_>, mpis: &SecretMpis) -> Result<(), Error> {
    if hide_type == 254 {
        let mut digest = Sha1::new();
        for (bits, value) in mpis {
            digest.update(bits.to_be_bytes());
            digest.update(value.as_slice());
        }
        let expected = Zeroizing::new(<[u8; 20]>::from(digest.finalize()));
        if reader.bytes(20)? != expected.as_slice() {
            return Err(Error::CorruptKey);
        }
    } else {
        let sum: u32 = mpis
            .iter()
            .map(|(bits, value)| mpi_checksum(*bits, value.as_slice()))
            .sum();
        let got = u16::from_be_bytes(reader.bytes(2)?.try_into().expect("2 bytes"));
        if got != (sum & 0xffff) as u16 {
            return Err(Error::CorruptKey);
        }
    }
    if !reader.rest().is_empty() {
        return Err(Error::CorruptKey);
    }
    Ok(())
}

/// Why a secret key packet could not be unlocked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SecretError {
    /// The key is protected and no password was supplied.
    NeedPassword,
    /// The key is protected and the supplied password did not unlock it.
    WrongPassword,
    /// The packet uses a cipher this implementation does not support.
    UnsupportedCipher,
    /// The packet is not a structurally valid V4 secret key.
    CorruptKey,
}

fn map_unwrap_error(err: Error) -> SecretError {
    match err {
        Error::NeedSecretPassword => SecretError::NeedPassword,
        Error::UnsupportedCipher => SecretError::UnsupportedCipher,
        _ => SecretError::CorruptKey,
    }
}

/// Validate the protection of a V4 secret key packet and verify its secret
/// material checksum/digest.
///
/// This deliberately runs before rPGP sees the key: rPGP reports every
/// unlock failure as a generic I/O error, while the SQL API promises distinct
/// errors for a missing password, a wrong password, an unsupported cipher and
/// a corrupt packet.
pub(crate) fn validate_secret(body: &[u8], password: Option<&[u8]>) -> Result<(), SecretError> {
    let unwrapped = unwrap_secret_with(body, password, true).map_err(map_unwrap_error)?;
    let count = match unwrapped.algorithm {
        ALG_RSA_ENCRYPT_SIGN | ALG_RSA_ENCRYPT | ALG_RSA_SIGN => 4,
        ALG_DSA | ALG_ELGAMAL_ENCRYPT | ALG_ECDH | ALG_ECDSA | ALG_EDDSA => 1,
        _ => return Err(SecretError::CorruptKey),
    };

    let protected = unwrapped.hide_type != 0;
    let mut reader = Reader::new(unwrapped.secret.as_ref());
    let mpis = read_secret_mpis(&mut reader, count).map_err(|_| {
        if protected {
            SecretError::WrongPassword
        } else {
            SecretError::CorruptKey
        }
    })?;
    verify_secret(unwrapped.hide_type, &mut reader, &mpis).map_err(|_| {
        if protected {
            SecretError::WrongPassword
        } else {
            SecretError::CorruptKey
        }
    })?;
    Ok(())
}

/// `process_secret_key()` for ElGamal: verify the checksum or SHA-1 digest and
/// return the `p` and `x` MPIs. rPGP does not implement ElGamal, so the
/// secret-key protection is unwrapped here.
pub(crate) fn elgamal_secret(body: &[u8], password: Option<&[u8]>) -> Result<ElgamalSecret, Error> {
    let unwrapped = unwrap_secret(body, password)?;
    if unwrapped.algorithm != ALG_ELGAMAL_ENCRYPT {
        return Err(Error::CorruptKey);
    }
    let mut reader = Reader::new(unwrapped.secret.as_ref());
    let mpis = read_secret_mpis(&mut reader, 1)?;
    verify_secret(unwrapped.hide_type, &mut reader, &mpis)?;
    Ok(ElgamalSecret {
        p: unwrapped.public[0].clone(),
        x: mpis.into_iter().next().ok_or(Error::CorruptKey)?.1,
    })
}

/// `process_secret_key()` for RSA: return the modulus and private exponent.
///
/// contrib performs the raw modular exponentiation and checks the session key
/// itself, while rPGP rejects any session key whose length does not match the
/// symmetric cipher. A crafted message with a valid checksum and a too-long
/// key must still fail with contrib's `Session key too big`, so RSA is
/// unwrapped and decrypted here rather than through rPGP's PKESK parser.
pub(crate) fn rsa_secret(body: &[u8], password: Option<&[u8]>) -> Result<RsaSecret, Error> {
    let unwrapped = unwrap_secret(body, password)?;
    if !matches!(
        unwrapped.algorithm,
        ALG_RSA_ENCRYPT_SIGN | ALG_RSA_ENCRYPT | ALG_RSA_SIGN
    ) {
        return Err(Error::CorruptKey);
    }
    let mut reader = Reader::new(unwrapped.secret.as_ref());
    let mpis = read_secret_mpis(&mut reader, 4)?;
    verify_secret(unwrapped.hide_type, &mut reader, &mpis)?;
    Ok(RsaSecret {
        n: unwrapped.public[0].clone(),
        d: mpis.into_iter().next().ok_or(Error::CorruptKey)?.1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSA_PUB: &[u8] = include_bytes!("../../tests/keys/rsa2048.pub.gpg");
    const RSA_SEC: &[u8] = include_bytes!("../../tests/keys/rsa2048.sec.gpg");
    const SIGN_ONLY: &[u8] = include_bytes!("../../tests/keys/signonly.pub.gpg");
    const CV25519: &[u8] = include_bytes!("../../tests/keys/cv25519.pub.gpg");
    const NISTP256: &[u8] = include_bytes!("../../tests/keys/ecdh-nistp256.pub.gpg");
    const NISTP384: &[u8] = include_bytes!("../../tests/keys/ecdh-nistp384.pub.gpg");
    const NISTP521: &[u8] = include_bytes!("../../tests/keys/ecdh-nistp521.pub.gpg");
    const DSA_PUB: &[u8] = include_bytes!("../../tests/keys/dsa2048.pub.gpg");

    fn id(data: &[u8]) -> String {
        key_id(data).unwrap().as_text()
    }

    #[test]
    fn rsa_key_block_reports_the_encryption_subkey() {
        // The primary key is signing-only; the encryption subkey's ID comes
        // from `gpg --list-keys`.
        assert_eq!(id(RSA_PUB), "80D0F0E1A2F8AC9D");
        // Secret key blocks produce the same ID from the public part.
        assert_eq!(id(RSA_SEC), "80D0F0E1A2F8AC9D");
    }

    #[test]
    fn dsa_key_block_reports_no_encryption_key() {
        assert_eq!(key_id(DSA_PUB), Err(Error::NoUsableKey));
    }

    #[test]
    fn rsa_sign_only_key_reports_no_encryption_key() {
        assert_eq!(key_id(SIGN_ONLY), Err(Error::NoUsableKey));
    }

    #[test]
    fn curve25519_keys_are_understood_as_a_superset() {
        assert_eq!(id(CV25519), "E7F7E51628CCC51C");
    }

    #[test]
    fn nist_ecdh_keys_are_understood_as_a_superset() {
        assert_eq!(id(NISTP256), "31E16B9E5015D425");
        assert_eq!(id(NISTP384), "51B8F8D376B8B784");
        assert_eq!(id(NISTP521), "15C1EBDA8510CF26");
    }

    #[test]
    fn symmetric_packets_report_symkey() {
        // A bare SKESK packet: tag 3, version 4, AES-128.
        assert_eq!(key_id(&[0xc3, 2, 4, 7]), Ok(KeyId::Symmetric));
    }

    #[test]
    fn multiple_keys_are_rejected() {
        let mut both = RSA_PUB.to_vec();
        both.extend_from_slice(RSA_PUB);
        assert_eq!(key_id(&both), Err(Error::MultipleKeys));
    }

    #[test]
    fn garbage_is_corrupt_data() {
        assert_eq!(key_id(b"\xde\xad\xbe\xef"), Err(Error::CorruptData));
        assert_eq!(
            key_id(b"\x99\x00\x01\x01\x04\x00\x00\x00\x00\x01"),
            Err(Error::CorruptData)
        );
    }

    const V6_ED25519_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6.pub.gpg");
    const V6_ED25519_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6.sec.gpg");
    const V6_PROTECTED_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-protected.pub.gpg");
    const V6_DIRECT_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-direct.pub.gpg");
    const V6_SIGNSUB_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-signsub.pub.gpg");
    const V6_ED448_PUB: &[u8] = include_bytes!("../../tests/v6/generated/ed448-x448-v6.pub.gpg");
    const V6_SHA384_PUB: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-sha384.pub.gpg");

    fn v6_id(data: &[u8]) -> String {
        key_id_v6(data).unwrap().as_text()
    }

    fn dearmor(text: &str) -> Vec<u8> {
        let mut dearmor = ::pgp::armor::Dearmor::new(text.as_bytes());
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut dearmor, &mut bytes).expect("armor");
        bytes
    }

    /// A minimal single V6 public-key packet (tag 6) with no subkeys.
    fn minimal_v6_key(version: u8, algorithm: u8, material: &[u8]) -> Vec<u8> {
        let mut body = vec![version];
        body.extend_from_slice(&0u32.to_be_bytes());
        body.push(algorithm);
        body.extend_from_slice(&(material.len() as u32).to_be_bytes());
        body.extend_from_slice(material);
        let mut packet = vec![0xC0 | 6];
        if body.len() < 192 {
            packet.push(body.len() as u8);
        } else {
            packet.push(255);
            packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
        }
        packet.extend_from_slice(&body);
        packet
    }

    #[test]
    fn v6_key_id_uses_the_high_64_bits_of_the_encryption_subkey() {
        assert_eq!(v6_id(V6_ED25519_PUB), "EF17768708971326");
        assert_eq!(v6_id(V6_ED25519_SEC), "EF17768708971326");
        assert_eq!(v6_id(V6_PROTECTED_PUB), "0B45E404BFD180F0");
        assert_eq!(v6_id(V6_DIRECT_PUB), "D5CD6C179D09AF6C");
        assert_eq!(v6_id(V6_ED448_PUB), "14679FF4B0E95EFC");
        assert_eq!(v6_id(V6_SHA384_PUB), "FBCE3482A635EAFF");
        // A signing subkey is ignored; the encryption subkey is selected.
        assert_eq!(v6_id(V6_SIGNSUB_PUB), "46AE2BD6DD45F46E");
        let a3 = dearmor(include_str!(
            "../../tests/v6/rfc9580/rfc9580-a3-v6-cert.asc"
        ));
        assert_eq!(v6_id(&a3), "12C83F1E706F6308");
        let a4 = dearmor(include_str!(
            "../../tests/v6/rfc9580/rfc9580-a4-v6-secret.asc"
        ));
        assert_eq!(v6_id(&a4), "12C83F1E706F6308");
        let a5 = dearmor(include_str!(
            "../../tests/v6/rfc9580/rfc9580-a5-v6-secret-locked.asc"
        ));
        assert_eq!(v6_id(&a5), "12C83F1E706F6308");
    }

    #[test]
    fn unified_key_id_dispatches_v4_v6_and_rejects_v5_and_mixed() {
        assert_eq!(
            key_id_unified(RSA_PUB).map(KeyId::as_text),
            Ok("80D0F0E1A2F8AC9D".to_owned())
        );
        assert_eq!(
            key_id_unified(V6_ED25519_PUB).map(KeyId::as_text),
            Ok("EF17768708971326".to_owned())
        );
        // Existing message inspection stays on the V4/Unknown path.
        assert_eq!(key_id_unified(&[0xc3, 2, 4, 7]), Ok(KeyId::Symmetric));
        // Malformed PKESK on the V4/Unknown path still fails in the V4
        // message parser (not as an unexpected V6 packet).
        assert_eq!(key_id_unified(&[0xc1, 2, 3, 0]), Err(Error::CorruptData));
        assert_eq!(key_id_unified(&[0xfc, 1, 0]), Err(Error::CorruptData));

        let v5 = minimal_v6_key(5, ALG_ED25519, &[0u8; 32]);
        assert_eq!(key_id_unified(&v5), Err(Error::UnsupportedKeyVersion));
        let mut mixed = RSA_PUB.to_vec();
        mixed.extend_from_slice(V6_ED25519_PUB);
        assert_eq!(key_id_unified(&mixed), Err(Error::MixedKeyVersions));
        let mut mixed = V6_ED25519_PUB.to_vec();
        mixed.extend_from_slice(RSA_PUB);
        assert_eq!(key_id_unified(&mixed), Err(Error::MixedKeyVersions));
    }

    #[test]
    fn v6_key_id_rejects_v4_v5_and_non_key_packets() {
        for v4 in [RSA_PUB, SIGN_ONLY, DSA_PUB] {
            assert_eq!(key_id_v6(v4), Err(Error::NotV6Key));
        }
        // A structurally valid V6-shaped key with version 5 is still V5.
        let v5 = minimal_v6_key(5, ALG_ED25519, &[0u8; 32]);
        assert_eq!(key_id_v6(&v5), Err(Error::NotV6Key));
        // PKESK and SKESK/SKESK-encrypted messages are rejected, not inspected.
        assert_eq!(key_id_v6(&[0xc1, 2, 3, 0]), Err(Error::UnexpectedPacket));
        assert_eq!(key_id_v6(&[0xc3, 2, 4, 7]), Err(Error::UnexpectedPacket));
        assert_eq!(key_id_v6(&[0xc9, 2, 4, 7]), Err(Error::UnexpectedPacket));
        // Unknown packet tags are corrupt, not silently skipped.
        assert_eq!(key_id_v6(&[0xfc, 1, 0]), Err(Error::CorruptData));
    }

    #[test]
    fn v6_key_id_reports_missing_or_multiple_encryption_keys() {
        let signing_only = minimal_v6_key(6, ALG_ED25519, &[0u8; 32]);
        assert_eq!(key_id_v6(&signing_only), Err(Error::NoUsableKey));
        let unknown_algorithm = minimal_v6_key(6, 99, &[0u8; 32]);
        assert_eq!(key_id_v6(&unknown_algorithm), Err(Error::UnknownPubAlgo));
        let mut keyring = V6_ED25519_PUB.to_vec();
        keyring.extend_from_slice(V6_DIRECT_PUB);
        assert_eq!(key_id_v6(&keyring), Err(Error::MultipleKeys));
        assert_eq!(key_id_v6(b"\xde\xad\xbe\xef"), Err(Error::CorruptData));
    }

    #[test]
    fn v6_public_parser_requires_exact_material_length() {
        let mut packet = minimal_v6_key(6, ALG_ED25519, &[0u8; 32]);
        let body_len = packet[1] as usize;
        // Truncate the 32-byte Ed25519 material to 31 bytes but keep the
        // declared material length, and adjust the packet length.
        let mut body = packet[2..2 + body_len].to_vec();
        body[6..10].copy_from_slice(&32u32.to_be_bytes());
        body.pop();
        let mut truncated = vec![packet[0], body.len() as u8];
        truncated.extend_from_slice(&body);
        let err = parse_public_v6(&body).unwrap_err();
        assert_eq!(err, Error::CorruptData);
        assert_eq!(key_id_v6(&truncated), Err(Error::CorruptData));

        // Material length zero, trailing public-packet bytes, and a bad
        // version.
        let empty = minimal_v6_key(6, ALG_ED25519, &[]);
        assert_eq!(key_id_v6(&empty), Err(Error::CorruptData));
        let mut trailing = packet.clone();
        trailing[1] += 1;
        trailing.push(1);
        assert_eq!(key_id_v6(&trailing), Err(Error::CorruptData));
        let mut body = packet[2..2 + body_len].to_vec();
        body[0] = 4;
        assert_eq!(parse_public_v6(&body).unwrap_err(), Error::NotV6Key);

        // Wrong material size for X25519/X448/Ed448.
        let x25519_short = minimal_v6_key(6, ALG_X25519, &[0u8; 31]);
        assert_eq!(key_id_v6(&x25519_short), Err(Error::CorruptData));
        let x448_short = minimal_v6_key(6, ALG_X448, &[0u8; 55]);
        assert_eq!(key_id_v6(&x448_short), Err(Error::CorruptData));
        let ed448_short = minimal_v6_key(6, ALG_ED448, &[0u8; 56]);
        assert_eq!(key_id_v6(&ed448_short), Err(Error::CorruptData));
        let _ = &mut packet;
    }
}
