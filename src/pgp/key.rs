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
    validate_unwrapped_secret(&unwrapped)
}

fn validate_unwrapped_secret(unwrapped: &UnwrappedSecret<'_>) -> Result<(), SecretError> {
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

/// Whether a V6 secret key packet carries password-protected secret material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum V6SecretProtection {
    Unprotected,
    Encrypted,
}

impl V6SecretProtection {
    pub(crate) fn is_encrypted(self) -> bool {
        matches!(self, Self::Encrypted)
    }
}

fn is_v6_cfb_cipher(code: u8) -> bool {
    matches!(code, 1 | 2 | 3 | 4 | 7 | 8 | 9 | 10 | 11 | 12 | 13)
}

fn is_v6_aead_cipher(code: u8) -> bool {
    matches!(code, 7..=9)
}

fn v6_cipher_block_size(code: u8) -> usize {
    match code {
        1..=4 => 8,
        7..=13 => 16,
        _ => 0,
    }
}

pub(crate) fn v6_aead_nonce_size(code: u8) -> Option<usize> {
    match code {
        1 => Some(16), // EAX
        2 => Some(15), // OCB
        3 => Some(12), // GCM
        _ => None,
    }
}

/// V6 packets must not use MD5, SHA-1 or RIPEMD-160 in an S2K KDF. The
/// remaining supported hashes are the SHA-2/SHA-3 digests verified by rPGP.
pub(crate) fn v6_s2k_hash_supported(code: u8) -> bool {
    matches!(code, 8 | 9 | 10 | 11 | 12 | 14)
}

/// Strict Argon2 S2K parameter bounds shared by V6 secret-key protection and
/// SKESK v6/v4 Argon2 parsing. rPGP caps `t`/`p` at 32 and memory at
/// `2^21` KiB, with RFC 9580's minimum `8 * p` KiB (`m_enc >= 3 + ceil(log2(p))`).
pub(crate) fn v6_argon2_params_valid(t: u8, p: u8, m_enc: u8) -> bool {
    if t == 0 || p == 0 || t > 32 || p > 32 {
        return false;
    }
    let min_m = 3 + f32::from(p).log2().ceil() as u8;
    (min_m..=21).contains(&m_enc)
}

fn validate_v6_s2k_hash(byte: u8) -> Result<(), SecretError> {
    if v6_s2k_hash_supported(byte) {
        Ok(())
    } else {
        Err(SecretError::CorruptKey)
    }
}

/// Parse and validate one V6 String-to-Key specifier, returning its encoded
/// length (type byte plus parameters).
fn validate_v6_s2k(reader: &mut Reader<'_>, aead: bool) -> Result<usize, SecretError> {
    let start = reader.pos;
    let typ = reader.byte().map_err(|_| SecretError::CorruptKey)?;
    match typ {
        1 => {
            // Salted: allowed for V6 CFB, but rPGP's AEAD unlock only accepts
            // Argon2 and IteratedAndSalted.
            if aead {
                return Err(SecretError::CorruptKey);
            }
            let hash = reader.byte().map_err(|_| SecretError::CorruptKey)?;
            reader.bytes(8).map_err(|_| SecretError::CorruptKey)?;
            validate_v6_s2k_hash(hash)?;
        }
        3 => {
            let hash = reader.byte().map_err(|_| SecretError::CorruptKey)?;
            reader.bytes(8).map_err(|_| SecretError::CorruptKey)?;
            reader.byte().map_err(|_| SecretError::CorruptKey)?;
            validate_v6_s2k_hash(hash)?;
        }
        4 => {
            // Argon2 is only permitted with AEAD (S2K usage 253).
            if !aead {
                return Err(SecretError::CorruptKey);
            }
            reader.bytes(16).map_err(|_| SecretError::CorruptKey)?;
            let t = reader.byte().map_err(|_| SecretError::CorruptKey)?;
            let p = reader.byte().map_err(|_| SecretError::CorruptKey)?;
            let m_enc = reader.byte().map_err(|_| SecretError::CorruptKey)?;
            // Mirror rPGP's Argon2 limits so malformed parameters are
            // reported as a corrupt packet rather than a password failure.
            if !v6_argon2_params_valid(t, p, m_enc) {
                return Err(SecretError::CorruptKey);
            }
        }
        // Simple (type 0), reserved/private/unknown types are not allowed for
        // V6 secret keys.
        _ => return Err(SecretError::CorruptKey),
    }
    Ok(reader.pos - start)
}

/// Validate the protection header of a V6 secret key packet before rPGP sees
/// it.
///
/// rPGP validates these constraints again while unlocking, but reports every
/// failure as a generic I/O error. Parsing the header here preserves the SQL
/// API's distinct errors for an unsupported cipher, a malformed packet and a
/// missing password, in the same cipher-first order as the V4 validation.
pub(crate) fn validate_v6_secret_header(
    body: &[u8],
    public_len: usize,
) -> Result<V6SecretProtection, SecretError> {
    if public_len == 0 || public_len >= body.len() {
        return Err(SecretError::CorruptKey);
    }
    let mut reader = Reader {
        data: body,
        pos: public_len,
    };
    let usage = reader.byte().map_err(|_| SecretError::CorruptKey)?;
    match usage {
        // Unprotected V6 secret material has no checksum; rPGP parses and
        // validates the plaintext secret fields.
        0 => Ok(V6SecretProtection::Unprotected),
        253 => {
            // V6 encrypted secret keys carry an outer count of the cumulative
            // S2K parameter fields (cipher, AEAD mode, S2K length, S2K
            // specifier and nonce).
            let outer_len = reader.byte().map_err(|_| SecretError::CorruptKey)?;
            let params_start = reader.pos;
            let sym = reader.byte().map_err(|_| SecretError::CorruptKey)?;
            if !is_v6_aead_cipher(sym) {
                return Err(SecretError::UnsupportedCipher);
            }
            let aead = reader.byte().map_err(|_| SecretError::CorruptKey)?;
            let Some(nonce_len) = v6_aead_nonce_size(aead) else {
                return Err(SecretError::UnsupportedCipher);
            };
            let s2k_len = reader.byte().map_err(|_| SecretError::CorruptKey)?;
            let actual = validate_v6_s2k(&mut reader, true)?;
            if usize::from(s2k_len) != actual {
                return Err(SecretError::CorruptKey);
            }
            reader
                .bytes(nonce_len)
                .map_err(|_| SecretError::CorruptKey)?;
            let actual_outer = reader.pos - params_start;
            if outer_len == 0 || usize::from(outer_len) != actual_outer {
                return Err(SecretError::CorruptKey);
            }
            Ok(V6SecretProtection::Encrypted)
        }
        254 => {
            // The outer S2K length covers the cipher octet, the inner S2K
            // length octet, the S2K specifier and the cipher IV.
            let outer_len = reader.byte().map_err(|_| SecretError::CorruptKey)?;
            let params_start = reader.pos;
            let sym = reader.byte().map_err(|_| SecretError::CorruptKey)?;
            if !is_v6_cfb_cipher(sym) {
                return Err(SecretError::UnsupportedCipher);
            }
            let s2k_len = reader.byte().map_err(|_| SecretError::CorruptKey)?;
            let actual = validate_v6_s2k(&mut reader, false)?;
            if usize::from(s2k_len) != actual {
                return Err(SecretError::CorruptKey);
            }
            reader
                .bytes(v6_cipher_block_size(sym))
                .map_err(|_| SecretError::CorruptKey)?;
            let actual_outer = reader.pos - params_start;
            if outer_len == 0 || usize::from(outer_len) != actual_outer {
                return Err(SecretError::CorruptKey);
            }
            Ok(V6SecretProtection::Encrypted)
        }
        // V6 allows only S2K usage 0, 253 and 254.
        _ => Err(SecretError::CorruptKey),
    }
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
    const V6_PROTECTED_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-protected.sec.gpg");
    const V6_ED448_PROTECTED_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed448-x448-v6-protected.sec.gpg");
    const V6_SIGNSUB_PROTECTED_SEC: &[u8] =
        include_bytes!("../../tests/v6/generated/ed25519-x25519-v6-signsub-protected.sec.gpg");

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
    /// Build a V6 packet body with a fake public prefix of `public_len`
    /// bytes followed by the supplied secret protection header.
    fn v6_secret_body(public_len: usize, header: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8; public_len];
        body.extend_from_slice(header);
        body
    }

    fn v6_salted_spec(hash: u8) -> Vec<u8> {
        let mut spec = vec![1, hash];
        spec.extend_from_slice(&[0x11; 8]);
        spec
    }

    fn v6_iterated_spec(hash: u8) -> Vec<u8> {
        let mut spec = vec![3, hash];
        spec.extend_from_slice(&[0x22; 8]);
        spec.push(96);
        spec
    }

    fn v6_argon2_spec(t: u8, p: u8, m_enc: u8) -> Vec<u8> {
        let mut spec = vec![4];
        spec.extend_from_slice(&[0x33; 16]);
        spec.extend_from_slice(&[t, p, m_enc]);
        spec
    }

    fn v6_aead_header(sym: u8, aead: u8, spec: &[u8], nonce_len: usize) -> Vec<u8> {
        let mut params = vec![sym, aead, spec.len() as u8];
        params.extend_from_slice(spec);
        params.extend_from_slice(&vec![0x44; nonce_len]);
        let mut header = vec![253, params.len() as u8];
        header.extend_from_slice(&params);
        header
    }

    fn v6_cfb_header(sym: u8, spec: &[u8], iv_len: usize) -> Vec<u8> {
        let mut params = vec![sym, spec.len() as u8];
        params.extend_from_slice(spec);
        params.extend_from_slice(&vec![0x55; iv_len]);
        let mut header = vec![254, params.len() as u8];
        header.extend_from_slice(&params);
        header
    }

    #[test]
    fn v6_secret_headers_accept_fixture_protection_and_unprotected_keys() {
        for packet in parse_packets(V6_ED25519_SEC).expect("unprotected packets") {
            if !matches!(packet.tag, TAG_SECRET_KEY | TAG_SECRET_SUBKEY) {
                continue;
            }
            let public = parse_public_v6(&packet.body).expect("v6 public part");
            assert_eq!(
                validate_v6_secret_header(&packet.body, public.public_len),
                Ok(V6SecretProtection::Unprotected)
            );
        }
        for key in [
            V6_PROTECTED_SEC,
            V6_ED448_PROTECTED_SEC,
            V6_SIGNSUB_PROTECTED_SEC,
        ] {
            let mut secret_packets = 0usize;
            for packet in parse_packets(key).expect("protected packets") {
                if !matches!(packet.tag, TAG_SECRET_KEY | TAG_SECRET_SUBKEY) {
                    continue;
                }
                secret_packets += 1;
                let public = parse_public_v6(&packet.body).expect("v6 public part");
                assert_eq!(
                    validate_v6_secret_header(&packet.body, public.public_len),
                    Ok(V6SecretProtection::Encrypted)
                );
            }
            assert!(secret_packets >= 2, "primary and subkey are protected");
        }
    }

    #[test]
    fn v6_secret_header_covers_aead_and_cfb_cipher_and_s2k_variants() {
        const PUBLIC_LEN: usize = 42;
        let check = |header: Vec<u8>| {
            validate_v6_secret_header(&v6_secret_body(PUBLIC_LEN, &header), PUBLIC_LEN)
        };

        // S2K usage 0 is the only unprotected form.
        assert_eq!(check(vec![0]), Ok(V6SecretProtection::Unprotected));

        // AEAD (usage 253): AES-128/192/256 with EAX/OCB/GCM nonce sizes and
        // Argon2 or iterated-and-salted S2K.
        for (sym, aead, nonce_len) in [
            (7, 1, 16),
            (7, 2, 15),
            (7, 3, 12),
            (8, 1, 16),
            (8, 3, 12),
            (9, 2, 15),
        ] {
            for spec in [v6_argon2_spec(1, 1, 16), v6_iterated_spec(10)] {
                assert_eq!(
                    check(v6_aead_header(sym, aead, &spec, nonce_len)),
                    Ok(V6SecretProtection::Encrypted),
                    "sym {sym}, aead {aead}, spec {spec:?}"
                );
            }
        }
        for hash in [8, 9, 10, 11, 12, 14] {
            assert_eq!(
                check(v6_aead_header(9, 2, &v6_iterated_spec(hash), 15)),
                Ok(V6SecretProtection::Encrypted)
            );
        }

        // CFB (usage 254): both block sizes and salted/iterated S2K, with the
        // allowed V6 S2K hashes.
        for (sym, iv_len) in [
            (1, 8),
            (2, 8),
            (3, 8),
            (4, 8),
            (7, 16),
            (8, 16),
            (9, 16),
            (10, 16),
            (11, 16),
            (12, 16),
            (13, 16),
        ] {
            for hash in [8, 9, 10, 11, 12, 14] {
                for spec in [v6_salted_spec(hash), v6_iterated_spec(hash)] {
                    assert_eq!(
                        check(v6_cfb_header(sym, &spec, iv_len)),
                        Ok(V6SecretProtection::Encrypted),
                        "sym {sym}, hash {hash}"
                    );
                }
            }
        }
    }

    #[test]
    fn v6_argon2_bounds_and_s2k_helpers_match_rfc9580_and_rpgp() {
        for p in 1..=32u8 {
            let min_m = 3 + f32::from(p).log2().ceil() as u8;
            assert_eq!(
                min_m,
                {
                    let mut exponent = 0u8;
                    while (1u16 << exponent) < u16::from(p) {
                        exponent += 1;
                    }
                    3 + exponent
                },
                "minimum memory exponent for p={p}"
            );
            for (t, expected) in [
                (0u8, false),
                (1, true),
                (32, true),
                (33, false),
                (255, false),
            ] {
                if expected {
                    if min_m > 0 {
                        assert!(!v6_argon2_params_valid(t, p, min_m - 1));
                    }
                    assert!(v6_argon2_params_valid(t, p, min_m));
                    assert!(v6_argon2_params_valid(t, p, 21));
                    assert!(!v6_argon2_params_valid(t, p, 22));
                    assert!(!v6_argon2_params_valid(t, p, 255));
                } else {
                    assert!(!v6_argon2_params_valid(t, p, min_m));
                }
            }
        }
        for p in [0u8, 33, 255] {
            assert!(!v6_argon2_params_valid(1, p, 21));
        }

        // The hash allowlist and AEAD nonce sizes are shared with SKESK v6
        // parsing so protected V6 keys and SKESK packets accept the same
        // algorithms.
        for hash in [8, 9, 10, 11, 12, 14] {
            assert!(v6_s2k_hash_supported(hash), "hash {hash}");
        }
        for hash in [0, 1, 2, 3, 4, 5, 6, 7, 13, 15, 255] {
            assert!(!v6_s2k_hash_supported(hash), "hash {hash}");
        }
        assert_eq!(v6_aead_nonce_size(1), Some(16));
        assert_eq!(v6_aead_nonce_size(2), Some(15));
        assert_eq!(v6_aead_nonce_size(3), Some(12));
        for aead in [0, 4, 5, 99, 255] {
            assert_eq!(v6_aead_nonce_size(aead), None, "AEAD {aead}");
        }
    }

    #[test]
    fn v6_secret_header_rejects_malformed_or_unsupported_protection() {
        const PUBLIC_LEN: usize = 42;
        let body = |header: &[u8]| v6_secret_body(PUBLIC_LEN, header);
        let validate = |header: &[u8]| validate_v6_secret_header(&body(header), PUBLIC_LEN);

        // Invalid public boundary and S2K usage values.
        assert_eq!(
            validate_v6_secret_header(&[0], 0),
            Err(SecretError::CorruptKey)
        );
        assert_eq!(
            validate_v6_secret_header(&[0; 8], 8),
            Err(SecretError::CorruptKey)
        );
        for usage in [1, 2, 3, 252, 255] {
            assert_eq!(validate(&[usage]), Err(SecretError::CorruptKey));
        }

        // AEAD cipher/AEAD mode errors are reported as unsupported cipher.
        let valid_aead = v6_aead_header(9, 2, &v6_argon2_spec(1, 1, 16), 15);
        for sym in [0, 1, 5, 6, 10, 14, 99] {
            let mut header = valid_aead.clone();
            header[2] = sym;
            assert_eq!(
                validate(&header),
                Err(SecretError::UnsupportedCipher),
                "AEAD cipher {sym}"
            );
        }
        for aead in [0, 4, 99] {
            let mut header = valid_aead.clone();
            header[3] = aead;
            assert_eq!(
                validate(&header),
                Err(SecretError::UnsupportedCipher),
                "AEAD mode {aead}"
            );
        }

        // CFB cipher errors are reported as unsupported cipher.
        let valid_cfb = v6_cfb_header(7, &v6_salted_spec(8), 16);
        for sym in [0, 5, 6, 14, 99] {
            let mut header = valid_cfb.clone();
            header[2] = sym;
            assert_eq!(
                validate(&header),
                Err(SecretError::UnsupportedCipher),
                "CFB cipher {sym}"
            );
        }

        // Outer and inner S2K lengths must match the encoded header.
        for header in [&valid_aead, &valid_cfb] {
            let mut zero_outer = header.clone();
            zero_outer[1] = 0;
            assert_eq!(validate(&zero_outer), Err(SecretError::CorruptKey));
            let mut short_outer = header.clone();
            short_outer[1] -= 1;
            assert_eq!(validate(&short_outer), Err(SecretError::CorruptKey));
            let mut long_outer = header.clone();
            long_outer[1] += 1;
            assert_eq!(validate(&long_outer), Err(SecretError::CorruptKey));
            let mut wrong_s2k_len = header.clone();
            wrong_s2k_len[4] += 1;
            assert_eq!(validate(&wrong_s2k_len), Err(SecretError::CorruptKey));
            // Every truncated prefix fails closed.
            for end in 0..header.len() {
                assert_eq!(
                    validate(&header[..end]),
                    Err(SecretError::CorruptKey),
                    "truncated at {end}"
                );
            }
        }

        // Simple, salted-with-AEAD and unknown S2K types are invalid for the
        // selected protection mode.
        let simple = vec![0];
        let mut h = v6_aead_header(9, 2, &simple, 15);
        h[1] = (h.len() - 2) as u8;
        assert_eq!(validate(&h), Err(SecretError::CorruptKey));
        let salted = v6_salted_spec(8);
        let h = v6_aead_header(9, 2, &salted, 15);
        // Header already carries a correct outer length; only the S2K type
        // makes it invalid.
        assert_eq!(validate(&h), Err(SecretError::CorruptKey));
        for typ in [2, 5, 255] {
            let mut spec = v6_salted_spec(8);
            spec[0] = typ;
            assert_eq!(
                validate(&v6_cfb_header(7, &spec, 16)),
                Err(SecretError::CorruptKey)
            );
            assert_eq!(
                validate(&v6_aead_header(9, 2, &spec, 15)),
                Err(SecretError::CorruptKey)
            );
        }

        // CFB rejects Argon2; AEAD rejects hashes outside the V6 allowlist.
        let argon2 = v6_argon2_spec(1, 1, 16);
        assert_eq!(
            validate(&v6_cfb_header(7, &argon2, 16)),
            Err(SecretError::CorruptKey)
        );
        for hash in [0, 1, 2, 3, 4, 5, 6, 7, 13, 255] {
            assert_eq!(
                validate(&v6_cfb_header(7, &v6_salted_spec(hash), 16)),
                Err(SecretError::CorruptKey),
                "CFB hash {hash}"
            );
            assert_eq!(
                validate(&v6_cfb_header(7, &v6_iterated_spec(hash), 16)),
                Err(SecretError::CorruptKey),
                "CFB iterated hash {hash}"
            );
            assert_eq!(
                validate(&v6_aead_header(9, 2, &v6_iterated_spec(hash), 15)),
                Err(SecretError::CorruptKey),
                "AEAD iterated hash {hash}"
            );
        }

        // Argon2 parameters mirror rPGP's bounds.
        for (t, p, m_enc) in [
            (0, 1, 16),
            (1, 0, 16),
            (33, 1, 16),
            (1, 33, 16),
            (1, 2, 0),
            (1, 32, 4),
            (1, 1, 32),
            (1, 1, 255),
        ] {
            let spec = v6_argon2_spec(t, p, m_enc);
            assert_eq!(
                validate(&v6_aead_header(9, 2, &spec, 15)),
                Err(SecretError::CorruptKey),
                "Argon2 t={t} p={p} m={m_enc}"
            );
        }

        // A short AEAD nonce or CFB IV is corrupt.
        let mut short_nonce = valid_aead.clone();
        short_nonce.pop();
        short_nonce[1] -= 1;
        assert_eq!(validate(&short_nonce), Err(SecretError::CorruptKey));
        let mut short_iv = valid_cfb.clone();
        short_iv.pop();
        short_iv[1] -= 1;
        assert_eq!(validate(&short_iv), Err(SecretError::CorruptKey));
    }
}
