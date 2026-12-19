//! OpenPGP string-to-key (S2K) key derivation, ported from contrib's
//! `pgp-s2k.c`. The "simple", "salted" and "iterated and salted" modes are
//! supported with every digest the packet format allows contrib to use.

use md5::Md5;
use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use zeroize::Zeroizing;

use super::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Hash {
    Md5,
    Sha1,
    Ripemd160,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub(crate) fn from_code(code: u8) -> Result<Self, Error> {
        Ok(match code {
            1 => Self::Md5,
            2 => Self::Sha1,
            3 => Self::Ripemd160,
            8 => Self::Sha256,
            9 => Self::Sha384,
            10 => Self::Sha512,
            _ => return Err(Error::UnsupportedDigest),
        })
    }

    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Md5 => 1,
            Self::Sha1 => 2,
            Self::Ripemd160 => 3,
            Self::Sha256 => 8,
            Self::Sha384 => 9,
            Self::Sha512 => 10,
        }
    }
}

/// One incremental digest over the supported S2K hashes. RustCrypto's
/// `Digest` trait is not object-safe, so the few variants are matched here.
enum Hasher {
    Md5(Md5),
    Sha1(Sha1),
    Ripemd160(Ripemd160),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Hasher {
    fn new(hash: Hash) -> Self {
        match hash {
            Hash::Md5 => Self::Md5(Md5::new()),
            Hash::Sha1 => Self::Sha1(Sha1::new()),
            Hash::Ripemd160 => Self::Ripemd160(Ripemd160::new()),
            Hash::Sha256 => Self::Sha256(Sha256::new()),
            Hash::Sha384 => Self::Sha384(Sha384::new()),
            Hash::Sha512 => Self::Sha512(Sha512::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Md5(h) => Digest::update(h, data),
            Self::Sha1(h) => Digest::update(h, data),
            Self::Ripemd160(h) => Digest::update(h, data),
            Self::Sha256(h) => Digest::update(h, data),
            Self::Sha384(h) => Digest::update(h, data),
            Self::Sha512(h) => Digest::update(h, data),
        }
    }

    fn finish(self) -> Vec<u8> {
        match self {
            Self::Md5(h) => h.finalize().to_vec(),
            Self::Sha1(h) => h.finalize().to_vec(),
            Self::Ripemd160(h) => h.finalize().to_vec(),
            Self::Sha256(h) => h.finalize().to_vec(),
            Self::Sha384(h) => h.finalize().to_vec(),
            Self::Sha512(h) => h.finalize().to_vec(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Mode {
    Simple,
    Salted,
    IteratedAndSalted,
}

impl Mode {
    pub(crate) fn from_code(code: u8) -> Result<Self, Error> {
        Ok(match code {
            0 => Self::Simple,
            1 => Self::Salted,
            3 => Self::IteratedAndSalted,
            _ => return Err(Error::BadS2kMode),
        })
    }

    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Simple => 0,
            Self::Salted => 1,
            Self::IteratedAndSalted => 3,
        }
    }
}

/// `s2k_decode_count()` from RFC 4880 §3.7.1.3.
pub(crate) fn decode_count(encoded: u8) -> u32 {
    (16 + u32::from(encoded & 15)) << ((encoded >> 4) + 6)
}

/// `decide_s2k_iter()`: pick the smallest encoded count that reaches the
/// requested raw iteration count. The default (`-1`) floats between 65536 and
/// 262144 iterations, exactly like contrib.
pub(crate) fn encode_count(rand_byte: u8, count: i32) -> u8 {
    if count == -1 {
        return 96 + (rand_byte & 0x1f);
    }
    for iter in 0..=255u8 {
        if decode_count(iter) >= count as u32 {
            return iter;
        }
    }
    255
}

pub(crate) struct Params {
    pub(crate) mode: Mode,
    pub(crate) hash: Hash,
    pub(crate) salt: [u8; 8],
    pub(crate) count: u8,
}

/// `pgp_s2k_process()`: stretch `passphrase` into `key_len` bytes.
pub(crate) fn derive(params: &Params, passphrase: &[u8], key_len: usize) -> Zeroizing<Vec<u8>> {
    let count = decode_count(params.count);
    let mut out = Zeroizing::new(Vec::with_capacity(key_len));
    let mut preload = 0usize;

    while out.len() < key_len {
        let mut md = Hasher::new(params.hash);
        if preload > 0 {
            md.update(&vec![0; preload]);
        }
        preload += 1;

        match params.mode {
            Mode::Simple => {
                md.update(passphrase);
            }
            Mode::Salted => {
                md.update(&params.salt);
                md.update(passphrase);
            }
            Mode::IteratedAndSalted => {
                md.update(&params.salt);
                md.update(passphrase);
                let mut curcnt = 8 + passphrase.len();

                // The digest covers `salt || passphrase` repeated until
                // `count` bytes have been fed. Hashing that byte stream in a
                // few large chunks is equivalent to contrib's byte-at-a-time
                // loop, but avoids millions of tiny `update` calls.
                if curcnt < count as usize {
                    let mut unit = Zeroizing::new(Vec::with_capacity(8 + passphrase.len()));
                    unit.extend_from_slice(&params.salt);
                    unit.extend_from_slice(passphrase);

                    let mut chunk = Zeroizing::new(Vec::with_capacity(4096 + unit.len()));
                    while chunk.len() < 4096 {
                        chunk.extend_from_slice(&unit);
                    }

                    let mut remaining = count as usize - curcnt;
                    while remaining > 0 {
                        let n = remaining.min(chunk.len());
                        md.update(&chunk[..n]);
                        remaining -= n;
                    }
                    curcnt = count as usize;
                }
                debug_assert_eq!(curcnt, count as usize);
            }
        }

        let digest = Zeroizing::new(md.finish());
        let take = (key_len - out.len()).min(digest.len());
        out.extend_from_slice(&digest[..take]);
    }

    out
}
