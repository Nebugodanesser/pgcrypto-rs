use digest::block_api::BlockSizeUser;
use digest::consts::{U16, U32, U36, U64, U136, U168};
use digest::{Digest, FixedOutput, HashMarker, Output, OutputSizeUser, Update};

use crate::error;

/// Contrib lowercases digest names with `downcase_truncate_identifier()`, which
/// folds ASCII to lower case and truncates to `NAMEDATALEN - 1` bytes.
pub(crate) fn normalize(name: &str) -> String {
    let lowered = name.to_ascii_lowercase();
    if lowered.len() <= 63 {
        return lowered;
    }

    let mut end = 63;
    while !lowered.is_char_boundary(end) {
        end -= 1;
    }
    lowered[..end].to_string()
}

/// OpenSSL registers digests under several aliases. To stay close to
/// contrib's name lookup, strip the common `rsa-` prefix and the
/// `withRSAEncryption` / `withRSA` suffixes before matching.
fn canonical(normalized: &str) -> &str {
    let n = normalized.strip_prefix("rsa-").unwrap_or(normalized);
    n.strip_suffix("withrsaencryption")
        .or_else(|| n.strip_suffix("withrsa"))
        .unwrap_or(n)
}

/// Every digest this crate implements. The set is a superset of what contrib
/// can initialize on a stock Debian/Ubuntu build: `ripemd160` is accepted by
/// OpenSSL but needs the legacy provider, so contrib errors out and we do not.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Algorithm {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Shake128,
    Shake256,
    Blake2b512,
    Blake2s256,
    Sm3,
    Ripemd160,
    Md5Sha1,
}

/// Resolve an OpenSSL-style digest name. On failure the *normalized* name is
/// returned, because that is what contrib puts in the error message.
pub(crate) fn lookup(name: &str) -> Result<Algorithm, String> {
    let normalized = normalize(name);
    let algorithm = match canonical(&normalized) {
        "md5" | "ssl3-md5" => Algorithm::Md5,
        "sha1" | "sha-1" | "ssl3-sha1" => Algorithm::Sha1,
        "sha224" | "sha-224" | "sha2-224" => Algorithm::Sha224,
        "sha256" | "sha-256" | "sha2-256" => Algorithm::Sha256,
        "sha384" | "sha-384" | "sha2-384" => Algorithm::Sha384,
        "sha512" | "sha-512" | "sha2-512" => Algorithm::Sha512,
        "sha512-224" | "sha-512/224" | "sha2-512/224" => Algorithm::Sha512_224,
        "sha512-256" | "sha-512/256" | "sha2-512/256" => Algorithm::Sha512_256,
        "sha3-224" => Algorithm::Sha3_224,
        "sha3-256" => Algorithm::Sha3_256,
        "sha3-384" => Algorithm::Sha3_384,
        "sha3-512" => Algorithm::Sha3_512,
        "shake128" | "shake-128" => Algorithm::Shake128,
        "shake256" | "shake-256" => Algorithm::Shake256,
        "blake2b512" | "blake2b-512" => Algorithm::Blake2b512,
        "blake2s256" | "blake2s-256" => Algorithm::Blake2s256,
        "sm3" => Algorithm::Sm3,
        "ripemd160" | "ripemd" | "rmd160" => Algorithm::Ripemd160,
        "md5-sha1" => Algorithm::Md5Sha1,
        _ => return Err(normalized),
    };
    Ok(algorithm)
}

fn digest_of<D: Digest>(data: &[u8]) -> Vec<u8> {
    D::digest(data).to_vec()
}

/// One-shot digest used by both the `text` and `bytea` SQL overloads.
pub(crate) fn digest_bytes(name: &str, data: &[u8]) -> Vec<u8> {
    match lookup(name) {
        Ok(Algorithm::Md5) => digest_of::<md5::Md5>(data),
        Ok(Algorithm::Sha1) => digest_of::<sha1::Sha1>(data),
        Ok(Algorithm::Sha224) => digest_of::<sha2::Sha224>(data),
        Ok(Algorithm::Sha256) => digest_of::<sha2::Sha256>(data),
        Ok(Algorithm::Sha384) => digest_of::<sha2::Sha384>(data),
        Ok(Algorithm::Sha512) => digest_of::<sha2::Sha512>(data),
        Ok(Algorithm::Sha512_224) => digest_of::<sha2::Sha512_224>(data),
        Ok(Algorithm::Sha512_256) => digest_of::<sha2::Sha512_256>(data),
        Ok(Algorithm::Sha3_224) => digest_of::<sha3::Sha3_224>(data),
        Ok(Algorithm::Sha3_256) => digest_of::<sha3::Sha3_256>(data),
        Ok(Algorithm::Sha3_384) => digest_of::<sha3::Sha3_384>(data),
        Ok(Algorithm::Sha3_512) => digest_of::<sha3::Sha3_512>(data),
        Ok(Algorithm::Shake128) => digest_of::<Shake128Digest>(data),
        Ok(Algorithm::Shake256) => digest_of::<Shake256Digest>(data),
        Ok(Algorithm::Blake2b512) => digest_of::<blake2::Blake2b512>(data),
        Ok(Algorithm::Blake2s256) => digest_of::<blake2::Blake2s256>(data),
        Ok(Algorithm::Sm3) => digest_of::<sm3::Sm3>(data),
        Ok(Algorithm::Ripemd160) => digest_of::<ripemd::Ripemd160>(data),
        Ok(Algorithm::Md5Sha1) => digest_of::<Md5Sha1>(data),
        Err(normalized) => error::unknown_digest(&normalized),
    }
}

/// A fixed-output view of SHAKE128, matching how OpenSSL's `EVP_DigestFinal_ex`
/// behaves: the first 16 bytes of the XOF stream.
#[derive(Clone, Default)]
pub(crate) struct Shake128Digest(shake::Shake128);

impl HashMarker for Shake128Digest {}

impl Update for Shake128Digest {
    fn update(&mut self, data: &[u8]) {
        Update::update(&mut self.0, data);
    }
}

impl BlockSizeUser for Shake128Digest {
    type BlockSize = U168;
}

impl OutputSizeUser for Shake128Digest {
    type OutputSize = U16;
}

impl FixedOutput for Shake128Digest {
    fn finalize_into(self, out: &mut Output<Self>) {
        let mut reader = shake::ExtendableOutput::finalize_xof(self.0);
        shake::XofReader::read(&mut reader, out);
    }
}

/// Fixed-output SHAKE256: the first 32 bytes of the XOF stream.
#[derive(Clone, Default)]
pub(crate) struct Shake256Digest(shake::Shake256);

impl HashMarker for Shake256Digest {}

impl Update for Shake256Digest {
    fn update(&mut self, data: &[u8]) {
        Update::update(&mut self.0, data);
    }
}

impl BlockSizeUser for Shake256Digest {
    type BlockSize = U136;
}

impl OutputSizeUser for Shake256Digest {
    type OutputSize = U32;
}

impl FixedOutput for Shake256Digest {
    fn finalize_into(self, out: &mut Output<Self>) {
        let mut reader = shake::ExtendableOutput::finalize_xof(self.0);
        shake::XofReader::read(&mut reader, out);
    }
}

/// OpenSSL's `MD5-SHA1` pseudo-digest: MD5 followed by SHA1.
#[derive(Clone, Default)]
pub(crate) struct Md5Sha1 {
    md5: md5::Md5,
    sha1: sha1::Sha1,
}

impl HashMarker for Md5Sha1 {}

impl Update for Md5Sha1 {
    fn update(&mut self, data: &[u8]) {
        Update::update(&mut self.md5, data);
        Update::update(&mut self.sha1, data);
    }
}

impl BlockSizeUser for Md5Sha1 {
    type BlockSize = U64;
}

impl OutputSizeUser for Md5Sha1 {
    type OutputSize = U36;
}

impl FixedOutput for Md5Sha1 {
    fn finalize_into(self, out: &mut Output<Self>) {
        let md5 = self.md5.finalize();
        let sha1 = self.sha1.finalize();
        out[..16].copy_from_slice(&md5);
        out[16..].copy_from_slice(&sha1);
    }
}
