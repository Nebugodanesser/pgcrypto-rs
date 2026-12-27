//! One-shot HMAC shared by the text and bytea SQL overloads.
use digest::Digest;
use digest::block_api::BlockSizeUser;
use hmac::{KeyInit, Mac, SimpleHmac};

use crate::digest::{Algorithm, Md5Sha1, Shake128Digest, Shake256Digest};
use crate::error;

fn hmac_of<D: Digest + BlockSizeUser>(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = SimpleHmac::<D>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// One-shot HMAC used by both the `text` and `bytea` SQL overloads.
pub(crate) fn hmac_bytes(name: &str, key: &[u8], data: &[u8]) -> Vec<u8> {
    match crate::digest::lookup(name) {
        Ok(Algorithm::Md5) => hmac_of::<md5::Md5>(key, data),
        Ok(Algorithm::Sha1) => hmac_of::<sha1::Sha1>(key, data),
        Ok(Algorithm::Sha224) => hmac_of::<sha2::Sha224>(key, data),
        Ok(Algorithm::Sha256) => hmac_of::<sha2::Sha256>(key, data),
        Ok(Algorithm::Sha384) => hmac_of::<sha2::Sha384>(key, data),
        Ok(Algorithm::Sha512) => hmac_of::<sha2::Sha512>(key, data),
        Ok(Algorithm::Sha512_224) => hmac_of::<sha2::Sha512_224>(key, data),
        Ok(Algorithm::Sha512_256) => hmac_of::<sha2::Sha512_256>(key, data),
        Ok(Algorithm::Sha3_224) => hmac_of::<sha3::Sha3_224>(key, data),
        Ok(Algorithm::Sha3_256) => hmac_of::<sha3::Sha3_256>(key, data),
        Ok(Algorithm::Sha3_384) => hmac_of::<sha3::Sha3_384>(key, data),
        Ok(Algorithm::Sha3_512) => hmac_of::<sha3::Sha3_512>(key, data),
        Ok(Algorithm::Shake128) => hmac_of::<Shake128Digest>(key, data),
        Ok(Algorithm::Shake256) => hmac_of::<Shake256Digest>(key, data),
        Ok(Algorithm::Blake2b512) => hmac_of::<blake2::Blake2b512>(key, data),
        Ok(Algorithm::Blake2s256) => hmac_of::<blake2::Blake2s256>(key, data),
        Ok(Algorithm::Sm3) => hmac_of::<sm3::Sm3>(key, data),
        Ok(Algorithm::Ripemd160) => hmac_of::<ripemd::Ripemd160>(key, data),
        Ok(Algorithm::Md5Sha1) => hmac_of::<Md5Sha1>(key, data),
        Err(normalized) => error::unknown_digest(&normalized),
    }
}
