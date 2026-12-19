//! Raw symmetric encryption: `encrypt()`, `decrypt()`, `encrypt_iv()` and
//! `decrypt_iv()`.
//!
//! The observable semantics follow contrib `pgcrypto` as built against
//! OpenSSL: the cipher name is downcased and truncated by
//! `downcase_truncate_identifier()`, the optional `/pad:pkcs` and
//! `/pad:none` options select PKCS#7 padding, keys and IVs are truncated or
//! zero-padded to the algorithm's sizes, and stream modes (CFB) ignore the
//! padding option entirely. Error messages and SQLSTATEs are the contrib ones.

use aes::{Aes128, Aes192, Aes256};
use blowfish::Blowfish;
use cast5::Cast5;
use cipher::{
    Block, BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, KeyInit, typenum::Unsigned,
};
use des::{Des, TdesEde3};
use zeroize::{Zeroize, Zeroizing};

use crate::error;
use crate::name::normalize;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Aes,
    Blowfish,
    Des,
    TripleDes,
    Cast5,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Cbc,
    Ecb,
    Cfb,
}

struct Spec {
    kind: Kind,
    mode: Mode,
    block_size: usize,
    max_key: usize,
    pkcs: bool,
}

#[derive(Clone, Copy)]
enum ParseError {
    /// `PXE_NO_CIPHER`, also used for an unknown `/pad:` value.
    NoCipher,
    /// `PXE_BAD_OPTION`: an option other than `pad`.
    BadOption,
    /// `PXE_BAD_FORMAT`: an option without a colon.
    BadFormat,
}

/// The `ossl_aliases` table from contrib's `openssl.c`.
fn resolve(name: &str) -> &str {
    match name {
        "bf" | "blowfish" | "blowfish-cbc" => "bf-cbc",
        "blowfish-ecb" => "bf-ecb",
        "blowfish-cfb" => "bf-cfb",
        "des" => "des-cbc",
        "3des" | "3des-cbc" => "des3-cbc",
        "3des-ecb" => "des3-ecb",
        "cast5" => "cast5-cbc",
        "aes" | "rijndael" | "rijndael-cbc" => "aes-cbc",
        "rijndael-ecb" => "aes-ecb",
        "rijndael-cfb" => "aes-cfb",
        other => other,
    }
}

/// `ossl_cipher_types`, with the block and maximum key sizes from the
/// `struct ossl_cipher` descriptors.
fn lookup(name: &str) -> Option<(Kind, Mode, usize, usize)> {
    Some(match name {
        "bf-cbc" => (Kind::Blowfish, Mode::Cbc, 8, 56),
        "bf-ecb" => (Kind::Blowfish, Mode::Ecb, 8, 56),
        "bf-cfb" => (Kind::Blowfish, Mode::Cfb, 8, 56),
        "des-ecb" => (Kind::Des, Mode::Ecb, 8, 8),
        "des-cbc" => (Kind::Des, Mode::Cbc, 8, 8),
        "des3-ecb" => (Kind::TripleDes, Mode::Ecb, 8, 24),
        "des3-cbc" => (Kind::TripleDes, Mode::Cbc, 8, 24),
        "cast5-ecb" => (Kind::Cast5, Mode::Ecb, 8, 16),
        "cast5-cbc" => (Kind::Cast5, Mode::Cbc, 8, 16),
        "aes-ecb" => (Kind::Aes, Mode::Ecb, 16, 32),
        "aes-cbc" => (Kind::Aes, Mode::Cbc, 16, 32),
        "aes-cfb" => (Kind::Aes, Mode::Cfb, 16, 32),
        _ => return None,
    })
}

/// `parse_cipher_name()` from contrib's `px.c`.
fn parse(spec: &str) -> Result<Spec, ParseError> {
    let (name, options) = match spec.split_once('/') {
        Some((name, options)) => (name, Some(options)),
        None => (spec, None),
    };

    let mut pad = None;
    if let Some(options) = options {
        for option in options.split('/') {
            if option.is_empty() {
                continue;
            }
            let Some((key, value)) = option.split_once(':') else {
                return Err(ParseError::BadFormat);
            };
            if key != "pad" {
                return Err(ParseError::BadOption);
            }
            pad = Some(value);
        }
    }

    let pkcs = match pad {
        None | Some("pkcs") => true,
        Some("none") => false,
        Some(_) => return Err(ParseError::NoCipher),
    };

    let (kind, mode, block_size, max_key) = lookup(resolve(name)).ok_or(ParseError::NoCipher)?;
    Ok(Spec {
        kind,
        mode,
        block_size,
        max_key,
        pkcs,
    })
}

fn spec_or_raise(cipher_type: &str) -> Spec {
    let normalized = normalize(cipher_type);
    match parse(&normalized) {
        Ok(spec) => spec,
        Err(ParseError::NoCipher) => error::unknown_cipher(&normalized),
        Err(ParseError::BadOption) => error::cipher_bad_option(&normalized),
        Err(ParseError::BadFormat) => error::cipher_bad_format(&normalized),
    }
}

pub(crate) fn encrypt(data: &[u8], key: &[u8], cipher_type: &str) -> Vec<u8> {
    let spec = spec_or_raise(cipher_type);
    encrypt_with(&spec, data, key, &[]).unwrap_or_else(|| error::encrypt_failed(false))
}

pub(crate) fn encrypt_iv(data: &[u8], key: &[u8], iv: &[u8], cipher_type: &str) -> Vec<u8> {
    let spec = spec_or_raise(cipher_type);
    encrypt_with(&spec, data, key, iv).unwrap_or_else(|| error::encrypt_failed(true))
}

pub(crate) fn decrypt(data: &[u8], key: &[u8], cipher_type: &str) -> Vec<u8> {
    let spec = spec_or_raise(cipher_type);
    decrypt_with(&spec, data, key, &[]).unwrap_or_else(|| error::decrypt_failed(false))
}

pub(crate) fn decrypt_iv(data: &[u8], key: &[u8], iv: &[u8], cipher_type: &str) -> Vec<u8> {
    let spec = spec_or_raise(cipher_type);
    decrypt_with(&spec, data, key, iv).unwrap_or_else(|| error::decrypt_failed(true))
}

fn encrypt_with(spec: &Spec, data: &[u8], key: &[u8], iv: &[u8]) -> Option<Vec<u8>> {
    let cipher = block_cipher(spec.kind, &key_material(spec, key));
    let iv = iv_material(spec, iv);

    match spec.mode {
        // OpenSSL treats the CFB modes as stream ciphers: `EVP_*_set_padding()`
        // has no effect and the output is always as long as the input.
        Mode::Cfb => Some(cfb_encrypt(cipher.as_ref(), &iv, data)),
        Mode::Cbc | Mode::Ecb => {
            let input = if spec.pkcs {
                pkcs7_pad(data, spec.block_size)
            } else if data.len().is_multiple_of(spec.block_size) {
                Zeroizing::new(data.to_vec())
            } else {
                return None;
            };
            Some(match spec.mode {
                Mode::Cbc => cbc_encrypt(cipher.as_ref(), &iv, &input),
                Mode::Ecb => ecb_encrypt(cipher.as_ref(), &input),
                Mode::Cfb => unreachable!(),
            })
        }
    }
}

fn decrypt_with(spec: &Spec, data: &[u8], key: &[u8], iv: &[u8]) -> Option<Vec<u8>> {
    let cipher = block_cipher(spec.kind, &key_material(spec, key));
    let iv = iv_material(spec, iv);

    if spec.mode == Mode::Cfb {
        return Some(cfb_decrypt(cipher.as_ref(), &iv, data));
    }

    if !data.len().is_multiple_of(spec.block_size) {
        return None;
    }
    let mut plain = Zeroizing::new(match spec.mode {
        Mode::Cbc => cbc_decrypt(cipher.as_ref(), &iv, data),
        Mode::Ecb => ecb_decrypt(cipher.as_ref(), data),
        Mode::Cfb => unreachable!(),
    });
    if spec.pkcs {
        pkcs7_unpad(&plain, spec.block_size).map(<[u8]>::to_vec)
    } else {
        Some(std::mem::take(&mut *plain))
    }
}

/// The key that reaches the block cipher.
///
/// `combo_init()` first clamps the key to the algorithm's maximum size and
/// zero-fills the buffer, then each `ossl_*_init()` applies its own rule:
/// AES picks 128/192/256 bits from the *unpadded* length and zero-pads,
/// DES/3DES pad to 8/24 bytes, CAST5 pads short keys with zeros, and
/// Blowfish cycles the key bytes, so a 1-byte key behaves like a repeated key
/// of any length that is a multiple of one.
fn key_material(spec: &Spec, key: &[u8]) -> Zeroizing<Vec<u8>> {
    let key = &key[..key.len().min(spec.max_key)];
    Zeroizing::new(match spec.kind {
        Kind::Aes => {
            let size = if key.len() <= 16 {
                16
            } else if key.len() <= 24 {
                24
            } else {
                32
            };
            zero_pad(key, size)
        }
        Kind::Blowfish => {
            if key.is_empty() {
                // `BF_set_key()` with a zero length cycles over `data[0]`,
                // and the buffer is all zeroes.
                vec![0; 4]
            } else if key.len() < 4 {
                let len = key.len() * 4usize.div_ceil(key.len());
                key.iter().copied().cycle().take(len).collect()
            } else {
                key.to_vec()
            }
        }
        Kind::Des => zero_pad(key, 8),
        Kind::TripleDes => zero_pad(key, 24),
        Kind::Cast5 => {
            if key.len() < 5 {
                zero_pad(key, 5)
            } else {
                key.to_vec()
            }
        }
    })
}

fn iv_material(spec: &Spec, iv: &[u8]) -> Vec<u8> {
    let n = iv.len().min(spec.block_size);
    zero_pad(&iv[..n], spec.block_size)
}

fn zero_pad(bytes: &[u8], size: usize) -> Vec<u8> {
    let mut out = vec![0; size];
    out[..bytes.len()].copy_from_slice(bytes);
    out
}

fn pkcs7_pad(data: &[u8], block_size: usize) -> Zeroizing<Vec<u8>> {
    let padding = block_size - data.len() % block_size;
    let mut out = Zeroizing::new(data.to_vec());
    out.extend(std::iter::repeat_n(padding as u8, padding));
    out
}

fn pkcs7_unpad(data: &[u8], block_size: usize) -> Option<&[u8]> {
    let padding = *data.last()? as usize;
    if padding == 0 || padding > block_size || padding > data.len() {
        return None;
    }
    if data[data.len() - padding..]
        .iter()
        .any(|&byte| byte as usize != padding)
    {
        return None;
    }
    Some(&data[..data.len() - padding])
}

fn ecb_encrypt(cipher: &dyn BlockCipher, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(cipher.block_size()) {
        let mut block = Zeroizing::new(chunk.to_vec());
        cipher.encrypt_block(&mut block);
        out.extend_from_slice(&block);
    }
    out
}

fn ecb_decrypt(cipher: &dyn BlockCipher, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(cipher.block_size()) {
        let mut block = Zeroizing::new(chunk.to_vec());
        cipher.decrypt_block(&mut block);
        out.extend_from_slice(&block);
    }
    out
}

fn cbc_encrypt(cipher: &dyn BlockCipher, iv: &[u8], data: &[u8]) -> Vec<u8> {
    let mut chain = iv.to_vec();
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(cipher.block_size()) {
        let mut block = Zeroizing::new(chunk.to_vec());
        for (byte, prev) in block.iter_mut().zip(&chain) {
            *byte ^= prev;
        }
        cipher.encrypt_block(&mut block);
        out.extend_from_slice(&block);
        chain.copy_from_slice(&block);
    }
    out
}

fn cbc_decrypt(cipher: &dyn BlockCipher, iv: &[u8], data: &[u8]) -> Vec<u8> {
    let mut chain = iv.to_vec();
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(cipher.block_size()) {
        let mut block = Zeroizing::new(chunk.to_vec());
        cipher.decrypt_block(&mut block);
        for (byte, prev) in block.iter_mut().zip(&chain) {
            *byte ^= prev;
        }
        out.extend_from_slice(&block);
        chain.copy_from_slice(chunk);
    }
    out
}

// CFB with a segment size equal to the block size, as in `EVP_*_cfb()`.
// Partial segments only occur at the end, so the shift register only needs
// updating after full chunks.

fn cfb_encrypt(cipher: &dyn BlockCipher, iv: &[u8], data: &[u8]) -> Vec<u8> {
    let block_size = cipher.block_size();
    let mut feedback = iv.to_vec();
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(block_size) {
        let mut keystream = Zeroizing::new(feedback.clone());
        cipher.encrypt_block(&mut keystream);
        let start = out.len();
        out.extend(
            chunk
                .iter()
                .zip(keystream.iter())
                .map(|(byte, key)| byte ^ key),
        );
        if chunk.len() == block_size {
            feedback.copy_from_slice(&out[start..]);
        }
    }
    out
}

fn cfb_decrypt(cipher: &dyn BlockCipher, iv: &[u8], data: &[u8]) -> Vec<u8> {
    let block_size = cipher.block_size();
    let mut feedback = iv.to_vec();
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(block_size) {
        let mut keystream = Zeroizing::new(feedback.clone());
        cipher.encrypt_block(&mut keystream);
        out.extend(
            chunk
                .iter()
                .zip(keystream.iter())
                .map(|(byte, key)| byte ^ key),
        );
        if chunk.len() == block_size {
            feedback.copy_from_slice(chunk);
        }
    }
    out
}

pub(crate) trait BlockCipher {
    fn block_size(&self) -> usize;
    fn encrypt_block(&self, block: &mut [u8]);
    fn decrypt_block(&self, block: &mut [u8]);
}

impl<C> BlockCipher for C
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + BlockSizeUser,
{
    fn block_size(&self) -> usize {
        <C::BlockSize as Unsigned>::USIZE
    }

    fn encrypt_block(&self, block: &mut [u8]) {
        let mut array = Block::<C>::try_from(&*block).expect("block size");
        BlockCipherEncrypt::encrypt_block(self, &mut array);
        block.copy_from_slice(&array);
        array.as_mut_slice().zeroize();
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        let mut array = Block::<C>::try_from(&*block).expect("block size");
        BlockCipherDecrypt::decrypt_block(self, &mut array);
        block.copy_from_slice(&array);
        array.as_mut_slice().zeroize();
    }
}

fn block_cipher(kind: Kind, key: &[u8]) -> Box<dyn BlockCipher> {
    match kind {
        Kind::Aes => match key.len() {
            16 => Box::new(Aes128::new_from_slice(key).expect("16-byte AES key")),
            24 => Box::new(Aes192::new_from_slice(key).expect("24-byte AES key")),
            32 => Box::new(Aes256::new_from_slice(key).expect("32-byte AES key")),
            _ => unreachable!("AES key sizes are 16, 24 or 32 bytes"),
        },
        Kind::Blowfish => {
            let cipher: Blowfish = Blowfish::new_from_slice(key).expect("Blowfish key");
            Box::new(cipher)
        }
        Kind::Des => Box::new(Des::new_from_slice(key).expect("8-byte DES key")),
        Kind::TripleDes => Box::new(TdesEde3::new_from_slice(key).expect("24-byte 3DES key")),
        Kind::Cast5 => Box::new(Cast5::new_from_slice(key).expect("CAST5 key")),
    }
}

/// The block cipher behind an OpenPGP symmetric algorithm code, for the PGP
/// layer. Unlike [`block_cipher`], the key is used exactly as OpenPGP defines
/// it (already derived to the algorithm's fixed key size), with no OpenSSL
/// compatibility quirks.
pub(crate) fn pgp_cipher(code: u8, key: &[u8]) -> Option<Box<dyn BlockCipher>> {
    Some(match code {
        2 => Box::new(TdesEde3::new_from_slice(key).ok()?) as Box<dyn BlockCipher>,
        3 => Box::new(Cast5::new_from_slice(key).ok()?),
        4 => {
            let cipher: Blowfish = Blowfish::new_from_slice(key).ok()?;
            Box::new(cipher)
        }
        7 => Box::new(Aes128::new_from_slice(key).ok()?),
        8 => Box::new(Aes192::new_from_slice(key).ok()?),
        9 => Box::new(Aes256::new_from_slice(key).ok()?),
        _ => return None,
    })
}
