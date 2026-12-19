//! OpenPGP symmetric algorithms and the two CFB flavours used by the packet
//! format: ordinary full-block CFB for SEIPD packets (tag 18) and the
//! resynchronising variant of the old Symmetrically Encrypted Data packet
//! (tag 9). This is a direct port of contrib's `pgp-cfb.c`.

use zeroize::{Zeroize, Zeroizing};

use crate::symmetric::{BlockCipher, pgp_cipher};

use super::Error;

/// The symmetric algorithms contrib can initialise through OpenSSL, with the
/// codes and sizes from `cipher_list[]` in `pgp.c`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Cipher {
    TripleDes,
    Cast5,
    Blowfish,
    Aes128,
    Aes192,
    Aes256,
    /// Accepted by contrib's cipher table, but OpenSSL has no Twofish
    /// provider, so initialising it fails with `Unsupported cipher algorithm`.
    Twofish,
}

impl Cipher {
    pub(crate) fn from_code(code: u8) -> Result<Self, Error> {
        Ok(match code {
            2 => Self::TripleDes,
            3 => Self::Cast5,
            4 => Self::Blowfish,
            7 => Self::Aes128,
            8 => Self::Aes192,
            9 => Self::Aes256,
            10 => Self::Twofish,
            _ => return Err(Error::UnsupportedCipher),
        })
    }

    pub(crate) fn code(self) -> u8 {
        match self {
            Self::TripleDes => 2,
            Self::Cast5 => 3,
            Self::Blowfish => 4,
            Self::Aes128 => 7,
            Self::Aes192 => 8,
            Self::Aes256 => 9,
            Self::Twofish => 10,
        }
    }

    pub(crate) fn key_size(self) -> usize {
        match self {
            Self::TripleDes => 24,
            Self::Cast5 | Self::Blowfish | Self::Aes128 => 16,
            Self::Aes192 => 24,
            Self::Aes256 | Self::Twofish => 32,
        }
    }

    pub(crate) fn block_size(self) -> usize {
        match self {
            Self::TripleDes | Self::Cast5 | Self::Blowfish => 8,
            Self::Aes128 | Self::Aes192 | Self::Aes256 | Self::Twofish => 16,
        }
    }

    /// `pgp_load_cipher()` plus the key handling in OpenSSL's `ossl_*_init()`
    /// callbacks.
    ///
    /// The key passed here is the S2K result, whose length is the size of the
    /// S2K cipher, not necessarily of the data cipher. OpenSSL reshapes it per
    /// algorithm: 3DES and CAST5 zero-pad or truncate to 24 and 16 bytes, AES
    /// rounds the length up to 16/24/32 bytes and zero-pads, and Blowfish
    /// takes the key verbatim.
    fn load(self, key: &[u8]) -> Result<Box<dyn BlockCipher>, Error> {
        let boxed = match self {
            Self::Twofish => None,
            Self::TripleDes => pgp_cipher(2, pad(key, 24).as_slice()),
            Self::Cast5 => pgp_cipher(3, pad(key, 16).as_slice()),
            Self::Blowfish => pgp_cipher(4, key),
            Self::Aes128 | Self::Aes192 | Self::Aes256 => {
                let size = match key.len() {
                    0..=16 => 16,
                    17..=24 => 24,
                    25..=32 => 32,
                    _ => return Err(Error::KeyTooBig),
                };
                let code = match size {
                    16 => 7,
                    24 => 8,
                    _ => 9,
                };
                pgp_cipher(code, pad(key, size).as_slice())
            }
        };
        boxed.ok_or(Error::UnsupportedCipher)
    }
}

/// OpenSSL's fixed-size key buffers are zero-filled before the copy and
/// cleared again on drop.
fn pad(key: &[u8], size: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![0u8; size]);
    let n = key.len().min(size);
    out[..n].copy_from_slice(&key[..n]);
    out
}

/// One CFB context. `resync` selects the OpenPGP 2-byte resynchronisation
/// after the first block, used by the pre-MDC tag 9 packet.
pub(crate) struct Cfb {
    cipher: Box<dyn BlockCipher>,
    block_size: usize,
    resync: bool,
    fr: Vec<u8>,
    fre: Vec<u8>,
    encbuf: Vec<u8>,
    pos: usize,
    block_no: usize,
}

impl Cfb {
    pub(crate) fn new(cipher: Cipher, key: &[u8], resync: bool) -> Result<Self, Error> {
        Self::new_with_iv(cipher, key, &[], resync)
    }

    /// The same context with an explicit initialisation vector, as used by the
    /// S2K-protected secret-key packets.
    pub(crate) fn new_with_iv(
        cipher: Cipher,
        key: &[u8],
        iv: &[u8],
        resync: bool,
    ) -> Result<Self, Error> {
        let cipher = cipher.load(key)?;
        let block_size = cipher.block_size();
        if !iv.is_empty() && iv.len() != block_size {
            return Err(Error::CorruptData);
        }
        let mut fr = vec![0; block_size];
        fr[..iv.len()].copy_from_slice(iv);
        Ok(Self {
            cipher,
            block_size,
            resync,
            fr,
            fre: vec![0; block_size],
            encbuf: vec![0; block_size],
            pos: 0,
            block_no: 0,
        })
    }

    pub(crate) fn encrypt(&mut self, data: &[u8]) -> Vec<u8> {
        self.process(data, true)
    }

    pub(crate) fn decrypt(&mut self, data: &[u8]) -> Vec<u8> {
        self.process(data, false)
    }

    fn keystream(&mut self) {
        self.fre.copy_from_slice(&self.fr);
        self.cipher.encrypt_block(&mut self.fre);
    }

    fn mix_block(
        &mut self,
        out: &mut Vec<u8>,
        at: &mut usize,
        data: &[u8],
        n: usize,
        encrypt: bool,
    ) {
        for i in 0..n {
            let index = self.pos + i;
            let byte = data[*at + i];
            if encrypt {
                self.encbuf[index] = self.fre[index] ^ byte;
                out.push(self.encbuf[index]);
            } else {
                self.encbuf[index] = byte;
                out.push(self.fre[index] ^ byte);
            }
        }
        self.pos += n;
        *at += n;
    }

    /// `cfb_process()` with the `mix_encrypt_*`/`mix_decrypt_*` variants
    /// folded into one loop. The whole message is processed in a single call,
    /// so `pos` is always zero on entry and after every full block.
    fn process(&mut self, data: &[u8], encrypt: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut at = 0usize;

        while at < data.len() {
            self.keystream();
            if self.block_no < 5 {
                self.block_no += 1;
            }

            if self.resync && self.block_no == 2 {
                // The second "block" of an OpenPGP CFB stream is just the two
                // repeated check bytes. After it, the feedback register is the
                // last block_size-2 ciphertext bytes followed by these two.
                let n = (2 - self.pos).min(data.len() - at);
                self.mix_block(&mut out, &mut at, data, n, encrypt);
                if self.pos == 2 {
                    let tail = Zeroizing::new(self.encbuf[2..self.block_size].to_vec());
                    self.fr[..self.block_size - 2].copy_from_slice(&tail);
                    self.fr[self.block_size - 2..].copy_from_slice(&self.encbuf[..2]);
                    self.pos = 0;
                }
                continue;
            }

            let n = self.block_size.min(data.len() - at);
            self.mix_block(&mut out, &mut at, data, n, encrypt);
            if self.pos == self.block_size {
                self.fr.copy_from_slice(&self.encbuf);
                self.pos = 0;
            }
        }

        out
    }
}

impl Drop for Cfb {
    fn drop(&mut self) {
        self.fr.zeroize();
        self.fre.zeroize();
        self.encbuf.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The prefix of an SEIPD packet is encrypted in ordinary CFB with a
    /// zero IV; with an all-zero plaintext the ciphertext is the raw AES-128
    /// keystream `E(0)` for the key from FIPS-197.
    #[test]
    fn normal_cfb_matches_known_keystream() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut cfb = Cfb::new(Cipher::Aes128, &key, false).unwrap();
        let zeros = [0u8; 16];
        let encrypted = cfb.encrypt(&zeros);
        assert_eq!(
            encrypted,
            [
                0xc6, 0xa1, 0x3b, 0x37, 0x87, 0x8f, 0x5b, 0x82, 0x6f, 0x4f, 0x81, 0x62, 0xa1, 0xc8,
                0xd8, 0x79
            ]
        );
    }
}
