//! ElGamal for OpenPGP, implemented directly on `num-bigint-dig`.
//!
//! rPGP deliberately leaves ElGamal encryption unimplemented, but contrib's
//! public-key functions accept it, so a drop-in replacement needs it. The
//! arithmetic and the EME-PKCS1-v1_5 padding follow contrib's
//! `pgp-mpi-openssl.c` and `pgp-pubenc.c` exactly.

use num_bigint::BigUint;
use num_traits::Zero;
use zeroize::Zeroizing;

use super::Error;
use super::packet::Cursor;
use crate::random;

/// Minimal big-endian encoding, as `PGP_MPI` stores it.
fn mpi_bytes(value: &BigUint) -> Vec<u8> {
    let bytes = value.to_bytes_be();
    if bytes == [0] { Vec::new() } else { bytes }
}

/// `pgp_mpi_write()`: two-byte bit count followed by the value.
pub(super) fn write_mpi(out: &mut Vec<u8>, value: &BigUint) {
    let bytes = mpi_bytes(value);
    let bits = value.bits() as u16;
    out.extend_from_slice(&bits.to_be_bytes());
    out.extend_from_slice(&bytes);
}

/// `pgp_mpi_read()`.
fn read_mpi(cursor: &mut Cursor<'_>) -> Result<BigUint, Error> {
    let bits = u16::from_be_bytes(
        cursor
            .bytes(2)?
            .try_into()
            .expect("Cursor::bytes returned two bytes"),
    ) as usize;
    let bytes = cursor.bytes(bits.div_ceil(8))?;
    Ok(BigUint::from_bytes_be(bytes))
}

/// `decide_k_bits()` from `pgp-mpi-openssl.c`.
fn k_bits(p_bits: usize) -> usize {
    if p_bits <= 5120 {
        p_bits / 10 + 160
    } else {
        (p_bits / 8 + 200) * 3 / 2
    }
}

fn random_scalar(bits: usize) -> Zeroizing<BigUint> {
    let len = bits.div_ceil(8);
    let mut bytes = Zeroizing::new(random::strong_random(len));
    let excess = len * 8 - bits;
    if excess > 0 {
        bytes[0] &= 0xff >> excess;
    }
    bytes[0] |= 0x80 >> excess;
    Zeroizing::new(BigUint::from_bytes_be(&bytes))
}

/// `pad_eme_pkcs1_v15()`: `02 || non-zero pad || 00 || msg`.
///
/// The byte source is a parameter so the padding can be unit-tested without
/// pulling PostgreSQL's RNG into the test binary.
fn pad_pkcs1(
    message: &[u8],
    res_len: usize,
    mut random_byte: impl FnMut() -> u8,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let pad_len = res_len
        .checked_sub(2 + message.len())
        .ok_or(Error::PgpKeyTooBig)?;
    if pad_len < 8 {
        return Err(Error::PgpKeyTooBig);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(res_len));
    out.push(2);
    while out.len() < 1 + pad_len {
        let byte = random_byte();
        if byte != 0 {
            out.push(byte);
        }
    }
    out.push(0);
    out.extend_from_slice(message);
    Ok(out)
}

/// Build a complete v3 PKESK body (`03 | key id | 16 | MPI c1 | MPI c2`) for
/// an ElGamal key, as `pgp_write_pubenc_sesskey()` does.
pub(super) fn encrypt_pkesk(
    key_id: &[u8; 8],
    p: &[u8],
    g: &[u8],
    y: &[u8],
    cipher_code: u8,
    session_key: &[u8],
) -> Result<Vec<u8>, Error> {
    let p_int = BigUint::from_bytes_be(p);
    let g_int = BigUint::from_bytes_be(g);
    let y_int = BigUint::from_bytes_be(y);

    let checksum: u32 = session_key.iter().map(|&b| u32::from(b)).sum();
    let mut secret = Zeroizing::new(Vec::with_capacity(session_key.len() + 3));
    secret.push(cipher_code);
    secret.extend_from_slice(session_key);
    secret.extend_from_slice(&(checksum as u16).to_be_bytes());

    let full_bytes = mpi_bytes(&p_int).len() - 1;
    let padded = pad_pkcs1(&secret, full_bytes, || random::strong_random(1)[0])?;
    let message = Zeroizing::new(BigUint::from_bytes_be(&padded));

    let k = random_scalar(k_bits(p_int.bits()));
    let c1 = g_int.modpow(&k, &p_int);
    let c2 = (&*message * y_int.modpow(&k, &p_int)) % &p_int;

    let mut body = Vec::with_capacity(11 + 2 * (2 + p.len()));
    body.push(3);
    body.extend_from_slice(key_id);
    body.push(super::key::ALG_ELGAMAL_ENCRYPT);
    write_mpi(&mut body, &c1);
    write_mpi(&mut body, &c2);
    Ok(body)
}

/// `check_eme_pkcs1_v15()`.
fn unpad_pkcs1(data: &[u8]) -> Result<&[u8], Error> {
    if data.len() < 1 + 8 + 1 || data[0] != 2 {
        return Err(Error::WrongKey);
    }
    let mut index = 1;
    while index < data.len() && data[index] != 0 {
        index += 1;
    }
    if index == data.len() || index - 1 < 8 {
        return Err(Error::WrongKey);
    }
    Ok(&data[index + 1..])
}

/// contrib's post-unpadding checks, shared by RSA and ElGamal: the checksum
/// covers the session key but not the algorithm byte, and the PKESK must end
/// right after the MPIs.
fn finish_pkesk(plain: &[u8], cursor: &Cursor<'_>) -> Result<(u8, Zeroizing<Vec<u8>>), Error> {
    if plain.len() < 3 {
        return Err(Error::WrongKey);
    }
    let checksum: u32 = plain[1..plain.len() - 2]
        .iter()
        .map(|&b| u32::from(b))
        .sum();
    let got = u16::from_be_bytes([plain[plain.len() - 2], plain[plain.len() - 1]]);
    if checksum as u16 != got {
        return Err(Error::WrongKey);
    }

    let key_len = plain.len() - 3;
    if key_len > 32 {
        return Err(Error::PgpKeyTooBig);
    }
    // contrib checks the packet ends here, after the padding and checksum.
    if !cursor.rest().is_empty() {
        return Err(Error::CorruptData);
    }
    Ok((plain[0], Zeroizing::new(plain[1..1 + key_len].to_vec())))
}

/// Decrypt a PKESK body (`[3][key id][16][MPI c1][MPI c2]`) with the ElGamal
/// secret exponent `x`, returning the symmetric algorithm and session key.
pub(super) fn decrypt_pkesk(
    p: &[u8],
    x: &[u8],
    body: &[u8],
) -> Result<(u8, Zeroizing<Vec<u8>>), Error> {
    let mut cursor = Cursor::new(body);
    if cursor.byte()? != 3 {
        return Err(Error::CorruptData);
    }
    cursor.bytes(8)?;
    if cursor.byte()? != super::key::ALG_ELGAMAL_ENCRYPT {
        return Err(Error::WrongKey);
    }
    let c1 = read_mpi(&mut cursor)?;
    let c2 = read_mpi(&mut cursor)?;

    let p_int = BigUint::from_bytes_be(p);
    let x_int = Zeroizing::new(BigUint::from_bytes_be(x));
    let shared = Zeroizing::new(c1.modpow(&x_int, &p_int));
    if shared.is_zero() {
        return Err(Error::WrongKey);
    }
    let message = Zeroizing::new((c2 * shared.modpow(&(&p_int - 2u8), &p_int)) % &p_int);
    let bytes = Zeroizing::new(message.to_bytes_be());
    let plain = unpad_pkcs1(&bytes)?;
    finish_pkesk(plain, &cursor)
}

/// Decrypt an RSA PKESK body with contrib's raw modular exponentiation and
/// EME-PKCS1-v1_5 handling. The ciphertext MPI is decrypted as `c^d mod n`;
/// its big-endian value loses leading zero bytes exactly like `bn_to_mpi()`.
pub(super) fn decrypt_rsa_pkesk(
    n: &[u8],
    d: &[u8],
    body: &[u8],
) -> Result<(u8, Zeroizing<Vec<u8>>), Error> {
    let mut cursor = Cursor::new(body);
    if cursor.byte()? != 3 {
        return Err(Error::CorruptData);
    }
    cursor.bytes(8)?;
    if !matches!(
        cursor.byte()?,
        super::key::ALG_RSA_ENCRYPT_SIGN | super::key::ALG_RSA_ENCRYPT
    ) {
        return Err(Error::CorruptData);
    }
    let c = read_mpi(&mut cursor)?;

    let modulus = BigUint::from_bytes_be(n);
    let d_int = Zeroizing::new(BigUint::from_bytes_be(d));
    let message = Zeroizing::new(c.modpow(&d_int, &modulus));
    let bytes = Zeroizing::new(message.to_bytes_be());
    let plain = unpad_pkcs1(&bytes)?;
    finish_pkesk(plain, &cursor)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A 512-bit ElGamal key would take a while to generate, so use the same
    // small parameters for the arithmetic sanity checks and rely on the
    // differential suite for the real key.
    #[test]
    fn mpi_round_trip() {
        let value = BigUint::from_bytes_be(&[0x01, 0x00, 0xff]);
        let mut out = Vec::new();
        write_mpi(&mut out, &value);
        assert_eq!(out, [0, 17, 0x01, 0x00, 0xff]);
        let mut cursor = Cursor::new(&out);
        assert_eq!(read_mpi(&mut cursor).unwrap(), value);
        assert!(cursor.rest().is_empty());
    }

    #[test]
    fn pkcs1_padding_round_trip() {
        let mut next = 1u8;
        let mut rng = || {
            next += 1;
            if next == 0 { 1 } else { next }
        };
        let padded = pad_pkcs1(b"abc", 32, &mut rng).unwrap();
        assert_eq!(padded.len(), 32);
        assert_eq!(padded[0], 2);
        assert_eq!(unpad_pkcs1(&padded).unwrap(), b"abc");
        assert_eq!(unpad_pkcs1(&[2, 1, 2, 0, 9]), Err(Error::WrongKey));
        assert_eq!(
            unpad_pkcs1(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(Error::WrongKey)
        );
    }

    #[test]
    fn k_bits_matches_contrib() {
        assert_eq!(k_bits(2048), 364);
        assert_eq!(k_bits(5120), 672);
        assert_eq!(k_bits(8192), 1836);
    }
}
