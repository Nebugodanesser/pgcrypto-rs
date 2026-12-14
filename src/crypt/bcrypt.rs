// bcrypt (`$2a$` / `$2x$`).
//
// contrib `pgcrypto` embeds Solar Designer's `crypt_blowfish`. The Blowfish
// key schedule is delegated to the `bcrypt` crate, which implements the same
// (corrected) variant for `$2a$`. The historical `$2x$` variant is reproduced
// by pre-expanding the password into the 18 key words crypt_blowfish would
// derive, including its sign-extension bug for bytes >= 0x80.

use bcrypt::{HashParts, Version};

use crate::crypt::util::bcrypt_decode;
use crate::error;

/// Compute a bcrypt hash for a full `$2a$`/`$2x$` salt string.
pub(crate) fn bcrypt_crypt(password: &[u8], salt: &str) -> String {
    let bytes = salt.as_bytes();

    // `_crypt_blowfish_rn()` refuses anything shorter than a complete setting.
    if bytes.len() < 29 {
        error::invalid_salt();
    }
    if bytes[0] != b'$'
        || bytes[1] != b'2'
        || (bytes[2] != b'a' && bytes[2] != b'x')
        || bytes[3] != b'$'
        || !(b'0'..=b'3').contains(&bytes[4])
        || !bytes[5].is_ascii_digit()
        || (bytes[4] == b'3' && bytes[5] > b'1')
        || bytes[6] != b'$'
    {
        error::invalid_salt();
    }

    let cost = ((bytes[4] - b'0') * 10 + (bytes[5] - b'0')) as u32;
    // `1 << cost` must be at least 16.
    if cost < 4 {
        error::invalid_salt();
    }

    let salt_bytes = match bcrypt_decode(&bytes[7..29]) {
        Some(value) => value,
        None => error::invalid_salt(),
    };

    let key = if bytes[2] == b'x' {
        sign_extended_key(password)
    } else {
        password.to_vec()
    };

    let parts: HashParts =
        bcrypt::hash_with_salt(&key, cost, salt_bytes).unwrap_or_else(|_| error::invalid_salt());

    let version = if bytes[2] == b'x' {
        Version::TwoX
    } else {
        Version::TwoA
    };
    parts.format_for_version(version)
}

/// `BF_set_key(..., sign_extension_bug = true)` reads the password cyclically
/// (with a single NUL byte in the cycle) and sign-extends each byte into a
/// 32-bit word. Materialising those 18 words as a 72-byte key makes the
/// `bcrypt` crate derive exactly the same expanded key.
fn sign_extended_key(password: &[u8]) -> Vec<u8> {
    let mut effective = Vec::with_capacity(72);
    if password.is_empty() {
        effective.resize(72, 0);
    } else {
        let mut cycle = password.iter().copied().chain(std::iter::once(0u8)).cycle();
        for _ in 0..72 {
            effective.push(cycle.next().expect("infinite cycle"));
        }
    }

    let mut key = Vec::with_capacity(72);
    for word in effective.as_chunks::<4>().0 {
        let mut value = 0u32;
        for &byte in word {
            let extended = if byte >= 0x80 {
                0xffff_ff00 | byte as u32
            } else {
                byte as u32
            };
            value = (value << 8) | extended;
        }
        key.extend_from_slice(&value.to_be_bytes());
    }
    key
}
