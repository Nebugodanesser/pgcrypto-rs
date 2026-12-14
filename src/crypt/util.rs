// Shared alphabet and encoding helpers for the `crypt(3)` family.
//
// Two alphabets are involved and they are *not* interchangeable:
//
//   * cry base64: "./0123456789A-Za-z" with the low six bits emitted first.
//     Used by DES, MD5-crypt and SHA-crypt.
//   * bcrypt base64: "./A-Za-z0-9" with the standard big-endian bit order.
//     Used by bcrypt salts and hashes.

pub(crate) const CRYPT64: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub(crate) const BCRYPT64: &[u8; 64] =
    b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Append `count` characters encoding `value`, least significant group first.
/// This is `_crypt_to64()` from the reference implementations.
pub(crate) fn to64(out: &mut String, mut value: u32, count: usize) {
    for _ in 0..count {
        out.push(CRYPT64[(value & 0x3f) as usize] as char);
        value >>= 6;
    }
}

/// Encode `value` as `count` crypt-base64 characters (wrapper around `to64`).
pub(crate) fn encode_val(value: u32, count: usize) -> String {
    let mut out = String::with_capacity(count);
    to64(&mut out, value, count);
    out
}

/// Encode 16 salt bytes the way `BF_encode()` does: standard base64 bit order
/// using the bcrypt alphabet, no padding.
pub(crate) fn bcrypt_encode(bytes: &[u8]) -> String {
    let groups = bytes.len().div_ceil(3);
    let mut out = String::with_capacity(groups * 4);
    for group in 0..groups {
        let mut enc = 0u32;
        for slot in 0..3 {
            enc <<= 8;
            enc |= bytes.get(group * 3 + slot).copied().unwrap_or(0) as u32;
        }
        for _ in 0..4 {
            out.push(BCRYPT64[((enc >> 18) & 0x3f) as usize] as char);
            enc <<= 6;
        }
    }
    match bytes.len() % 3 {
        1 => {
            out.pop();
            out.pop();
        }
        2 => {
            out.pop();
        }
        _ => {}
    }
    out
}

fn bcrypt_value(ch: u8) -> Option<u8> {
    BCRYPT64.iter().position(|&c| c == ch).map(|v| v as u8)
}

/// Decode 22 bcrypt-base64 characters into 16 salt bytes, mirroring
/// `BF_decode()`. Returns `None` on an invalid character.
pub(crate) fn bcrypt_decode(input: &[u8]) -> Option<[u8; 16]> {
    let mut out = [0u8; 16];
    let mut written = 0;
    let mut chars = input.iter().copied();

    loop {
        let c1 = bcrypt_value(chars.next()?)?;
        let c2 = bcrypt_value(chars.next()?)?;
        out[written] = (c1 << 2) | ((c2 & 0x30) >> 4);
        written += 1;
        if written == out.len() {
            break;
        }

        let c3 = bcrypt_value(chars.next()?)?;
        out[written] = ((c2 & 0x0f) << 4) | ((c3 & 0x3c) >> 2);
        written += 1;
        if written == out.len() {
            break;
        }

        let c4 = bcrypt_value(chars.next()?)?;
        out[written] = ((c3 & 0x03) << 6) | c4;
        written += 1;
        if written == out.len() {
            break;
        }
    }

    Some(out)
}

/// contrib's `ascii_to_bin()`: deliberately maps out-of-range characters to 0
/// instead of rejecting them, so that arbitrary salt strings still produce a
/// (garbage) hash rather than an error.
pub(crate) fn ascii_to_bin(ch: u8) -> u32 {
    if ch > b'z' {
        0
    } else if ch >= b'a' {
        (ch - b'a' + 38) as u32
    } else if ch > b'Z' {
        0
    } else if ch >= b'A' {
        (ch - b'A' + 12) as u32
    } else if ch > b'9' {
        0
    } else if ch >= b'.' {
        (ch - b'.') as u32
    } else {
        0
    }
}

/// Prefix the first `max_bytes` bytes of `value`, never splitting a UTF-8
/// character. Contrib copies raw bytes, which can produce invalid text for
/// non-ASCII salts; refusing to split keeps the Rust side sound.
pub(crate) fn truncate_prefix(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}
