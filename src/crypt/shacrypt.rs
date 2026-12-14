// SHA-crypt (`$5$` and `$6$`), as implemented by Ulrich Drepper's reference
// code and by contrib pgcrypto's `crypt-sha.c`.
//
// Formatting details matter for compatibility:
//   * `rounds=N$` is only emitted when the caller's salt contained it;
//   * the salt is copied verbatim (up to 16 characters from the crypt
//     alphabet) and the rest of the input is ignored;
//   * out-of-range round counts are clamped with a NOTICE, not an error.

use sha2::{Digest, Sha256, Sha512};

use crate::crypt::util::{CRYPT64, to64};
use crate::error;

const SALT_MAX: usize = 16;
const ROUNDS_DEFAULT: u32 = 5000;
const ROUNDS_MIN: u32 = 1000;
const ROUNDS_MAX: u32 = 999_999_999;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Kind {
    Sha256,
    Sha512,
}

/// Compute a SHA-crypt hash. `salt` is the full string beginning with `$5$` or
/// `$6$`.
pub(crate) fn sha_crypt(password: &[u8], salt: &str) -> String {
    let bytes = salt.as_bytes();
    if bytes.len() < 3 {
        error::invalid_salt();
    }
    if bytes[0] != b'$' || bytes[2] != b'$' {
        error::invalid_salt_format();
    }
    let kind = match bytes[1] {
        b'5' => Kind::Sha256,
        b'6' => Kind::Sha512,
        other => error::unknown_crypt_identifier(other as char),
    };

    let body = &salt[3..];
    let mut rest = body;
    let mut rounds = ROUNDS_DEFAULT;
    let mut custom_rounds = false;

    if let Some(after) = rest.strip_prefix("rounds=") {
        let (value, consumed) = parse_int(after);
        let tail = &after[consumed..];
        if !tail.starts_with('$') {
            error::could_not_parse_salt_options();
        }
        if value > ROUNDS_MAX as i64 {
            error::rounds_clamped(value, ROUNDS_MAX, true);
            rounds = ROUNDS_MAX;
        } else if value < ROUNDS_MIN as i64 {
            error::rounds_clamped(value, ROUNDS_MIN, false);
            rounds = ROUNDS_MIN;
        } else {
            rounds = value as u32;
        }
        custom_rounds = true;
        rest = &tail[1..];
    }

    let decoded = collect_salt(rest);
    // contrib feeds the *raw* remainder (not the decoded salt) to digest B and
    // to digest DS, using only the first `salt_len` bytes. The two differ when
    // the salt starts with `$` (e.g. `$5$$CCCC`): the decoded salt is `CCCC`
    // while the raw prefix is `$CCC`. Reproducing that quirk is required for
    // hash-equality with contrib.
    let raw_salt = &rest.as_bytes()[..decoded.len()];
    let salt = &decoded[..];

    let digest = match kind {
        Kind::Sha256 => compute::<Sha256>(password, salt, raw_salt, rounds),
        Kind::Sha512 => compute::<Sha512>(password, salt, raw_salt, rounds),
    };

    let mut out = String::with_capacity(3 + 17 + salt.len() + 86);
    out.push_str(if kind == Kind::Sha256 { "$5$" } else { "$6$" });
    if custom_rounds {
        out.push_str(&format!("rounds={rounds}$"));
    }
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');
    match kind {
        Kind::Sha256 => encode_sha256(&digest, &mut out),
        Kind::Sha512 => encode_sha512(&digest, &mut out),
    }
    out
}

/// `strtoint(..., 10)`: skip whitespace, accept an optional sign, then decimal
/// digits, and saturate at the `int` boundaries. Returns the value and the
/// number of bytes consumed. `strtoint()` does not raise on overflow — it
/// clamps and sets `errno`, which `crypt-sha.c` ignores.
fn parse_int(input: &str) -> (i64, usize) {
    let bytes = input.as_bytes();
    let mut index = 0;
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }

    let mut negative = false;
    if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
        negative = bytes[index] == b'-';
        index += 1;
    }

    let digits_start = index;
    let mut value: i64 = 0;
    let mut overflow = false;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        let digit = (bytes[index] - b'0') as i64;
        if value > (i64::MAX - digit) / 10 {
            overflow = true;
        } else if !overflow {
            value = value * 10 + digit;
        }
        index += 1;
    }

    if index == digits_start {
        // No digits: `strtol` leaves the end pointer at the original position.
        return (0, 0);
    }

    let signed = if overflow {
        if negative { i64::MIN } else { i64::MAX }
    } else if negative {
        -value
    } else {
        value
    };

    (signed.clamp(i32::MIN as i64, i32::MAX as i64), index)
}

/// Collect up to 16 characters of salt, mirroring the loop in `crypt-sha.c`.
fn collect_salt(body: &str) -> Vec<u8> {
    let bytes = body.as_bytes();

    // contrib runs these `strstr()` checks against the whole remaining salt on
    // every pass, so doing them once is equivalent (and catches magic strings
    // that appear after the 16th character as well).
    if body.contains("$5$") || body.contains("$6$") {
        error::bogus_magic_in_salt();
    }
    if body.contains("rounds=") {
        error::rounds_option_in_salt();
    }

    let mut salt = Vec::with_capacity(SALT_MAX);
    for (index, &ch) in bytes.iter().enumerate().take(SALT_MAX) {
        if ch != b'$' {
            if !CRYPT64.contains(&ch) {
                let character = body[index..].chars().next().unwrap_or('\u{fffd}');
                error::invalid_salt_character(&character.to_string());
            }
            salt.push(ch);
        } else if !salt.is_empty() {
            break;
        }
    }

    salt
}

fn compute<D: Digest>(password: &[u8], salt: &[u8], raw_salt: &[u8], rounds: u32) -> Vec<u8> {
    let mut a = D::new();
    a.update(password);
    a.update(salt);

    let mut b = D::new();
    b.update(password);
    b.update(raw_salt);
    b.update(password);
    let b = b.finalize();
    let block = b.len();

    let mut remaining = password.len();
    while remaining > block {
        a.update(&b);
        remaining -= block;
    }
    a.update(&b[..remaining]);

    let mut bits = password.len();
    while bits > 0 {
        if bits & 1 == 1 {
            a.update(&b);
        } else {
            a.update(password);
        }
        bits >>= 1;
    }
    let a = a.finalize();

    let mut dp = D::new();
    for _ in 0..password.len() {
        dp.update(password);
    }
    let dp = dp.finalize();
    let p: Vec<u8> = (0..password.len()).map(|i| dp[i % block]).collect();

    let mut ds = D::new();
    for _ in 0..(16 + a[0] as usize) {
        ds.update(raw_salt);
    }
    let ds = ds.finalize();
    let s: Vec<u8> = (0..salt.len()).map(|i| ds[i % block]).collect();

    let mut current = a;
    for round in 0..rounds {
        #[cfg(not(test))]
        if round % 1024 == 0 {
            pgrx::check_for_interrupts();
        }
        let mut c = D::new();
        if round & 1 == 1 {
            c.update(&p);
        } else {
            c.update(&current);
        }
        if round % 3 != 0 {
            c.update(&s);
        }
        if round % 7 != 0 {
            c.update(&p);
        }
        if round & 1 == 1 {
            c.update(&current);
        } else {
            c.update(&p);
        }
        current = c.finalize();
    }

    current.to_vec()
}

fn encode_sha256(digest: &[u8], out: &mut String) {
    const INDICES: &[(usize, usize, usize)] = &[
        (0, 10, 20),
        (21, 1, 11),
        (12, 22, 2),
        (3, 13, 23),
        (24, 4, 14),
        (15, 25, 5),
        (6, 16, 26),
        (27, 7, 17),
        (18, 28, 8),
        (9, 19, 29),
    ];
    for &(a, b, c) in INDICES {
        let value = ((digest[a] as u32) << 16) | ((digest[b] as u32) << 8) | digest[c] as u32;
        to64(out, value, 4);
    }
    let value = ((digest[31] as u32) << 8) | digest[30] as u32;
    to64(out, value, 3);
}

fn encode_sha512(digest: &[u8], out: &mut String) {
    const INDICES: &[(usize, usize, usize)] = &[
        (0, 21, 42),
        (22, 43, 1),
        (44, 2, 23),
        (3, 24, 45),
        (25, 46, 4),
        (47, 5, 26),
        (6, 27, 48),
        (28, 49, 7),
        (50, 8, 29),
        (9, 30, 51),
        (31, 52, 10),
        (53, 11, 32),
        (12, 33, 54),
        (34, 55, 13),
        (56, 14, 35),
        (15, 36, 57),
        (37, 58, 16),
        (59, 17, 38),
        (18, 39, 60),
        (40, 61, 19),
        (62, 20, 41),
    ];
    for &(a, b, c) in INDICES {
        let value = ((digest[a] as u32) << 16) | ((digest[b] as u32) << 8) | digest[c] as u32;
        to64(out, value, 4);
    }
    let value = digest[63] as u32;
    to64(out, value, 2);
}
