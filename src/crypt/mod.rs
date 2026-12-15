// The `crypt(3)` and `gen_salt(3)` family.
//
// The dispatch and the salt generators mirror contrib `pgcrypto` one to one:
// same accepted prefixes, same length limits, same validation order and the
// same error messages/SQLSTATEs.

mod bcrypt;
mod des;
mod md5crypt;
mod shacrypt;
mod util;

use crate::error;
use crate::guc;
use crate::random;

const XDES_DEFAULT_ROUNDS: i32 = 725;
const BF_DEFAULT_ROUNDS: i32 = 6;
const BF_MIN_ROUNDS: i32 = 4;
const BF_MAX_ROUNDS: i32 = 31;
const SHACRYPT_DEFAULT_ROUNDS: i32 = 5000;
const SHACRYPT_MIN_ROUNDS: i32 = 1000;
const SHACRYPT_MAX_ROUNDS: i32 = 999_999_999;
const SHACRYPT_SALT_LEN: usize = 16;

/// `crypt(text, text)`. Dispatch order and prefix matching follow
/// `px_crypt()` in `px-crypt.c`.
pub(crate) fn crypt(password: &str, salt: &str) -> String {
    guc::check_builtin_crypto();
    let bytes = salt.as_bytes();
    if bytes.starts_with(b"$2a$") || bytes.starts_with(b"$2x$") {
        bcrypt::bcrypt_crypt(password.as_bytes(), salt)
    } else if bytes.starts_with(b"$2$") {
        // Present in the dispatch table without an implementation.
        error::crypt_null()
    } else if bytes.starts_with(b"$1$") {
        md5crypt::md5_crypt(password.as_bytes(), salt)
    } else if bytes.starts_with(b"$5$") || bytes.starts_with(b"$6$") {
        shacrypt::sha_crypt(password.as_bytes(), salt)
    } else if bytes.starts_with(b"_") {
        des_extended(password.as_bytes(), salt)
    } else {
        des_traditional(password.as_bytes(), salt)
    }
}

/// Traditional DES: two salt characters, the DES key is the first eight
/// password bytes.
fn des_traditional(password: &[u8], salt: &str) -> String {
    let bytes = salt.as_bytes();
    if bytes.len() < 2 {
        error::invalid_salt();
    }
    let salt_value = (util::ascii_to_bin(bytes[1]) << 6) | util::ascii_to_bin(bytes[0]);

    let mut out = util::truncate_prefix(salt, 2).to_string();
    out.push_str(&des::des_crypt(password, salt_value));
    out
}

/// BSDi extended DES: `_`, four count characters, four salt characters.
fn des_extended(password: &[u8], salt: &str) -> String {
    let bytes = salt.as_bytes();
    if bytes.len() < 9 {
        error::invalid_salt();
    }

    let mut count = 0u32;
    for (i, &byte) in bytes[1..5].iter().enumerate() {
        count |= util::ascii_to_bin(byte) << (i * 6);
    }
    let mut salt_value = 0u32;
    for (i, &byte) in bytes[5..9].iter().enumerate() {
        salt_value |= util::ascii_to_bin(byte) << (i * 6);
    }

    // `do_des()` fails on a zero round count, which surfaces as a NULL result.
    if count == 0 {
        error::crypt_null();
    }

    let mut out = util::truncate_prefix(salt, 9).to_string();
    out.push_str(&des::xdes_crypt(password, count, salt_value));
    out
}

/// `gen_salt(text [, integer])`. `rounds == 0` selects the per-algorithm
/// default, exactly like `px_gen_salt()`.
pub(crate) fn gen_salt(kind: &str, rounds: i32) -> String {
    guc::check_builtin_crypto();
    // The C implementation copies the type name through a 128-byte buffer.
    let kind = util::truncate_prefix(kind, 128);

    if kind.eq_ignore_ascii_case("des") {
        if rounds != 0 && rounds != 25 {
            error::gen_salt_bad_rounds();
        }
        let bytes = random::strong_random_for_salt(2);
        let mut out = String::with_capacity(2);
        util::to64(&mut out, bytes[0] as u32 & 0x3f, 1);
        util::to64(&mut out, bytes[1] as u32 & 0x3f, 1);
        out
    } else if kind.eq_ignore_ascii_case("md5") {
        if rounds != 0 && rounds != 1000 {
            error::gen_salt_bad_rounds();
        }
        let bytes = random::strong_random_for_salt(6);
        format!(
            "$1${}",
            encode_bits(&bytes[0..3], 4) + &encode_bits(&bytes[3..6], 4)
        )
    } else if kind.eq_ignore_ascii_case("xdes") {
        let rounds = if rounds == 0 {
            XDES_DEFAULT_ROUNDS
        } else {
            rounds
        };
        if !(1..=0x00ff_ffff).contains(&rounds) || rounds % 2 == 0 {
            error::gen_salt_bad_rounds();
        }
        let bytes = random::strong_random_for_salt(3);
        let mut out = String::with_capacity(9);
        out.push('_');
        util::to64(&mut out, rounds as u32, 4);
        out.push_str(&encode_bits(&bytes[0..3], 4));
        out
    } else if kind.eq_ignore_ascii_case("bf") {
        let rounds = if rounds == 0 {
            BF_DEFAULT_ROUNDS
        } else {
            rounds
        };
        if !(BF_MIN_ROUNDS..=BF_MAX_ROUNDS).contains(&rounds) {
            error::gen_salt_bad_rounds();
        }
        let bytes = random::strong_random_for_salt(16);
        format!("$2a${rounds:02}${}", util::bcrypt_encode(&bytes))
    } else if kind.eq_ignore_ascii_case("sha256crypt") {
        sha_salt("$5$", rounds)
    } else if kind.eq_ignore_ascii_case("sha512crypt") {
        sha_salt("$6$", rounds)
    } else {
        error::gen_salt_unknown_algorithm();
    }
}

fn sha_salt(magic: &str, rounds: i32) -> String {
    let rounds = if rounds == 0 {
        SHACRYPT_DEFAULT_ROUNDS
    } else {
        rounds
    };
    if !(SHACRYPT_MIN_ROUNDS..=SHACRYPT_MAX_ROUNDS).contains(&rounds) {
        error::gen_salt_bad_rounds();
    }

    let bytes = random::strong_random_for_salt(SHACRYPT_SALT_LEN);
    let mut out = String::with_capacity(31);
    out.push_str(magic);
    out.push_str(&format!("rounds={rounds}$"));
    for &byte in &bytes {
        out.push(util::CRYPT64[byte as usize & 0x3f] as char);
    }
    out
}

/// `_crypt_gensalt_*_rn()` helpers: little-endian 24-bit group, four
/// characters from the crypt alphabet.
fn encode_bits(bytes: &[u8], count: usize) -> String {
    let value = (bytes[0] as u32) | ((bytes[1] as u32) << 8) | ((bytes[2] as u32) << 16);
    util::encode_val(value, count)
}
