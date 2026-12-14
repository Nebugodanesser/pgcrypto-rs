// MD5-crypt (`$1$`), the classic FreeBSD/Linux password hash.
//
// This follows contrib's `crypt-md5.c` literally, including its historical
// quirk: the "something really weird" bit loop appends a NUL byte (the
// buffer was just cleared) rather than a byte of the alternate digest.

use md5::{Digest, Md5};

use crate::crypt::util::to64;

const MAGIC: &[u8] = b"$1$";
const MD5_SIZE: usize = 16;

/// Compute an MD5-crypt hash. `salt` is the full string beginning with `$1$`
/// (or a bare salt); at most eight bytes up to the next `$` are used.
pub(crate) fn md5_crypt(password: &[u8], salt: &str) -> String {
    let body = salt.strip_prefix("$1$").unwrap_or(salt);
    let raw_salt = body.split('$').next().unwrap_or("");
    let salt_bytes = raw_salt.as_bytes();
    let salt_bytes = &salt_bytes[..salt_bytes.len().min(8)];

    let mut ctx = Md5::new();
    ctx.update(password);
    ctx.update(MAGIC);
    ctx.update(salt_bytes);

    // MD5(password, salt, password).
    let mut alt = Md5::new();
    alt.update(password);
    alt.update(salt_bytes);
    alt.update(password);
    let alternate = alt.finalize();

    let mut remaining = password.len();
    while remaining > 0 {
        let take = remaining.min(MD5_SIZE);
        ctx.update(&alternate[..take]);
        remaining -= take;
    }

    // "Then something really weird...": contrib clears `final` right before
    // this loop, so the odd branch hashes a zero byte, not a digest byte.
    let mut bits = password.len();
    while bits > 0 {
        if bits & 1 == 1 {
            ctx.update([0u8]);
        } else {
            ctx.update(&password[..1]);
        }
        bits >>= 1;
    }

    let mut digest = ctx.finalize().to_vec();

    let mut out = String::with_capacity(3 + salt_bytes.len() + 1 + 22);
    out.push_str("$1$");
    out.push_str(&String::from_utf8_lossy(salt_bytes));
    out.push('$');

    for round in 0..1000 {
        let mut ctx = Md5::new();
        if round & 1 == 1 {
            ctx.update(password);
        } else {
            ctx.update(&digest);
        }
        if round % 3 != 0 {
            ctx.update(salt_bytes);
        }
        if round % 7 != 0 {
            ctx.update(password);
        }
        if round & 1 == 1 {
            ctx.update(&digest);
        } else {
            ctx.update(password);
        }
        digest = ctx.finalize().to_vec();
    }

    let f = &digest;
    let mut value = ((f[0] as u32) << 16) | ((f[6] as u32) << 8) | f[12] as u32;
    to64(&mut out, value, 4);
    value = ((f[1] as u32) << 16) | ((f[7] as u32) << 8) | f[13] as u32;
    to64(&mut out, value, 4);
    value = ((f[2] as u32) << 16) | ((f[8] as u32) << 8) | f[14] as u32;
    to64(&mut out, value, 4);
    value = ((f[3] as u32) << 16) | ((f[9] as u32) << 8) | f[15] as u32;
    to64(&mut out, value, 4);
    value = ((f[4] as u32) << 16) | ((f[10] as u32) << 8) | f[5] as u32;
    to64(&mut out, value, 4);
    value = f[11] as u32;
    to64(&mut out, value, 2);
    out
}
