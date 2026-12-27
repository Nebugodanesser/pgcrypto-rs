//! OpenPGP symmetric encryption and decryption for the contrib-compatible
//! `pgp_sym_encrypt*` / `pgp_sym_decrypt*` functions.
//!
//! This is a port of contrib's `pgp-encrypt.c`, `pgp-decrypt.c`, `pgp-s2k.c`
//! and `pgp-cfb.c` onto the RustCrypto block ciphers used by the raw
//! encryption functions. The observable behaviour — option parsing, packet
//! layout, error messages and SQLSTATEs — follows contrib.

mod cipher;
mod compress;
mod elgamal;
mod key;
mod packet;
mod pubkey;
mod pubkey_v6;
mod sign;
mod sym_v6;
#[cfg(test)]
mod test_support;
mod v6;

pub(crate) use key::{key_id, key_id_unified};
pub(crate) use pubkey::{decrypt as pub_decrypt, encrypt as pub_encrypt};
pub(crate) use sign::{
    SignError, key_status, key_status_unified, parse_trust_anchors, sign_detached,
    sign_detached_at, sign_detached_unified_at, sign_message, sign_message_at,
    sign_message_unified_at, verify_detached, verify_detached_at, verify_detached_unified_at,
    verify_message, verify_message_at, verify_message_unified_at,
};
#[cfg(feature = "fuzzing")]
pub(crate) use sign::{
    fuzz_key_status, fuzz_key_status_v6, fuzz_parse_detached_signature, fuzz_parse_key_block,
};
#[cfg(feature = "fuzzing")]
pub(crate) use sym_v6::fuzz_sym_decrypt_unified;
pub(crate) use sym_v6::sym_decrypt_unified;
mod s2k;
#[cfg(test)]
mod vectors;

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use cipher::{Cfb, Cipher};
use compress::Algorithm as Compression;
use packet::Cursor;
use s2k::{Hash, Mode, Params};

use crate::random;

// OpenPGP packet tags (RFC 9580 section 4.3). Kept in one place so the V4
// paths, V6 decoders, key parser and signing code agree on one set of values.
pub(crate) const TAG_PUBENCRYPTED_SESSKEY: u8 = 1;
pub(crate) const TAG_SIGNATURE: u8 = 2;
pub(crate) const TAG_SKESK: u8 = 3;
pub(crate) const TAG_SECRET_KEY: u8 = 5;
pub(crate) const TAG_PUBLIC_KEY: u8 = 6;
pub(crate) const TAG_SECRET_SUBKEY: u8 = 7;
pub(crate) const TAG_COMPRESSED: u8 = 8;
pub(crate) const TAG_SED: u8 = 9;
pub(crate) const TAG_MARKER: u8 = 10;
pub(crate) const TAG_LITERAL: u8 = 11;
pub(crate) const TAG_TRUST: u8 = 12;
pub(crate) const TAG_USER_ID: u8 = 13;
pub(crate) const TAG_PUBLIC_SUBKEY: u8 = 14;
pub(crate) const TAG_USER_ATTR: u8 = 17;
pub(crate) const TAG_SEIPD: u8 = 18;
pub(crate) const TAG_PADDING: u8 = 21;
pub(crate) const TAG_PRIV_61: u8 = 61;

/// Current wall-clock time as Unix seconds, clamped to zero if the system
/// clock is before the epoch or unrepresentable.
pub(crate) fn current_unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    /// `PXE_PGP_CORRUPT_DATA`: "Wrong key or corrupt data".
    CorruptData,
    /// `PXE_PGP_UNSUPPORTED_CIPHER`.
    UnsupportedCipher,
    /// `PXE_PGP_UNSUPPORTED_HASH`.
    UnsupportedDigest,
    /// `PXE_PGP_UNSUPPORTED_COMPR`.
    UnsupportedCompression,
    /// `PXE_PGP_COMPRESSION_ERROR`.
    CompressionFailed,
    /// `PXE_PGP_NOT_TEXT`.
    NotText,
    /// `PXE_PGP_BAD_S2K_MODE`.
    BadS2kMode,
    /// `PXE_ARGUMENT_ERROR`.
    Argument,
    /// `PXE_KEY_TOO_BIG`.
    KeyTooBig,
    /// `PXE_PGP_NOT_V4_KEYPKT`.
    NotV4Key,
    /// The internal V6-only helpers accept RFC 9580 v6 key packets only.
    NotV6Key,
    /// The unified SQL 2.4 API accepts RFC 9580 v4 and v6 key packets only.
    UnsupportedKeyVersion,
    /// A keyring mixes v4 and v6 key packets and cannot be evaluated under one
    /// trust-anchor version policy.
    MixedKeyVersions,
    /// `PXE_PGP_UNKNOWN_PUBALGO`.
    UnknownPubAlgo,
    /// `PXE_PGP_MULTIPLE_KEYS`.
    MultipleKeys,
    /// `PXE_PGP_NO_USABLE_KEY`.
    NoUsableKey,
    /// `PXE_PGP_MULTIPLE_SUBKEYS`.
    MultipleSubkeys,
    /// `PXE_PGP_UNEXPECTED_PKT`.
    UnexpectedPacket,
    /// `PXE_PGP_WRONG_KEY`.
    WrongKey,
    /// `PXE_PGP_EXPECT_PUBLIC_KEY`.
    ExpectPublicKey,
    /// `PXE_PGP_EXPECT_SECRET_KEY`.
    ExpectSecretKey,
    /// `PXE_PGP_KEYPKT_CORRUPT`.
    CorruptKey,
    /// `PXE_PGP_NEED_SECRET_PSW`.
    NeedSecretPassword,
    /// Unified SQL 2.4 V6 protected-key wrong password.
    WrongPassword,
    /// `PXE_PGP_KEY_TOO_BIG`.
    PgpKeyTooBig,
}

impl From<key::SecretError> for Error {
    fn from(error: key::SecretError) -> Self {
        match error {
            key::SecretError::NeedPassword => Self::NeedSecretPassword,
            key::SecretError::WrongPassword => Self::WrongPassword,
            key::SecretError::UnsupportedCipher => Self::UnsupportedCipher,
            key::SecretError::CorruptKey => Self::CorruptKey,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Options {
    cipher: Cipher,
    s2k_cipher: Option<Cipher>,
    s2k_mode: Mode,
    s2k_count: i32,
    s2k_digest: Hash,
    compress: Compression,
    compress_level: u32,
    use_sess_key: bool,
    disable_mdc: bool,
    unicode_mode: bool,
    convert_crlf: bool,
    ignore_cipher_failure: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            cipher: Cipher::Aes128,
            s2k_cipher: None,
            s2k_mode: Mode::IteratedAndSalted,
            s2k_count: -1,
            s2k_digest: Hash::Sha1,
            compress: Compression::None,
            compress_level: 6,
            use_sess_key: false,
            disable_mdc: false,
            unicode_mode: false,
            convert_crlf: false,
            ignore_cipher_failure: false,
        }
    }
}

/// The undocumented `expect-*` options, which contrib only uses to emit
/// NOTICEs while decrypting.
#[derive(Clone, Debug, Default)]
struct Expect {
    debug: bool,
    expect: bool,
    cipher_algo: Option<i32>,
    s2k_mode: Option<i32>,
    s2k_count: Option<i32>,
    s2k_cipher_algo: Option<i32>,
    s2k_digest_algo: Option<i32>,
    compress_algo: Option<i32>,
    use_sess_key: Option<i32>,
    disable_mdc: Option<i32>,
    unicode_mode: Option<i32>,
}

fn cipher_by_name(name: &[u8]) -> Result<Cipher, Error> {
    Ok(match name {
        b"3des" => Cipher::TripleDes,
        b"cast5" => Cipher::Cast5,
        b"bf" | b"blowfish" => Cipher::Blowfish,
        b"aes" | b"aes128" => Cipher::Aes128,
        b"aes192" => Cipher::Aes192,
        b"aes256" => Cipher::Aes256,
        b"twofish" => Cipher::Twofish,
        _ => return Err(Error::UnsupportedCipher),
    })
}

fn digest_by_name(name: &[u8]) -> Result<Hash, Error> {
    Ok(match name {
        b"md5" => Hash::Md5,
        b"sha1" | b"sha-1" => Hash::Sha1,
        b"ripemd160" => Hash::Ripemd160,
        b"sha256" => Hash::Sha256,
        b"sha384" => Hash::Sha384,
        b"sha512" => Hash::Sha512,
        _ => return Err(Error::UnsupportedDigest),
    })
}

fn compression_by_code(value: i32) -> Result<Compression, Error> {
    Ok(match value {
        0 => Compression::None,
        1 => Compression::Zip,
        2 => Compression::Zlib,
        3 => Compression::Bzip2,
        _ => return Err(Error::Argument),
    })
}

/// C's `atoi()`, including its tolerance for trailing garbage and saturating
/// `strtol()` conversion before the truncating cast to `int`.
fn atoi(bytes: &[u8]) -> i32 {
    let mut i = 0;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut negative = false;
    if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
        negative = bytes[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut value: i64 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        value = value
            .saturating_mul(10)
            .saturating_add(i64::from(bytes[i] - b'0'));
        i += 1;
    }
    if i == start {
        return 0;
    }
    if negative {
        -value as i32
    } else {
        value as i32
    }
}

fn getword(s: &[u8], mut p: usize) -> (&[u8], usize) {
    while p < s.len() && matches!(s[p], b' ' | b'\t' | b'\n') {
        p += 1;
    }
    let start = p;
    if p < s.len() && matches!(s[p], b'=' | b',') {
        p += 1;
    } else {
        while p < s.len() && !matches!(s[p], b' ' | b'\t' | b'\n' | b'=' | b',') {
            p += 1;
        }
    }
    let end = p;
    while p < s.len() && matches!(s[p], b' ' | b'\t' | b'\n') {
        p += 1;
    }
    (&s[start..end], p)
}

fn set_arg(
    options: &mut Options,
    expect: &mut Expect,
    key: &[u8],
    val: &[u8],
) -> Result<(), Error> {
    match key {
        b"cipher-algo" => options.cipher = cipher_by_name(val)?,
        b"disable-mdc" => options.disable_mdc = atoi(val) != 0,
        b"sess-key" => options.use_sess_key = atoi(val) != 0,
        b"s2k-mode" => {
            options.s2k_mode = Mode::from_code(u8::try_from(atoi(val)).unwrap_or(255))
                .map_err(|_| Error::Argument)?;
        }
        b"s2k-count" => {
            let count = atoi(val);
            if options.s2k_mode == Mode::IteratedAndSalted && (1024..=65_011_712).contains(&count) {
                options.s2k_count = count;
            } else {
                return Err(Error::Argument);
            }
        }
        b"s2k-digest-algo" => options.s2k_digest = digest_by_name(val)?,
        b"s2k-cipher-algo" => options.s2k_cipher = Some(cipher_by_name(val)?),
        b"compress-algo" => options.compress = compression_by_code(atoi(val))?,
        b"compress-level" => {
            let level = atoi(val);
            if !(0..=9).contains(&level) {
                return Err(Error::Argument);
            }
            options.compress_level = level as u32;
        }
        b"convert-crlf" => options.convert_crlf = atoi(val) != 0,
        b"unicode-mode" => options.unicode_mode = atoi(val) != 0,
        b"ignore-cipher-failure" => options.ignore_cipher_failure = atoi(val) != 0,
        b"debug" => expect.debug = atoi(val) != 0,
        b"expect-cipher-algo" => {
            expect.expect = true;
            expect.cipher_algo = cipher_by_name(val).ok().map(|c| i32::from(c.code()));
        }
        b"expect-disable-mdc" => {
            expect.expect = true;
            expect.disable_mdc = Some(atoi(val));
        }
        b"expect-sess-key" => {
            expect.expect = true;
            expect.use_sess_key = Some(atoi(val));
        }
        b"expect-s2k-mode" => {
            expect.expect = true;
            expect.s2k_mode = Some(atoi(val));
        }
        b"expect-s2k-count" => {
            expect.expect = true;
            expect.s2k_count = Some(atoi(val));
        }
        b"expect-s2k-digest-algo" => {
            expect.expect = true;
            expect.s2k_digest_algo = digest_by_name(val).ok().map(|h| i32::from(h.code()));
        }
        b"expect-s2k-cipher-algo" => {
            expect.expect = true;
            expect.s2k_cipher_algo = cipher_by_name(val).ok().map(|c| i32::from(c.code()));
        }
        b"expect-compress-algo" => {
            expect.expect = true;
            expect.compress_algo = Some(atoi(val));
        }
        b"expect-unicode-mode" => {
            expect.expect = true;
            expect.unicode_mode = Some(atoi(val));
        }
        _ => return Err(Error::Argument),
    }
    Ok(())
}

fn parse_options(text: Option<&[u8]>) -> Result<(Options, Expect), Error> {
    let mut options = Options::default();
    let mut expect = Expect::default();
    let Some(text) = text else {
        return Ok((options, expect));
    };

    // `downcase_convert()` works on the raw bytes and the C parser stops at
    // the first NUL.
    let mut downcased: Vec<u8> = text.iter().map(|&byte| byte.to_ascii_lowercase()).collect();
    if let Some(nul) = downcased.iter().position(|&byte| byte == 0) {
        downcased.truncate(nul);
    }

    let mut p = 0;
    while p < downcased.len() {
        let (key, next) = getword(&downcased, p);
        p = next;
        if p >= downcased.len() || downcased[p] != b'=' {
            return Err(Error::Argument);
        }
        p += 1;
        let (val, next) = getword(&downcased, p);
        p = next;
        if p < downcased.len() {
            if downcased[p] != b',' {
                return Err(Error::Argument);
            }
            p += 1;
        }
        if key.is_empty() || val.is_empty() {
            return Err(Error::Argument);
        }
        set_arg(&mut options, &mut expect, key, val)?;
    }

    Ok((options, expect))
}

/// `pgp_get_unicode_mode()` after parsing the option string, used by the
/// text-encryption wrapper to decide whether to convert to UTF-8 first.
pub(crate) fn unicode_mode(options_text: Option<&[u8]>) -> Result<bool, Error> {
    Ok(parse_options(options_text)?.0.unicode_mode)
}

/// The packet properties `expect-*` options are compared against.
struct Actual {
    cipher: u8,
    s2k_mode: u8,
    s2k_count: i32,
    s2k_cipher: u8,
    s2k_digest: u8,
    compress: u8,
    use_sess_key: bool,
    disable_mdc: bool,
    unicode_mode: bool,
}

impl Expect {
    /// Emit one NOTICE per unexpected property, exactly as contrib's
    /// `pgp_decrypt()` does. The sink keeps this module free of `pgrx` so the
    /// pure-Rust unit tests can run without linking against PostgreSQL.
    fn check(&self, actual: &Actual, notice: &mut dyn FnMut(&str)) {
        if !self.expect {
            return;
        }

        let mut notices = Vec::new();
        let mut check = |name: &str, expected: Option<i32>, got: i32| {
            if let Some(expected) = expected
                && expected != got
            {
                notices.push(format!(
                    "pgp_decrypt: unexpected {name}: expected {expected} got {got}"
                ));
            }
        };
        check("cipher_algo", self.cipher_algo, i32::from(actual.cipher));
        check("s2k_mode", self.s2k_mode, i32::from(actual.s2k_mode));
        check("s2k_count", self.s2k_count, actual.s2k_count);
        check(
            "s2k_digest_algo",
            self.s2k_digest_algo,
            i32::from(actual.s2k_digest),
        );
        check(
            "use_sess_key",
            self.use_sess_key,
            i32::from(actual.use_sess_key),
        );
        if actual.use_sess_key {
            check(
                "s2k_cipher_algo",
                self.s2k_cipher_algo,
                i32::from(actual.s2k_cipher),
            );
        }
        check(
            "disable_mdc",
            self.disable_mdc,
            i32::from(actual.disable_mdc),
        );
        check(
            "compress_algo",
            self.compress_algo,
            i32::from(actual.compress),
        );
        check(
            "unicode_mode",
            self.unicode_mode,
            i32::from(actual.unicode_mode),
        );

        for message in &notices {
            notice(message);
        }
    }
}

/// `px_debug()`: contrib routes it through `show_debug()`, which prefixes the
/// message with `dbg: ` and is installed only when `debug=1` is given.
fn debug(enabled: bool, notice: &mut dyn FnMut(&str), message: &str) {
    if enabled {
        notice(&format!("dbg: {message}"));
    }
}

/// Text-mode CRLF conversion applied before encryption (`crlf_process()`).
fn crlf_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut p = 0;
    while p < data.len() {
        match data[p..].iter().position(|&byte| byte == b'\n') {
            Some(offset) => {
                let line_end = p + offset;
                out.extend_from_slice(&data[p..line_end]);
                out.extend_from_slice(b"\r\n");
                p = line_end + 1;
                while p < data.len() && data[p] == b'\n' {
                    out.extend_from_slice(b"\r\n");
                    p += 1;
                }
            }
            None => {
                out.extend_from_slice(&data[p..]);
                break;
            }
        }
    }
    out
}

/// `copy_crlf()` applied after decryption.
fn crlf_decode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'\r' {
            if i + 1 < data.len() {
                if data[i + 1] == b'\n' {
                    i += 1;
                }
            } else {
                out.push(b'\r');
                break;
            }
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

fn make_s2k(options: &Options) -> Params {
    let mut salt = [0u8; 8];
    if options.s2k_mode != Mode::Simple {
        salt.copy_from_slice(&random::strong_random(8));
    }
    let count = if options.s2k_mode == Mode::IteratedAndSalted {
        let byte = random::strong_random(1)[0];
        s2k::encode_count(byte, options.s2k_count)
    } else {
        0
    };
    Params {
        mode: options.s2k_mode,
        hash: options.s2k_digest,
        salt,
        count,
    }
}

fn hash_bytes(hash: Hash, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let digest = match hash {
        Hash::Md5 => {
            let mut h = Md5::new();
            for part in parts {
                Digest::update(&mut h, part);
            }
            h.finalize().to_vec()
        }
        Hash::Sha1 => {
            let mut h = Sha1::new();
            for part in parts {
                Digest::update(&mut h, part);
            }
            h.finalize().to_vec()
        }
        Hash::Ripemd160 => {
            let mut h = ripemd::Ripemd160::new();
            for part in parts {
                Digest::update(&mut h, part);
            }
            h.finalize().to_vec()
        }
        Hash::Sha256 => {
            let mut h = Sha256::new();
            for part in parts {
                Digest::update(&mut h, part);
            }
            h.finalize().to_vec()
        }
        Hash::Sha384 => {
            let mut h = Sha384::new();
            for part in parts {
                Digest::update(&mut h, part);
            }
            h.finalize().to_vec()
        }
        Hash::Sha512 => {
            let mut h = Sha512::new();
            for part in parts {
                Digest::update(&mut h, part);
            }
            h.finalize().to_vec()
        }
    };
    Zeroizing::new(digest)
}

/// Build the literal-data packet (tag 11) and optional compressed-data
/// wrapper (tag 8) that form the plaintext payload of an encrypted message.
///
/// Both the frozen V4 encryption path and the V6 SEIPDv2 path use this
/// builder so text/unicode/CRLF/compression options behave identically.
fn build_inner_data(
    data: &[u8],
    options: &Options,
    text_mode: bool,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let literal_type = if !text_mode {
        b'b'
    } else if options.unicode_mode {
        b'u'
    } else {
        b't'
    };
    let payload = Zeroizing::new(if text_mode && options.convert_crlf {
        crlf_encode(data)
    } else {
        data.to_vec()
    });

    let timestamp = current_unix_seconds() as u32;

    let mut literal = Zeroizing::new(Vec::with_capacity(6 + payload.len()));
    literal.push(literal_type);
    literal.push(0);
    literal.extend_from_slice(&timestamp.to_be_bytes());
    literal.extend_from_slice(&payload);

    let mut inner = Zeroizing::new(Vec::new());
    if options.compress != Compression::None && options.compress_level > 0 {
        let mut literal_packet = Zeroizing::new(Vec::new());
        packet::write_packet(&mut literal_packet, TAG_LITERAL, &literal);
        let compressed = Zeroizing::new(compress::compress(
            options.compress,
            options.compress_level,
            &literal_packet,
        )?);
        let mut body = Zeroizing::new(vec![options.compress.code()]);
        body.extend_from_slice(&compressed);
        packet::write_packet(&mut inner, TAG_COMPRESSED, &body);
    } else {
        packet::write_packet(&mut inner, TAG_LITERAL, &literal);
    }
    Ok(inner)
}

/// Build the encrypted data packet (tag 18 or, with `disable-mdc`, tag 9).
fn encrypt_data(
    data: &[u8],
    session_key: &[u8],
    options: &Options,
    text_mode: bool,
) -> Result<(u8, Vec<u8>), Error> {
    let inner = build_inner_data(data, options, text_mode)?;

    let block_size = options.cipher.block_size();
    let mut prefix = random::strong_random(block_size);
    prefix.push(prefix[block_size - 2]);
    prefix.push(prefix[block_size - 1]);

    let mut plain = Zeroizing::new(prefix);
    plain.extend_from_slice(&inner);

    let tag = if options.disable_mdc {
        TAG_SED
    } else {
        let mdc = hash_bytes(Hash::Sha1, &[&plain, &[0xd3, 0x14]]);
        plain.extend_from_slice(&[0xd3, 0x14]);
        plain.extend_from_slice(&mdc);
        TAG_SEIPD
    };

    let mut cfb = Cfb::new(options.cipher, session_key, options.disable_mdc)?;
    let mut encrypted = cfb.encrypt(&plain);
    if tag == TAG_SEIPD {
        encrypted.insert(0, 1);
    }

    Ok((tag, encrypted))
}

/// Unified SQL 2.4 `pgp_pub_encrypt*()`: V6 recipient keys use PKESK v6 and
/// SEIPDv2, V4/unknown input keeps the frozen V4 path, and V5/mixed keyrings
/// are rejected explicitly.
pub(crate) fn pub_encrypt_unified(
    data: &[u8],
    key: &[u8],
    options_text: Option<&[u8]>,
    text_mode: bool,
) -> Result<Vec<u8>, Error> {
    let _ = parse_options(options_text)?;
    match key::key_version_profile(key) {
        key::KeyVersionProfile::V6 => pubkey_v6::encrypt(data, key, options_text, text_mode),
        key::KeyVersionProfile::V5 => Err(Error::UnsupportedKeyVersion),
        key::KeyVersionProfile::MixedV4V6 => Err(Error::MixedKeyVersions),
        key::KeyVersionProfile::V4 | key::KeyVersionProfile::Unknown => {
            pubkey::encrypt(data, key, options_text, text_mode)
        }
    }
}

/// Unified SQL 2.4 `pgp_pub_decrypt*()`: dispatches V6 key blocks to the V6
/// PKESK v6/SEIPDv2 decryptor and keeps the frozen V4 path for V4/unknown
/// input, rejecting V5 and mixed keyrings explicitly.
pub(crate) fn pub_decrypt_unified(
    data: &[u8],
    key: &[u8],
    password: Option<&[u8]>,
    options_text: Option<&[u8]>,
    text_mode: bool,
    notice: &mut dyn FnMut(&str),
) -> Result<Decrypted, Error> {
    let _ = parse_options(options_text)?;
    match key::key_version_profile(key) {
        key::KeyVersionProfile::V6 => {
            pubkey_v6::decrypt(data, key, password, options_text, text_mode, notice)
        }
        key::KeyVersionProfile::V5 => Err(Error::UnsupportedKeyVersion),
        key::KeyVersionProfile::MixedV4V6 => Err(Error::MixedKeyVersions),
        key::KeyVersionProfile::V4 | key::KeyVersionProfile::Unknown => {
            pubkey::decrypt(data, key, password, options_text, text_mode, notice)
        }
    }
}

/// `pgp_sym_encrypt*()`.
pub(crate) fn sym_encrypt(
    data: &[u8],
    passphrase: &[u8],
    options_text: Option<&[u8]>,
    text_mode: bool,
) -> Result<Vec<u8>, Error> {
    let (options, _) = parse_options(options_text)?;
    if passphrase.is_empty() {
        return Err(Error::Argument);
    }

    let s2k_cipher = options.s2k_cipher.unwrap_or(options.cipher);
    let params = make_s2k(&options);

    let (s2k_key, session_key, use_sess_key) = if options.use_sess_key {
        let s2k_key = s2k::derive(&params, passphrase, s2k_cipher.key_size());
        let session_key = Zeroizing::new(random::strong_random(options.cipher.key_size()));
        (s2k_key, session_key, true)
    } else {
        let key = s2k::derive(&params, passphrase, s2k_cipher.key_size());
        (key.clone(), key, false)
    };

    let mut skesk = vec![4, s2k_cipher.code(), params.mode.code(), params.hash.code()];
    if params.mode != Mode::Simple {
        skesk.extend_from_slice(&params.salt);
    }
    if params.mode == Mode::IteratedAndSalted {
        skesk.push(params.count);
    }
    if use_sess_key {
        let mut plain = Zeroizing::new(Vec::with_capacity(1 + session_key.len()));
        plain.push(options.cipher.code());
        plain.extend_from_slice(&session_key);
        let mut cfb = Cfb::new(s2k_cipher, &s2k_key, false)?;
        skesk.extend_from_slice(&cfb.encrypt(&plain));
    }

    let (tag, encrypted) = encrypt_data(data, &session_key, &options, text_mode)?;

    let mut out = Vec::with_capacity(skesk.len() + encrypted.len() + 8);
    packet::write_packet(&mut out, TAG_SKESK, &skesk);
    packet::write_packet(&mut out, tag, &encrypted);
    Ok(out)
}

struct Session {
    cipher: Cipher,
    key: Zeroizing<Vec<u8>>,
    s2k_mode: u8,
    s2k_count: i32,
    s2k_cipher: Cipher,
    s2k_digest: u8,
    use_sess_key: bool,
}

fn parse_skesk(body: &[u8], passphrase: &[u8]) -> Result<Session, Error> {
    let mut cursor = Cursor::new(body);
    if cursor.byte()? != 4 {
        return Err(Error::CorruptData);
    }
    let s2k_cipher = Cipher::from_code(cursor.byte()?)?;
    let mode = s2k::Mode::from_code(cursor.byte()?)?;
    // contrib validates the digest code while parsing the packet and reports
    // `Wrong key or corrupt data` for unknown codes, unlike the option parser
    // which reports `Unsupported digest algorithm`.
    let digest = Hash::from_code(cursor.byte()?).map_err(|_| Error::CorruptData)?;

    let mut salt = [0u8; 8];
    if mode != Mode::Simple {
        salt.copy_from_slice(cursor.bytes(8)?);
    }
    let count = if mode == Mode::IteratedAndSalted {
        cursor.byte()?
    } else {
        0
    };
    let params = Params {
        mode,
        hash: digest,
        salt,
        count,
    };

    let s2k_key = s2k::derive(&params, passphrase, s2k_cipher.key_size());
    let rest = cursor.rest();

    let (cipher, key, use_sess_key) = if rest.is_empty() {
        (s2k_cipher, s2k_key, false)
    } else {
        if !(17..=33).contains(&rest.len()) {
            return Err(Error::CorruptData);
        }
        let mut cfb = Cfb::new(s2k_cipher, &s2k_key, false)?;
        let plain = Zeroizing::new(cfb.decrypt(rest));
        let algorithm = plain[0];
        let key = Zeroizing::new(plain[1..].to_vec());
        let cipher = Cipher::from_code(algorithm).map_err(|_| Error::CorruptData)?;
        if cipher.key_size() != key.len() {
            return Err(Error::CorruptData);
        }
        (cipher, key, true)
    };

    Ok(Session {
        cipher,
        key,
        s2k_mode: params.mode.code(),
        s2k_count: s2k::decode_count(params.count) as i32,
        s2k_cipher,
        s2k_digest: params.hash.code(),
        use_sess_key,
    })
}

struct Literal {
    data: Zeroizing<Vec<u8>>,
    unicode: bool,
    unexpected_binary: bool,
}

fn parse_literal(
    body: &[u8],
    text_mode: bool,
    convert_crlf: bool,
    debug_enabled: bool,
    notice: &mut dyn FnMut(&str),
) -> Result<Literal, Error> {
    let mut cursor = Cursor::new(body);
    let kind = cursor.byte()?;
    let name_len = usize::from(cursor.byte()?);
    cursor.bytes(name_len)?;
    cursor.bytes(4)?;
    let payload = cursor.rest();

    let unexpected_binary = text_mode && kind != b't' && kind != b'u';
    if unexpected_binary {
        debug(
            debug_enabled,
            notice,
            &format!("parse_literal_data: data type={}", kind as char),
        );
    }
    let data = Zeroizing::new(if text_mode && convert_crlf {
        crlf_decode(payload)
    } else {
        payload.to_vec()
    });
    Ok(Literal {
        data,
        unicode: kind == b'u',
        unexpected_binary,
    })
}

#[derive(Default)]
struct Inner {
    data: Zeroizing<Vec<u8>>,
    unicode: bool,
    unexpected_binary: bool,
    unsupported_compression: bool,
    compressed_algo: Option<u8>,
}

fn process_inner(
    body: &[u8],
    text_mode: bool,
    convert_crlf: bool,
    allow_compression: bool,
    allow_padding: bool,
    debug_enabled: bool,
    notice: &mut dyn FnMut(&str),
) -> Result<Inner, Error> {
    let packets = packet::parse_inner_packets(body)?;
    let mut result = Inner::default();
    let mut got_data = false;

    for packet in packets {
        match packet.tag {
            TAG_LITERAL => {
                got_data = true;
                let literal =
                    parse_literal(&packet.body, text_mode, convert_crlf, debug_enabled, notice)?;
                result.data.extend_from_slice(&literal.data);
                result.unicode = literal.unicode;
                result.unexpected_binary |= literal.unexpected_binary;
            }
            TAG_COMPRESSED => {
                if !allow_compression || got_data {
                    return Err(Error::CorruptData);
                }
                got_data = true;
                let mut cursor = Cursor::new(&packet.body);
                let algo = Compression::from_code(cursor.byte()?)?;
                result.compressed_algo = Some(algo.code());
                match algo {
                    Compression::None => {
                        let inner = process_inner(
                            cursor.rest(),
                            text_mode,
                            convert_crlf,
                            false,
                            allow_padding,
                            debug_enabled,
                            notice,
                        )?;
                        result.data.extend_from_slice(&inner.data);
                        result.unicode = inner.unicode;
                        result.unexpected_binary |= inner.unexpected_binary;
                    }
                    Compression::Zip | Compression::Zlib => {
                        let decompressed =
                            Zeroizing::new(compress::decompress(algo, cursor.rest())?);
                        let inner = process_inner(
                            &decompressed,
                            text_mode,
                            convert_crlf,
                            false,
                            allow_padding,
                            debug_enabled,
                            notice,
                        )?;
                        result.data.extend_from_slice(&inner.data);
                        result.unicode = inner.unicode;
                        result.unexpected_binary |= inner.unexpected_binary;
                    }
                    Compression::Bzip2 => {
                        debug(
                            debug_enabled,
                            notice,
                            "parse_compressed_data: bzip2 unsupported",
                        );
                        result.unsupported_compression = true;
                    }
                }
            }
            // RFC 9580 padding packets are ignored in V6 encrypted data. The
            // frozen V4 path keeps rejecting them to preserve contrib behavior.
            TAG_PADDING if allow_padding => {}
            // The MDC packet of a tag 18 message is verified together with the
            // trailing 22 bytes in `decrypt_data`; one inside the inner stream
            // is always an error, as in contrib's process_data_packets.
            _ => return Err(Error::CorruptData),
        }
    }

    if !got_data {
        return Err(Error::CorruptData);
    }
    Ok(result)
}

fn decrypt_data(
    session: &Session,
    tag: u8,
    body: &[u8],
    text_mode: bool,
    convert_crlf: bool,
    debug_enabled: bool,
    notice: &mut dyn FnMut(&str),
) -> Result<Inner, Error> {
    let block_size = session.cipher.block_size();
    let (plain, need_mdc) = if tag == TAG_SEIPD {
        let (&version, ciphertext) = body.split_first().ok_or(Error::CorruptData)?;
        if version != 1 {
            return Err(Error::CorruptData);
        }
        let mut cfb = Cfb::new(session.cipher, &session.key, false)?;
        (Zeroizing::new(cfb.decrypt(ciphertext)), true)
    } else {
        let mut cfb = Cfb::new(session.cipher, &session.key, true)?;
        (Zeroizing::new(cfb.decrypt(body)), false)
    };

    if plain.len() < block_size + 2 {
        debug(debug_enabled, notice, "prefix_init: short read");
        return Err(Error::CorruptData);
    }
    let mut corrupt_prefix = false;
    if plain[block_size - 2..block_size] != plain[block_size..block_size + 2] {
        debug(debug_enabled, notice, "prefix_init: corrupt prefix");
        corrupt_prefix = true;
    }

    let inner_end = if need_mdc {
        if plain.len() < block_size + 2 + 22 {
            return Err(Error::CorruptData);
        }
        plain.len() - 22
    } else {
        plain.len()
    };

    // contrib parses the inner packets before looking at the trailing MDC
    // packet, so a parse failure there wins over a bad MDC header.
    let inner = process_inner(
        &plain[block_size + 2..inner_end],
        text_mode,
        convert_crlf,
        true,
        false,
        debug_enabled,
        notice,
    )?;

    if need_mdc {
        if plain[inner_end] != 0xd3 || plain[inner_end + 1] != 0x14 {
            debug(debug_enabled, notice, "mdcbuf_finish: bad MDC pkt hdr");
            return Err(Error::CorruptData);
        }
        let expected = &plain[inner_end + 2..];
        let actual = hash_bytes(Hash::Sha1, &[&plain[..inner_end + 2]]);
        if actual.as_slice() != expected {
            debug(debug_enabled, notice, "mdcbuf_finish: MDC does not match");
            return Err(Error::CorruptData);
        }
    }

    // `prefix_init()`'s quick check is reported only after the rest of the
    // message has been processed, to blunt timing attacks.
    if corrupt_prefix {
        return Err(Error::CorruptData);
    }
    Ok(inner)
}

/// The result of `pgp_sym_decrypt*()`: the plaintext and whether the literal
/// packet identified itself as UTF-8 text.
#[derive(Debug)]
pub(crate) struct Decrypted {
    pub(crate) data: Vec<u8>,
    pub(crate) unicode: bool,
}

pub(crate) fn sym_decrypt(
    data: &[u8],
    passphrase: &[u8],
    options_text: Option<&[u8]>,
    text_mode: bool,
    notice: &mut dyn FnMut(&str),
) -> Result<Decrypted, Error> {
    let (options, expect) = parse_options(options_text)?;
    if passphrase.is_empty() {
        return Err(Error::Argument);
    }

    let packets = packet::parse_packets(data)?;
    let mut session = None;
    let mut got_data = false;
    let mut data_was_sed = false;
    let mut result: Option<Inner> = None;

    for packet in packets {
        match packet.tag {
            TAG_MARKER => {}
            TAG_SKESK => {
                // contrib reports `Corrupt data` when a message carries more
                // than one session-key packet, despite the debug message
                // about using the first key.
                if session.is_some() {
                    return Err(Error::CorruptData);
                }
                session = Some(parse_skesk(&packet.body, passphrase)?);
            }
            TAG_SEIPD | TAG_SED => {
                // Data before the key, or a second data packet, is corrupt.
                if session.is_none() || got_data {
                    return Err(Error::CorruptData);
                }
                got_data = true;
                data_was_sed = packet.tag == TAG_SED;
                let session = session.as_ref().expect("checked above");
                result = Some(decrypt_data(
                    session,
                    packet.tag,
                    &packet.body,
                    text_mode,
                    options.convert_crlf,
                    expect.debug,
                    notice,
                )?);
            }
            _ => return Err(Error::CorruptData),
        }
    }

    let Some(session) = session.as_ref() else {
        return Err(Error::CorruptData);
    };
    let Some(result) = result else {
        return Err(Error::CorruptData);
    };
    if !got_data {
        return Err(Error::CorruptData);
    }

    finish_decrypt(&options, &expect, session, result, data_was_sed, notice)
}

/// Shared tail of the symmetric and public-key decryptors: the `expect-*`
/// NOTICEs and the post-processing errors contrib reports after the data
/// packet has been decrypted.
fn finish_decrypt(
    options: &Options,
    expect: &Expect,
    session: &Session,
    mut result: Inner,
    data_was_sed: bool,
    notice: &mut dyn FnMut(&str),
) -> Result<Decrypted, Error> {
    // contrib uses this option only to mask OpenSSL cipher-initialisation
    // failures (CVE-2026-14663). Every cipher this implementation supports is
    // compiled in, and `Cipher::load` returns an error instead of falling back
    // to cleartext, so the option is accepted for compatibility but has no
    // effect. That matches contrib when the cipher is available.
    let _ = options.ignore_cipher_failure;
    expect.check(
        &Actual {
            cipher: session.cipher.code(),
            s2k_mode: session.s2k_mode,
            s2k_count: session.s2k_count,
            s2k_cipher: session.s2k_cipher.code(),
            s2k_digest: session.s2k_digest,
            compress: result
                .compressed_algo
                .unwrap_or_else(|| options.compress.code()),
            use_sess_key: session.use_sess_key,
            disable_mdc: data_was_sed,
            unicode_mode: result.unicode,
        },
        notice,
    );

    if result.unsupported_compression {
        return Err(Error::UnsupportedCompression);
    }
    if result.unexpected_binary {
        return Err(Error::NotText);
    }

    let data = std::mem::take(&mut *result.data);
    Ok(Decrypted {
        data,
        unicode: result.unicode,
    })
}
