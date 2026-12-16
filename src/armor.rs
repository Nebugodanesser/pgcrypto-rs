//! PGP ASCII armor: `armor()`, `dearmor()` and `pgp_armor_headers()`.
//!
//! This is a faithful port of contrib's `pgp-armor.c`. Output is byte-for-byte
//! identical, including the 76-column line breaks, the CRC-24 line and the
//! permissive scanner that accepts arbitrary armor types and surrounding text.
//! Decoding deliberately mirrors contrib's quirks (whitespace is ignored
//! anywhere, a missing blank line before the payload is an error, ...) instead
//! of following RFC 4880 strictly.

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const BEGIN: &[u8] = b"-----BEGIN";
const END: &[u8] = b"-----END";

const HEADER: &str = "-----BEGIN PGP MESSAGE-----\n";
const FOOTER: &str = "\n-----END PGP MESSAGE-----\n";

/// `pgp_armor_encode()`: wrap `data` into an ASCII-armored block.
pub(crate) fn encode(data: &[u8], headers: &[(String, String)]) -> String {
    let mut out = String::with_capacity(HEADER.len() + data.len() * 4 / 3 + 128);
    out.push_str(HEADER);
    for (key, value) in headers {
        out.push_str(key);
        out.push_str(": ");
        out.push_str(value);
        out.push('\n');
    }
    out.push('\n');

    // The encoder works on bytes, but its output is pure ASCII.
    let encoded = base64_encode(data);
    out.push_str(std::str::from_utf8(&encoded).expect("base64 is ASCII"));

    if !out.ends_with('\n') {
        out.push('\n');
    }

    let crc = crc24(data);
    out.push('=');
    for shift in [18, 12, 6, 0] {
        out.push(BASE64[((crc >> shift) & 0x3f) as usize] as char);
    }
    out.push_str(FOOTER);
    out
}

/// `pgp_armor_decode()`: verify the CRC and return the payload.
pub(crate) fn decode(src: &[u8]) -> Option<Vec<u8>> {
    let (start, header_len) = find_header(src, false)?;
    let mut p = start + header_len;
    let (end_offset, _) = find_header(&src[p..], true)?;
    let armor_end = p + end_offset;

    // Skip header lines until the empty line that separates them from the
    // payload. contrib stops *at* the newline, which the decoder ignores.
    while p < armor_end && src[p] != b'\n' && src[p] != b'\r' {
        let newline = src[p..armor_end].iter().position(|&byte| byte == b'\n')?;
        p += newline + 1;
    }
    let base64_start = p;

    // The last '=' before the footer starts the CRC line. The byte directly
    // before it (normally a newline) is excluded from the payload in contrib.
    let crc_marker = (base64_start..=armor_end)
        .rev()
        .find(|&index| src[index] == b'=')?;
    let base64_end = crc_marker.checked_sub(1)?;
    if base64_end < base64_start {
        return None;
    }

    let crc_bytes = src.get(crc_marker + 1..crc_marker + 5)?;
    let crc = decode_crc(crc_bytes)?;

    let data = base64_decode(&src[base64_start..base64_end])?;
    (crc24(&data) == crc).then_some(data)
}

/// `pgp_extract_armor_headers()`: return the `key: value` pairs of a block.
pub(crate) fn extract_headers(src: &[u8]) -> Option<Vec<(String, String)>> {
    let (start, header_len) = find_header(src, false)?;
    let mut p = start + header_len;
    let (end_offset, _) = find_header(&src[p..], true)?;
    let armor_end = p + end_offset;

    let mut header_lines = 0;
    while p < armor_end && src[p] != b'\n' && src[p] != b'\r' {
        let newline = src[p..armor_end].iter().position(|&byte| byte == b'\n')?;
        p += newline + 1;
        header_lines += 1;
    }

    let region = &src[start + header_len..p];
    let mut headers = Vec::with_capacity(header_lines);
    let mut line_start = 0;
    while let Some(newline) = region[line_start..].iter().position(|&byte| byte == b'\n') {
        let mut line_end = line_start + newline;
        if line_end > line_start && region[line_end - 1] == b'\r' {
            line_end -= 1;
        }
        let line = &region[line_start..line_end];
        let colon = find_subslice(line, b": ")?;
        let key = std::str::from_utf8(&line[..colon]).ok()?;
        let value = std::str::from_utf8(&line[colon + 2..]).ok()?;
        headers.push((key.to_owned(), value.to_owned()));
        line_start += newline + 1;
    }

    // `header_lines` was just counted from the same bytes, so this can only
    // fail if the strip above disagrees; contrib treats that as fatal.
    (headers.len() == header_lines).then_some(headers)
}

/// `find_header()`: locate a `-----BEGIN...-----` or `-----END...-----` line.
///
/// The armor type between the dashes is not interpreted, but it may not
/// contain control characters, and the line must start at the beginning of a
/// line. Both `\n` and `\r\n` endings are accepted.
fn find_header(data: &[u8], is_end: bool) -> Option<(usize, usize)> {
    let separator = if is_end { END } else { BEGIN };
    let mut search = 0;
    let start = loop {
        let found = search + find_subslice(&data[search..], separator)?;
        if found == 0 || data[found - 1] == b'\n' {
            break found;
        }
        search = found + separator.len();
        if search >= data.len() {
            return None;
        }
    };

    let mut p = start + separator.len();
    while p < data.len() && data[p] != b'-' {
        if data[p] < b' ' {
            return None;
        }
        p += 1;
    }
    if data.len() - p < 5 || &data[p..p + 5] != b"-----" {
        return None;
    }
    p += 5;

    if p < data.len() {
        if data[p] != b'\n' && data[p] != b'\r' {
            return None;
        }
        if data[p] == b'\r' {
            p += 1;
        }
        if p < data.len() && data[p] == b'\n' {
            p += 1;
        }
    }

    Some((start, p - start))
}

/// `pg_base64_encode()`: 76-column Base64 with a trailing newline after every
/// complete line, and no newline when the last line is partial.
fn base64_encode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len().div_ceil(3) * 4 + src.len() / 57);
    let mut line_end = 76;
    let mut pos = 2i32;
    let mut buf = 0u32;

    for &byte in src {
        buf |= u32::from(byte) << (pos << 3);
        pos -= 1;
        if pos < 0 {
            out.push(BASE64[((buf >> 18) & 0x3f) as usize]);
            out.push(BASE64[((buf >> 12) & 0x3f) as usize]);
            out.push(BASE64[((buf >> 6) & 0x3f) as usize]);
            out.push(BASE64[(buf & 0x3f) as usize]);
            pos = 2;
            buf = 0;
        }
        if out.len() >= line_end {
            out.push(b'\n');
            line_end = out.len() + 76;
        }
    }
    if pos != 2 {
        out.push(BASE64[((buf >> 18) & 0x3f) as usize]);
        out.push(BASE64[((buf >> 12) & 0x3f) as usize]);
        out.push(if pos == 0 {
            BASE64[((buf >> 6) & 0x3f) as usize]
        } else {
            b'='
        });
        out.push(b'=');
    }
    out
}

/// `pg_base64_decode()`: permissive decoder. Whitespace is ignored anywhere,
/// padding may only start after two or three symbols, and data after padding
/// keeps being consumed (but not emitted) exactly like contrib.
///
/// PostgreSQL commit `7f81519ec3` makes data after padding an error, but that
/// change was deliberately not backpatched: contrib 15–19 still accepts it.
/// Keeping the old behaviour preserves drop-in compatibility; revisit this
/// when PostgreSQL 20 becomes a supported target.
fn base64_decode(src: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len() * 3 / 4);
    let mut buf = 0u32;
    let mut pos = 0u32;
    let mut end = 0u32;

    for &byte in src {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                if end == 0 {
                    match pos {
                        2 => end = 1,
                        3 => end = 2,
                        _ => return None,
                    }
                }
                0
            }
            b' ' | b'\t' | b'\n' | b'\r' => continue,
            _ => return None,
        };
        buf = (buf << 6) + u32::from(value);
        pos += 1;
        if pos == 4 {
            out.push((buf >> 16) as u8);
            if end == 0 || end > 1 {
                out.push((buf >> 8) as u8);
            }
            if end == 0 || end > 2 {
                out.push(buf as u8);
            }
            buf = 0;
            pos = 0;
        }
    }

    (pos == 0).then_some(out)
}

/// Decode the four-character CRC line, which must produce exactly three bytes.
fn decode_crc(src: &[u8]) -> Option<u32> {
    let crc = base64_decode(src)?;
    if crc.len() != 3 {
        return None;
    }
    Some((u32::from(crc[0]) << 16) | (u32::from(crc[1]) << 8) | u32::from(crc[2]))
}

/// CRC-24 as defined by RFC 2440.
fn crc24(data: &[u8]) -> u32 {
    const INIT: u32 = 0x00b7_04ce;
    const POLY: u32 = 0x0186_4cfb;

    let mut crc = INIT;
    for &byte in data {
        crc ^= u32::from(byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= POLY;
            }
        }
    }
    crc & 0x00ff_ffff
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
