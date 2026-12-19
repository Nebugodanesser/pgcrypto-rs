//! OpenPGP packet framing: new-format headers with definite and partial
//! lengths, plus the old-format headers contrib still accepts on input.
//!
//! Encryption writes partial chunks for payloads larger than 16 KiB, mirroring
//! contrib's streaming writer, so the output stays within the 16 MiB per-chunk
//! limit that contrib's parser enforces.

use zeroize::Zeroizing;

use super::Error;

/// `MAX_CHUNK` from contrib's `pgp-decrypt.c`.
const MAX_CHUNK: usize = 16 * 1024 * 1024;
/// `1 << STREAM_BLOCK_SHIFT` from contrib's `pgp-encrypt.c`.
const CHUNK: usize = 1 << 14;

pub(crate) fn write_packet(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(0xc0 | tag);

    if body.len() <= CHUNK {
        write_new_len(out, body.len());
        out.extend_from_slice(body);
        return;
    }

    let mut rest = body;
    while rest.len() > CHUNK {
        out.push(0xe0 | 14);
        out.extend_from_slice(&rest[..CHUNK]);
        rest = &rest[CHUNK..];
    }
    write_new_len(out, rest.len());
    out.extend_from_slice(rest);
}

fn write_new_len(out: &mut Vec<u8>, len: usize) {
    if len < 192 {
        out.push(len as u8);
    } else if len <= 8383 {
        let len = len - 192;
        out.push(((len >> 8) + 192) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(255);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

pub(crate) struct Packet {
    pub(crate) tag: u8,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

/// Parse every packet in `data`. Packet bodies are copied so that chained
/// partial lengths (which are not contiguous in the input) look the same as
/// definite ones to the caller.
pub(crate) fn parse_packets(data: &[u8]) -> Result<Vec<Packet>, Error> {
    parse_packets_with(data, false)
}

/// Like [`parse_packets`], but old-format indeterminate lengths are accepted
/// inside the encrypted data stream, as contrib does with `ALLOW_CTX_SIZE`.
pub(crate) fn parse_inner_packets(data: &[u8]) -> Result<Vec<Packet>, Error> {
    parse_packets_with(data, true)
}

fn parse_packets_with(mut data: &[u8], allow_indeterminate: bool) -> Result<Vec<Packet>, Error> {
    let mut packets = Vec::new();

    while !data.is_empty() {
        let (tag, body, rest) = parse_one(data, allow_indeterminate)?;
        packets.push(Packet { tag, body });
        data = rest;
    }

    Ok(packets)
}

/// Parse a single packet from the front of `data`, returning the remaining
/// bytes. `allow_indeterminate` permits old-format indeterminate-length
/// packets, which consume the rest of the input (contrib's `PKT_CONTEXT`).
type ParsedPacket<'a> = (u8, Zeroizing<Vec<u8>>, &'a [u8]);

fn parse_one(data: &[u8], allow_indeterminate: bool) -> Result<ParsedPacket<'_>, Error> {
    let (&first, mut rest) = data.split_first().ok_or(Error::CorruptData)?;
    if first & 0x80 == 0 {
        return Err(Error::CorruptData);
    }

    if first & 0x40 != 0 {
        let tag = first & 0x3f;
        let mut body = Zeroizing::new(Vec::new());
        loop {
            let (&len, tail) = rest.split_first().ok_or(Error::CorruptData)?;
            rest = tail;
            match len {
                0..=191 => {
                    let len = len as usize;
                    let (chunk, tail) = take(rest, len)?;
                    body.extend_from_slice(chunk);
                    rest = tail;
                    return Ok((tag, body, rest));
                }
                192..=223 => {
                    let (&next, tail) = rest.split_first().ok_or(Error::CorruptData)?;
                    rest = tail;
                    let len = ((len as usize - 192) << 8) + 192 + next as usize;
                    let (chunk, tail) = take(rest, len)?;
                    body.extend_from_slice(chunk);
                    rest = tail;
                    return Ok((tag, body, rest));
                }
                255 => {
                    let (bytes, tail) = take(rest, 4)?;
                    rest = tail;
                    let len = u32::from_be_bytes(bytes.try_into().expect("4 bytes")) as usize;
                    let (chunk, tail) = take(rest, len)?;
                    body.extend_from_slice(chunk);
                    rest = tail;
                    return Ok((tag, body, rest));
                }
                _ => {
                    let len = 1usize << (len & 0x1f);
                    let (chunk, tail) = take(rest, len)?;
                    body.extend_from_slice(chunk);
                    rest = tail;
                }
            }
        }
    }

    let tag = (first >> 2) & 0x0f;
    match first & 3 {
        0 => {
            let (&len, tail) = rest.split_first().ok_or(Error::CorruptData)?;
            let (body, rest) = take(tail, len as usize)?;
            Ok((tag, Zeroizing::new(body.to_vec()), rest))
        }
        1 => {
            let (bytes, tail) = take(rest, 2)?;
            let len = u16::from_be_bytes(bytes.try_into().expect("2 bytes")) as usize;
            let (body, rest) = take(tail, len)?;
            Ok((tag, Zeroizing::new(body.to_vec()), rest))
        }
        2 => {
            let (bytes, tail) = take(rest, 4)?;
            let len = u32::from_be_bytes(bytes.try_into().expect("4 bytes")) as usize;
            let (body, rest) = take(tail, len)?;
            Ok((tag, Zeroizing::new(body.to_vec()), rest))
        }
        _ => {
            if !allow_indeterminate {
                return Err(Error::CorruptData);
            }
            Ok((tag, Zeroizing::new(rest.to_vec()), &[]))
        }
    }
}

fn take(data: &[u8], len: usize) -> Result<(&[u8], &[u8]), Error> {
    if len > MAX_CHUNK || len > data.len() {
        return Err(Error::CorruptData);
    }
    Ok(data.split_at(len))
}

/// A cursor over the body of one packet, used for the fixed fields inside
/// SKESK and literal-data packets.
pub(crate) struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub(crate) fn byte(&mut self) -> Result<u8, Error> {
        let (&byte, rest) = self.data.split_first().ok_or(Error::CorruptData)?;
        self.data = rest;
        Ok(byte)
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Result<&'a [u8], Error> {
        if len > self.data.len() {
            return Err(Error::CorruptData);
        }
        let (head, rest) = self.data.split_at(len);
        self.data = rest;
        Ok(head)
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_len_boundaries() {
        let cases = [(0usize, vec![0]), (191, vec![191]), (192, vec![192, 0])];
        for (len, expected) in cases {
            let mut out = Vec::new();
            write_new_len(&mut out, len);
            assert_eq!(out, expected, "len={len}");
        }
        let mut out = Vec::new();
        write_new_len(&mut out, 8383);
        assert_eq!(out, vec![223, 255]);
        let mut out = Vec::new();
        write_new_len(&mut out, 8384);
        assert_eq!(out, vec![255, 0, 0, 0x20, 0xc0]);
    }

    #[test]
    fn partial_lengths_round_trip() {
        let body = vec![7u8; CHUNK + 5];
        let mut out = Vec::new();
        write_packet(&mut out, 11, &body);
        let packets = parse_packets(&out).unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].tag, 11);
        assert_eq!(packets[0].body.as_slice(), body.as_slice());
    }

    #[test]
    fn old_format_lengths_are_accepted() {
        // Old-format tag 11, one-octet length, body "abc".
        let packets = parse_packets(&[0xac, 3, b'a', b'b', b'c']).unwrap();
        assert_eq!(packets[0].tag, 11);
        assert_eq!(packets[0].body.as_slice(), b"abc");
    }
}
