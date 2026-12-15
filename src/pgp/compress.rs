//! Compression for OpenPGP data packets. contrib supports raw DEFLATE
//! (`compress-algo=1`, "ZIP") and zlib-wrapped DEFLATE (`compress-algo=2`) and
//! rejects bzip2 at the point where a filter would be created, so this port
//! matches that split.
//!
//! contrib maps inflate failures and trailing bytes after the end of the
//! compressed stream to `PXE_PGP_CORRUPT_DATA`; only a failure to *set up*
//! the compressor produces `Compression error`. The decompressor here follows
//! the same split.

use std::io::Write;

use flate2::Compression;
use flate2::Decompress;
use flate2::FlushDecompress;
use flate2::Status;
use flate2::write::{DeflateEncoder, ZlibEncoder};

use super::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Algorithm {
    None,
    Zip,
    Zlib,
    Bzip2,
}

impl Algorithm {
    pub(crate) fn from_code(code: u8) -> Result<Self, Error> {
        Ok(match code {
            0 => Self::None,
            1 => Self::Zip,
            2 => Self::Zlib,
            3 => Self::Bzip2,
            _ => return Err(Error::CorruptData),
        })
    }

    pub(crate) fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Zip => 1,
            Self::Zlib => 2,
            Self::Bzip2 => 3,
        }
    }
}

pub(crate) fn compress(algo: Algorithm, level: u32, data: &[u8]) -> Result<Vec<u8>, Error> {
    let level = Compression::new(level);
    match algo {
        Algorithm::Zip => {
            let mut encoder = DeflateEncoder::new(Vec::new(), level);
            encoder
                .write_all(data)
                .map_err(|_| Error::CompressionFailed)?;
            encoder.finish().map_err(|_| Error::CompressionFailed)
        }
        Algorithm::Zlib => {
            let mut encoder = ZlibEncoder::new(Vec::new(), level);
            encoder
                .write_all(data)
                .map_err(|_| Error::CompressionFailed)?;
            encoder.finish().map_err(|_| Error::CompressionFailed)
        }
        Algorithm::None | Algorithm::Bzip2 => Err(Error::UnsupportedCompression),
    }
}

pub(crate) fn decompress(algo: Algorithm, data: &[u8]) -> Result<Vec<u8>, Error> {
    let zlib_header = match algo {
        Algorithm::Zip => false,
        Algorithm::Zlib => true,
        Algorithm::None | Algorithm::Bzip2 => return Err(Error::UnsupportedCompression),
    };

    let mut decoder = Decompress::new(zlib_header);
    let mut out = Vec::with_capacity(data.len().saturating_mul(2).max(64));
    let mut at = 0usize;

    loop {
        // `decompress_vec` never grows the vector, it only writes into the
        // spare capacity, so keep feeding it fresh room.
        out.reserve(8 * 1024);
        let before_in = decoder.total_in();
        let before_out = out.len();
        let status = decoder
            .decompress_vec(&data[at..], &mut out, FlushDecompress::None)
            .map_err(|_| Error::CorruptData)?;
        at += (decoder.total_in() - before_in) as usize;

        match status {
            Status::StreamEnd => {
                // contrib rejects any byte after the end of the stream.
                return if at == data.len() {
                    Ok(out)
                } else {
                    Err(Error::CorruptData)
                };
            }
            Status::Ok | Status::BufError => {
                // No input left and nothing produced: the stream is truncated.
                if at >= data.len() && out.len() == before_out {
                    return Err(Error::CorruptData);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let data = b"hello hello hello hello".repeat(100);
        for algo in [Algorithm::Zip, Algorithm::Zlib] {
            for level in [0, 1, 6, 9] {
                let compressed = compress(algo, level, &data).unwrap();
                assert_eq!(decompress(algo, &compressed).unwrap(), data);
            }
        }
    }

    #[test]
    fn rejects_truncated_and_trailing_data() {
        let data = b"abcdefgh".repeat(50);
        let compressed = compress(Algorithm::Zip, 6, &data).unwrap();

        assert_eq!(
            decompress(Algorithm::Zip, &compressed[..compressed.len() - 1]),
            Err(Error::CorruptData)
        );

        let mut extra = compressed.clone();
        extra.push(0);
        assert_eq!(decompress(Algorithm::Zip, &extra), Err(Error::CorruptData));
    }

    #[test]
    fn rejects_bzip2() {
        assert_eq!(
            compress(Algorithm::Bzip2, 6, b"x"),
            Err(Error::UnsupportedCompression)
        );
        assert_eq!(
            decompress(Algorithm::Bzip2, b"x"),
            Err(Error::UnsupportedCompression)
        );
    }
}
