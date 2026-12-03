//! gzip, deflate and brotli body handling for intercepted responses.
//!
//! Roblox serves most asset and API payloads compressed. The proxy decodes a
//! body before a [`ResponseInterceptor`](crate::server::ResponseInterceptor)
//! sees it and re-encodes the result with the encoding the server chose, so a
//! rewritten payload stays wire-compatible without the interceptor knowing
//! which codec was in play.

use std::fmt;
use std::io::{Read, Write};

/// A `Content-Encoding` value the proxy can decode and reproduce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// `gzip` / `x-gzip`.
    Gzip,
    /// `deflate` (zlib-wrapped, with the raw-deflate fallback some servers send).
    Deflate,
    /// `br`.
    Brotli,
}

/// Failure while decoding or encoding a body.
#[derive(Debug)]
pub enum CodecError {
    /// The compressed stream was truncated or malformed.
    Decode {
        /// Encoding that failed.
        encoding: Encoding,
        /// Underlying codec message.
        message: String,
    },
    /// An I/O error while reading or writing the stream.
    Io(std::io::Error),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode { encoding, message } => {
                write!(f, "invalid {} body: {message}", encoding.content_encoding())
            }
            Self::Io(error) => write!(f, "body codec I/O error: {error}"),
        }
    }
}

impl std::error::Error for CodecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Decode { .. } => None,
        }
    }
}

impl From<std::io::Error> for CodecError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl Encoding {
    /// Parse a single `Content-Encoding` value.
    ///
    /// Returns `None` for `identity`/empty values and for encodings the proxy
    /// cannot reproduce (`zstd`, stacked encodings, ...).
    #[must_use]
    pub fn from_content_encoding(value: &str) -> Option<Self> {
        let value = value.trim();
        // Stacked encodings ("gzip, br") are applied bottom-up and would need
        // the interceptor to see a single, already-plain payload; leave them
        // untouched instead of guessing.
        if value.contains(',') {
            return None;
        }
        match value.to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => Some(Self::Gzip),
            "deflate" => Some(Self::Deflate),
            "br" => Some(Self::Brotli),
            _ => None,
        }
    }

    /// The header value that reproduces this encoding.
    #[must_use]
    pub fn content_encoding(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Brotli => "br",
        }
    }

    /// Decompress a complete body.
    pub fn decode(self, bytes: &[u8]) -> Result<Vec<u8>, CodecError> {
        let mut output = Vec::new();
        match self {
            Self::Gzip => {
                let mut decoder = flate2::read::GzDecoder::new(bytes);
                decoder
                    .read_to_end(&mut output)
                    .map_err(|error| CodecError::Decode {
                        encoding: self,
                        message: error.to_string(),
                    })?;
            }
            Self::Deflate => {
                // `deflate` means zlib-wrapped, but a number of servers send a
                // raw deflate stream under the same name; accept both.
                let mut decoder = flate2::read::ZlibDecoder::new(bytes);
                if decoder.read_to_end(&mut output).is_err() {
                    output.clear();
                    let mut raw = flate2::read::DeflateDecoder::new(bytes);
                    raw.read_to_end(&mut output)
                        .map_err(|error| CodecError::Decode {
                            encoding: self,
                            message: error.to_string(),
                        })?;
                }
            }
            Self::Brotli => {
                let mut decoder = brotli::Decompressor::new(bytes, 4096);
                decoder
                    .read_to_end(&mut output)
                    .map_err(|error| CodecError::Decode {
                        encoding: self,
                        message: error.to_string(),
                    })?;
            }
        }
        Ok(output)
    }

    /// Compress a complete body with this encoding.
    pub fn encode(self, bytes: &[u8]) -> Result<Vec<u8>, CodecError> {
        match self {
            Self::Gzip => {
                let mut encoder =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(bytes)?;
                Ok(encoder.finish()?)
            }
            Self::Deflate => {
                let mut encoder =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(bytes)?;
                Ok(encoder.finish()?)
            }
            Self::Brotli => {
                let mut encoder = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
                encoder.write_all(bytes)?;
                Ok(encoder.into_inner())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_supported_content_encodings() {
        assert_eq!(
            Encoding::from_content_encoding("gzip"),
            Some(Encoding::Gzip)
        );
        assert_eq!(
            Encoding::from_content_encoding(" x-gzip "),
            Some(Encoding::Gzip)
        );
        assert_eq!(
            Encoding::from_content_encoding("DEFLATE"),
            Some(Encoding::Deflate)
        );
        assert_eq!(
            Encoding::from_content_encoding("br"),
            Some(Encoding::Brotli)
        );
        assert_eq!(Encoding::from_content_encoding("identity"), None);
        assert_eq!(Encoding::from_content_encoding(""), None);
        assert_eq!(Encoding::from_content_encoding("zstd"), None);
        assert_eq!(Encoding::from_content_encoding("gzip, br"), None);
    }

    #[test]
    fn round_trips_every_supported_encoding() {
        let payload = br#"{"assetId":123456,"texture":"<roblox!texture>"}"#;
        for encoding in [Encoding::Gzip, Encoding::Deflate, Encoding::Brotli] {
            let compressed = encoding.encode(payload).expect("encode");
            assert_ne!(compressed.as_slice(), payload.as_slice());
            let decoded = encoding.decode(&compressed).expect("decode");
            assert_eq!(decoded, payload.to_vec(), "{encoding:?}");
        }
    }

    #[test]
    fn decodes_raw_deflate_as_well_as_zlib_wrapped() {
        let payload = b"raw deflate payload";
        let mut raw =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        raw.write_all(payload).expect("write");
        let raw = raw.finish().expect("finish");
        let zlib = Encoding::Deflate.encode(payload).expect("zlib");

        assert_eq!(Encoding::Deflate.decode(&raw).expect("raw"), payload);
        assert_eq!(Encoding::Deflate.decode(&zlib).expect("zlib"), payload);
    }

    #[test]
    fn rejects_corrupt_bodies_without_panicking() {
        for encoding in [Encoding::Gzip, Encoding::Deflate, Encoding::Brotli] {
            assert!(encoding.decode(b"not a compressed body").is_err());
        }
        assert!(Encoding::Gzip.decode(&[]).is_err());
    }

    #[test]
    fn empty_payload_round_trips() {
        for encoding in [Encoding::Gzip, Encoding::Deflate, Encoding::Brotli] {
            let compressed = encoding.encode(b"").expect("encode");
            assert!(encoding.decode(&compressed).expect("decode").is_empty());
        }
    }
}
