//! Errors raised by the local interception proxy.

use std::fmt;
use std::io;

use crate::ca::CaError;

/// Anything that can go wrong while running the local proxy.
#[derive(Debug)]
pub enum ProxyError {
    /// Socket or file I/O failed.
    Io(io::Error),
    /// The TLS layer refused a handshake or configuration.
    Tls(String),
    /// HTTP framing or hyper failed.
    Http(String),
    /// A request or response body exceeded the configured limit.
    BodyTooLarge {
        /// Configured maximum body size in bytes.
        limit: usize,
    },
    /// The proxy was configured with something it cannot use.
    Config(String),
    /// Certificate authority work failed.
    Ca(CaError),
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "proxy I/O error: {error}"),
            Self::Tls(message) => write!(f, "proxy TLS error: {message}"),
            Self::Http(message) => write!(f, "proxy HTTP error: {message}"),
            Self::BodyTooLarge { limit } => {
                write!(f, "body exceeded the {limit} byte proxy limit")
            }
            Self::Config(message) => write!(f, "proxy configuration error: {message}"),
            Self::Ca(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ProxyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Ca(error) => Some(error),
            Self::Tls(_) | Self::Http(_) | Self::BodyTooLarge { .. } | Self::Config(_) => None,
        }
    }
}

impl From<io::Error> for ProxyError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CaError> for ProxyError {
    fn from(error: CaError) -> Self {
        Self::Ca(error)
    }
}

impl From<rustls::Error> for ProxyError {
    fn from(error: rustls::Error) -> Self {
        Self::Tls(error.to_string())
    }
}
