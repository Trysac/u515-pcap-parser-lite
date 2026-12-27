//! The crate error type.

use std::fmt;
use std::io::ErrorKind;

/// Why a capture could not be read.
///
/// Every variant has a stable machine-readable [`CaptureError::code`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CaptureError {
    /// The first four bytes are not a known pcap or pcapng magic number.
    UnknownFormat,
    /// The input ends in the middle of a record.
    Truncated {
        /// Byte offset where the incomplete record starts.
        offset: u64,
    },
    /// A record declares more bytes than the configured limit.
    PacketTooLarge {
        /// The size the record declares.
        declared: u64,
        /// The configured `max_packet_bytes`.
        max: usize,
    },
    /// The structure of the file is invalid.
    Malformed {
        /// Byte offset of the offending record.
        offset: u64,
        /// A short fixed description.
        reason: &'static str,
    },
    /// The underlying reader failed.
    Io {
        /// The kind of the I/O error.
        kind: ErrorKind,
    },
}

impl CaptureError {
    /// Returns the stable machine-readable code of the error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnknownFormat => "unknown_format",
            Self::Truncated { .. } => "truncated",
            Self::PacketTooLarge { .. } => "packet_too_large",
            Self::Malformed { .. } => "malformed",
            Self::Io { .. } => "io",
        }
    }

    pub(crate) const fn truncated(offset: u64) -> Self {
        Self::Truncated { offset }
    }

    pub(crate) const fn too_large(declared: u64, max: usize) -> Self {
        Self::PacketTooLarge { declared, max }
    }

    pub(crate) const fn malformed(offset: u64, reason: &'static str) -> Self {
        Self::Malformed { offset, reason }
    }
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownFormat => f.write_str("unknown capture format"),
            Self::Truncated { offset } => write!(f, "truncated at byte {offset}"),
            Self::PacketTooLarge { declared, max } => {
                write!(f, "record of {declared} bytes exceeds limit {max}")
            }
            Self::Malformed { offset, reason } => write!(f, "bad record at {offset}: {reason}"),
            Self::Io { kind } => write!(f, "I/O error: {kind}"),
        }
    }
}

impl std::error::Error for CaptureError {}

impl From<std::io::Error> for CaptureError {
    fn from(err: std::io::Error) -> Self {
        Self::Io { kind: err.kind() }
    }
}
