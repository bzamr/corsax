//! Strictly validated, fixed-layout versioned IPC messages for `corsax-netd`.
//!
//! Every frame is a 4-byte little-endian payload length followed by an exact-size
//! payload. All reserved bytes must be zero, and all fields are checked before a
//! message becomes a typed value.

use std::io;

/// Magic bytes at the start of every payload.
pub const MAGIC: [u8; 8] = *b"CORSXND\0";
/// Wire protocol version implemented by this crate.
pub const VERSION: u16 = 2;
/// Length-prefix size in bytes (u32 little-endian payload length).
pub const FRAME_HEADER_LEN: usize = 4;
/// Exact request payload length in bytes.
pub const REQUEST_LEN: usize = 64;
/// Exact response payload length in bytes.
pub const RESPONSE_LEN: usize = 16;
/// Minimum allowed priority for the first policy routing rule.
pub const MIN_PRIORITY: u32 = 1000;
/// Linux `IFNAMSIZ`, including the terminating NUL byte.
pub const IFNAMSIZ: usize = 16;
/// Number of policy routing tiers (bypass, suppress default, custom table).
pub const POLICY_TIERS: usize = 3;

/// Validation failure for a single semantic field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    /// Table id is zero or one of the reserved kernel tables (253, 254, 255).
    #[error("table id {0} is zero or reserved")]
    ReservedTableId(u32),
    /// Bypass fwmark must be nonzero.
    #[error("bypass fwmark must be nonzero")]
    ZeroBypassMark,
    /// Priority base must be at least 1000 and allow three consecutive tiers.
    #[error("priority base {0} is below 1000 or overflows three tiers")]
    InvalidPriorityBase(u32),
    /// Interface name is empty, too long, or contains disallowed characters.
    #[error("interface name must be 1..=15 bytes of [A-Za-z0-9_.-@+]")]
    InvalidIfName,
    /// IPv4 prefix length exceeds 32.
    #[error("IPv4 prefix length {0} exceeds 32")]
    InvalidPrefixLen(u8),
    /// UID range is zero-based or inverted; it must satisfy `1 <= start <= end`.
    #[error("uid range {start}-{end} must satisfy 1 <= start <= end")]
    InvalidUidRange {
        /// First UID in the range.
        start: u32,
        /// Last UID in the range.
        end: u32,
    },
    /// Cgroup v2 plugin pid must be nonzero.
    #[error("cgroup v2 plugin pid must be nonzero")]
    ZeroPluginPid,
    /// The fwmark selector disagrees with the request's fwmark field.
    #[error("bypass selector fwmark {selector} does not match request fwmark {request}")]
    ConflictingFwmark {
        /// Fwmark carried by the selector.
        selector: u32,
        /// Fwmark carried by the request field.
        request: u32,
    },
}

/// Protocol framing or decoding failure.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// An I/O error occurred while reading or writing a frame.
    #[error("ipc i/o failed: {0}")]
    Io(#[from] io::Error),
    /// The declared frame length does not match the expected fixed size.
    #[error("wrong frame length: expected {expected}, got {actual}")]
    WrongFrameLength {
        /// Expected number of payload bytes.
        expected: usize,
        /// Declared number of payload bytes.
        actual: usize,
    },
    /// The peer closed the stream before the frame was complete.
    #[error("truncated frame: expected {expected} bytes, got {actual}")]
    Truncated {
        /// Expected number of bytes.
        expected: usize,
        /// Number of bytes actually read.
        actual: usize,
    },
    /// The magic bytes did not match [`MAGIC`].
    #[error("invalid frame magic")]
    BadMagic,
    /// The protocol version is not supported.
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    /// The command tag is not known.
    #[error("unknown command tag {0}")]
    UnknownCommand(u8),
    /// The bypass selector tag is not known.
    #[error("unknown bypass selector tag {0}")]
    UnknownSelector(u8),
    /// The response status is not known.
    #[error("unknown response status {0}")]
    UnknownStatus(u8),
    /// The response error code is not known or is invalid for the status.
    #[error("unknown response error code {0}")]
    UnknownErrorCode(u8),
    /// One or more reserved bytes were nonzero.
    #[error("reserved bytes must be zero")]
    NonZeroReserved,
    /// Extra bytes were present on the stream after the complete frame.
    #[error("trailing bytes after frame")]
    TrailingBytes,
    /// A typed field failed semantic validation.
    #[error(transparent)]
    InvalidValue(#[from] ValidationError),
}

/// Request command tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RequestCommand {
    /// Create the TUN device and install the policy routing rules.
    CreateTun = 1,
}

impl TryFrom<u8> for RequestCommand {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::CreateTun),
            other => Err(ProtocolError::UnknownCommand(other)),
        }
    }
}

/// Machine-readable response error reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ResponseErrorCode {
    /// Peer credentials were not authorized.
    Unauthorized = 1,
    /// Request fields or framing were invalid.
    InvalidRequest = 2,
    /// Protocol version was not supported.
    UnsupportedVersion = 3,
    /// Another client already owns an active TUN session.
    Busy = 4,
    /// TUN or netlink setup/teardown failed.
    SystemFailure = 5,
}

impl TryFrom<u8> for ResponseErrorCode {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Unauthorized),
            2 => Ok(Self::InvalidRequest),
            3 => Ok(Self::UnsupportedVersion),
            4 => Ok(Self::Busy),
            5 => Ok(Self::SystemFailure),
            other => Err(ProtocolError::UnknownErrorCode(other)),
        }
    }
}

mod frame;
mod mark;
mod message;
mod net;
mod priority;
mod selector;

#[cfg(target_os = "linux")]
pub use frame::ensure_no_trailing_bytes;
pub use frame::{read_frame, write_frame};
pub use mark::{BypassMark, TableId};
pub use message::{Request, Response};
pub use net::{IfName, Ipv4Prefix, PrefixLen};
pub use priority::{Priorities, Priority};
pub use selector::BypassSelector;

#[cfg(test)]
mod tests;
