//! SOCKS5 framing and relay errors.

use std::io;

use super::ReplyCode;

/// SOCKS5 framing or connection failure.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Socks5Error {
    /// Transport I/O failed.
    #[error("socks5 i/o failed: {0}")]
    Io(#[from] io::Error),
    /// Protocol version byte was not 5.
    #[error("socks5 version {0:#04x} is not supported")]
    UnsupportedVersion(u8),
    /// A reserved byte was nonzero.
    #[error("socks5 reserved byte {0:#04x} must be zero")]
    NonZeroReserved(u8),
    /// Server selected a method other than no-authentication.
    #[error("socks5 server rejected no-auth method (selected {0:#04x})")]
    MethodRejected(u8),
    /// Server returned a non-success reply code.
    #[error("socks5 request rejected: {0}")]
    Rejected(ReplyCode),
    /// Address type tag is unknown.
    #[error("socks5 address type {0:#04x} is not supported")]
    UnsupportedAddressType(u8),
    /// Domain name is empty, too long, or not valid UTF-8.
    #[error("socks5 domain name is invalid")]
    InvalidDomain,
    /// A message ended before all required bytes were present.
    #[error("socks5 message is truncated")]
    Truncated,
    /// UDP fragmentation is not supported.
    #[error("socks5 UDP fragmentation is not supported (frag {0:#04x})")]
    FragmentedUdp(u8),
    /// Relay address had no usable port.
    #[error("socks5 relay address has no usable port")]
    MissingRelayPort,
    /// Relay address was a domain name, which this client does not resolve.
    #[error("socks5 domain relay addresses are not supported")]
    DomainRelayUnsupported,
}
