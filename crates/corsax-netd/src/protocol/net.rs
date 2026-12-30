//! Validated interface names and IPv4 prefix values.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::{IFNAMSIZ, ValidationError};

/// Interface name constrained to valid Linux `IFNAMSIZ` ASCII characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IfName(String);

impl IfName {
    /// Validates an interface name: 1..=15 bytes from `[A-Za-z0-9_.-@+]`.
    ///
    /// Path separators, control characters, whitespace, non-ASCII bytes, NUL,
    /// and colons are rejected so the name can never be abused by CLI tools or
    /// netlink consumers.
    ///
    /// # Errors
    /// Returns [`ValidationError::InvalidIfName`] if validation fails.
    pub fn new(name: &str) -> Result<Self, ValidationError> {
        if name.is_empty() || name.len() >= IFNAMSIZ || name.starts_with('.') {
            return Err(ValidationError::InvalidIfName);
        }
        if !name.bytes().all(|b| {
            matches!(
                b,
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'@' | b'+'
            )
        }) {
            return Err(ValidationError::InvalidIfName);
        }
        Ok(Self(name.to_owned()))
    }

    /// Returns the interface name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the validated ASCII bytes of the interface name.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl TryFrom<&str> for IfName {
    type Error = ValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<String> for IfName {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value)
    }
}

impl FromStr for IfName {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl From<IfName> for String {
    fn from(value: IfName) -> Self {
        value.0
    }
}

impl fmt::Display for IfName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated IPv4 prefix length (0..=32).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct PrefixLen(u8);

impl PrefixLen {
    /// Validates that `value <= 32`.
    ///
    /// # Errors
    /// Returns [`ValidationError::InvalidPrefixLen`] for values above 32.
    pub fn new(value: u8) -> Result<Self, ValidationError> {
        if value > 32 {
            return Err(ValidationError::InvalidPrefixLen(value));
        }
        Ok(Self(value))
    }

    /// Returns the raw prefix length.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for PrefixLen {
    type Error = ValidationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PrefixLen> for u8 {
    fn from(value: PrefixLen) -> Self {
        value.0
    }
}

impl fmt::Display for PrefixLen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// IPv4 address and prefix length for the TUN interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv4Prefix {
    addr: Ipv4Addr,
    prefix_len: PrefixLen,
}

impl Ipv4Prefix {
    /// Creates a validated IPv4 prefix.
    ///
    /// # Errors
    /// Returns [`ValidationError::InvalidPrefixLen`] if `prefix_len > 32`.
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, ValidationError> {
        Ok(Self {
            addr,
            prefix_len: PrefixLen::new(prefix_len)?,
        })
    }

    /// Returns the IPv4 address.
    #[must_use]
    pub const fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    /// Returns the validated prefix length.
    #[must_use]
    pub const fn prefix_len(&self) -> PrefixLen {
        self.prefix_len
    }
}

impl fmt::Display for Ipv4Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl TryFrom<(Ipv4Addr, u8)> for Ipv4Prefix {
    type Error = ValidationError;

    fn try_from((addr, prefix_len): (Ipv4Addr, u8)) -> Result<Self, Self::Error> {
        Self::new(addr, prefix_len)
    }
}
