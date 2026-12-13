//! Configuration and validation for the userspace TUN data plane.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};

use thiserror::Error;

/// Default TUN interface name used by [`TunConfig::new`].
const DEFAULT_INTERFACE_NAME: &str = "corsax-tun";
/// Default TUN IPv4 address used by [`TunConfig::new`].
const DEFAULT_IPV4_ADDR: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
/// Default prefix length used by [`TunConfig::new`].
const DEFAULT_PREFIX_LEN: u8 = 24;
/// Default MTU used by [`TunConfig::new`].
const DEFAULT_MTU: u16 = 1500;
/// Smallest accepted MTU: the IPv4 minimum packet size.
const MIN_MTU: u16 = 576;
/// Longest tolerated interface name (Linux `IFNAMSIZ` minus the NUL).
const MAX_INTERFACE_NAME_LEN: usize = 15;

/// Why building or running a [`TunForwarder`](crate::TunForwarder) failed.
///
/// Per-flow upstream failures (a refused SOCKS5 connection, a rejected
/// `CONNECT`, a dropped upstream) never surface here: they reset only
/// that flow and the forwarder keeps running.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TunError {
    /// A [`TunConfig`] field combination is not usable.
    #[error("invalid TUN configuration: {reason}")]
    InvalidConfig {
        /// Which rule the configuration broke.
        reason: String,
    },
    /// The TUN device could not be created (usually missing privilege).
    #[error("failed to create TUN device {interface_name}: {source}")]
    CreateDevice {
        /// Interface that was asked for.
        interface_name: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Reading or writing packets on the transport failed.
    #[error("TUN packet I/O failed: {source}")]
    Io {
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
}

/// Settings for a [`TunForwarder`](crate::TunForwarder).
///
/// Construct with [`TunConfig::new`] or [`Default`], then adjust the
/// public fields. [`TunConfig::validate`] runs at forwarder construction
/// and rejects unusable combinations (over-long interface names, a
/// prefix longer than 32, an MTU below the IPv4 minimum, an unspecified
/// upstream, and similar).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TunConfig {
    /// Name of the TUN interface to create or attach.
    pub interface_name: String,
    /// IPv4 address assigned to the TUN side of the stack.
    pub ipv4_addr: Ipv4Addr,
    /// Prefix length of [`TunConfig::ipv4_addr`], at most 32.
    pub prefix_len: u8,
    /// Maximum transmission unit, in bytes (at least 576).
    pub mtu: u16,
    /// SOCKS5 server every terminated flow is tunnelled to.
    pub upstream_socks_addr: SocketAddr,
}

impl TunConfig {
    /// Creates a config forwarding to `upstream_socks_addr` with the
    /// default interface name, `10.200.0.1/24` TUN address, and 1500 MTU.
    #[must_use]
    pub fn new(upstream_socks_addr: SocketAddr) -> Self {
        Self {
            interface_name: DEFAULT_INTERFACE_NAME.to_owned(),
            ipv4_addr: DEFAULT_IPV4_ADDR,
            prefix_len: DEFAULT_PREFIX_LEN,
            mtu: DEFAULT_MTU,
            upstream_socks_addr,
        }
    }

    /// Checks this config for combinations the forwarder cannot run.
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] describing the first broken
    /// rule.
    pub fn validate(&self) -> Result<(), TunError> {
        let invalid = |reason: String| Err(TunError::InvalidConfig { reason });
        if self.interface_name.is_empty() {
            return invalid("interface name must not be empty".to_owned());
        }
        if self.interface_name.len() > MAX_INTERFACE_NAME_LEN {
            return invalid(format!(
                "interface name {:?} exceeds {MAX_INTERFACE_NAME_LEN} bytes",
                self.interface_name
            ));
        }
        if self
            .interface_name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '\\')
        {
            return invalid(format!(
                "interface name {:?} contains a control character, whitespace, or path separator",
                self.interface_name
            ));
        }
        if self.ipv4_addr.is_unspecified()
            || self.ipv4_addr.is_multicast()
            || self.ipv4_addr.is_broadcast()
        {
            return invalid(format!(
                "TUN IPv4 address {} is not a usable unicast address",
                self.ipv4_addr
            ));
        }
        if self.prefix_len > 32 {
            return invalid(format!("prefix length {} exceeds 32", self.prefix_len));
        }
        if self.mtu < MIN_MTU {
            return invalid(format!(
                "MTU {mtu} is below the IPv4 minimum of {MIN_MTU}",
                mtu = self.mtu
            ));
        }
        if self.upstream_socks_addr.port() == 0 || self.upstream_socks_addr.ip().is_unspecified() {
            return invalid(format!(
                "upstream SOCKS5 address {} has no usable port or address",
                self.upstream_socks_addr
            ));
        }
        Ok(())
    }
}

impl Default for TunConfig {
    /// Returns a config with the default interface, address, and MTU and
    /// an unset loopback upstream. Set `upstream_socks_addr` (and any
    /// other field) before building a forwarder; validation rejects the
    /// placeholder upstream used here.
    fn default() -> Self {
        Self::new(SocketAddr::from(([127, 0, 0, 1], 0)))
    }
}
