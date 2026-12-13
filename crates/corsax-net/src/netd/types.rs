//! Typed JSON messages and error values exchanged with `corsax-netd`.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use corsax_domain::DnsConfig;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::TunSetupConfig;

/// Why talking to `corsax-netd` failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum NetdError {
    /// A [`TunSetupConfig`] or `fwmark` value failed local validation;
    /// nothing was sent to the daemon.
    #[error("invalid netd configuration: {reason}")]
    InvalidConfig {
        /// Which rule the configuration broke.
        reason: String,
    },
    /// Connecting to the daemon socket failed.
    #[error("failed to connect to netd socket {path}: {source}")]
    Connect {
        /// Socket path that was contacted.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Socket I/O with the daemon failed.
    #[error("netd socket I/O failed: {source}")]
    Io {
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The daemon answered with an error response.
    #[error("netd daemon error ({code}): {message}")]
    Daemon {
        /// Stable error code sent by the daemon (see the
        /// `ERROR_CODE_*` constants).
        code: String,
        /// Human-readable explanation from the daemon.
        message: String,
    },
    /// The peer's bytes were not a well-formed response (bad framing,
    /// malformed JSON, a missing or unexpected passed descriptor, or
    /// an unexpected message kind).
    #[error("netd protocol error: {reason}")]
    Protocol {
        /// What was wrong with the peer's bytes.
        reason: String,
    },
}

impl NetdError {
    pub(crate) fn invalid_config(reason: String) -> Self {
        Self::InvalidConfig { reason }
    }

    pub(crate) fn protocol(reason: String) -> Self {
        Self::Protocol { reason }
    }

    pub(crate) fn io(source: io::Error) -> Self {
        Self::Io { source }
    }
}

/// Path a hosted-DNS query takes from the daemon to its upstream
/// resolvers, as carried on the wire.
///
/// This is the IPC mirror of the DNS server's routing path: it is
/// defined here so this crate does not depend on the DNS server
/// crate (and its TLS/QUIC transports). The daemon converts between
/// the two representations; [`DnsUpstreamPath::Socks5`] tunnels the
/// query through the exit proxy's local SOCKS5 listener so no DNS
/// traffic leaks outside the tunnel while the VPN is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum DnsUpstreamPath {
    /// Connect to upstream resolvers directly.
    Direct,
    /// Tunnel queries through the SOCKS5 proxy listening at this
    /// address.
    Socks5(SocketAddr),
}

impl Default for DnsUpstreamPath {
    /// Defaults to [`DnsUpstreamPath::Direct`].
    fn default() -> Self {
        Self::Direct
    }
}

/// Snapshot of the daemon's hosted DNS server, reported in
/// [`NetdStatus::dns`] and carried nowhere else: [`NetdResponse::DnsUpdated`]
/// echoes only the applied config and path, and the listen address
/// is learned from [`NetdStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(deny_unknown_fields)]
pub struct NetdDnsStatus {
    /// First address the DNS server listens on (UDP and TCP).
    pub listen_addr: SocketAddr,
    /// Every address the DNS server listens on, when more than one
    /// was configured with repeated `--dns-listen` flags. Empty for
    /// a single listener (and omitted from the wire form), so a
    /// one-listener snapshot stays byte-identical to older daemons'
    /// output.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listen_addrs: Vec<SocketAddr>,
    /// Resolver configuration currently applied.
    pub config: DnsConfig,
    /// Upstream path currently applied.
    pub upstream_path: DnsUpstreamPath,
}

impl NetdDnsStatus {
    /// Creates a DNS snapshot from its parts.
    #[must_use]
    pub fn new(listen_addr: SocketAddr, config: DnsConfig, upstream_path: DnsUpstreamPath) -> Self {
        Self {
            listen_addr,
            listen_addrs: Vec::new(),
            config,
            upstream_path,
        }
    }

    /// Attaches the full listener set of a multi-address server.
    ///
    /// `listen_addr` stays the first address; the list is reported
    /// separately so single-listener status payloads do not change
    /// shape. Lists of fewer than two addresses are dropped (a
    /// one-element list carries no information beyond `listen_addr`
    /// and would change the single-listener wire shape), and
    /// `listen_addr` is normalized to the front of the list.
    #[must_use]
    pub fn with_listen_addrs(mut self, listen_addrs: Vec<SocketAddr>) -> Self {
        // Listener sets are tiny; a linear dedup beats a HashSet here.
        let mut deduped: Vec<SocketAddr> = Vec::with_capacity(listen_addrs.len() + 1);
        for addr in listen_addrs {
            if !deduped.contains(&addr) {
                deduped.push(addr);
            }
        }
        deduped.retain(|addr| *addr != self.listen_addr);
        deduped.insert(0, self.listen_addr);
        // Re-check after normalization: a degenerate list such as
        // `[primary, primary]` collapses to one distinct address and
        // must keep the single-listener wire shape.
        self.listen_addrs = if deduped.len() > 1 {
            deduped
        } else {
            Vec::new()
        };
        self
    }
}

/// One request from the Host to `corsax-netd`.
///
/// Serialized adjacently tagged (`{"type": ..., "payload": ...}`).
/// `ProtectSocket` additionally carries the socket descriptor to
/// mark as `SCM_RIGHTS` ancillary data (see the module docs); every
/// other variant must arrive without ancillary data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(tag = "type", content = "payload", deny_unknown_fields)]
pub enum NetdRequest {
    /// Create the TUN device and routes described by the carried
    /// config. The response carries the TUN descriptor.
    #[serde(rename = "open_tun")]
    OpenTun {
        /// Setup for the one active TUN.
        config: TunSetupConfig,
    },
    /// Tear down the active TUN and roll its routes back. Only the
    /// connection that opened the TUN may close it.
    #[serde(rename = "close_tun")]
    CloseTun,
    /// Apply `SO_MARK` with the carried `fwmark` to the descriptor
    /// attached to this request.
    #[serde(rename = "protect_socket")]
    ProtectSocket {
        /// Mark to stamp on the passed socket.
        fwmark: u32,
    },
    /// Report the daemon's active TUN state.
    #[serde(rename = "status")]
    Status,
    /// Hot-swap the hosted DNS server's resolver configuration and
    /// upstream path without rebinding its listener. Requires the
    /// daemon to have been started with `--dns-listen`; when the
    /// TUN is successfully closed (or its owner disconnects,
    /// tearing it down) the daemon automatically reverts the
    /// upstream path to [`DnsUpstreamPath::Direct`], keeping the
    /// applied config.
    #[serde(rename = "set_dns")]
    SetDns {
        /// Resolver configuration to apply.
        config: DnsConfig,
        /// Upstream path to apply.
        upstream_path: DnsUpstreamPath,
    },
}

/// One response from `corsax-netd` to a [`NetdRequest`].
///
/// Serialized adjacently tagged like [`NetdRequest`]. A successful
/// `TunOpened` response carries the TUN descriptor as `SCM_RIGHTS`
/// ancillary data; no other success variant does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(tag = "type", content = "payload", deny_unknown_fields)]
pub enum NetdResponse {
    /// The TUN was created; its descriptor accompanies this message.
    #[serde(rename = "tun_opened")]
    TunOpened {
        /// Interface that was created.
        interface_name: String,
    },
    /// The active TUN was closed and its routes rolled back.
    #[serde(rename = "tun_closed")]
    TunClosed,
    /// `SO_MARK` was applied to the passed socket.
    #[serde(rename = "socket_protected")]
    SocketProtected {
        /// Mark that was applied.
        fwmark: u32,
    },
    /// Current daemon state.
    #[serde(rename = "status")]
    Status {
        /// Snapshot of the active TUN, if any.
        status: NetdStatus,
    },
    /// The hosted DNS configuration and upstream path were applied.
    #[serde(rename = "dns_updated")]
    DnsUpdated {
        /// Resolver configuration now applied.
        config: DnsConfig,
        /// Upstream path now applied.
        upstream_path: DnsUpstreamPath,
    },
    /// The request failed; `code` is stable for programmatic
    /// matching (see the `ERROR_CODE_*` constants).
    #[serde(rename = "error")]
    Error {
        /// Stable machine-readable error code.
        code: String,
        /// Human-readable explanation.
        message: String,
    },
}

/// Snapshot of the daemon's TUN state, returned by
/// [`NetdResponse::Status`].
///
/// Host and daemon ship in lockstep from one release. To keep
/// that compatible in the common case, the `dns` field is omitted
/// from the wire while hosting is disabled
/// (`skip_serializing_if`), so a hosting-disabled daemon still
/// answers status a pre-DNS client can decode; a hosting-enabled
/// daemon requires a same-version client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(deny_unknown_fields)]
pub struct NetdStatus {
    /// Whether a TUN is active or in the act of opening/closing.
    // The daemon reports the in-flight config during those
    // transitions rather than claiming no TUN exists mid-change.
    pub active: bool,
    /// Active interface name, when active.
    pub interface_name: Option<String>,
    /// Active TUN IPv4 CIDR (`"address/prefix"`), when active.
    pub ipv4_cidr: Option<String>,
    /// Active MTU, when active.
    pub mtu: Option<u16>,
    /// Active `fwmark`, when active.
    pub fwmark: Option<u32>,
    /// Active `fwmark_table`, when active.
    pub fwmark_table: Option<u32>,
    /// Whether the default route is captured into the TUN.
    pub install_default_route: bool,
    /// Hosted DNS state, when the daemon was started with DNS
    /// hosting enabled; `None` when it was not (or, for peers from
    /// an older daemon, when the field is absent on the wire).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<NetdDnsStatus>,
}

impl NetdStatus {
    /// Returns the status of a daemon with no active TUN.
    #[must_use]
    pub fn inactive() -> Self {
        Self {
            active: false,
            interface_name: None,
            ipv4_cidr: None,
            mtu: None,
            fwmark: None,
            fwmark_table: None,
            install_default_route: false,
            dns: None,
        }
    }

    /// Builds the status for an active TUN created from `config`.
    #[must_use]
    pub fn from_config(config: &TunSetupConfig) -> Self {
        Self {
            active: true,
            interface_name: Some(config.interface_name.clone()),
            ipv4_cidr: Some(config.ipv4_cidr()),
            mtu: Some(config.mtu),
            fwmark: Some(config.fwmark),
            fwmark_table: Some(config.fwmark_table),
            install_default_route: config.install_default_route,
            dns: None,
        }
    }

    /// Returns this status with its hosted-DNS snapshot attached
    /// (or cleared, when `dns` is `None`).
    #[must_use]
    pub fn with_dns(mut self, dns: Option<NetdDnsStatus>) -> Self {
        self.dns = dns;
        self
    }
}

impl Default for NetdStatus {
    /// Returns [`NetdStatus::inactive`].
    fn default() -> Self {
        Self::inactive()
    }
}
