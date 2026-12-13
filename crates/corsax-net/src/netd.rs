//! Unix-socket IPC with the privileged `corsax-netd` helper.
//!
//! The Host never creates TUN devices or installs routes itself: those
//! operations need `CAP_NET_ADMIN`, so they belong to the small
//! privileged daemon in `bins/corsax-netd`. This module is the shared
//! wire protocol and client half of that boundary, used by both the
//! daemon and the unprivileged Host:
//!
//! * [`NetdRequest`] / [`NetdResponse`] are the typed JSON messages
//!   exchanged over a Unix domain socket. [`TunSetupConfig`] carries
//!   everything the daemon needs to create one TUN device and its
//!   routes (interface name, IPv4 CIDR, MTU, `fwmark`, and the
//!   bypass/route options).
//! * [`NetdClient`] connects to the daemon socket, sends one request
//!   at a time, and receives results. For an `OpenTun` request the
//!   response travels in one `sendmsg` together with the TUN file
//!   descriptor as `SCM_RIGHTS` ancillary data; the client returns it
//!   as an [`std::os::fd::OwnedFd`] that pairs directly with
//!   [`TunForwarder::from_owned_fd`](crate::TunForwarder::from_owned_fd).
//!   For `ProtectSocket` the direction reverses: the client passes
//!   one of its own socket descriptors and the daemon applies
//!   `SO_MARK` to it, so traffic sent on that socket can be routed
//!   around the TUN (`fwmark` loop prevention).
//! * [`send_message`] / [`recv_message`] are the framing primitives
//!   both sides share. Every message is a single `sendmsg` carrying a
//!   4-byte big-endian length prefix followed by the JSON payload,
//!   with at most one passed descriptor attached. The synchronous
//!   request/response shape (one outstanding request per connection)
//!   keeps `SCM_RIGHTS` attachment unambiguous on a stream socket:
//!   the ancillary data belongs to the message it was sent with.
//!
//! Authorization is the daemon's job, not this module's: it verifies
//! every connecting peer with `SO_PEERCRED` before serving requests
//! (see ADR-002). This client is Unix-only and synchronous; async
//! callers can run it with `spawn_blocking`.
//!
//! The daemon may also host the always-on local DNS server (started
//! with `--dns-listen`): [`NetdRequest::SetDns`] hot-swaps its
//! resolver configuration and upstream path ([`DnsUpstreamPath::Direct`]
//! while the tunnel is down, [`DnsUpstreamPath::Socks5`] while it is
//! up), and [`NetdStatus::dns`] reports the hosted state. The path
//! type here is the wire mirror of the DNS crate's routing path;
//! keeping it local keeps this crate free of the DNS server's
//! transport dependencies, and the daemon converts between the two.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use corsax_domain::DnsConfig;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;

#[cfg(unix)]
use std::mem::MaybeUninit;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::time::Duration;

use crate::tun::TunConfig;

/// Default socket path of the `corsax-netd` daemon.
pub const DEFAULT_SOCKET_PATH: &str = "/run/corsax/netd.sock";
/// Maximum size of one JSON IPC payload, in bytes.
///
/// The largest legitimate message is an `OpenTun` request carrying up
/// to [`MAX_BYPASS_ROUTES`] bypass CIDRs, which stays well below this
/// bound. Anything larger is rejected before sending and by the
/// daemon without being buffered whole.
pub const MAX_IPC_MESSAGE_BYTES: usize = 16 * 1024;
/// Default `fwmark` applied to protected upstream sockets.
pub const DEFAULT_FWMARK: u32 = 0xCA05;
/// Default routing table holding the pre-TUN default route and the
/// bypass routes that marked sockets (and bypassed destinations) use.
pub const DEFAULT_FWMARK_TABLE: u32 = 100;
/// Maximum number of bypass IPv4 CIDRs in one [`TunSetupConfig`].
pub const MAX_BYPASS_ROUTES: usize = 64;

/// Daemon error code for a configuration the daemon refused to apply.
pub const ERROR_CODE_INVALID_CONFIG: &str = "invalid_config";
/// Daemon error code for a peer whose uid is not authorized.
pub const ERROR_CODE_UNAUTHORIZED: &str = "unauthorized";
/// Daemon error code for `OpenTun` while a TUN is already active.
pub const ERROR_CODE_ALREADY_ACTIVE: &str = "already_active";
/// Daemon error code for `CloseTun` while no TUN is active.
pub const ERROR_CODE_NOT_ACTIVE: &str = "not_active";
/// Daemon error code for a request that could not be decoded or that
/// carried unexpected ancillary data.
pub const ERROR_CODE_INVALID_REQUEST: &str = "invalid_request";
/// Daemon error code for a backend (TUN creation or routing) failure.
pub const ERROR_CODE_BACKEND_ERROR: &str = "backend_error";
/// Daemon error code for a request refused because the daemon is
/// shutting down.
pub const ERROR_CODE_SHUTTING_DOWN: &str = "shutting_down";
/// Daemon error code for `SetDns` when the daemon was not started
/// with DNS hosting enabled (no `--dns-listen`).
pub const ERROR_CODE_DNS_NOT_ENABLED: &str = "dns_not_enabled";
/// Daemon error code for `SetDns` asking to tunnel the hosted server
/// over `Socks5` while another client already owns a tunnelled path
/// (that client's TUN is still live).
pub const ERROR_CODE_DNS_IN_USE: &str = "dns_in_use";

/// Longest tolerated interface name (Linux `IFNAMSIZ` minus the NUL).
const MAX_INTERFACE_NAME_LEN: usize = 15;
/// Smallest accepted MTU, matching the IPv4 minimum packet size.
const MIN_MTU: u16 = 576;
/// Largest accepted MTU (jumbo frames); the data plane works with any
/// positive MTU, but the kernel and `iproute2` conventions cap sane
/// TUN interfaces here.
const MAX_MTU: u16 = 9000;
/// Longest accepted bypass CIDR string (`255.255.255.255/32`).
const MAX_BYPASS_CIDR_LEN: usize = 18;
/// Highest usable `fwmark_table` value; 253-255 are the kernel's
/// reserved local/main/default tables.
const MAX_FWMARK_TABLE: u32 = 252;
/// Default TUN IPv4 address used by [`TunSetupConfig::new`].
const DEFAULT_IPV4_ADDR: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
/// Default TUN prefix length used by [`TunSetupConfig::new`].
const DEFAULT_PREFIX_LEN: u8 = 24;
/// Default MTU used by [`TunSetupConfig::new`].
const DEFAULT_MTU: u16 = 1500;
/// Default interface name used by [`TunSetupConfig::new`].
const DEFAULT_INTERFACE_NAME: &str = "corsax-tun";
/// How long a client request may wait for the daemon to answer before
/// the client gives up. Daemon operations are local syscalls and `ip`
/// invocations, so this is generous headroom, not an expected wait.
#[cfg(unix)]
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Receive buffer headroom past [`MAX_IPC_MESSAGE_BYTES`] plus the
/// 4-byte length prefix, so an oversized single message fills the
/// buffer instead of looking complete.
#[cfg(unix)]
const RECV_BUFFER_BYTES: usize = MAX_IPC_MESSAGE_BYTES + 5;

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
    fn invalid_config(reason: String) -> Self {
        Self::InvalidConfig { reason }
    }

    fn protocol(reason: String) -> Self {
        Self::Protocol { reason }
    }

    fn io(source: io::Error) -> Self {
        Self::Io { source }
    }
}

/// Returns [`DEFAULT_INTERFACE_NAME`] for serde defaults.
fn default_interface_name() -> String {
    DEFAULT_INTERFACE_NAME.to_owned()
}

/// Returns [`DEFAULT_IPV4_ADDR`] for serde defaults.
fn default_ipv4_addr() -> Ipv4Addr {
    DEFAULT_IPV4_ADDR
}

/// Returns [`DEFAULT_PREFIX_LEN`] for serde defaults.
fn default_prefix_len() -> u8 {
    DEFAULT_PREFIX_LEN
}

/// Returns [`DEFAULT_MTU`] for serde defaults.
fn default_mtu() -> u16 {
    DEFAULT_MTU
}

/// Returns [`DEFAULT_FWMARK`] for serde defaults.
fn default_fwmark() -> u32 {
    DEFAULT_FWMARK
}

/// Returns `true` for serde defaults: installing the default route is
/// the normal TUN mode.
fn default_install_default_route() -> bool {
    true
}

/// Returns [`DEFAULT_FWMARK_TABLE`] for serde defaults.
fn default_fwmark_table() -> u32 {
    DEFAULT_FWMARK_TABLE
}

/// Everything the daemon needs to create one TUN device and its
/// routes.
///
/// Construct with [`TunSetupConfig::new`] or [`Default`], then adjust
/// the public fields. [`TunSetupConfig::validate`] runs both in
/// [`NetdClient::open_tun`] (before anything is sent) and again in
/// the daemon (wire input is never trusted), and rejects unusable
/// combinations: an over-long or unsafe interface name, an
/// unusable IPv4 address, a prefix over 32, an out-of-range MTU, a
/// zero `fwmark`, a reserved routing table, or a malformed bypass
/// CIDR.
///
/// Missing fields in received JSON fall back to the same defaults
/// [`TunSetupConfig::new`] uses. Unknown fields are rejected
/// instead: the Host and daemon ship in lockstep from one release,
/// and the daemon must never guess at fields it does not know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(deny_unknown_fields)]
pub struct TunSetupConfig {
    /// Name of the TUN interface to create.
    #[serde(default = "default_interface_name")]
    pub interface_name: String,
    /// IPv4 address assigned to the TUN device.
    #[serde(default = "default_ipv4_addr")]
    pub ipv4_addr: Ipv4Addr,
    /// Prefix length of [`TunSetupConfig::ipv4_addr`], at most 32.
    #[serde(default = "default_prefix_len")]
    pub prefix_len: u8,
    /// Maximum transmission unit, in bytes (576..=9000).
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// `fwmark` the daemon stamps on protected sockets with
    /// `SO_MARK`. Must be non-zero.
    #[serde(default = "default_fwmark")]
    pub fwmark: u32,
    /// Whether the daemon captures the default route into the TUN:
    /// the default route is replaced in the main table, with the
    /// pre-existing default route preserved in
    /// [`TunSetupConfig::fwmark_table`] for marked
    /// sockets. When `false` only the device itself is created.
    #[serde(default = "default_install_default_route")]
    pub install_default_route: bool,
    /// IPv4 CIDRs (e.g. `"203.0.113.0/24"`) whose traffic bypasses
    /// the TUN through the preserved default route. Used for
    /// destinations that must stay reachable directly, such as a
    /// non-loopback upstream endpoint.
    #[serde(default)]
    pub bypass_ipv4_cidrs: Vec<String>,
    /// Routing table for marked sockets and bypassed destinations;
    /// must be in `1..=252` (253-255 are reserved by the kernel).
    #[serde(default = "default_fwmark_table")]
    pub fwmark_table: u32,
}

impl TunSetupConfig {
    /// Creates a config for the TUN address `ipv4_addr/prefix_len`
    /// with the default interface name (`corsax-tun`), 1500 MTU,
    /// default `fwmark`/table, default-route capture on, and no
    /// bypass routes.
    #[must_use]
    pub fn new(ipv4_addr: Ipv4Addr, prefix_len: u8) -> Self {
        Self {
            interface_name: DEFAULT_INTERFACE_NAME.to_owned(),
            ipv4_addr,
            prefix_len,
            mtu: DEFAULT_MTU,
            fwmark: DEFAULT_FWMARK,
            install_default_route: true,
            bypass_ipv4_cidrs: Vec::new(),
            fwmark_table: DEFAULT_FWMARK_TABLE,
        }
    }

    /// Checks this config for combinations the daemon cannot apply.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::InvalidConfig`] describing the first
    /// broken rule.
    pub fn validate(&self) -> Result<(), NetdError> {
        let invalid = NetdError::invalid_config;
        if self.interface_name.is_empty() {
            return Err(invalid("interface name must not be empty".to_owned()));
        }
        if self.interface_name.len() > MAX_INTERFACE_NAME_LEN {
            return Err(invalid(format!(
                "interface name {:?} exceeds {MAX_INTERFACE_NAME_LEN} bytes",
                self.interface_name
            )));
        }
        if !is_safe_interface_name(&self.interface_name) {
            return Err(invalid(format!(
                "interface name {:?} must start with a letter or digit and contain \
                 only letters, digits, '_', '-', or '.'",
                self.interface_name
            )));
        }
        if !is_usable_unicast(self.ipv4_addr) {
            return Err(invalid(format!(
                "TUN IPv4 address {} is not a usable unicast address",
                self.ipv4_addr
            )));
        }
        if self.prefix_len > 32 {
            return Err(invalid(format!(
                "prefix length {} exceeds 32",
                self.prefix_len
            )));
        }
        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            return Err(invalid(format!(
                "MTU {} is outside the accepted range {MIN_MTU}..={MAX_MTU}",
                self.mtu
            )));
        }
        if self.fwmark == 0 {
            return Err(invalid("fwmark must not be zero".to_owned()));
        }
        if self.fwmark_table == 0 || self.fwmark_table > MAX_FWMARK_TABLE {
            return Err(invalid(format!(
                "fwmark_table {} is outside the accepted range 1..={MAX_FWMARK_TABLE}",
                self.fwmark_table
            )));
        }
        if !self.install_default_route && !self.bypass_ipv4_cidrs.is_empty() {
            return Err(invalid(
                "bypass_ipv4_cidrs requires install_default_route (bypasses live in the preserved-default table)"
                    .to_owned(),
            ));
        }
        self.bypass_routes()?;
        Ok(())
    }

    /// Parses and validates [`TunSetupConfig::bypass_ipv4_cidrs`]
    /// into `(network address, prefix length)` pairs. Addresses are
    /// masked to their network address, so host bits in the input
    /// do not create distinct-looking duplicates.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::InvalidConfig`] for too many entries, a
    /// malformed CIDR string, an unusable network address, or a
    /// duplicate entry.
    pub fn bypass_routes(&self) -> Result<Vec<(Ipv4Addr, u8)>, NetdError> {
        let invalid = NetdError::invalid_config;
        if self.bypass_ipv4_cidrs.len() > MAX_BYPASS_ROUTES {
            return Err(invalid(format!(
                "bypass_ipv4_cidrs has {} entries, at most {MAX_BYPASS_ROUTES} are accepted",
                self.bypass_ipv4_cidrs.len()
            )));
        }
        let mut routes = Vec::with_capacity(self.bypass_ipv4_cidrs.len());
        for cidr in &self.bypass_ipv4_cidrs {
            let parsed = parse_bypass_cidr(cidr)?;
            if routes.contains(&parsed) {
                return Err(invalid(format!("duplicate bypass route {cidr:?}")));
            }
            routes.push(parsed);
        }
        Ok(routes)
    }

    /// Formats the TUN IPv4 CIDR as `"address/prefix"`, the form
    /// `ip addr add` expects.
    #[must_use]
    pub fn ipv4_cidr(&self) -> String {
        format!("{}/{}", self.ipv4_addr, self.prefix_len)
    }

    /// Converts this setup into the data-plane [`TunConfig`] for a
    /// forwarder tunnelling to `upstream_socks_addr`, so a descriptor
    /// from [`NetdClient::open_tun`] and its config stay in agreement.
    #[must_use]
    pub fn tun_config(&self, upstream_socks_addr: SocketAddr) -> TunConfig {
        TunConfig {
            interface_name: self.interface_name.clone(),
            ipv4_addr: self.ipv4_addr,
            prefix_len: self.prefix_len,
            mtu: self.mtu,
            upstream_socks_addr,
        }
    }
}

impl Default for TunSetupConfig {
    /// Returns the default interface, `10.200.0.1/24` TUN address,
    /// 1500 MTU, default `fwmark`/table, default-route capture on,
    /// and no bypass routes.
    fn default() -> Self {
        Self::new(DEFAULT_IPV4_ADDR, DEFAULT_PREFIX_LEN)
    }
}

/// Returns whether `addr` can be a TUN or bypass network address:
/// a unicast address that is neither unspecified, multicast, nor
/// broadcast.
fn is_usable_unicast(addr: Ipv4Addr) -> bool {
    !addr.is_unspecified() && !addr.is_multicast() && !addr.is_broadcast()
}

/// Returns whether `name` is safe to hand to the daemon (and from
/// there to `ip` as a single argv element): starts alphanumeric,
/// then only alphanumerics, `_`, `-`, or `.`. This rejects leading
/// `-` (option injection), whitespace, control characters, path
/// separators, and every shell metacharacter by construction.
fn is_safe_interface_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Parses one bypass CIDR string into `(address, prefix length)`.
///
/// # Errors
///
/// Returns [`NetdError::InvalidConfig`] describing the defect.
fn parse_bypass_cidr(cidr: &str) -> Result<(Ipv4Addr, u8), NetdError> {
    let invalid = NetdError::invalid_config;
    if cidr.is_empty() || cidr.len() > MAX_BYPASS_CIDR_LEN {
        return Err(invalid(format!(
            "bypass route {cidr:?} is not a CIDR string of at most {MAX_BYPASS_CIDR_LEN} bytes"
        )));
    }
    let Some((addr_text, prefix_text)) = cidr.split_once('/') else {
        return Err(invalid(format!(
            "bypass route {cidr:?} is missing its '/' prefix separator"
        )));
    };
    if prefix_text.contains('/') {
        return Err(invalid(format!(
            "bypass route {cidr:?} contains more than one '/' separator"
        )));
    }
    let addr: Ipv4Addr = addr_text
        .parse()
        .map_err(|_| invalid(format!("bypass route {cidr:?} has an invalid IPv4 address")))?;
    let prefix_len: u8 = prefix_text.parse().map_err(|_| {
        invalid(format!(
            "bypass route {cidr:?} has an invalid prefix length"
        ))
    })?;
    if prefix_len > 32 {
        return Err(invalid(format!(
            "bypass route {cidr:?} prefix length exceeds 32"
        )));
    }
    if prefix_len == 0 {
        return Err(invalid(format!(
            "bypass route {cidr:?} must not be /0 (that would duplicate the default route in the fwmark table)"
        )));
    }
    if !is_usable_unicast(addr) {
        return Err(invalid(format!(
            "bypass route {cidr:?} network address is not a usable unicast address"
        )));
    }
    // Canonicalize to the network address so host-bits variants of
    // the same network deduplicate and generate identical routes.
    let mask = u32::MAX << (32 - prefix_len);
    let network = Ipv4Addr::from(u32::from(addr) & mask);
    Ok((network, prefix_len))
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

/// Encodes one protocol message as a length-prefixed frame: a
/// 4-byte big-endian payload length followed by the JSON payload.
///
/// # Errors
///
/// Returns [`NetdError::Protocol`] when serialization fails or the
/// JSON payload exceeds [`MAX_IPC_MESSAGE_BYTES`].
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, NetdError> {
    let payload = serde_json::to_vec(value)
        .map_err(|error| NetdError::protocol(format!("failed to serialize message: {error}")))?;
    if payload.len() > MAX_IPC_MESSAGE_BYTES {
        return Err(NetdError::protocol(format!(
            "serialized message is {} bytes, exceeding the {MAX_IPC_MESSAGE_BYTES}-byte limit",
            payload.len()
        )));
    }
    let len = u32::try_from(payload.len()).map_err(|_| {
        NetdError::protocol("serialized message length does not fit in a u32".to_owned())
    })?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes one length-prefixed frame produced by [`encode_frame`].
///
/// # Errors
///
/// Returns [`NetdError::Protocol`] when the frame is shorter than
/// its length prefix, the declared length does not match the bytes
/// present, the payload exceeds [`MAX_IPC_MESSAGE_BYTES`], or the
/// JSON does not deserialize as `T`.
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, NetdError> {
    let Some((len_bytes, payload)) = frame.split_at_checked(4) else {
        return Err(NetdError::protocol(format!(
            "frame of {} bytes is shorter than its 4-byte length prefix",
            frame.len()
        )));
    };
    let len_array: [u8; 4] = len_bytes
        .try_into()
        .map_err(|_| NetdError::protocol("frame length prefix is not four bytes".to_owned()))?;
    let declared = usize::try_from(u32::from_be_bytes(len_array))
        .map_err(|_| NetdError::protocol("frame length does not fit in usize".to_owned()))?;
    if declared > MAX_IPC_MESSAGE_BYTES {
        return Err(NetdError::protocol(format!(
            "frame declares {declared} payload bytes, exceeding the {MAX_IPC_MESSAGE_BYTES}-byte limit"
        )));
    }
    if declared != payload.len() {
        return Err(NetdError::protocol(format!(
            "frame declares {declared} payload bytes but carries {}",
            payload.len()
        )));
    }
    serde_json::from_slice(payload)
        .map_err(|error| NetdError::protocol(format!("failed to parse message: {error}")))
}

/// Sends one whole frame (produced by [`encode_frame`]) in a single
/// `sendmsg`, optionally attaching one descriptor as `SCM_RIGHTS`.
///
/// The single-send shape is load-bearing: ancillary data attaches
/// to the first byte of the `sendmsg`, and the protocol is
/// synchronous (one outstanding request), so the peer's single
/// `recvmsg` recovers exactly this frame with its descriptor.
///
/// # Errors
///
/// Returns [`NetdError::Protocol`] for an oversized frame or a
/// partial send, and [`NetdError::Io`] when the socket fails.
#[cfg(unix)]
pub fn send_message(
    stream: &UnixStream,
    frame: &[u8],
    fd: Option<BorrowedFd<'_>>,
) -> Result<(), NetdError> {
    if frame.is_empty() {
        // A zero-length `sendmsg` on a stream socket queues no
        // data, and the kernel silently drops any ancillary
        // descriptor attached to it — refuse instead of losing it.
        return Err(NetdError::protocol(
            "cannot send an empty frame (it would silently drop any passed descriptor)".to_owned(),
        ));
    }
    if frame.len() > MAX_IPC_MESSAGE_BYTES + 4 {
        return Err(NetdError::protocol(format!(
            "frame is {} bytes, exceeding the {}-byte limit",
            frame.len(),
            MAX_IPC_MESSAGE_BYTES + 4
        )));
    }
    let mut control_space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = rustix::net::SendAncillaryBuffer::new(&mut control_space);
    // Kept in a `Vec` so the borrowed slice staged in the ancillary
    // buffer outlives the `sendmsg` below.
    let passed_fds: Vec<BorrowedFd<'_>> = fd.into_iter().collect();
    if !passed_fds.is_empty() {
        let pushed = control.push(rustix::net::SendAncillaryMessage::ScmRights(&passed_fds));
        if !pushed {
            return Err(NetdError::protocol(
                "failed to stage descriptor for SCM_RIGHTS".to_owned(),
            ));
        }
    }
    let iov = [rustix::io::IoSlice::new(frame)];
    let sent = rustix::net::sendmsg(stream, &iov, &mut control, rustix::net::SendFlags::empty())
        .map_err(|error| NetdError::io(io::Error::from(error)))?;
    if sent != frame.len() {
        return Err(NetdError::protocol(format!(
            "partial send: {sent} of {} frame bytes sent",
            frame.len()
        )));
    }
    Ok(())
}

/// Receives one whole frame with a single `recvmsg`, collecting any
/// `SCM_RIGHTS` descriptors it carried.
///
/// Returns an empty payload (and no descriptors) when the peer
/// closed the connection cleanly; callers distinguish EOF from a
/// malformed frame that way. A frame larger than
/// [`MAX_IPC_MESSAGE_BYTES`] (plus prefix) is rejected, as is
/// truncated ancillary data; descriptors received alongside a
/// rejected frame are closed, never leaked.
///
/// # Errors
///
/// Returns [`NetdError::Protocol`] for a truncated or oversized
/// message or descriptors attached to an empty message, and
/// [`NetdError::Io`] when the socket fails. Received descriptors
/// are requested with `MSG_CMSG_CLOEXEC`.
#[cfg(unix)]
pub fn recv_message(stream: &UnixStream) -> Result<(Vec<u8>, Vec<OwnedFd>), NetdError> {
    let mut buffer = vec![0_u8; RECV_BUFFER_BYTES];
    let mut iov = [rustix::io::IoSliceMut::new(&mut buffer)];
    let mut control_space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = rustix::net::RecvAncillaryBuffer::new(&mut control_space);
    // `CMSG_CLOEXEC` is requested explicitly so passed descriptors
    // never leak into child processes the caller may spawn.
    let received = rustix::net::recvmsg(
        stream,
        &mut iov,
        &mut control,
        rustix::net::RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(|error| NetdError::io(io::Error::from(error)))?;
    // Drain before any early return: descriptors the kernel
    // installed must be collected (and dropped on the error paths
    // below), never leaked as bare raw fds.
    let mut fds = Vec::new();
    for message in control.drain() {
        if let rustix::net::RecvAncillaryMessage::ScmRights(mut iter) = message {
            fds.extend(iter.by_ref());
        }
    }
    if received.bytes == 0 {
        if fds.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        return Err(NetdError::protocol(format!(
            "peer sent {} descriptor(s) with an empty message",
            fds.len()
        )));
    }
    if received.flags.contains(rustix::net::ReturnFlags::CTRUNC) {
        return Err(NetdError::protocol(
            "ancillary data was truncated (more than one descriptor passed)".to_owned(),
        ));
    }
    if received.flags.contains(rustix::net::ReturnFlags::TRUNC) || received.bytes >= buffer.len() {
        return Err(NetdError::protocol(format!(
            "message exceeds the {MAX_IPC_MESSAGE_BYTES}-byte limit"
        )));
    }
    buffer.truncate(received.bytes);
    Ok((buffer, fds))
}

/// Synchronous client for `corsax-netd` over a Unix domain socket.
///
/// One client holds one connection and issues one request at a
/// time. Methods validate their inputs locally before sending, map
/// daemon `Error` responses to [`NetdError::Daemon`], and enforce
/// the descriptor contract of each operation (exactly one passed
/// descriptor for `OpenTun`, none for any other response).
///
/// After a protocol or I/O failure the byte stream can no longer
/// be trusted to be in sync with the daemon, so the client marks
/// itself broken and refuses further requests: reconnect with a
/// fresh [`NetdClient::connect`] instead of retrying. Daemon
/// `Error` responses and local validation failures do not break
/// the connection.
#[cfg(unix)]
#[derive(Debug)]
#[non_exhaustive]
pub struct NetdClient {
    stream: UnixStream,
    socket_path: PathBuf,
    broken: bool,
}

#[cfg(unix)]
impl NetdClient {
    /// Connects to the daemon socket at `socket_path` and applies
    /// the client I/O timeout.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::Connect`] when the socket cannot be
    /// reached and [`NetdError::Io`] when the timeouts cannot be
    /// applied.
    pub fn connect(socket_path: impl AsRef<Path>) -> Result<Self, NetdError> {
        let socket_path = socket_path.as_ref().to_path_buf();
        let stream = UnixStream::connect(&socket_path).map_err(|source| NetdError::Connect {
            path: socket_path.clone(),
            source,
        })?;
        stream
            .set_read_timeout(Some(CLIENT_IO_TIMEOUT))
            .map_err(NetdError::io)?;
        stream
            .set_write_timeout(Some(CLIENT_IO_TIMEOUT))
            .map_err(NetdError::io)?;
        Ok(Self {
            stream,
            socket_path,
            broken: false,
        })
    }

    /// Connects to [`DEFAULT_SOCKET_PATH`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`NetdClient::connect`].
    pub fn connect_default() -> Result<Self, NetdError> {
        Self::connect(DEFAULT_SOCKET_PATH)
    }

    /// Returns the socket path this client is connected to.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns whether a previous protocol or I/O failure may have
    /// desynchronized this connection, after which only a fresh
    /// connection is meaningful.
    #[must_use]
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// Fails with a protocol error when this client is broken.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::Protocol`] when the connection is
    /// unusable; the original failure was already returned to the
    /// caller that caused it, so this only carries reconnect
    /// guidance.
    fn ensure_usable(&self) -> Result<(), NetdError> {
        if self.broken {
            Err(NetdError::protocol(
                "connection is unusable after a previous protocol or I/O error; reconnect to netd"
                    .to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    /// Marks the connection broken and returns a protocol error.
    fn protocol_failure<T>(&mut self, reason: String) -> Result<T, NetdError> {
        self.broken = true;
        Err(NetdError::protocol(reason))
    }

    /// Asks the daemon to create the TUN described by `config` and
    /// returns the TUN descriptor it passes back, ready for
    /// [`TunForwarder::from_owned_fd`](crate::TunForwarder::from_owned_fd)
    /// together with `config.tun_config(upstream)`.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::InvalidConfig`] before sending when
    /// `config` fails validation, [`NetdError::Daemon`] when the
    /// daemon refuses (already active, unauthorized, backend
    /// failure, ...), and [`NetdError::Protocol`] when the response
    /// does not carry exactly one descriptor.
    pub fn open_tun(&mut self, config: &TunSetupConfig) -> Result<OwnedFd, NetdError> {
        self.ensure_usable()?;
        config.validate()?;
        let (response, fds) = self.request(
            &NetdRequest::OpenTun {
                config: config.clone(),
            },
            None,
        )?;
        let NetdResponse::TunOpened { interface_name } = response else {
            return self.protocol_failure(format!("unexpected response to open_tun: {response:?}"));
        };
        if interface_name != config.interface_name {
            return self.protocol_failure(format!(
                "daemon opened interface {interface_name:?}, expected {:?}",
                config.interface_name
            ));
        }
        if fds.len() != 1 {
            return self.protocol_failure(format!(
                "open_tun response carried {} descriptors, expected exactly 1",
                fds.len()
            ));
        }
        match fds.into_iter().next() {
            Some(fd) => Ok(fd),
            None => self.protocol_failure(
                "open_tun response carried no descriptor after the count check".to_owned(),
            ),
        }
    }

    /// Asks the daemon to tear down the active TUN and roll its
    /// routes back.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::Daemon`] when no TUN is active, this
    /// connection did not open it, or the caller is unauthorized.
    pub fn close_tun(&mut self) -> Result<(), NetdError> {
        self.ensure_usable()?;
        let (response, _) = self.request(&NetdRequest::CloseTun, None)?;
        match response {
            NetdResponse::TunClosed => Ok(()),
            other => self.protocol_failure(format!("unexpected response to close_tun: {other:?}")),
        }
    }

    /// Asks the daemon to apply `SO_MARK` (`fwmark`) to `socket`,
    /// passing its descriptor to the daemon. Call this before
    /// connecting the socket (or at least before traffic flows) so
    /// the mark is in place for the first packet.
    ///
    /// `socket` may be any descriptor-holding socket type via
    /// [`AsFd`], such as a `TcpStream` or `UnixStream`; the socket
    /// itself stays owned by the caller. No TUN needs to be active:
    /// marking has no daemon-side state, so sockets can be
    /// protected before `OpenTun` and the mark applies whenever the
    /// socket sends.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::InvalidConfig`] for a zero `fwmark`
    /// before sending, and [`NetdError::Daemon`] when the daemon
    /// cannot mark the socket (for example a non-socket descriptor)
    /// or the caller is unauthorized.
    pub fn protect_socket(&mut self, socket: &impl AsFd, fwmark: u32) -> Result<(), NetdError> {
        self.ensure_usable()?;
        if fwmark == 0 {
            return Err(NetdError::invalid_config(
                "fwmark must not be zero".to_owned(),
            ));
        }
        let (response, _) =
            self.request(&NetdRequest::ProtectSocket { fwmark }, Some(socket.as_fd()))?;
        match response {
            NetdResponse::SocketProtected { fwmark: applied } if applied == fwmark => Ok(()),
            NetdResponse::SocketProtected { fwmark: applied } => self.protocol_failure(format!(
                "daemon applied fwmark {applied}, expected {fwmark}"
            )),
            other => {
                self.protocol_failure(format!("unexpected response to protect_socket: {other:?}"))
            }
        }
    }

    /// Asks the daemon for its active TUN state.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::Daemon`] when the caller is
    /// unauthorized.
    pub fn status(&mut self) -> Result<NetdStatus, NetdError> {
        self.ensure_usable()?;
        let (response, _) = self.request(&NetdRequest::Status, None)?;
        match response {
            NetdResponse::Status { status } => Ok(status),
            other => self.protocol_failure(format!("unexpected response to status: {other:?}")),
        }
    }

    /// Asks the daemon to hot-swap its hosted DNS server to
    /// `config` over `upstream_path`, without rebinding the DNS
    /// listener. The typical sequence is
    /// [`DnsUpstreamPath::Socks5`] once the exit proxy is up and
    /// [`DnsUpstreamPath::Direct`] when it goes away; the daemon
    /// also reverts to `Direct` itself when the TUN it owns is
    /// closed or its owner disconnects, so system DNS never points
    /// at a dead SOCKS5 port.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::Daemon`] with code
    /// [`ERROR_CODE_DNS_NOT_ENABLED`] when the daemon was not
    /// started with `--dns-listen`, with code
    /// [`ERROR_CODE_INVALID_CONFIG`] when the daemon rejects the
    /// configuration (for example `System` mode, no usable
    /// servers, or a mode the path cannot carry), with code
    /// [`ERROR_CODE_DNS_IN_USE`] when a `Socks5` path is already
    /// owned by another live client, and with code
    /// [`ERROR_CODE_UNAUTHORIZED`] when the caller is not
    /// authorized.
    pub fn set_dns(
        &mut self,
        config: &DnsConfig,
        upstream_path: DnsUpstreamPath,
    ) -> Result<(), NetdError> {
        self.ensure_usable()?;
        let (response, _) = self.request(
            &NetdRequest::SetDns {
                config: config.clone(),
                upstream_path,
            },
            None,
        )?;
        match response {
            NetdResponse::DnsUpdated {
                config: applied_config,
                upstream_path: applied_path,
            } if applied_config == *config && applied_path == upstream_path => Ok(()),
            NetdResponse::DnsUpdated {
                config: applied_config,
                upstream_path: applied_path,
            } => self.protocol_failure(format!(
                "daemon applied DNS config {applied_config:?} over {applied_path:?}, \
                 expected {config:?} over {upstream_path:?}"
            )),
            other => self.protocol_failure(format!("unexpected response to set_dns: {other:?}")),
        }
    }

    /// Sends one request (optionally with a descriptor) and decodes
    /// the response, mapping daemon errors and enforcing that
    /// responses other than `TunOpened` carry no descriptors.
    ///
    /// # Errors
    ///
    /// Returns the errors documented on the individual methods.
    fn request(
        &mut self,
        request: &NetdRequest,
        fd: Option<BorrowedFd<'_>>,
    ) -> Result<(NetdResponse, Vec<OwnedFd>), NetdError> {
        self.ensure_usable()?;
        // Encoding is local: a failure here sends nothing and does
        // not desynchronize the stream.
        let frame = encode_frame(request)?;
        if let Err(error) = send_message(&self.stream, &frame, fd) {
            self.broken = true;
            return Err(error);
        }
        let (payload, fds) = match recv_message(&self.stream) {
            Ok(message) => message,
            Err(error) => {
                self.broken = true;
                return Err(error);
            }
        };
        if payload.is_empty() {
            return self
                .protocol_failure("daemon closed the connection without responding".to_owned());
        }
        let response: NetdResponse = match decode_frame(&payload) {
            Ok(response) => response,
            Err(error) => {
                self.broken = true;
                return Err(error);
            }
        };
        if let NetdResponse::Error { code, message } = response {
            // The daemon framed a complete error answer, so the
            // stream is still in sync and the client stays usable.
            return Err(NetdError::Daemon { code, message });
        }
        if !matches!(response, NetdResponse::TunOpened { .. }) && !fds.is_empty() {
            return self.protocol_failure(format!(
                "response carried {} unexpected descriptor(s)",
                fds.len()
            ));
        }
        Ok((response, fds))
    }
}

#[cfg(unix)]
const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<NetdClient>();
    assert_send::<NetdError>();
};

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a valid baseline config for validation mutations.
    fn valid_config() -> TunSetupConfig {
        TunSetupConfig::default()
    }

    #[test]
    fn default_config_is_valid() {
        let config = valid_config();
        config.validate().expect("default config should validate");
        assert_eq!(config.interface_name, "corsax-tun");
        assert_eq!(config.ipv4_cidr(), "10.200.0.1/24");
        assert_eq!(config.fwmark, DEFAULT_FWMARK);
    }

    #[test]
    fn validate_rejects_unsafe_interface_names() {
        for name in [
            "",
            "-evil",
            ".hidden",
            "has space",
            "a/b",
            "a\\b",
            "semi;colon",
            "dollar$name",
            "sixteen_chars_xy",
            "ctl\tname",
        ] {
            let mut config = valid_config();
            config.interface_name = name.to_owned();
            let error = config.validate().expect_err("name should be rejected");
            assert!(
                matches!(error, NetdError::InvalidConfig { .. }),
                "name {name:?} should give InvalidConfig, got {error:?}"
            );
        }
        for name in ["corsax-tun", "tun0", "a", "x-y_z.1"] {
            let mut config = valid_config();
            config.interface_name = name.to_owned();
            config.validate().expect("name should be accepted");
        }
    }

    #[test]
    fn validate_rejects_bad_addresses_prefixes_mtu_and_marks() {
        let mut config = valid_config();
        config.ipv4_addr = Ipv4Addr::UNSPECIFIED;
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        let mut config = valid_config();
        config.ipv4_addr = Ipv4Addr::BROADCAST;
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        let mut config = valid_config();
        config.prefix_len = 33;
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        let mut config = valid_config();
        config.mtu = 575;
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        let mut config = valid_config();
        config.mtu = 9001;
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        let mut config = valid_config();
        config.fwmark = 0;
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        for table in [0, 253, 254, 255, 1_000_000] {
            let mut config = valid_config();
            config.fwmark_table = table;
            assert!(
                matches!(config.validate(), Err(NetdError::InvalidConfig { .. })),
                "table {table} should be rejected"
            );
        }
    }

    #[test]
    fn validate_parses_bypass_cidrs() {
        let mut config = valid_config();
        config.bypass_ipv4_cidrs = vec!["203.0.113.0/24".to_owned(), "198.51.100.7/32".to_owned()];
        let routes = config.bypass_routes().expect("bypass routes should parse");
        assert_eq!(
            routes,
            vec![
                (Ipv4Addr::new(203, 0, 113, 0), 24),
                (Ipv4Addr::new(198, 51, 100, 7), 32),
            ]
        );
        config.validate().expect("config should validate");
    }

    #[test]
    fn validate_rejects_malformed_bypass_cidrs() {
        for cidr in [
            "203.0.113.0",
            "203.0.113.0/33",
            "203.0.113.0/0",
            "203.0.113.0/",
            "/24",
            "203.0.113.0/24/extra",
            "999.0.0.0/24",
            "0.0.0.0/0",
            "224.0.0.1/32",
            "not-an-ip/24",
            "203.0.113.0/-1",
            "",
        ] {
            let mut config = valid_config();
            config.bypass_ipv4_cidrs = vec![cidr.to_owned()];
            assert!(
                matches!(config.validate(), Err(NetdError::InvalidConfig { .. })),
                "cidr {cidr:?} should be rejected"
            );
        }
    }

    #[test]
    fn validate_rejects_duplicate_and_excess_bypass_cidrs() {
        let mut config = valid_config();
        config.bypass_ipv4_cidrs = vec!["203.0.113.0/24".to_owned(), "203.0.113.0/24".to_owned()];
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        let mut config = valid_config();
        config.bypass_ipv4_cidrs = vec!["203.0.113.0/24".to_owned(); MAX_BYPASS_ROUTES + 1];
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn bypass_cidrs_are_masked_to_their_network_address() {
        // Host bits are canonicalized away, so the kernel sees one
        // unambiguous network route per entry.
        let mut config = valid_config();
        config.bypass_ipv4_cidrs = vec!["203.0.113.7/24".to_owned()];
        assert_eq!(
            config.bypass_routes().expect("route should parse"),
            vec![(Ipv4Addr::new(203, 0, 113, 0), 24)]
        );

        // Two spellings of the same network are duplicates.
        let mut config = valid_config();
        config.bypass_ipv4_cidrs = vec!["203.0.113.7/24".to_owned(), "203.0.113.0/24".to_owned()];
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn bypass_routes_require_default_route_capture() {
        let mut config = valid_config();
        config.install_default_route = false;
        config.bypass_ipv4_cidrs = vec!["203.0.113.0/24".to_owned()];
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        config.bypass_ipv4_cidrs.clear();
        config.validate().expect("no bypasses should validate");
    }

    #[test]
    fn unknown_wire_fields_are_rejected() {
        // The daemon must never guess at fields it does not know.
        let config: Result<TunSetupConfig, _> =
            serde_json::from_str(r#"{"interface_name":"tun0","surprise":true}"#);
        assert!(config.is_err(), "unknown config field should be rejected");

        let status: Result<NetdStatus, _> = serde_json::from_str(
            r#"{"active":false,"interface_name":null,"ipv4_cidr":null,"mtu":null,"fwmark":null,"fwmark_table":null,"install_default_route":false,"surprise":1}"#,
        );
        assert!(status.is_err(), "unknown status field should be rejected");

        let request: Result<NetdRequest, _> =
            serde_json::from_str(r#"{"type":"status","surprise":1}"#);
        assert!(request.is_err(), "unknown request field should be rejected");
    }

    #[test]
    fn tun_config_conversion_matches_setup_fields() {
        let upstream: SocketAddr = "127.0.0.1:1080".parse().expect("upstream parses");
        let tun = valid_config().tun_config(upstream);
        assert_eq!(tun.interface_name, "corsax-tun");
        assert_eq!(tun.ipv4_addr, Ipv4Addr::new(10, 200, 0, 1));
        assert_eq!(tun.prefix_len, 24);
        assert_eq!(tun.mtu, 1500);
        assert_eq!(tun.upstream_socks_addr, upstream);
        tun.validate().expect("converted config should validate");
    }

    /// Builds a DNS config pointing at one plain resolver.
    fn dns_config() -> DnsConfig {
        let mut config = DnsConfig::default();
        config.mode = corsax_domain::DnsMode::Plain;
        config.servers = vec![std::net::IpAddr::from(Ipv4Addr::new(192, 0, 2, 53))];
        config
    }

    #[test]
    fn request_and_response_frames_round_trip() {
        let request = NetdRequest::OpenTun {
            config: valid_config(),
        };
        let frame = encode_frame(&request).expect("request should encode");
        let decoded: NetdRequest = decode_frame(&frame).expect("request should decode");
        assert_eq!(decoded, request);

        for response in [
            NetdResponse::TunClosed,
            NetdResponse::SocketProtected { fwmark: 7 },
            NetdResponse::Status {
                status: NetdStatus::inactive(),
            },
            NetdResponse::Error {
                code: ERROR_CODE_UNAUTHORIZED.to_owned(),
                message: "nope".to_owned(),
            },
            NetdResponse::TunOpened {
                interface_name: "corsax-tun".to_owned(),
            },
            NetdResponse::DnsUpdated {
                config: dns_config(),
                upstream_path: DnsUpstreamPath::Socks5(
                    "127.0.0.1:1080".parse().expect("addr parses"),
                ),
            },
        ] {
            let frame = encode_frame(&response).expect("response should encode");
            let decoded: NetdResponse = decode_frame(&frame).expect("response should decode");
            assert_eq!(decoded, response);
        }
    }

    #[test]
    fn set_dns_request_round_trips_both_paths() {
        for upstream_path in [
            DnsUpstreamPath::Direct,
            DnsUpstreamPath::Socks5("127.0.0.1:1080".parse().expect("addr parses")),
        ] {
            let request = NetdRequest::SetDns {
                config: dns_config(),
                upstream_path,
            };
            let frame = encode_frame(&request).expect("request should encode");
            let decoded: NetdRequest = decode_frame(&frame).expect("request should decode");
            assert_eq!(decoded, request);
        }
        assert_eq!(DnsUpstreamPath::default(), DnsUpstreamPath::Direct);
    }

    #[test]
    fn dns_upstream_path_json_uses_snake_case_tags() {
        let direct = serde_json::to_string(&DnsUpstreamPath::Direct).expect("direct serializes");
        assert_eq!(direct, "\"direct\"");
        let socks5 = serde_json::to_string(&DnsUpstreamPath::Socks5(
            "127.0.0.1:1080".parse().expect("addr parses"),
        ))
        .expect("socks5 serializes");
        assert_eq!(socks5, "{\"socks5\":\"127.0.0.1:1080\"}");
    }

    #[test]
    fn status_without_dns_field_decodes_as_no_dns_hosting() {
        // Peers from a daemon that predates DNS hosting omit the
        // field entirely; the client must still decode the status.
        let status: NetdStatus = serde_json::from_str(
            r#"{"active":false,"interface_name":null,"ipv4_cidr":null,"mtu":null,"fwmark":null,"fwmark_table":null,"install_default_route":false}"#,
        )
        .expect("dns-less status should decode");
        assert_eq!(status.dns, None);
    }

    #[test]
    fn status_with_dns_snapshot_round_trips() {
        let status = NetdStatus::inactive().with_dns(Some(NetdDnsStatus::new(
            "127.0.0.1:53".parse().expect("addr parses"),
            dns_config(),
            DnsUpstreamPath::Direct,
        )));
        let frame = encode_frame(&NetdResponse::Status {
            status: status.clone(),
        })
        .expect("status should encode");
        let decoded: NetdResponse = decode_frame(&frame).expect("status should decode");
        assert_eq!(decoded, NetdResponse::Status { status });
    }

    #[test]
    fn single_listener_dns_status_omits_the_extended_address_list() {
        let single = NetdDnsStatus::new(
            "127.0.0.1:53".parse().expect("addr parses"),
            dns_config(),
            DnsUpstreamPath::Direct,
        );
        let json = serde_json::to_string(&single).expect("status serializes");
        assert!(
            !json.contains("listen_addrs"),
            "a single listener must keep the old payload shape: {json}"
        );
        let decoded: NetdDnsStatus = serde_json::from_str(&json).expect("status decodes");
        assert_eq!(decoded, single, "empty address lists decode as absent");
    }

    #[test]
    fn multi_listener_dns_status_reports_every_address() {
        let addresses: Vec<SocketAddr> = vec![
            "127.0.0.1:53".parse().expect("addr parses"),
            "[::1]:53".parse().expect("addr parses"),
        ];
        let multi = NetdDnsStatus::new(addresses[0], dns_config(), DnsUpstreamPath::Direct)
            .with_listen_addrs(addresses.clone());
        let json = serde_json::to_string(&multi).expect("status serializes");
        assert!(
            json.contains("listen_addrs"),
            "multi status carries the list"
        );
        let decoded: NetdDnsStatus = serde_json::from_str(&json).expect("status decodes");
        assert_eq!(decoded.listen_addrs, addresses);
        assert_eq!(decoded.listen_addr, addresses[0]);
    }

    #[test]
    fn with_listen_addrs_normalizes_single_and_misordered_lists() {
        let primary: SocketAddr = "127.0.0.1:53".parse().expect("addr parses");
        let secondary: SocketAddr = "[::1]:53".parse().expect("addr parses");

        // A one-element list carries nothing beyond listen_addr and
        // must not change the single-listener wire shape.
        let single = NetdDnsStatus::new(primary, dns_config(), DnsUpstreamPath::Direct)
            .with_listen_addrs(vec![primary]);
        assert!(
            single.listen_addrs.is_empty(),
            "single-element lists are dropped, got {:?}",
            single.listen_addrs
        );

        // A multi-element list not starting with listen_addr is
        // normalized so the primary address is first (once).
        let reordered = NetdDnsStatus::new(primary, dns_config(), DnsUpstreamPath::Direct)
            .with_listen_addrs(vec![secondary, primary]);
        assert_eq!(reordered.listen_addrs, vec![primary, secondary]);

        // Duplicates collapse before the length check: `[primary,
        // primary]` is a single distinct listener, and repeated
        // secondary addresses are stored once.
        let duplicates = NetdDnsStatus::new(primary, dns_config(), DnsUpstreamPath::Direct)
            .with_listen_addrs(vec![primary, primary]);
        assert!(
            duplicates.listen_addrs.is_empty(),
            "a fully duplicated list is single-listener, got {:?}",
            duplicates.listen_addrs
        );
        let repeated = NetdDnsStatus::new(primary, dns_config(), DnsUpstreamPath::Direct)
            .with_listen_addrs(vec![secondary, secondary, primary]);
        assert_eq!(repeated.listen_addrs, vec![primary, secondary]);
    }

    #[test]
    fn decode_frame_rejects_truncated_and_mismatched_frames() {
        assert!(matches!(
            decode_frame::<NetdRequest>(&[1, 2]),
            Err(NetdError::Protocol { .. })
        ));

        let mut frame = encode_frame(&NetdRequest::Status).expect("status encodes");
        frame.truncate(frame.len() - 1);
        assert!(matches!(
            decode_frame::<NetdRequest>(&frame),
            Err(NetdError::Protocol { .. })
        ));

        let mut frame = encode_frame(&NetdRequest::Status).expect("status encodes");
        frame[3] = frame[3].saturating_add(1);
        assert!(matches!(
            decode_frame::<NetdRequest>(&frame),
            Err(NetdError::Protocol { .. })
        ));
    }

    #[test]
    fn encode_frame_rejects_oversized_payloads() {
        let mut config = valid_config();
        config.bypass_ipv4_cidrs = vec!["203.0.113.0/24".to_owned(); 4096];
        let request = NetdRequest::OpenTun { config };
        assert!(matches!(
            encode_frame(&request),
            Err(NetdError::Protocol { .. })
        ));
    }

    #[test]
    fn config_json_missing_fields_fall_back_to_defaults() {
        let decoded: TunSetupConfig =
            serde_json::from_str("{}").expect("empty object should decode with defaults");
        assert_eq!(decoded, TunSetupConfig::default());
    }
}
