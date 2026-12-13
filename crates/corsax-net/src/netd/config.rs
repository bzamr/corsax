//! Wire configuration for the privileged `corsax-netd` helper.

use std::net::{Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::tun::TunConfig;

use super::NetdError;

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
/// [`NetdClient::open_tun`](super::NetdClient::open_tun) (before anything is sent) and again in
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
    /// from [`NetdClient::open_tun`](super::NetdClient::open_tun) and its config stay in agreement.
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
