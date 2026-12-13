//! Hot-reloadable routing configuration for the local DNS server.
//!
//! A [`DnsRoutingState`] bundles the resolver configuration
//! ([`corsax_domain::DnsConfig`]) with the network path queries leave
//! through ([`DnsUpstreamPath`]). The state lives behind a `watch` channel
//! inside the server, so an always-on host can swap it at any moment — for
//! example `Direct` while the VPN is down and `Socks5(...)` the moment the
//! exit plugin connects — without rebinding the local UDP/TCP listener.
//! A query uses the snapshot that was current when it arrived; in-flight
//! queries are never re-routed mid-flight.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpSocket, UdpSocket};

use corsax_domain::{DnsConfig, DnsMode};

use crate::error::DnsError;

/// Default port for plain DNS over UDP/TCP.
pub const DEFAULT_PLAIN_PORT: u16 = 53;
/// Default port for DNS over TLS.
pub const DEFAULT_DOT_PORT: u16 = 853;
/// Default port for DNS over HTTPS.
pub const DEFAULT_DOH_PORT: u16 = 443;
/// Default port for DNS over `QUIC` (RFC 9250 uses the `DoT` port over UDP).
pub const DEFAULT_DOQ_PORT: u16 = 853;

/// Default per-upstream-attempt query timeout.
pub const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// Default idle timeout for one local TCP client connection (between
/// queries; each individual read and write also gets this budget).
pub const DEFAULT_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default number of cached upstream responses kept in memory.
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 1024;
/// Default lower bound applied to a cache entry's lifetime. Zero keeps
/// upstream TTLs authoritative, including "do not cache" TTL 0 answers.
pub const DEFAULT_CACHE_MIN_TTL: Duration = Duration::ZERO;
/// Default upper bound applied to a cache entry's lifetime (one hour).
pub const DEFAULT_CACHE_MAX_TTL: Duration = Duration::from_secs(3600);

/// Path a DNS query takes from this host to the upstream resolver.
///
/// `Direct` uses ordinary sockets (correct while the VPN is off).
/// `Socks5` tunnels the query through the exit plugin's local `SOCKS5` proxy
/// so no DNS traffic can leak outside the tunnel while the VPN is up.
/// Plain, `DoT`, and `DoH` queries become length-prefixed DNS over the
/// `SOCKS5` `CONNECT` TCP stream; `DoQ` cannot traverse `SOCKS5` `CONNECT` and
/// is rejected in combination with it (see [`DnsError::UnsupportedUpstreamPath`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnsUpstreamPath {
    /// Connect to upstream resolvers directly.
    Direct,
    /// Tunnel queries through the `SOCKS5` proxy listening at this address.
    Socks5(SocketAddr),
}

impl Default for DnsUpstreamPath {
    /// Defaults to [`DnsUpstreamPath::Direct`].
    fn default() -> Self {
        Self::Direct
    }
}

/// Live routing state: resolver config plus upstream path, swapped atomically.
///
/// Construct with [`DnsRoutingState::new`] or [`Default`] (the domain
/// default: [`DnsMode::System`] over `Direct`, which this crate rejects at
/// bind/update time with [`DnsError::SystemModeUnsupported`] until explicit
/// servers are configured), then adjust the public fields.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnsRoutingState {
    /// Resolver mode, server addresses, and endpoint (see [`DnsConfig`]).
    pub config: DnsConfig,
    /// How queries reach those servers.
    pub upstream_path: DnsUpstreamPath,
    /// Revision counter of this snapshot, managed by the server handle.
    ///
    /// [`DnsServerHandle`](crate::DnsServerHandle) assigns a fresh
    /// generation to every accepted update, and the response cache is
    /// keyed by it, so an answer obtained before a hot-swap can never be
    /// served to a query routed afterwards. Callers cannot set it; a
    /// value passed to [`DnsServerHandle::update_state`] is overwritten.
    pub(crate) generation: u64,
}

impl DnsRoutingState {
    /// Creates a routing state from a resolver config and an upstream path.
    #[must_use]
    pub fn new(config: DnsConfig, upstream_path: DnsUpstreamPath) -> Self {
        Self {
            config,
            upstream_path,
            generation: 0,
        }
    }

    /// Returns the revision of this snapshot.
    ///
    /// Every update accepted by a
    /// [`DnsServerHandle`](crate::DnsServerHandle) publishes a state with
    /// a higher generation than the one it replaced. The DNS response
    /// cache keys entries by generation, which is what makes a routing
    /// update invalidate every previously cached answer atomically.
    /// Snapshots freshly bound by [`DnsServer::bind`](crate::DnsServer::bind)
    /// start at generation `0`. Because the generation is part of the
    /// derived equality, two snapshots with identical routing compare
    /// unequal after any accepted update — even a no-op re-publish —
    /// which is intended: equality is snapshot identity, not routing
    /// equivalence.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Checks this state against the default server options.
    ///
    /// This is the fail-fast entry point for callers that hold a
    /// [`DnsConfig`] before any server exists (for example a CLI
    /// validating a `--dns-config` file before starting plugins): the
    /// same rules [`DnsServer::bind`](crate::DnsServer::bind) and the
    /// hot-swap handle apply, with production-default ports and
    /// timeouts. Callers with non-default ports must validate through
    /// a bind or handle update instead, since endpoint interpretation
    /// depends on the configured ports.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::SystemModeUnsupported`],
    /// [`DnsError::NoUsableServers`], [`DnsError::InvalidEndpoint`],
    /// or [`DnsError::UnsupportedUpstreamPath`] for an unusable state.
    pub fn validate(&self) -> Result<(), DnsError> {
        validate_state(self, &DnsServerOptions::default())
    }
}

impl Default for DnsRoutingState {
    fn default() -> Self {
        Self {
            config: DnsConfig::default(),
            upstream_path: DnsUpstreamPath::Direct,
            generation: 0,
        }
    }
}

/// Optional hook invoked on freshly created upstream sockets, before
/// any connection is made on them.
///
/// This is the cross-platform seam for route protection: a host running
/// privileged or on Android can implement it to set Linux `SO_MARK` /
/// `SO_BINDTODEVICE` (via `AsRawFd`, gated to Unix in the host's own code)
/// or call an equivalent socket-protect API, without `corsax-dns` taking
/// any platform dependency. Hooks run *before* connect (TCP) or send
/// (UDP), and returning an error fails the upstream attempt closed — the
/// query is answered `SERVFAIL`, never sent over an unprotected socket.
/// It does not apply to QUIC sockets, which are owned (and created) by
/// `quinn`; hosts must protect QUIC traffic at the routing layer instead.
pub trait SocketHook: Send + Sync {
    /// Called with a fresh UDP socket bound for a plain-DNS query, before
    /// it is connected or anything is sent.
    ///
    /// # Errors
    ///
    /// Return an error to fail this upstream attempt closed.
    fn on_udp_socket(&self, _socket: &UdpSocket) -> std::io::Result<()> {
        Ok(())
    }

    /// Called with a fresh, unconnected TCP socket (direct, `SOCKS5`, `DoT`,
    /// or `DoH`), before `connect` is called on it. Because the hook can
    /// set socket options first, returning an error fails the attempt
    /// closed instead of leaking an unprotected connection.
    ///
    /// # Errors
    ///
    /// Return an error to fail this upstream attempt closed.
    fn on_tcp_socket(&self, _socket: &TcpSocket) -> std::io::Result<()> {
        Ok(())
    }
}

/// Settings for the in-memory TTL cache of upstream responses.
///
/// Every listener of a [`DnsServer`](crate::DnsServer) shares one cache,
/// keyed by the normalized question and the routing generation. An entry
/// lives for the shortest record TTL in the response, clamped to
/// `min_ttl..=max_ttl`; hits are served with TTLs decremented by the time
/// they spent cached, and any accepted routing update invalidates every
/// entry, so a VPN path switch can never be answered from pre-switch data.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use corsax_dns::DnsCacheConfig;
///
/// let mut cache = DnsCacheConfig::default();
/// cache.max_entries = 4096;
/// cache.min_ttl = Duration::from_secs(5);
/// cache.max_ttl = Duration::from_secs(300);
/// assert!(cache.enabled);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnsCacheConfig {
    /// Whether responses are cached at all. Disabling turns every query
    /// into an upstream lookup.
    pub enabled: bool,
    /// Maximum number of responses kept in memory. Must be non-zero
    /// while the cache is enabled; the oldest entry is evicted to make
    /// room for a new one. The bound counts entries, not bytes, so at
    /// the default of 1024 a cache fed only by maximal
    /// TCP/`DoH`-sized responses could hold tens of megabytes plus
    /// parsed overhead; lower it on memory-constrained hosts.
    pub max_entries: usize,
    /// Lower bound applied to an entry's lifetime. Raising it keeps
    /// answers longer than the upstream TTL suggests; the default of
    /// zero honours the TTL exactly (including TTL 0, which is never
    /// cached).
    pub min_ttl: Duration,
    /// Upper bound applied to an entry's lifetime, capping how long an
    /// answer can be served without a fresh upstream lookup. Must be
    /// greater than or equal to `min_ttl`.
    pub max_ttl: Duration,
}

impl DnsCacheConfig {
    /// Creates the default cache configuration (enabled, 1024 entries,
    /// upstream TTLs capped at one hour).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Default for DnsCacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries: DEFAULT_CACHE_MAX_ENTRIES,
            min_ttl: DEFAULT_CACHE_MIN_TTL,
            max_ttl: DEFAULT_CACHE_MAX_TTL,
        }
    }
}

/// Static settings for a [`DnsServer`](crate::DnsServer).
///
/// The upstream ports exist mainly so tests (and embedded resolvers on
/// non-standard ports) can point the server at loopback mocks; production
/// callers should leave the RFC defaults. `endpoint` handling per mode is
/// documented on [`DnsServer`](crate::DnsServer): connection always goes
/// to the configured server IPs, while `endpoint` supplies the TLS
/// authentication name (and, for `DoH`, the `URL` path).
#[derive(Clone)]
#[non_exhaustive]
pub struct DnsServerOptions {
    /// Timeout for one upstream attempt (one server, one transport).
    ///
    /// Must be non-zero. When every eligible server fails or times out,
    /// the client receives `SERVFAIL`.
    pub query_timeout: Duration,
    /// Idle timeout for a local TCP client connection: the connection is
    /// closed when no complete query arrives (or a response cannot be
    /// written) within this span. Independent of `query_timeout`, so a
    /// short upstream timeout does not tear down reused stub-resolver
    /// connections between queries. Must be non-zero.
    pub tcp_idle_timeout: Duration,
    /// Port for plain DNS (UDP direct, TCP otherwise). Must be non-zero.
    pub plain_port: u16,
    /// Port for DNS over TLS when `endpoint` carries no explicit port.
    pub dot_port: u16,
    /// Port for DNS over HTTPS when `endpoint` carries no explicit port.
    pub doh_port: u16,
    /// Port for DNS over `QUIC` when `endpoint` carries no explicit port.
    pub doq_port: u16,
    /// In-memory response cache settings (enabled by default).
    pub cache: DnsCacheConfig,
    /// TLS client configuration for `DoT`/`DoH`; `None` builds a `WebPKI`-roots
    /// configuration with the `ring` provider (no post-quantum key
    /// exchange — supply a custom config if ML-KEM/FIPS is required;
    /// see the crate-level documentation). Tests inject a config
    /// trusting a local mock's CA here.
    pub tls_client_config: Option<Arc<rustls::ClientConfig>>,
    /// `QUIC` client configuration for `DoQ`; `None` builds an equivalent
    /// `WebPKI`-roots configuration. Tests inject a config trusting a local
    /// mock's CA here.
    pub quic_client_config: Option<Arc<quinn::ClientConfig>>,
    /// Optional socket hook (see [`SocketHook`]).
    pub socket_hook: Option<Arc<dyn SocketHook>>,
}

impl DnsServerOptions {
    /// Creates default options (RFC ports, 5s query timeout, `WebPKI` roots).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Default for DnsServerOptions {
    fn default() -> Self {
        Self {
            query_timeout: DEFAULT_QUERY_TIMEOUT,
            tcp_idle_timeout: DEFAULT_TCP_IDLE_TIMEOUT,
            plain_port: DEFAULT_PLAIN_PORT,
            dot_port: DEFAULT_DOT_PORT,
            doh_port: DEFAULT_DOH_PORT,
            doq_port: DEFAULT_DOQ_PORT,
            cache: DnsCacheConfig::default(),
            tls_client_config: None,
            quic_client_config: None,
            socket_hook: None,
        }
    }
}

impl fmt::Debug for DnsServerOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsServerOptions")
            .field("query_timeout", &self.query_timeout)
            .field("tcp_idle_timeout", &self.tcp_idle_timeout)
            .field("plain_port", &self.plain_port)
            .field("dot_port", &self.dot_port)
            .field("doh_port", &self.doh_port)
            .field("doq_port", &self.doq_port)
            .field("cache", &self.cache)
            .field(
                "tls_client_config",
                &self.tls_client_config.as_ref().map(|_| "<config>"),
            )
            .field(
                "quic_client_config",
                &self.quic_client_config.as_ref().map(|_| "<config>"),
            )
            .field("socket_hook", &self.socket_hook.as_ref().map(|_| "<hook>"))
            .finish()
    }
}

/// One resolved upstream destination for a single eligible server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpstreamTarget {
    /// Socket address of the resolver (before any `SOCKS5` hop).
    pub(crate) server: SocketAddr,
    /// TLS authentication name: `endpoint` host when given, else the
    /// server IP literal.
    pub(crate) tls_server_name: String,
    /// Request path for `DoH` (including any query string); empty otherwise.
    pub(crate) doh_path: String,
}

/// Returns the configured servers that may be queried, in order.
///
/// IPv6 servers are dropped when IPv6 is disabled; duplicates are removed
/// preserving first occurrence.
pub(crate) fn eligible_servers(config: &DnsConfig) -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = Vec::new();
    for server in &config.servers {
        if server.is_ipv6() && !config.enable_ipv6 {
            continue;
        }
        if !servers.contains(server) {
            servers.push(*server);
        }
    }
    servers
}

/// Validates static options on their own.
pub(crate) fn validate_options(options: &DnsServerOptions) -> Result<(), DnsError> {
    if options.query_timeout.is_zero() {
        return Err(DnsError::InvalidOptions {
            reason: "query_timeout must be non-zero".to_owned(),
        });
    }
    if options.tcp_idle_timeout.is_zero() {
        return Err(DnsError::InvalidOptions {
            reason: "tcp_idle_timeout must be non-zero".to_owned(),
        });
    }
    for (name, port) in [
        ("plain_port", options.plain_port),
        ("dot_port", options.dot_port),
        ("doh_port", options.doh_port),
        ("doq_port", options.doq_port),
    ] {
        if port == 0 {
            return Err(DnsError::InvalidOptions {
                reason: format!("{name} must be non-zero"),
            });
        }
    }
    if options.cache.max_ttl < options.cache.min_ttl {
        return Err(DnsError::InvalidOptions {
            reason: "cache.max_ttl must be greater than or equal to cache.min_ttl".to_owned(),
        });
    }
    if options.cache.enabled && options.cache.max_entries == 0 {
        return Err(DnsError::InvalidOptions {
            reason: "cache.max_entries must be non-zero while the cache is enabled".to_owned(),
        });
    }
    Ok(())
}

/// Validates a routing state and resolves its upstream targets.
///
/// # Errors
///
/// Returns [`DnsError::SystemModeUnsupported`] for [`DnsMode::System`],
/// [`DnsError::NoUsableServers`] when filtering leaves no servers, and
/// [`DnsError::InvalidEndpoint`] for unparsable endpoints.
pub(crate) fn validate_state(
    state: &DnsRoutingState,
    options: &DnsServerOptions,
) -> Result<(), DnsError> {
    validate_options(options)?;
    resolve_targets(state, options).map(|_| ())
}

/// Resolves mode + endpoint + eligible servers into concrete targets.
///
/// Connection always goes to a configured server IP (never to a name
/// lookup of `endpoint`, which could itself leak DNS). For `DoT`/`DoQ` the
/// endpoint is `host` or `host:port` (IPv6 literals may be bracketed);
/// for `DoH` it is an `https://host[:port][/path]` `URL` (a bare
/// `host[:port][/path]` is accepted and treated as HTTPS) whose path
/// defaults to `/dns-query`. Explicit ports in the endpoint win over the
/// configured option ports.
pub(crate) fn resolve_targets(
    state: &DnsRoutingState,
    options: &DnsServerOptions,
) -> Result<Vec<UpstreamTarget>, DnsError> {
    let config = &state.config;
    if matches!(config.mode, DnsMode::System) {
        return Err(DnsError::SystemModeUnsupported);
    }
    if config.mode == DnsMode::DoQ && matches!(state.upstream_path, DnsUpstreamPath::Socks5(_)) {
        return Err(DnsError::UnsupportedUpstreamPath {
            mode: config.mode,
            path: state.upstream_path,
        });
    }
    let servers = eligible_servers(config);
    if servers.is_empty() {
        return Err(DnsError::NoUsableServers {
            enable_ipv6: config.enable_ipv6,
        });
    }

    // Mode-specific endpoint interpretation, resolved once for all servers.
    let (endpoint_host, endpoint_port, doh_path) = match config.mode {
        DnsMode::Plain => (None, None, String::new()),
        DnsMode::DoT => {
            let (host, port) = endpoint_host_port(config.endpoint.as_deref())?;
            (host, port.or(Some(options.dot_port)), String::new())
        }
        DnsMode::DoQ => {
            let (host, port) = endpoint_host_port(config.endpoint.as_deref())?;
            (host, port.or(Some(options.doq_port)), String::new())
        }
        DnsMode::DoH => {
            let (host, port, path) = doh_endpoint(config.endpoint.as_deref())?;
            (host, port.or(Some(options.doh_port)), path)
        }
        // `DnsMode` is `#[non_exhaustive]`; unknown future modes fail
        // closed rather than silently querying something unintended.
        _ => {
            return Err(DnsError::InvalidEndpoint {
                endpoint: config.endpoint.clone().unwrap_or_default(),
                reason: "unknown DNS mode".to_owned(),
            });
        }
    };
    let port = endpoint_port.unwrap_or(options.plain_port);
    if !matches!(config.mode, DnsMode::Plain)
        && let Some(host) = &endpoint_host
    {
        rustls::pki_types::ServerName::try_from(host.clone()).map_err(|error| {
            DnsError::InvalidEndpoint {
                endpoint: config.endpoint.clone().unwrap_or_default(),
                reason: format!("invalid TLS server name {host:?}: {error}"),
            }
        })?;
    }

    Ok(servers
        .into_iter()
        .map(|ip| UpstreamTarget {
            server: SocketAddr::new(ip, port),
            tls_server_name: endpoint_host.clone().unwrap_or_else(|| ip.to_string()),
            doh_path: doh_path.clone(),
        })
        .collect())
}

/// Parses a `DoT`/`DoQ` endpoint of the form `host`, `host:port`, `[v6]:port`.
fn endpoint_host_port(endpoint: Option<&str>) -> Result<(Option<String>, Option<u16>), DnsError> {
    let Some(endpoint) = endpoint.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok((None, None));
    };
    // Tolerate a scheme prefix (`dot://`, `doq://`, ...): only the
    // authority part is meaningful for these modes.
    let authority = match endpoint.split_once("://") {
        Some((_, rest)) => rest.split('/').next().unwrap_or_default(),
        None => endpoint.split('/').next().unwrap_or_default(),
    };
    let (host, port) = parse_host_port(authority, endpoint)?;
    Ok((Some(host), port))
}

/// Parses a `DoH` endpoint into `(host, port, path-with-query)`.
fn doh_endpoint(endpoint: Option<&str>) -> Result<(Option<String>, Option<u16>, String), DnsError> {
    let Some(endpoint) = endpoint.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok((None, None, "/dns-query".to_owned()));
    };
    let rest = if let Some(rest) = endpoint.strip_prefix("https://") {
        rest
    } else if endpoint.contains("://") {
        return Err(DnsError::InvalidEndpoint {
            endpoint: endpoint.to_owned(),
            reason: "DoH endpoint must use https".to_owned(),
        });
    } else {
        endpoint
    };
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_owned()),
        None => (rest, "/dns-query".to_owned()),
    };
    if path
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '#')
    {
        return Err(DnsError::InvalidEndpoint {
            endpoint: endpoint.to_owned(),
            reason: "DoH endpoint path contains whitespace, control characters, or a fragment"
                .to_owned(),
        });
    }
    let (host, port) = parse_host_port(authority, endpoint)?;
    Ok((Some(host), port, path))
}

/// Splits `host`, `host:port`, `[v6]`, or `[v6]:port` (a bare IPv6 literal
/// without brackets is accepted as a host with no port).
pub(crate) fn parse_host_port(
    value: &str,
    endpoint: &str,
) -> Result<(String, Option<u16>), DnsError> {
    let invalid = |reason: &str| DnsError::InvalidEndpoint {
        endpoint: endpoint.to_owned(),
        reason: reason.to_owned(),
    };
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return Err(invalid("endpoint host is empty or contains whitespace"));
    }
    if let Some(rest) = value.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(invalid("IPv6 endpoint host is missing a closing bracket"));
        };
        let host = &rest[..end];
        if host.is_empty() {
            return Err(invalid("endpoint host is empty"));
        }
        let tail = &rest[end + 1..];
        let port = match tail.strip_prefix(':') {
            Some(text) => Some(parse_port(text).map_err(|()| invalid("endpoint port is invalid"))?),
            None if tail.is_empty() => None,
            None => return Err(invalid("unexpected text after IPv6 endpoint host")),
        };
        return Ok((host.to_owned(), port));
    }
    if value.matches(':').count() == 1 {
        let (host, text) = value
            .split_once(':')
            .expect("single colon verified by count above");
        if host.is_empty() {
            return Err(invalid("endpoint host is empty"));
        }
        let port = parse_port(text).map_err(|()| invalid("endpoint port is invalid"))?;
        return Ok((host.to_owned(), Some(port)));
    }
    Ok((value.to_owned(), None))
}

fn parse_port(text: &str) -> Result<u16, ()> {
    let port: u16 = text.parse().map_err(|_| ())?;
    // Zero is never a usable upstream port here.
    if port == 0 { Err(()) } else { Ok(port) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain_config() -> DnsConfig {
        let mut config = DnsConfig::default();
        config.mode = DnsMode::Plain;
        config.servers = vec![IpAddr::from([1, 1, 1, 1])];
        config
    }

    #[test]
    fn eligible_servers_honour_enable_ipv6_and_dedup() {
        let mut config = plain_config();
        config.servers = vec![
            IpAddr::from([1, 1, 1, 1]),
            IpAddr::from([0x26, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10]),
            IpAddr::from([1, 1, 1, 1]),
        ];
        assert_eq!(eligible_servers(&config).len(), 2);
        config.enable_ipv6 = false;
        assert_eq!(
            eligible_servers(&config),
            vec![IpAddr::from([1, 1, 1, 1])],
            "IPv6 servers must be filtered out"
        );
    }

    #[test]
    fn system_mode_is_rejected() {
        let state = DnsRoutingState::default();
        assert!(matches!(
            validate_state(&state, &DnsServerOptions::default()),
            Err(DnsError::SystemModeUnsupported)
        ));
    }

    #[test]
    fn ipv6_only_with_ipv6_disabled_is_rejected() {
        let mut config = plain_config();
        config.servers = vec![IpAddr::from([
            0x26, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ])];
        config.enable_ipv6 = false;
        let state = DnsRoutingState::new(config, DnsUpstreamPath::Direct);
        assert!(matches!(
            validate_state(&state, &DnsServerOptions::default()),
            Err(DnsError::NoUsableServers { enable_ipv6: false })
        ));
    }

    #[test]
    fn doq_over_socks5_is_rejected() {
        let mut config = plain_config();
        config.mode = DnsMode::DoQ;
        let path = DnsUpstreamPath::Socks5(SocketAddr::from(([127, 0, 0, 1], 1080)));
        let state = DnsRoutingState::new(config, path);
        assert!(matches!(
            validate_state(&state, &DnsServerOptions::default()),
            Err(DnsError::UnsupportedUpstreamPath { .. })
        ));
    }

    #[test]
    fn doh_endpoint_parsing_defaults_and_rejects_http() {
        let (host, port, path) =
            doh_endpoint(Some("https://cloudflare-dns.com/dns-query")).expect("valid endpoint");
        assert_eq!(host.as_deref(), Some("cloudflare-dns.com"));
        assert_eq!(port, None);
        assert_eq!(path, "/dns-query");

        let (host, port, path) = doh_endpoint(Some("https://dns.example.test:8443/custom?x=1"))
            .expect("valid endpoint with port");
        assert_eq!(host.as_deref(), Some("dns.example.test"));
        assert_eq!(port, Some(8443));
        assert_eq!(path, "/custom?x=1");

        assert!(matches!(
            doh_endpoint(Some("http://dns.example.test/dns-query")),
            Err(DnsError::InvalidEndpoint { .. })
        ));
    }

    #[test]
    fn dot_endpoint_parsing_handles_bracketed_ipv6() {
        let (host, port) = endpoint_host_port(Some("[2606:4700:4700::1111]:853"))
            .expect("bracketed IPv6 endpoint");
        assert_eq!(host.as_deref(), Some("2606:4700:4700::1111"));
        assert_eq!(port, Some(853));
        assert_eq!(endpoint_host_port(None).expect("no endpoint"), (None, None));
    }

    #[test]
    fn invalid_tls_server_names_are_rejected_at_validation() {
        for endpoint in ["bad..host", "user@host", "not a host"] {
            let mut config = plain_config();
            config.mode = DnsMode::DoT;
            config.endpoint = Some(endpoint.to_owned());
            let state = DnsRoutingState::new(config, DnsUpstreamPath::Direct);
            assert!(
                matches!(
                    validate_state(&state, &DnsServerOptions::default()),
                    Err(DnsError::InvalidEndpoint { .. })
                ),
                "endpoint {endpoint:?} must be rejected"
            );
        }
    }

    #[test]
    fn doh_endpoint_path_with_whitespace_or_fragment_is_rejected() {
        for endpoint in [
            "https://dns.example.test/x y",
            "https://dns.example.test/x#frag",
        ] {
            assert!(
                matches!(
                    doh_endpoint(Some(endpoint)),
                    Err(DnsError::InvalidEndpoint { .. })
                ),
                "endpoint {endpoint:?} must be rejected"
            );
        }
    }

    #[test]
    fn zero_timeout_is_rejected() {
        let options = DnsServerOptions {
            query_timeout: Duration::ZERO,
            ..DnsServerOptions::default()
        };
        let state = DnsRoutingState::new(plain_config(), DnsUpstreamPath::Direct);
        assert!(matches!(
            validate_state(&state, &options),
            Err(DnsError::InvalidOptions { .. })
        ));
    }
}
