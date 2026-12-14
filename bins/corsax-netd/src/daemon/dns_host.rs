//! Always-on hosted DNS: binding the `DnsServer`, its fwmark
//! socket hook, and the default/file DNS configuration helpers.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use corsax_dns::{
    DnsConfig, DnsError, DnsMode, DnsRoutingState, DnsServer, DnsServerOptions, SocketHook,
};
use corsax_net::DnsUpstreamPath as NetdDnsUpstreamPath;
use tokio::net::{TcpSocket, UdpSocket};
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::backend::TunBackend;

use super::{HANDLER_JOIN_TIMEOUT, NetdDaemon, NetdDaemonError};

/// [`SocketHook`] stamping the active TUN's `fwmark` on upstream
/// DNS sockets, so `Direct` lookups bypass the TUN through the
/// preserved-default table instead of looping into it.
///
/// The mark comes from a shared cell the daemon updates on TUN
/// publish/teardown: zero while no TUN captures the default route
/// (marking is then unnecessary and the hook is a no-op), the
/// TUN's `fwmark` otherwise. Application goes through the TUN
/// backend's `protect_socket`, so production gets a real
/// `setsockopt(SO_MARK)` and the mock backend records the mark
/// without privilege. The hook also fires for the (loopback)
/// SOCKS5 proxy socket; the local routing table precedes the
/// fwmark rule for loopback destinations, so marking it is
/// harmless. It never fires for `DoQ`: `QUIC` sockets are owned by
/// `quinn` inside `corsax-dns`, so `DoQ` lookups stay unmarked
/// (protect them at the routing layer instead).
#[derive(Clone)]
struct FwmarkSocketHook {
    /// Backend applying the mark.
    backend: Arc<dyn TunBackend>,
    /// Active `fwmark` cell (0 = inactive).
    fwmark: Arc<AtomicU32>,
}

impl FwmarkSocketHook {
    /// Stamps the active mark on `fd`, when one is active.
    ///
    /// # Errors
    ///
    /// Returns an I/O error wrapping the backend's refusal; the
    /// DNS server then fails the upstream attempt closed rather
    /// than sending over an unprotected socket.
    fn apply_mark(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        let fwmark = self.fwmark.load(Ordering::SeqCst);
        if fwmark == 0 {
            return Ok(());
        }
        self.backend
            .protect_socket(fd, fwmark)
            .map_err(io::Error::other)
    }
}

impl fmt::Debug for FwmarkSocketHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FwmarkSocketHook")
            .field("fwmark", &self.fwmark.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl SocketHook for FwmarkSocketHook {
    fn on_udp_socket(&self, socket: &UdpSocket) -> io::Result<()> {
        self.apply_mark(socket.as_fd())
    }

    fn on_tcp_socket(&self, socket: &TcpSocket) -> io::Result<()> {
        self.apply_mark(socket.as_fd())
    }
}

/// Requested always-on DNS hosting, applied when [`NetdDaemon::run`]
/// binds the DNS server before its first accept.
#[derive(Debug)]
pub(super) struct DnsHosting {
    /// Addresses to bind the DNS server on (UDP and TCP each).
    pub(super) listen_addrs: Vec<SocketAddr>,
    /// Initial resolver configuration, applied over `Direct`.
    pub(super) config: DnsConfig,
    /// Server options (ports, timeouts, optional socket hook). When
    /// no hook is supplied the daemon installs its fwmark hook.
    pub(super) options: DnsServerOptions,
}

/// Converts a wire upstream path into the DNS server's path type.
///
/// Everything that is not `Socks5` — `Direct`, plus any unknown
/// future wire variant (which a current client cannot produce:
/// serde rejects unknown tags first) — falls back to the
/// always-safe direct path rather than guessing.
pub(super) fn wire_path_to_backend(path: NetdDnsUpstreamPath) -> corsax_dns::DnsUpstreamPath {
    match path {
        NetdDnsUpstreamPath::Socks5(addr) => corsax_dns::DnsUpstreamPath::Socks5(addr),
        _ => corsax_dns::DnsUpstreamPath::Direct,
    }
}

/// Converts the DNS server's path type into its wire mirror.
///
/// A future backend path with no wire representation is reported
/// as `Direct`; current backends have no such path.
pub(super) fn backend_path_to_wire(path: corsax_dns::DnsUpstreamPath) -> NetdDnsUpstreamPath {
    match path {
        corsax_dns::DnsUpstreamPath::Socks5(addr) => NetdDnsUpstreamPath::Socks5(addr),
        _ => NetdDnsUpstreamPath::Direct,
    }
}

/// Signals the hosted DNS server (if running) to shut down and
/// awaits its task, bounded by [`HANDLER_JOIN_TIMEOUT`]; failures
/// are logged, never propagated, because callers are already on
/// shutdown or startup-failure paths.
pub(super) async fn stop_dns_server(
    shutdown_tx: &mut Option<watch::Sender<bool>>,
    task: &mut Option<tokio::task::JoinHandle<Result<(), DnsError>>>,
) {
    if let Some(shutdown_tx) = shutdown_tx.take()
        && let Err(error) = shutdown_tx.send(true)
    {
        debug!(%error, "hosted DNS server was already stopping");
    }
    if let Some(task) = task.take() {
        match tokio::time::timeout(HANDLER_JOIN_TIMEOUT, task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => {
                warn!(%error, "hosted DNS server stopped with an error");
            }
            Ok(Err(error)) => {
                warn!(%error, "hosted DNS server task failed to join");
            }
            Err(_elapsed) => {
                warn!("timed out waiting for hosted DNS server to stop; detaching it");
            }
        }
    }
}

/// Reaps the hosted DNS server task if it ended unexpectedly
/// while the daemon keeps serving: logs loudly, clears the
/// recorded handle so `Status` stops reporting the dead server
/// as live, and awaits the task so its outcome is logged. A
/// no-op while the task is still running (or absent).
pub(super) async fn reap_finished_dns_server(
    daemon: &NetdDaemon,
    shutdown_tx: &mut Option<watch::Sender<bool>>,
    task: &mut Option<tokio::task::JoinHandle<Result<(), DnsError>>>,
) {
    if task
        .as_ref()
        .is_some_and(tokio::task::JoinHandle::is_finished)
    {
        error!("hosted DNS server ended unexpectedly; clearing its handle");
        *daemon.shared.lock_dns_handle() = None;
        stop_dns_server(shutdown_tx, task).await;
    }
}

/// Binds the hosted DNS server (when requested) in `Direct` mode
/// with the initial config, records its handle for handlers, and
/// spawns its run task, returning the shutdown sender and task
/// for [`stop_dns_server`]. With DNS hosting disabled both are
/// `None`.
///
/// # Errors
///
/// Returns [`NetdDaemonError::DnsBind`] when the listener cannot
/// be bound or the initial config fails the DNS server's
/// validation.
pub(super) async fn start_dns_hosting(
    daemon: &NetdDaemon,
) -> Result<
    (
        Option<watch::Sender<bool>>,
        Option<tokio::task::JoinHandle<Result<(), DnsError>>>,
    ),
    NetdDaemonError,
> {
    let Some(hosting) = &daemon.dns_hosting else {
        return Ok((None, None));
    };
    // `set_dns_hosting_addrs` never stores an empty list, but stay
    // total here regardless: hosting with no listener is disabled.
    let Some(first_listen_addr) = hosting.listen_addrs.first().copied() else {
        return Ok((None, None));
    };
    for listen_addr in &hosting.listen_addrs {
        if !listen_addr.ip().is_loopback() {
            warn!(
                dns_listen = %listen_addr,
                "hosting DNS on a non-loopback address exposes an unauthenticated DNS forwarder there"
            );
        }
    }
    let mut options = hosting.options.clone();
    if options.socket_hook.is_none() {
        options.socket_hook = Some(Arc::new(FwmarkSocketHook {
            backend: Arc::clone(&daemon.backend),
            fwmark: Arc::clone(&daemon.shared.dns_fwmark),
        }));
    } else {
        warn!(
            "a caller-supplied DNS socket hook replaces the daemon's fwmark hook; \
             Direct upstream DNS sockets will not be SO_MARKed for loop prevention"
        );
    }
    let server = DnsServer::bind_all(
        hosting.listen_addrs.iter().copied(),
        DnsRoutingState::new(hosting.config.clone(), corsax_dns::DnsUpstreamPath::Direct),
        options,
    )
    .await
    .map_err(|source| {
        // Report the address that actually failed to bind; validation
        // failures carry no address, so name the first requested one.
        let addr = match &source {
            DnsError::Bind { addr, .. } => *addr,
            _ => first_listen_addr,
        };
        NetdDaemonError::DnsBind { addr, source }
    })?;
    let handle = server.handle();
    info!(
        dns_listen = %handle.local_addr(),
        dns_listen_addrs = ?handle.local_addrs(),
        "corsax-netd hosted DNS listening in Direct mode"
    );
    *daemon.shared.lock_dns_handle() = Some(handle);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(server.run(shutdown_rx));
    Ok((Some(shutdown_tx), Some(task)))
}

/// Returns the safe default DNS configuration used when
/// `--dns-listen` is given without `--dns-config`: plain DNS over
/// the `nameserver` addresses from `/etc/resolv.conf` when that
/// file yields any, falling back to Cloudflare's and Google's
/// public resolvers. The result always binds successfully, unlike
/// the domain default (`System` mode), which the DNS server
/// rejects by design.
#[must_use]
pub fn default_dns_config() -> DnsConfig {
    let contents = std::fs::read_to_string("/etc/resolv.conf").ok();
    dns_config_from_resolv_conf(contents.as_deref())
}

/// Builds the default config from optional `resolv.conf` contents;
/// see [`default_dns_config`].
fn dns_config_from_resolv_conf(resolv_conf: Option<&str>) -> DnsConfig {
    let servers = resolv_conf
        .map(parse_resolv_conf_nameservers)
        .filter(|servers| !servers.is_empty())
        .unwrap_or_else(|| {
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            ]
        });
    let mut config = DnsConfig::default();
    config.mode = DnsMode::Plain;
    config.servers = servers;
    config
}

/// Parses `nameserver` addresses from `resolv.conf` contents, in
/// order, with duplicates removed. Comments (`#` and `;`) and all
/// other directives are ignored; unparsable values are skipped.
fn parse_resolv_conf_nameservers(contents: &str) -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = Vec::new();
    for line in contents.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default().trim();
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        if let Some(value) = fields.next()
            && let Ok(addr) = value.parse::<IpAddr>()
            && !servers.contains(&addr)
        {
            servers.push(addr);
        }
    }
    servers
}

/// Loads a [`DnsConfig`] from the JSON file at `path` (the
/// `--dns-config` file format).
///
/// Unknown JSON fields are ignored (`DnsConfig` does not deny
/// them): a misspelled field name therefore fails only when the
/// resulting config is unusable (for example no servers), not at
/// parse time. Double-check field names against `DnsConfig`
/// (`mode`, `servers`, `endpoint`, `enable_ipv6`) when a file
/// behaves unexpectedly.
///
/// # Errors
///
/// Returns [`NetdDaemonError::DnsConfigRead`] when the file cannot
/// be read and [`NetdDaemonError::DnsConfigParse`] when its
/// contents are not a valid `DnsConfig`. Semantic validity (for
/// example no usable servers) is checked when the DNS server
/// binds.
pub fn load_dns_config_file(path: impl AsRef<Path>) -> Result<DnsConfig, NetdDaemonError> {
    let path = path.as_ref();
    let contents =
        std::fs::read_to_string(path).map_err(|source| NetdDaemonError::DnsConfigRead {
            path: path.to_path_buf(),
            source,
        })?;
    serde_json::from_str(&contents).map_err(|source| NetdDaemonError::DnsConfigParse {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf_nameservers_are_parsed_in_order_with_dedup() {
        let contents = "\
            # a comment\n\
            nameserver 192.0.2.53\n\
            search example.test\n\
            nameserver 2606:4700:4700::1111 # trailing comment\n\
            nameserver 192.0.2.53\n\
            nameserver not-an-ip\n\
            options edns0 ; semicolon comment\n\
            ;full-line semicolon comment\n\
            nameserver\n";
        assert_eq!(
            parse_resolv_conf_nameservers(contents),
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
                IpAddr::V6(std::net::Ipv6Addr::new(
                    0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111
                )),
            ]
        );
        assert_eq!(parse_resolv_conf_nameservers(""), Vec::<IpAddr>::new());
        assert_eq!(
            parse_resolv_conf_nameservers("search x.test\n"),
            Vec::<IpAddr>::new()
        );
    }

    #[test]
    fn default_dns_config_uses_resolv_conf_then_public_fallback() {
        let from_file = dns_config_from_resolv_conf(Some("nameserver 192.0.2.53\n"));
        assert_eq!(from_file.mode, DnsMode::Plain);
        assert_eq!(
            from_file.servers,
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]
        );
        assert!(from_file.enable_ipv6);

        for contents in [None, Some(""), Some("search only.test\n")] {
            let fallback = dns_config_from_resolv_conf(contents);
            assert_eq!(fallback.mode, DnsMode::Plain);
            assert_eq!(
                fallback.servers,
                vec![
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                ],
                "contents {contents:?} should fall back to public resolvers"
            );
        }
    }

    #[test]
    fn dns_upstream_path_conversions_round_trip() {
        let socks: SocketAddr = "127.0.0.1:1080".parse().expect("addr parses");
        assert_eq!(
            wire_path_to_backend(NetdDnsUpstreamPath::Direct),
            corsax_dns::DnsUpstreamPath::Direct
        );
        assert_eq!(
            wire_path_to_backend(NetdDnsUpstreamPath::Socks5(socks)),
            corsax_dns::DnsUpstreamPath::Socks5(socks)
        );
        assert_eq!(
            backend_path_to_wire(corsax_dns::DnsUpstreamPath::Direct),
            NetdDnsUpstreamPath::Direct
        );
        assert_eq!(
            backend_path_to_wire(corsax_dns::DnsUpstreamPath::Socks5(socks)),
            NetdDnsUpstreamPath::Socks5(socks)
        );
    }

    /// Counter keeping temporary DNS-config files unique.
    static DNS_CONFIG_COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    #[test]
    fn load_dns_config_file_reads_valid_json_and_reports_bad_files() {
        let ordinal = DNS_CONFIG_COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "corsax-netd-dns-config-{}-{ordinal}.json",
            std::process::id()
        ));
        let write = |contents: &str| {
            std::fs::write(&path, contents).expect("dns config fixture should write");
        };

        write(r#"{"mode":"plain","servers":["192.0.2.53"],"endpoint":null,"enable_ipv6":false}"#);
        let config = load_dns_config_file(&path).expect("valid dns config should load");
        assert_eq!(config.mode, DnsMode::Plain);
        assert_eq!(
            config.servers,
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]
        );
        assert!(!config.enable_ipv6);

        write("this is not json");
        let error = load_dns_config_file(&path).expect_err("garbage should be a parse error");
        assert!(
            matches!(error, NetdDaemonError::DnsConfigParse { .. }),
            "expected DnsConfigParse, got {error:?}"
        );

        let missing = path.with_extension("missing.json");
        let error =
            load_dns_config_file(&missing).expect_err("missing file should be a read error");
        assert!(
            matches!(error, NetdDaemonError::DnsConfigRead { .. }),
            "expected DnsConfigRead, got {error:?}"
        );

        match std::fs::remove_file(&path) {
            Ok(()) | Err(_) => {}
        }
    }
}
