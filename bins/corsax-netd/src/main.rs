//! Privileged Linux TUN helper (`corsax-netd`) binary.
//!
//! Run as root (or with `CAP_NET_ADMIN`) and pass `--allowed-uid`
//! for the unprivileged desktop user the Host runs as (its primary
//! gid, or `--allowed-gid`, owns the socket group); the daemon
//! then serves that user's `corsax-net` client over a Unix socket
//! and performs the TUN/route operations the Host cannot. The
//! binary is a thin shell over the [`corsax_netd`] library: parse
//! flags, initialize logging, translate `SIGINT`/`SIGTERM` into
//! the daemon's shutdown signal, and report the outcome. Shutdown
//! rolls back any active TUN and removes the socket file (see
//! ADR-002).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use corsax_dns::{DnsConfig, DnsServerOptions};
use corsax_net::netd::DEFAULT_SOCKET_PATH;
use corsax_netd::{NetdDaemon, default_dns_config, load_dns_config_file};
use tokio::sync::watch;
use tracing::{error, warn};
use tracing_subscriber::filter::LevelFilter;

/// Privileged TUN and routing helper for Corsax.
#[derive(Debug, Parser)]
#[command(name = "corsax-netd", version, about, long_about = None)]
struct Cli {
    /// Unix socket to listen on.
    ///
    /// The parent directory is created if needed. A stale socket
    /// from a crashed instance is removed; a live instance or a
    /// non-socket file at this path is a fatal startup error.
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Uid of the only client allowed to talk to the daemon
    /// (verified with `SO_PEERCRED` on every connection).
    ///
    /// Defaults to this daemon's own effective uid. When running
    /// as root for a desktop user, set this to that user's uid,
    /// for example `--allowed-uid 1000`.
    #[arg(long, value_name = "UID")]
    allowed_uid: Option<u32>,
    /// Gid applied to the socket file (mode `0660`), so the
    /// allowed user can connect when the daemon runs as a
    /// different uid (typically root).
    ///
    /// Defaults to the primary gid of `--allowed-uid` looked up in
    /// `/etc/passwd`. Pass this explicitly when the client user's
    /// primary group is not where they should reach the socket, or
    /// use a dedicated group shared by the daemon and the client.
    #[arg(long, value_name = "GID")]
    allowed_gid: Option<u32>,
    /// Address to host the always-on local DNS server on, for
    /// example `127.0.0.1:53` (needs `CAP_NET_BIND_SERVICE` for
    /// the privileged port; `127.0.0.1:0` picks an ephemeral one
    /// and reports it via `Status`).
    ///
    /// Repeat the flag to bind several addresses (for example
    /// `--dns-listen 127.0.0.1:53 --dns-listen [::1]:53`). Every
    /// listener shares one routing state and one response cache,
    /// so a `SetDns` hot-swap applies to all of them at once. The
    /// first address is reported as the primary `listen_addr` in
    /// `Status`; multi-listener daemons also report the full list.
    ///
    /// When omitted, DNS hosting is disabled — existing
    /// invocations are unaffected — and `SetDns` requests are
    /// refused. When set, the server starts in `Direct` mode and
    /// keeps running across TUN open/close cycles; an authorized
    /// client hot-swaps it to SOCKS5 while the tunnel is up, and
    /// the daemon reverts it to `Direct` when the tunnel
    /// successfully closes.
    #[arg(long, value_name = "SOCKET_ADDR")]
    dns_listen: Vec<SocketAddr>,
    /// Path to a JSON `DnsConfig` file used as the initial DNS
    /// configuration, overriding the safe default (plain DNS over
    /// the system resolvers in `/etc/resolv.conf`, falling back
    /// to public resolvers).
    ///
    /// Requires `--dns-listen`.
    #[arg(long, value_name = "PATH", requires = "dns_listen")]
    dns_config: Option<PathBuf>,
    /// Logging verbosity: off, error, warn, info, debug, or trace.
    #[arg(long, value_name = "LEVEL", default_value = "info")]
    log_level: String,
}

/// Entry point: reports startup/serve failures on stderr and exits
/// non-zero on failure.
///
/// The runtime is built manually so shutdown can escalate to
/// `shutdown_background` if a handler thread is wedged inside a
/// backend call past the daemon's bounded join: process exit must
/// not stall on the blocking pool the runtime would otherwise
/// wait for.
fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: failed to start tokio runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let exit_code = runtime.block_on(run_app());
    runtime.shutdown_background();
    exit_code
}

/// Parses flags, wires signals to daemon shutdown, and serves.
async fn run_app() -> ExitCode {
    let cli = Cli::parse();
    let Some(level) = parse_log_level(&cli.log_level) else {
        eprintln!(
            "error: invalid --log-level {:?} (expected off, error, warn, info, debug, or trace)",
            cli.log_level
        );
        return ExitCode::FAILURE;
    };
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(true)
        .init();

    let socket_path = cli
        .socket
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
    let allowed_uid = cli.allowed_uid.unwrap_or_else(default_allowed_uid);

    // Resolve DNS hosting up front: a config file that cannot be
    // read or parsed is a loud startup failure before anything is
    // bound. `DnsConfig` is named here only to type the resolved
    // pair; the daemon re-validates it when the server binds.
    let dns_hosting: Option<(Vec<SocketAddr>, DnsConfig)> = if cli.dns_listen.is_empty() {
        None
    } else {
        let config = match cli.dns_config {
            Some(path) => match load_dns_config_file(&path) {
                Ok(config) => config,
                Err(error) => {
                    error!(%error, "failed to load DNS config file");
                    eprintln!("error: {error}");
                    return ExitCode::FAILURE;
                }
            },
            None => default_dns_config(),
        };
        Some((cli.dns_listen, config))
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        if let Err(error) = shutdown_tx.send(true) {
            warn!(%error, "netd daemon already stopped when the shutdown signal arrived");
        }
    });

    let mut daemon = match NetdDaemon::try_linux(socket_path, allowed_uid) {
        Ok(daemon) => daemon,
        Err(error) => {
            error!(%error, "corsax-netd failed to start");
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    daemon.set_allowed_gid(cli.allowed_gid);
    if let Some((listen_addrs, config)) = dns_hosting {
        daemon.set_dns_hosting_addrs(listen_addrs, config, DnsServerOptions::default());
    }
    let result = daemon.run(shutdown_rx).await;
    signal_task.abort();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!(%error, "corsax-netd failed");
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Parses a `--log-level` value into a [`LevelFilter`].
#[must_use]
fn parse_log_level(value: &str) -> Option<LevelFilter> {
    match value.to_ascii_lowercase().as_str() {
        "off" => Some(LevelFilter::OFF),
        "error" => Some(LevelFilter::ERROR),
        "warn" => Some(LevelFilter::WARN),
        "info" => Some(LevelFilter::INFO),
        "debug" => Some(LevelFilter::DEBUG),
        "trace" => Some(LevelFilter::TRACE),
        _ => None,
    }
}

/// Returns the uid authorized when `--allowed-uid` is not given:
/// this process's effective uid.
#[cfg(unix)]
fn default_allowed_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Non-Unix fallback: the daemon is Linux-only, so this is only
/// reached on platforms that cannot serve anyway.
#[cfg(not(unix))]
fn default_allowed_uid() -> u32 {
    0
}

/// Waits for `SIGINT` or (on Unix) `SIGTERM`, logging signal
/// registration failures and falling back to whichever signal
/// source works.
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    result = tokio::signal::ctrl_c() => {
                        if let Err(error) = result {
                            warn!(%error, "failed to listen for SIGINT");
                        }
                    }
                    _received = terminate.recv() => {}
                }
            }
            Err(error) => {
                warn!(%error, "failed to listen for SIGTERM; falling back to SIGINT only");
                if let Err(error) = tokio::signal::ctrl_c().await {
                    error!(%error, "failed to listen for SIGINT");
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(error) = tokio::signal::ctrl_c().await {
            error!(%error, "failed to listen for SIGINT");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_log_level_accepts_named_levels() {
        for (text, expected) in [
            ("off", LevelFilter::OFF),
            ("error", LevelFilter::ERROR),
            ("Warn", LevelFilter::WARN),
            ("INFO", LevelFilter::INFO),
            ("debug", LevelFilter::DEBUG),
            ("trace", LevelFilter::TRACE),
        ] {
            assert_eq!(
                parse_log_level(text),
                Some(expected),
                "level {text:?} should parse"
            );
        }
        assert_eq!(parse_log_level("verbose"), None);
        assert_eq!(parse_log_level(""), None);
    }

    #[test]
    fn cli_dns_flags_parse_and_dns_config_requires_listen() {
        let cli = Cli::try_parse_from(["corsax-netd", "--dns-listen", "127.0.0.1:5353"])
            .expect("dns-listen alone should parse");
        assert_eq!(
            cli.dns_listen,
            vec!["127.0.0.1:5353".parse().expect("addr parses")]
        );
        assert_eq!(cli.dns_config, None);

        // Repeating the flag binds both addresses on one server.
        let cli = Cli::try_parse_from([
            "corsax-netd",
            "--dns-listen",
            "127.0.0.1:53",
            "--dns-listen",
            "[::1]:53",
        ])
        .expect("repeated dns-listen should parse");
        assert_eq!(
            cli.dns_listen,
            vec![
                "127.0.0.1:53".parse().expect("addr parses"),
                "[::1]:53".parse().expect("addr parses")
            ]
        );

        let cli = Cli::try_parse_from([
            "corsax-netd",
            "--dns-listen",
            "127.0.0.1:53",
            "--dns-config",
            "/etc/corsax/dns.json",
        ])
        .expect("dns-listen with dns-config should parse");
        assert_eq!(cli.dns_config, Some(PathBuf::from("/etc/corsax/dns.json")));

        // DNS hosting stays opt-in: without --dns-listen both
        // flags are absent, and a config file alone is an error.
        let cli = Cli::try_parse_from(["corsax-netd"]).expect("bare invocation should parse");
        assert_eq!(cli.dns_listen, Vec::<SocketAddr>::new());
        assert_eq!(cli.dns_config, None);
        assert!(
            Cli::try_parse_from(["corsax-netd", "--dns-config", "/etc/corsax/dns.json"]).is_err(),
            "dns-config without dns-listen should be rejected"
        );

        assert!(
            Cli::try_parse_from(["corsax-netd", "--dns-listen", "not-an-addr"]).is_err(),
            "a malformed dns-listen address should be rejected"
        );
    }
}
