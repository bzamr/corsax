//! Unix-only TUN `up` lifecycle: `corsax-netd`, hosted DNS, and rollback.

use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use corsax_core::ChainOrchestrator;
use corsax_domain::{DnsConfig, DnsMode, TunnelMode};
#[cfg(unix)]
use corsax_net::DnsUpstreamPath as NetdDnsPath;
use corsax_net::NetdClient;
use corsax_net::{LocalProxyConfig, LocalProxyServer, Speedometer};
use corsax_net::{TunForwarder, TunSetupConfig};
use tokio::sync::watch;

use crate::chain::{
    await_aborted, cleanup_dir, disconnect_and_cleanup, first_teardown_error, print_speedometer,
    shutdown_proxy,
};
use crate::cli::CliError;
use crate::config::apply_lan_share;

/// Binds the LAN-sharing listener TUN mode supports, when requested.
///
/// An explicit `--lan-port` is the one listener TUN mode allows:
/// `TunnelMode::Tun` with LAN sharing enabled, forwarding LAN clients
/// straight to the exit hop alongside the TUN data plane. Without
/// `--lan-port` there is no listener at all.
///
/// # Errors
///
/// Returns the proxy bind error when the LAN listener cannot bind.
#[cfg(unix)]
async fn bind_tun_lan_server(
    lan_port: Option<u16>,
    exit_addr: SocketAddr,
    speedometer: &Speedometer,
) -> Result<Option<LocalProxyServer>, CliError> {
    let Some(port) = lan_port else {
        return Ok(None);
    };
    let mut config = LocalProxyConfig::new(TunnelMode::Tun, exit_addr);
    apply_lan_share(&mut config, port);
    let server = LocalProxyServer::bind_with_speedometer(config, speedometer.clone()).await?;
    Ok(Some(server))
}

/// Run task of a [`LocalProxyServer`] LAN listener in TUN mode.
#[cfg(unix)]
type LanProxyTask = tokio::task::JoinHandle<Result<(), corsax_net::ProxyError>>;

/// Spawns a bound LAN proxy listener's run task, returning its
/// shutdown sender and task handle together (both `None` when TUN
/// mode bound no listener, so the pair can never disagree).
#[cfg(unix)]
fn spawn_lan_proxy(
    server: Option<LocalProxyServer>,
) -> (Option<watch::Sender<bool>>, Option<LanProxyTask>) {
    match server {
        Some(server) => {
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            (
                Some(shutdown_tx),
                Some(tokio::spawn(server.run(shutdown_rx))),
            )
        }
        None => (None, None),
    }
}

/// Builds the TUN forwarder on `tun_fd` and binds the optional LAN
/// listener, as one startup step.
///
/// A LAN bind failure drops the forwarder before returning, keeping
/// the stop-the-data-plane-before-close ordering the caller's
/// rollback relies on (the descriptor is released before the TUN is
/// closed daemon-side).
///
/// # Errors
///
/// Returns the TUN construction error, or the LAN bind error.
#[cfg(unix)]
async fn start_tun_data_plane(
    tun_fd: OwnedFd,
    tun_config: corsax_net::TunConfig,
    speedometer: &Speedometer,
    lan_port: Option<u16>,
    exit_addr: SocketAddr,
) -> Result<(TunForwarder, Option<LocalProxyServer>), CliError> {
    let forwarder =
        TunForwarder::from_owned_fd_with_speedometer(tun_fd, tun_config, speedometer.clone())?;
    let lan_server = match bind_tun_lan_server(lan_port, exit_addr, speedometer).await {
        Ok(server) => server,
        Err(error) => {
            drop(forwarder);
            return Err(error);
        }
    };
    Ok((forwarder, lan_server))
}

/// Runs the connected chain behind a TUN device until Ctrl+C or a
/// data-plane task failure.
///
/// Lifecycle, after [`ChainOrchestrator::connect`]: read the exit
/// hop's listen address, connect to `corsax-netd` and open the TUN
/// (the blocking client runs via `spawn_blocking`), then start the
/// [`TunForwarder`] on the passed descriptor pointing at the exit
/// hop. An explicit `--lan-port` additionally binds the LAN-sharing
/// listener `corsax-net` supports in TUN mode. When `corsax-netd`
/// hosts DNS, a `Status` query and a `SetDns` switching the hosted
/// server to the exit hop's `SOCKS5` path (the `--dns-config` config
/// when given, otherwise the daemon's active one) precede the TUN
/// open — `Direct` sockets are fwmark-stamped to bypass the tunnel
/// once it is live, so switching afterwards would leak — and the
/// daemon reverts the path itself when the TUN closes. A
/// `--dns-config` against a daemon without hosting fails startup
/// cleanly before any TUN exists. Any failure after the
/// chain connected rolls back in reverse order (close the TUN if it
/// was opened, then disconnect the chain) via [`rollback_tun_start`].
/// Shutdown stops the TUN forwarder first, then the LAN listener,
/// closes the TUN (best-effort), and disconnects the chain last, so
/// plugins are never stopped under live traffic.
///
/// # Socket protection (deferred)
///
/// `corsax_plugin_sdk::PluginRequest::ProtectSocket` is a
/// Host-to-plugin request (the Android `VpnService` shape, carrying a
/// raw descriptor in the plugin process's own table), and
/// `ChainOrchestrator::protect_socket` now forwards it to a running
/// hop. That still cannot drive `NetdClient::protect_socket` from
/// here: the daemon stamps the descriptor the *Host* passes via
/// `SCM_RIGHTS`, this CLI never owns a plugin's egress socket (and
/// has no `SCM_RIGHTS` channel from the plugin's stdio transport to
/// receive one), and the TUN forwarder creates its upstream SOCKS5
/// connections internally. Wiring daemon-side protection therefore
/// waits on a transport seam (`SCM_RIGHTS` from plugin to Host, or
/// host-owned upstream sockets) plus an SDK notification a plugin
/// could emit to request it — neither exists today.
///
/// Until then this is safe for the CLI's *own* upstreams: the exit hop
/// is the loopback endpoint the orchestrator reports (the allocated
/// address, or the plugin's validated loopback `Ready` address), and loopback
/// traffic follows the local routing table rather than the TUN, so it
/// cannot loop back into the device. It does *not* cover the exit
/// plugin's own egress sockets (e.g. a `WireGuard` server endpoint),
/// which are neither loopback nor CLI-owned: once `open_tun` installs
/// the default route via the TUN, that traffic enters the TUN (and
/// UDP is dropped by the forwarder) unless the user bypasses the exit
/// server's address with `--bypass-cidr <server>/32`. Real plugins
/// therefore need that bypass — or the future protection seam — to
/// keep working in TUN mode; the startup banner warns about this.
///
/// # Errors
///
/// Returns the `corsax-netd`/TUN startup error after rollback, the
/// Ctrl+C listener error, the early data-plane task error, or the
/// orchestrator disconnect error, whichever teardown fails first.
#[cfg(unix)]
pub(crate) async fn run_tun_mode(
    mut orchestrator: ChainOrchestrator,
    printer: tokio::task::JoinHandle<()>,
    extract_root: PathBuf,
    setup: TunSetupConfig,
    netd_socket: PathBuf,
    lan_port: Option<u16>,
    dns_config: Option<DnsConfig>,
) -> Result<(), CliError> {
    let Some(exit_addr) = orchestrator.exit_listen_addr() else {
        return Err(rollback_tun_start(
            orchestrator,
            printer,
            &extract_root,
            None,
            CliError::MissingExitListenAddr,
        )
        .await);
    };
    let tun_config = setup.tun_config(exit_addr);
    let interface_line = format!("{} ({})", setup.interface_name, setup.ipv4_cidr());

    // The blocking task owns the client until hosted DNS is switched
    // (when netd reports hosting) and the TUN is open; on a failure
    // it has already rolled its own half back (explicit DNS revert
    // when the open fails, nothing to close before the open), so
    // `None` here is correct — there is no client left to hand to
    // the rollback.
    let opened = match connect_netd_and_open_tun(&netd_socket, setup, exit_addr, dns_config).await {
        Ok(opened) => opened,
        Err(error) => {
            return Err(
                rollback_tun_start(orchestrator, printer, &extract_root, None, error).await,
            );
        }
    };
    let NetdTunOpened {
        client: netd_client,
        fd: tun_fd,
        dns_listen,
    } = opened;

    let speedometer = Speedometer::new();
    let (forwarder, lan_server) =
        match start_tun_data_plane(tun_fd, tun_config, &speedometer, lan_port, exit_addr).await {
            Ok(started) => started,
            Err(error) => {
                return Err(rollback_tun_start(
                    orchestrator,
                    printer,
                    &extract_root,
                    Some(netd_client),
                    error,
                )
                .await);
            }
        };
    let lan_addr = lan_server.as_ref().map(LocalProxyServer::local_addr);

    let (tun_shutdown_tx, tun_shutdown_rx) = watch::channel(false);
    let mut tun_task = tokio::spawn(forwarder.run(tun_shutdown_rx));
    let (lan_shutdown_tx, mut lan_task) = spawn_lan_proxy(lan_server);

    print_tun_banner(
        &interface_line,
        &netd_socket,
        exit_addr,
        dns_listen,
        lan_addr,
    );

    let telemetry_task = tokio::spawn(print_speedometer(speedometer));
    let outcome = wait_for_tun_shutdown(&mut tun_task, &mut lan_task).await;

    let (signal_result, tun_result, lan_result) = shutdown_tun_tasks(
        outcome,
        tun_shutdown_tx,
        tun_task,
        lan_task,
        lan_shutdown_tx,
        telemetry_task,
    )
    .await;

    close_netd_best_effort(netd_client).await;
    let disconnect_result = orchestrator.disconnect().await;
    printer.abort();
    await_aborted(printer).await;
    cleanup_dir(&extract_root);

    first_teardown_error([
        signal_result.map_err(|source| CliError::CtrlC { source }),
        tun_result,
        lan_result,
        disconnect_result.map_err(CliError::from),
    ])?;
    println!("disconnected");
    Ok(())
}

/// Prints the TUN-mode startup banner: the forwarding line, the
/// hosted-DNS line when netd switched DNS, the socket-protection
/// warning, and the LAN listener line when one was bound.
#[cfg(unix)]
fn print_tun_banner(
    interface_line: &str,
    netd_socket: &Path,
    exit_addr: SocketAddr,
    dns_listen: Option<SocketAddr>,
    lan_addr: Option<SocketAddr>,
) {
    println!(
        "TUN forwarding on {interface_line} via netd {} to exit hop {exit_addr}",
        netd_socket.display()
    );
    if let Some(listen_addr) = dns_listen {
        println!(
            "hosted DNS on {listen_addr} via corsax-netd tunnelled through SOCKS5 {exit_addr}"
        );
    }
    println!(
        "warning: plugin socket protection is not wired yet; if the exit plugin \
         reaches its server over a non-loopback address, bypass it with \
         --bypass-cidr <server>/32 or its traffic will enter the TUN"
    );
    if let Some(lan_addr) = lan_addr {
        println!(
            "local proxy listening on {lan_addr} forwarding to {exit_addr} \
             (LAN sharing enabled: any LAN host can use this proxy without authentication)"
        );
    }
}

/// Stops the TUN-mode data-plane tasks and reports their outcomes.
///
/// The TUN forwarder stops (and is awaited) before the caller closes
/// the device or tears the chain down: no packets may be read from a
/// device that is being destroyed, and plugins must not stop under
/// live traffic. A data plane that already ended on its own
/// contributes its stored outcome instead of a fresh shutdown. The
/// telemetry printer is aborted last, once traffic has stopped.
///
/// Returns the Ctrl+C result plus the TUN and LAN outcomes, in the
/// order `first_teardown_error` should consider them.
#[cfg(unix)]
async fn shutdown_tun_tasks(
    outcome: TunWaitOutcome,
    tun_shutdown_tx: watch::Sender<bool>,
    tun_task: tokio::task::JoinHandle<Result<(), corsax_net::TunError>>,
    lan_task: Option<tokio::task::JoinHandle<Result<(), corsax_net::ProxyError>>>,
    lan_shutdown_tx: Option<watch::Sender<bool>>,
    telemetry_task: tokio::task::JoinHandle<()>,
) -> (io::Result<()>, Result<(), CliError>, Result<(), CliError>) {
    let signal = outcome.signal;
    let tun_result = match outcome.tun {
        Some(result) => result,
        None => shutdown_tun(tun_shutdown_tx, tun_task).await,
    };
    let lan_result = match outcome.lan {
        Some(result) => result,
        None => match (lan_task, lan_shutdown_tx) {
            (Some(task), Some(shutdown_tx)) => shutdown_proxy(shutdown_tx, task).await,
            // No LAN listener was bound, so there is nothing to stop.
            // (A task without its sender cannot occur: they are built
            // together in `spawn_lan_proxy`.)
            _ => Ok(()),
        },
    };
    telemetry_task.abort();
    await_aborted(telemetry_task).await;
    (signal, tun_result, lan_result)
}

/// Hosted-DNS switch applied before `open_tun`, kept inside the
/// startup task so a failed open can put the daemon back exactly as
/// it was found (`SetDns` always carries a full config and path, so
/// the revert needs the snapshot taken before the switch). After a
/// successful open the daemon owns the lifecycle: it reverts the
/// path itself when the TUN is torn down.
#[cfg(unix)]
#[derive(Debug)]
struct NetdDnsApplied {
    /// Address the hosted DNS server listens on, from `Status`.
    listen_addr: SocketAddr,
    /// Hosted-DNS state from before the switch, restored verbatim
    /// when the TUN open fails.
    snapshot: corsax_net::NetdDnsStatus,
}

/// Everything TUN startup needs from `corsax-netd`, returned together
/// so the forwarder, rollback, and teardown paths cannot disagree
/// about which client owns the TUN.
#[cfg(unix)]
#[derive(Debug)]
struct NetdTunOpened {
    /// Client kept for the later `close_tun`.
    client: NetdClient,
    /// TUN descriptor handed over by `open_tun`.
    fd: OwnedFd,
    /// Hosted-DNS listen address, when the daemon reported hosting
    /// (for the startup banner; the daemon reverts the path itself
    /// on `close_tun`).
    dns_listen: Option<SocketAddr>,
}

/// Why the blocking netd startup task failed.
///
/// Kept separate from [`CliError`] so the task's return type stays
/// small; the async wrapper maps it onto the user-facing errors.
#[cfg(unix)]
#[derive(Debug)]
enum NetdOpenError {
    /// The daemon answered (or refused) with a netd error.
    Netd(corsax_net::NetdError),
    /// `--dns-config` was given but the daemon has no hosted DNS.
    DnsHostingDisabled,
    /// The daemon's active config cannot be tunnelled and no
    /// `--dns-config` override was given.
    IncompatibleDaemonDnsConfig,
    /// The daemon already owns an active TUN (another `up` session),
    /// so no hosted-DNS switch may be attempted.
    TunAlreadyActive,
}

#[cfg(unix)]
impl From<corsax_net::NetdError> for NetdOpenError {
    fn from(error: corsax_net::NetdError) -> Self {
        Self::Netd(error)
    }
}

/// Connects to `corsax-netd`, switches hosted DNS to the tunnelled
/// path (when the daemon reports hosting), and only then opens the
/// TUN.
///
/// The ordering is load-bearing and fail-closed at both ends.
/// `open_tun` publishes the TUN and arms the daemon's fwmark hook in
/// the same step; from that moment `Direct` DNS sockets are stamped
/// to bypass the tunnel, so switching to `Socks5` *after* the open
/// would leave a window where hosted queries egress directly past
/// the exit hop. Switching first is safe because the chain (and its
/// exit proxy) is already connected. Symmetrically, teardown does
/// *not* revert explicitly before `close_tun` — that would reopen
/// the same window while routes are still live; the daemon reverts
/// to `Direct` inside its close dispatch, after teardown, with the
/// mark already cleared. A failed `open_tun` after a successful
/// switch is the one case needing an explicit revert, done
/// best-effort in the task before returning: it restores the exact
/// pre-switch snapshot (`config` and upstream path), because the
/// switch is global and may have replaced state another component
/// set.
///
/// `NetdClient` is synchronous, so connect, `status`, `set_dns`,
/// and `open_tun` run as one blocking task instead of stalling an
/// async worker while the daemon answers.
///
/// # Errors
///
/// Returns [`CliError::Netd`] for connect/status/`set_dns`/open
/// failures, [`CliError::DnsHostingDisabled`] when `--dns-config`
/// was given but the daemon hosts no DNS,
/// [`CliError::IncompatibleDaemonDnsConfig`] when the daemon's own
/// active config cannot be tunnelled and no override was given,
/// [`CliError::TunAlreadyActive`] when another session already owns
/// the daemon's TUN, or [`CliError::NetdTask`] when the blocking
/// task itself fails to join.
#[cfg(unix)]
async fn connect_netd_and_open_tun(
    socket_path: &Path,
    setup: TunSetupConfig,
    exit_addr: SocketAddr,
    dns_config: Option<DnsConfig>,
) -> Result<NetdTunOpened, CliError> {
    let socket_path = socket_path.to_path_buf();
    let joined = tokio::task::spawn_blocking(move || {
        let mut client = NetdClient::connect(&socket_path)?;
        let dns_applied = wire_hosted_dns(&mut client, exit_addr, dns_config.as_ref())?;
        let fd = match client.open_tun(&setup) {
            Ok(fd) => fd,
            Err(error) => {
                if let Some(applied) = &dns_applied
                    && let Err(revert_error) = client.set_dns(
                        &applied.snapshot.config,
                        applied.snapshot.upstream_path,
                    )
                {
                    eprintln!(
                        "warning: failed to restore the pre-switch hosted DNS config after failed open_tun: {revert_error}"
                    );
                }
                return Err(NetdOpenError::Netd(error));
            }
        };
        Ok::<NetdTunOpened, NetdOpenError>(NetdTunOpened {
            client,
            fd,
            dns_listen: dns_applied.map(|applied| applied.listen_addr),
        })
    })
    .await;
    match joined {
        Ok(Ok(opened)) => Ok(opened),
        Ok(Err(NetdOpenError::DnsHostingDisabled)) => Err(CliError::DnsHostingDisabled),
        Ok(Err(NetdOpenError::IncompatibleDaemonDnsConfig)) => {
            Err(CliError::IncompatibleDaemonDnsConfig)
        }
        Ok(Err(NetdOpenError::TunAlreadyActive)) => Err(CliError::TunAlreadyActive),
        Ok(Err(NetdOpenError::Netd(error))) => Err(error.into()),
        Err(source) => Err(CliError::NetdTask { source }),
    }
}

/// Switches the hosted DNS server to `Socks5(exit_addr)`, when the
/// daemon reports hosting in `Status`.
///
/// `NetdClient::set_dns` always carries a full config, so the applied
/// config is the caller's `--dns-config` when given and otherwise
/// the daemon's active config from the same `Status` snapshot — the
/// switch then changes only the path, exactly like the daemon's own
/// revert keeps the applied config. Without hosting, a given
/// `user_config` is an error ([`NetdOpenError::DnsHostingDisabled`])
/// and no config is a plain `None`. A daemon config that cannot be
/// tunnelled (only `DoQ` qualifies: it was valid over `Direct` at
/// daemon startup) is rejected explicitly rather than failing
/// opaquely inside `set_dns`; a `--dns-config` override makes the
/// daemon's mode irrelevant because the user's config is validated
/// at load time. A daemon that already reports an active TUN is
/// refused before any `set_dns`: the switch is global, and moving it
/// under a live session would leak that session's DNS.
///
/// # Errors
///
/// Returns [`NetdOpenError`] for a failed status/`set_dns` exchange,
/// for `--dns-config` against a daemon without hosting, for an
/// untunnelable daemon config without an override, or for an
/// already-active TUN.
#[cfg(unix)]
fn wire_hosted_dns(
    client: &mut NetdClient,
    exit_addr: SocketAddr,
    user_config: Option<&DnsConfig>,
) -> Result<Option<NetdDnsApplied>, NetdOpenError> {
    let status = client.status()?;
    let Some(dns_status) = status.dns else {
        return if user_config.is_some() {
            Err(NetdOpenError::DnsHostingDisabled)
        } else {
            Ok(None)
        };
    };
    // A hosted-DNS switch is global (all clients share one server),
    // so it is only safe to move it while no other session owns a
    // TUN: `open_tun` would be refused right after, and the
    // incumbent's queries would then egress past its still-armed
    // fwmark bypass. The daemon additionally refuses a cross-client
    // switch atomically (`dns_in_use`), covering the race where a
    // TUN becomes active between this `Status` and the `SetDns`.
    if status.active {
        return Err(NetdOpenError::TunAlreadyActive);
    }
    if user_config.is_none() && matches!(dns_status.config.mode, DnsMode::DoQ) {
        return Err(NetdOpenError::IncompatibleDaemonDnsConfig);
    }
    let config = user_config
        .cloned()
        .unwrap_or_else(|| dns_status.config.clone());
    client.set_dns(&config, NetdDnsPath::Socks5(exit_addr))?;
    Ok(Some(NetdDnsApplied {
        listen_addr: dns_status.listen_addr,
        snapshot: dns_status,
    }))
}

/// Closes the TUN through `corsax-netd`, logging any failure instead
/// of returning it.
///
/// Deliberately *no* explicit hosted-DNS revert before the close:
/// while the TUN is still live, `Direct` DNS sockets are
/// fwmark-stamped to bypass it, so reverting first would reopen a
/// direct-egress window. The daemon reverts to `Direct` itself
/// inside its close dispatch — after TUN teardown, with the mark
/// cleared, still in the `Closing` state — which is the
/// fail-closed ordering. Teardown stays best-effort: the chain
/// disconnect that follows (and the daemon's own rollback when this
/// connection drops) still applies, and a close failure must not
/// mask the result the caller is already tearing down for.
#[cfg(unix)]
async fn close_netd_best_effort(mut client: NetdClient) {
    let joined = tokio::task::spawn_blocking(move || client.close_tun()).await;
    match joined {
        Ok(Ok(())) => {}
        Ok(Err(error)) => eprintln!("warning: failed to close TUN via corsax-netd: {error}"),
        Err(error) => eprintln!("warning: netd close task failed: {error}"),
    }
}

/// Rolls a failed TUN startup back and returns the original error:
/// closes the TUN when one was opened (the daemon reverts hosted
/// DNS as part of that close), then disconnects the chain and
/// cleans up the event printer and extraction directory.
#[cfg(unix)]
async fn rollback_tun_start(
    orchestrator: ChainOrchestrator,
    printer: tokio::task::JoinHandle<()>,
    extract_root: &Path,
    client: Option<NetdClient>,
    error: CliError,
) -> CliError {
    if let Some(client) = client {
        close_netd_best_effort(client).await;
    }
    disconnect_and_cleanup(
        orchestrator,
        printer,
        extract_root,
        "while rolling back TUN startup",
    )
    .await;
    error
}

/// Outcome of waiting for TUN-mode shutdown: the Ctrl+C result plus
/// the early outcome of whichever data-plane task ended first, so a
/// forwarder/listener failure surfaces immediately instead of waiting
/// for Ctrl+C.
#[cfg(unix)]
struct TunWaitOutcome {
    /// Ctrl+C listener result (`Ok(())` when a task ended first).
    signal: io::Result<()>,
    /// Early TUN forwarder outcome, when it ended first.
    tun: Option<Result<(), CliError>>,
    /// Early LAN listener outcome, when it ended first.
    lan: Option<Result<(), CliError>>,
}

/// Waits for Ctrl+C, the TUN forwarder task, or the LAN listener task,
/// whichever comes first.
///
/// A clean early exit from either task is abnormal (nobody sent a
/// shutdown signal yet) and is reported as an unexpected exit, mirroring
/// the local-proxy supervision.
#[cfg(unix)]
async fn wait_for_tun_shutdown(
    tun_task: &mut tokio::task::JoinHandle<Result<(), corsax_net::TunError>>,
    lan_task: &mut Option<tokio::task::JoinHandle<Result<(), corsax_net::ProxyError>>>,
) -> TunWaitOutcome {
    let mut outcome = TunWaitOutcome {
        signal: Ok(()),
        tun: None,
        lan: None,
    };
    outcome.signal = tokio::select! {
        // Biased so a Ctrl+C racing a simultaneous clean task exit
        // wins as a user-requested shutdown instead of surfacing as a
        // spurious unexpected exit; the finished task is still
        // shut down and awaited during teardown.
        biased;
        result = tokio::signal::ctrl_c() => result,
        joined = &mut *tun_task => {
            outcome.tun = Some(match joined {
                Ok(Ok(())) => Err(CliError::TunExited),
                Ok(Err(error)) => Err(error.into()),
                Err(source) => Err(CliError::TunTask { source }),
            });
            Ok(())
        }
        joined = await_optional_proxy_task(lan_task) => {
            outcome.lan = Some(match joined {
                Ok(Ok(())) => Err(CliError::ProxyExited),
                Ok(Err(error)) => Err(error.into()),
                Err(source) => Err(CliError::ProxyTask { source }),
            });
            Ok(())
        }
    };
    outcome
}

/// Awaits an optional proxy task, or waits forever when there is none
/// (so the TUN shutdown `select!` simply never takes that branch).
#[cfg(unix)]
async fn await_optional_proxy_task(
    task: &mut Option<tokio::task::JoinHandle<Result<(), corsax_net::ProxyError>>>,
) -> Result<Result<(), corsax_net::ProxyError>, tokio::task::JoinError> {
    match task {
        Some(task) => task.await,
        None => std::future::pending().await,
    }
}

/// Requests TUN forwarder shutdown and awaits its run task.
///
/// # Errors
///
/// Returns the TUN error when packet I/O failed, or
/// [`CliError::TunTask`] when the forwarder task itself failed to join.
#[cfg(unix)]
async fn shutdown_tun(
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), corsax_net::TunError>>,
) -> Result<(), CliError> {
    // A send failure means the receiver is gone because the forwarder
    // already stopped; the task outcome awaited below is authoritative.
    if let Err(error) = shutdown_tx.send(true) {
        eprintln!("warning: TUN forwarder already stopped: {error}");
    }
    match task.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.into()),
        Err(source) => Err(CliError::TunTask { source }),
    }
}
