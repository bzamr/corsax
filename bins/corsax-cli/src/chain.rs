//! Chain startup, local/system-proxy `up` lifecycle, and shared teardown.

use std::env;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::id;
use std::time::Duration;

use corsax_core::{
    ChainOrchestrator, CorsaxEvent, EventBus, HopCommand, TrustStore, VerifiedPlugin,
};
use corsax_domain::{ConnectionChain, HopConfig, TunnelMode};
use corsax_net::{LocalProxyConfig, LocalProxyServer, Speedometer};
use tokio::sync::{broadcast, watch};

use crate::cli::{CliError, UpRequest};
use crate::config::{
    ModeFlags, ResolvedListen, ResolvedUp, apply_lan_share, load_hop_params, resolve_up_options,
};
use crate::keys::load_trust_store;
use crate::output::{format_event, format_telemetry};
#[cfg(unix)]
use crate::tun_mode::run_tun_mode;

/// Interval between printed [`Speedometer`] telemetry snapshots.
///
/// One second matches the sampling cadence the speedometer documents for
/// stable throughput rates.
const SPEEDOMETER_INTERVAL: Duration = Duration::from_secs(1);

/// Implements `up`: verifies, extracts, and starts the plugin chain.
///
/// Hop configs, listen/mode options, and (in TUN mode) the TUN setup
/// are validated before any bundle is verified, so a bad config fails
/// loudly without starting anything. Live [`CorsaxEvent`]s are printed
/// from a spawned task subscribed before connecting. After the chain
/// connects, the resolved mode exposes it: `local-proxy` and
/// `system-proxy` forward from a [`LocalProxyServer`] listener, while
/// `tun` opens a TUN device through `corsax-netd` and runs a TUN
/// forwarder (see `run_tun_mode`). Both meter into a shared
/// [`Speedometer`] whose snapshots are printed every second. Ctrl+C
/// shuts the data plane down first and only then disconnects the
/// chain.
///
/// # Errors
///
/// Returns the config, listen-option, mode, or TUN-setup error when
/// one is invalid, the verification error when a bundle is rejected,
/// the orchestrator error when the chain fails to start or stop, or
/// the data-plane error (local proxy, `corsax-netd`, or TUN forwarder)
/// when it cannot start or fails while running.
pub(crate) async fn up(request: UpRequest) -> Result<(), CliError> {
    let UpRequest {
        plugin: plugin_paths,
        pubkey: pubkey_path,
        config: config_paths,
        hop_config: hop_config_specs,
        listen,
        lan_port,
        mode,
        netd_socket,
        tun_name,
        tun_cidr,
        fwmark,
        bypass_cidr,
        dns_config,
    } = request;
    if plugin_paths.is_empty() {
        return Err(CliError::EmptyPluginList);
    }
    // Fail fast on user-supplied config and listen/mode/TUN options:
    // neither a rejected bundle nor a started plugin should be needed
    // to surface a typo in a config path, JSON document, hop index,
    // or address. Resolving TUN mode also builds and validates the
    // full TUN setup config here (Unix), before verification.
    let hop_params = load_hop_params(&config_paths, &hop_config_specs, plugin_paths.len())?;
    let resolved_up = resolve_up_options(ModeFlags {
        mode,
        listen,
        lan_port,
        netd_socket,
        tun_name,
        tun_cidr,
        fwmark,
        bypass_cidr,
        dns_config,
    })?;
    // Descriptor handoff from `corsax-netd` is Unix-only; every other
    // TUN validation above is portable and has already run by now.
    #[cfg(not(unix))]
    if matches!(resolved_up, ResolvedUp::Tun { .. }) {
        return Err(CliError::UnsupportedTunPlatform);
    }

    let (chain, commands, extract_root) = prepare_chain(&plugin_paths, &pubkey_path, hop_params)?;

    let event_bus = EventBus::new();
    let mut events = event_bus.subscribe();
    let printer = tokio::spawn(async move { print_events(&mut events).await });

    let mut orchestrator = ChainOrchestrator::new(event_bus, extract_root.join("data"));
    if let Err(error) = orchestrator.connect(&chain, &commands).await {
        printer.abort();
        await_aborted(printer).await;
        cleanup_dir(&extract_root);
        return Err(error.into());
    }
    println!("connected; press Ctrl+C to disconnect");

    match resolved_up {
        ResolvedUp::Proxy {
            tunnel_mode,
            listen: resolved_listen,
        } => {
            run_proxy_mode(
                orchestrator,
                printer,
                extract_root,
                tunnel_mode,
                &resolved_listen,
            )
            .await
        }
        #[cfg(unix)]
        ResolvedUp::Tun {
            options,
            lan_port,
            setup,
        } => {
            run_tun_mode(
                orchestrator,
                printer,
                extract_root,
                setup,
                options.netd_socket,
                lan_port,
                options.dns_config,
            )
            .await
        }
        #[cfg(not(unix))]
        ResolvedUp::Tun { .. } => Err(CliError::UnsupportedTunPlatform),
    }
}

/// Verifies every bundle, extracts its entrypoint, and builds the
/// chain plus launch commands `up` then connects.
///
/// Every bundle is verified before anything is extracted, so a
/// rejected bundle leaves no extracted files behind; a failed
/// extraction cleans the partial tree up before returning.
///
/// # Errors
///
/// Returns [`CliError::Verify`] for a rejected bundle or unreadable
/// key, or the extraction error for a bundle whose entrypoint cannot
/// be unpacked.
fn prepare_chain(
    plugin_paths: &[PathBuf],
    pubkey_path: &Path,
    hop_params: Vec<serde_json::Value>,
) -> Result<(ConnectionChain, Vec<HopCommand>, PathBuf), CliError> {
    let trust_store = load_trust_store(pubkey_path)?;
    let verified_plugins = verify_plugins(&trust_store, plugin_paths)?;

    let extract_root = env::temp_dir().join(format!("corsax-cli-up-{}", id()));
    let mut hops = Vec::with_capacity(verified_plugins.len());
    let mut commands = Vec::with_capacity(verified_plugins.len());
    for (index, (verified, params)) in verified_plugins.iter().zip(hop_params).enumerate() {
        let dest_dir = extract_root.join(format!("hop-{}", index + 1));
        let program = match verified.extract_entrypoint(&dest_dir) {
            Ok(program) => program,
            Err(error) => {
                cleanup_dir(&extract_root);
                return Err(error.into());
            }
        };
        println!(
            "extracted {} -> {}",
            verified.manifest.id,
            program.display()
        );

        let mut hop = HopConfig::default();
        hop.hop_id = format!("{}-{}", verified.manifest.id, index + 1);
        hop.plugin_id.clone_from(&verified.manifest.id);
        hop.params = params;
        hops.push(hop);
        commands.push(HopCommand::new(program));
    }

    let mut chain = ConnectionChain::default();
    chain.hops = hops;
    Ok((chain, commands, extract_root))
}

/// Runs the connected chain behind a local proxy listener until Ctrl+C
/// or listener failure.
///
/// The chain is up but unusable without its proxy endpoint, so a bind
/// failure disconnects it again rather than leaving plugins running
/// without a way to reach them. During the run, the proxy ending on
/// its own is treated as an error: user traffic would otherwise
/// blackhole silently until Ctrl+C.
///
/// # Errors
///
/// Returns the proxy bind/run error, the Ctrl+C listener error, or the
/// orchestrator disconnect error, whichever teardown fails first.
async fn run_proxy_mode(
    mut orchestrator: ChainOrchestrator,
    printer: tokio::task::JoinHandle<()>,
    extract_root: PathBuf,
    tunnel_mode: TunnelMode,
    resolved_listen: &ResolvedListen,
) -> Result<(), CliError> {
    let speedometer = Speedometer::new();
    let (server, exit_addr) = match bind_local_proxy(
        &orchestrator,
        tunnel_mode,
        resolved_listen,
        speedometer.clone(),
    )
    .await
    {
        Ok(bound) => bound,
        Err(error) => {
            disconnect_and_cleanup(
                orchestrator,
                printer,
                &extract_root,
                "after proxy startup failure",
            )
            .await;
            return Err(error);
        }
    };
    let local_addr = server.local_addr();
    let lan_note = if matches!(resolved_listen, ResolvedListen::Lan(_)) {
        " (LAN sharing enabled: any LAN host can use this proxy without authentication)"
    } else {
        ""
    };
    println!("local proxy listening on {local_addr} forwarding to {exit_addr}{lan_note}");

    let (proxy_shutdown_tx, proxy_shutdown_rx) = watch::channel(false);
    let mut proxy_task = tokio::spawn(server.run(proxy_shutdown_rx));
    let telemetry_task = tokio::spawn(print_speedometer(speedometer));

    let (signal_result, early_proxy_result) = wait_for_shutdown(&mut proxy_task).await;

    // Stop accepting and relaying user traffic before tearing the
    // chain down: plugins must not be stopped under a live proxy. If
    // the proxy already ended on its own, its outcome is the result.
    let proxy_result = match early_proxy_result {
        Some(result) => result,
        None => shutdown_proxy(proxy_shutdown_tx, proxy_task).await,
    };
    telemetry_task.abort();
    await_aborted(telemetry_task).await;

    let disconnect_result = orchestrator.disconnect().await;
    printer.abort();
    await_aborted(printer).await;
    cleanup_dir(&extract_root);

    first_teardown_error([
        signal_result.map_err(|source| CliError::CtrlC { source }),
        proxy_result,
        disconnect_result.map_err(CliError::from),
    ])?;
    println!("disconnected");
    Ok(())
}

/// Verifies every bundle before anything is extracted, so a rejected
/// bundle leaves no extracted files behind.
///
/// # Errors
///
/// Returns [`CliError::Verify`] for the first bundle the trust store
/// rejects.
fn verify_plugins(
    trust_store: &TrustStore,
    plugin_paths: &[PathBuf],
) -> Result<Vec<VerifiedPlugin>, CliError> {
    let mut verified_plugins = Vec::with_capacity(plugin_paths.len());
    for plugin_path in plugin_paths {
        let verified = trust_store.verify_path(plugin_path)?;
        println!(
            "verified {} (id {})",
            plugin_path.display(),
            verified.manifest.id
        );
        verified_plugins.push(verified);
    }
    Ok(verified_plugins)
}

/// Waits for Ctrl+C or for the proxy task to end on its own, whichever
/// comes first.
///
/// Watching the proxy matters: if the listener dies on its own (its
/// only error path is an accept failure), user traffic would otherwise
/// blackhole silently until Ctrl+C. A clean early exit is also abnormal
/// here because nobody has sent the shutdown signal yet.
///
/// Returns the Ctrl+C result (`Ok(())` when the proxy ended first, so
/// teardown follows the same path) alongside the early proxy outcome,
/// if any.
async fn wait_for_shutdown(
    proxy_task: &mut tokio::task::JoinHandle<Result<(), corsax_net::ProxyError>>,
) -> (io::Result<()>, Option<Result<(), CliError>>) {
    let mut early_proxy_result: Option<Result<(), CliError>> = None;
    let signal_result = tokio::select! {
        // Biased so a Ctrl+C racing a simultaneous clean proxy exit
        // wins as a user-requested shutdown instead of surfacing as a
        // spurious unexpected exit; the finished task is still
        // awaited during teardown.
        biased;
        result = tokio::signal::ctrl_c() => result,
        outcome = &mut *proxy_task => {
            early_proxy_result = Some(match outcome {
                Ok(Ok(())) => Err(CliError::ProxyExited),
                Ok(Err(error)) => Err(error.into()),
                Err(source) => Err(CliError::ProxyTask { source }),
            });
            Ok(())
        }
    };
    (signal_result, early_proxy_result)
}

/// Binds the local proxy forwarding to the orchestrator's exit hop.
///
/// The exit hop is the active local endpoint the orchestrator reports
/// after `connect`; user traffic accepted by the proxy is relayed to it
/// and metered into `speedometer`.
///
/// # Errors
///
/// Returns [`CliError::MissingExitListenAddr`] when the orchestrator
/// reports no exit endpoint, or the proxy bind error.
async fn bind_local_proxy(
    orchestrator: &ChainOrchestrator,
    tunnel_mode: TunnelMode,
    resolved_listen: &ResolvedListen,
    speedometer: Speedometer,
) -> Result<(LocalProxyServer, SocketAddr), CliError> {
    let exit_addr = orchestrator
        .exit_listen_addr()
        .ok_or(CliError::MissingExitListenAddr)?;
    let mut config = LocalProxyConfig::new(tunnel_mode, exit_addr);
    match *resolved_listen {
        ResolvedListen::Loopback(port) => {
            config.listen_port = port;
        }
        ResolvedListen::Lan(port) => apply_lan_share(&mut config, port),
    }
    let server = LocalProxyServer::bind_with_speedometer(config, speedometer).await?;
    Ok((server, exit_addr))
}

/// Disconnects the chain and stops the event printer and extraction
/// cleanup, warning (never failing) when the disconnect itself fails:
/// callers use this while already handling a startup failure whose
/// error is the one being returned.
pub(crate) async fn disconnect_and_cleanup(
    mut orchestrator: ChainOrchestrator,
    printer: tokio::task::JoinHandle<()>,
    extract_root: &Path,
    context: &str,
) {
    if let Err(disconnect_error) = orchestrator.disconnect().await {
        eprintln!("warning: failed to disconnect chain {context}: {disconnect_error}");
    }
    printer.abort();
    await_aborted(printer).await;
    cleanup_dir(extract_root);
}

/// Prints one speedometer snapshot per [`SPEEDOMETER_INTERVAL`] until aborted.
pub(crate) async fn print_speedometer(speedometer: Speedometer) {
    loop {
        tokio::time::sleep(SPEEDOMETER_INTERVAL).await;
        println!("{}", format_telemetry(&speedometer.snapshot()));
    }
}

/// Picks the first teardown failure, reporting any others on stderr.
///
/// Teardown steps always all run (data-plane shutdown, telemetry stop,
/// chain disconnect); this keeps their error reporting lossless
/// instead of dropping every failure after the first `?`.
///
/// # Errors
///
/// Returns the first of the given results that failed, if any.
pub(crate) fn first_teardown_error(
    results: impl IntoIterator<Item = Result<(), CliError>>,
) -> Result<(), CliError> {
    let mut errors = results.into_iter().filter_map(Result::err);
    match errors.next() {
        None => Ok(()),
        Some(first) => {
            for additional in errors {
                eprintln!("additional teardown error: {additional}");
            }
            Err(first)
        }
    }
}

/// Requests proxy shutdown and awaits its run task.
///
/// # Errors
///
/// Returns the proxy error when accepting failed, or
/// [`CliError::ProxyTask`] when the proxy task itself failed to join.
pub(crate) async fn shutdown_proxy(
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), corsax_net::ProxyError>>,
) -> Result<(), CliError> {
    // A send failure means the receiver is gone because the proxy
    // already stopped; the task outcome awaited below is authoritative.
    if let Err(error) = shutdown_tx.send(true) {
        eprintln!("warning: local proxy already stopped: {error}");
    }
    match task.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.into()),
        Err(source) => Err(CliError::ProxyTask { source }),
    }
}

/// Prints event-bus events until the bus closes.
async fn print_events(events: &mut broadcast::Receiver<CorsaxEvent>) {
    loop {
        match events.recv().await {
            Ok(event) => println!("{}", format_event(&event)),
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                println!("event bus lagged; skipped {skipped} events");
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

/// Awaits a background task that was aborted on purpose, ignoring its
/// expected cancellation error explicitly.
pub(crate) async fn await_aborted(task: tokio::task::JoinHandle<()>) {
    match task.await {
        Ok(()) => {}
        Err(error) if error.is_cancelled() => {}
        Err(error) => eprintln!("warning: background task failed: {error}"),
    }
}

/// Removes a temporary extraction directory, warning on failure rather
/// than masking the operation's real result.
pub(crate) fn cleanup_dir(path: &Path) {
    match fs::remove_dir_all(path) {
        Ok(()) => {}
        Err(error) => eprintln!("warning: failed to remove {}: {error}", path.display()),
    }
}
