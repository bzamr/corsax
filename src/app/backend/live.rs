//! Live backend: a worker on its own tokio runtime owns the chain
//! orchestrator, the data plane (local proxy or netd TUN forwarder), and
//! the speedometer. The UI thread only sends commands and applies the
//! events the worker streams back, so plugin handshakes and proxy/TUN
//! I/O never stall a binding.
//!
//! Lifecycle mirrors `corsax-cli up`: verify every bundle before
//! extracting anything, connect the chain, then expose it through the
//! selected mode. TUN mode (Unix) switches the daemon's hosted DNS to
//! the tunnelled path *before* opening the TUN and relies on the daemon
//! reverting it on close — reverting first would reopen a direct-egress
//! window while routes are live. Teardown always runs data-plane-first,
//! then netd close, then chain disconnect, in that order.

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use corsax_core::{ChainOrchestrator, CorsaxEvent, EventBus, HopCommand, TrustStore};
use corsax_domain::{
    ConnectionChain, ConnectionState, DnsConfig, DnsMode, HopConfig, LogLevel, TelemetrySnapshot,
    TunnelMode,
};
use corsax_net::{LocalProxyConfig, LocalProxyServer, Speedometer};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::app::backend::{
    BackendController, BackendError, BackendKind, ConnectRequest, DiagRequest, HopSnapshot,
};
use crate::app::store::AppStore;

/// Telemetry sampling cadence while connected (the speedometer's
/// documented one-second stability note, quartered for a lively hero).
const TICK: Duration = Duration::from_millis(250);
/// Length of a raw Ed25519 verifying key file.
const KEY_LENGTH: usize = 32;
/// Counter keeping extraction roots unique within one process.
static EXTRACT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Commands from the UI thread to the worker loop.
enum LiveCommand {
    /// Start a chain and its data plane. Boxed: the request is by far
    /// the largest command payload.
    Connect(Box<ConnectRequest>),
    /// Tear everything down in reverse order.
    Disconnect,
    /// Verify one hop draft's bundle.
    Verify {
        /// Draft identity to report back against.
        hop_id: u64,
        /// `.cxp` bundle path.
        bundle_path: String,
        /// Verifying key path.
        pubkey_path: String,
    },
    /// Run exit-IP and DNS probes.
    Diag(DiagRequest),
}

/// Events from the worker loop back to the UI thread, applied to the
/// store by the pump task.
enum UiEvent {
    /// Connection lifecycle changed.
    State(ConnectionState),
    /// Fresh throughput snapshot.
    Telemetry(TelemetrySnapshot),
    /// A log record to append.
    Log(LogLevel, String, String),
    /// A hop verified successfully.
    HopVerified {
        /// Draft identity.
        hop_id: u64,
        /// Plugin identifier from the manifest.
        plugin_id: String,
        /// Manifest `config_schema` as JSON text.
        schema_json: String,
        /// Short human note (name and version).
        note: String,
    },
    /// A hop verification failed.
    HopVerifyFailed {
        /// Draft identity.
        hop_id: u64,
        /// Why.
        message: String,
    },
    /// Diagnostics finished with clean result lines.
    DiagFinished(Vec<String>),
    /// The bound local proxy address while connected (for the hero).
    ProxyAddr(Option<SocketAddr>),
}

/// The live backend facade. Holds the command sender and the worker
/// runtime: field drop order closes the channel first (ending the
/// worker loop, whose last act is teardown), then drops the runtime,
/// which waits for the worker tasks to finish. Declared in that order
/// deliberately — do not reorder or leak the runtime.
#[non_exhaustive]
pub struct LiveBackend {
    commands: mpsc::UnboundedSender<LiveCommand>,
    #[expect(
        dead_code,
        reason = "held only for its drop: dropping it after the channel waits for the worker"
    )]
    runtime: Option<tokio::runtime::Runtime>,
}

impl LiveBackend {
    /// Starts the worker runtime and the event pump that applies worker
    /// events to `store`. Call from the root component body.
    #[must_use]
    pub fn new(store: &AppStore) -> Self {
        let (command_tx, command_rx) = mpsc::unbounded_channel::<LiveCommand>();
        let (event_tx, mut event_rx) = mpsc::unbounded_channel::<UiEvent>();
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => {
                let worker = Worker::new(event_tx);
                runtime.spawn(worker.run(command_rx));
                Some(runtime)
            }
            Err(error) => {
                store.append_log(
                    LogLevel::Error,
                    "live",
                    format!("cannot start backend runtime: {error}"),
                );
                drop(command_rx);
                None
            }
        };
        let pump_store = *store;
        nsh_core::prelude::spawn(async move {
            while let Some(event) = event_rx.recv().await {
                apply_event(&pump_store, event);
            }
        });
        Self {
            commands: command_tx,
            runtime,
        }
    }

    /// Sends a command, surfacing a dead worker in the log sheet and
    /// in the surface that was waiting on the answer (diag lines, hop
    /// status, or the connection state).
    fn send(&self, store: &AppStore, command: LiveCommand) {
        // What to report, decided before the send consumes the command.
        let waiting_hop = match &command {
            LiveCommand::Verify { hop_id, .. } => Some(*hop_id),
            LiveCommand::Connect(_) | LiveCommand::Disconnect | LiveCommand::Diag(_) => None,
        };
        let is_diag = matches!(command, LiveCommand::Diag(_));
        let is_connect = matches!(command, LiveCommand::Connect(_));
        if self.commands.send(command).is_ok() {
            return;
        }
        store.append_log(LogLevel::Error, "live", "backend worker stopped");
        if let Some(hop_id) = waiting_hop {
            store.set_hop_status(hop_id, "backend worker stopped");
        } else if is_diag {
            store.finish_diag(vec![
                "Diagnostics failed: backend worker stopped".to_owned(),
            ]);
        } else if is_connect {
            store.set_connection(ConnectionState::Error("backend worker stopped".to_owned()));
        }
    }
}

impl BackendController for LiveBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Live
    }

    fn connect(&self, store: &AppStore, request: ConnectRequest) {
        store.append_log(
            LogLevel::Info,
            "live",
            format!(
                "connecting {} hop(s) via {:?}",
                request.hops.len(),
                request.mode
            ),
        );
        self.send(store, LiveCommand::Connect(Box::new(request)));
    }

    fn disconnect(&self, store: &AppStore) {
        self.send(store, LiveCommand::Disconnect);
    }

    fn verify_hop(&self, store: &AppStore, hop_id: u64) {
        let Some(hop) = store.hop(hop_id) else {
            return;
        };
        self.send(
            store,
            LiveCommand::Verify {
                hop_id,
                bundle_path: hop.bundle_path.clone(),
                pubkey_path: hop.pubkey_path.clone(),
            },
        );
    }

    fn run_diag(&self, store: &AppStore, request: DiagRequest) {
        self.send(store, LiveCommand::Diag(request));
    }
}

/// Applies one worker event to the store. Runs on the engine thread.
fn apply_event(store: &AppStore, event: UiEvent) {
    match event {
        UiEvent::State(state) => store.set_connection(state),
        UiEvent::Telemetry(snapshot) => store.telemetry.set(snapshot),
        UiEvent::Log(level, target, message) => store.append_log(level, &target, message),
        UiEvent::HopVerified {
            hop_id,
            plugin_id,
            schema_json,
            note,
        } => {
            store.finish_hop_verify(hop_id, &plugin_id, &schema_json, &note);
            store.append_log(
                LogLevel::Info,
                "plugins",
                format!("verified {plugin_id} ({note})"),
            );
        }
        UiEvent::HopVerifyFailed { hop_id, message } => {
            store.set_hop_status(hop_id, message.clone());
            store.append_log(LogLevel::Error, "plugins", message);
        }
        UiEvent::DiagFinished(lines) => store.finish_diag(lines),
        UiEvent::ProxyAddr(addr) => store.proxy_addr.set(addr),
    }
}

/// A running listener/forwarder paired with its shutdown sender.
type ProxyPair = (
    watch::Sender<bool>,
    JoinHandle<Result<(), corsax_net::ProxyError>>,
);
/// A running TUN forwarder paired with its shutdown sender.
#[cfg(unix)]
type TunPair = (
    watch::Sender<bool>,
    JoinHandle<Result<(), corsax_net::TunError>>,
);

/// Everything the worker owns while a connection is up.
struct Worker {
    /// Events back to the UI pump.
    events: mpsc::UnboundedSender<UiEvent>,
    /// Hull of the connected chain, when up.
    orchestrator: Option<ChainOrchestrator>,
    /// Extraction root of the running bundles, removed on teardown.
    extract_root: Option<PathBuf>,
    /// `EventBus` bridge task forwarding orchestrator/plugin events.
    bridge: Option<JoinHandle<()>>,
    /// Whether the local speedometer (not plugin telemetry) is authoritative.
    meter_active: Arc<AtomicBool>,
    /// Shared meter for the proxy/TUN data plane.
    speedometer: Speedometer,
    /// Exit hop address while connected.
    exit_addr: Option<SocketAddr>,
    /// Proxy listener shutdown sender and task.
    proxy: Option<ProxyPair>,
    /// LAN listener in TUN mode (same shape as the proxy pair).
    lan_proxy: Option<ProxyPair>,
    /// TUN forwarder shutdown sender and task.
    #[cfg(unix)]
    tun: Option<TunPair>,
    /// Open netd client owning the TUN, while TUN mode is up.
    #[cfg(unix)]
    netd: Option<corsax_net::NetdClient>,
    /// Running diagnostics task (probes must not block the command loop).
    diag_task: Option<JoinHandle<()>>,
}

impl Worker {
    /// Creates an idle worker.
    fn new(events: mpsc::UnboundedSender<UiEvent>) -> Self {
        Self {
            events,
            orchestrator: None,
            extract_root: None,
            bridge: None,
            meter_active: Arc::new(AtomicBool::new(false)),
            speedometer: Speedometer::new(),
            exit_addr: None,
            proxy: None,
            lan_proxy: None,
            #[cfg(unix)]
            tun: None,
            #[cfg(unix)]
            netd: None,
            diag_task: None,
        }
    }

    /// Sends an event, ignoring a closed UI pump (app shutting down).
    fn emit(&self, event: UiEvent) {
        let _sent = self.events.send(event);
    }

    /// Logs one line into the UI log sheet.
    fn log(&self, level: LogLevel, target: &str, message: impl Into<String>) {
        self.emit(UiEvent::Log(level, target.to_owned(), message.into()));
    }

    /// Whether a connection (chain plus data plane) is up.
    fn connected(&self) -> bool {
        self.orchestrator.is_some() && self.exit_addr.is_some()
    }

    /// The command loop: commands, plus a telemetry tick while connected.
    async fn run(mut self, mut commands: mpsc::UnboundedReceiver<LiveCommand>) {
        let mut tick = tokio::time::interval(TICK);
        tick.tick().await;
        loop {
            tokio::select! {
                command = commands.recv() => {
                    match command {
                        None => break,
                        Some(LiveCommand::Connect(request)) => self.connect(*request).await,
                        Some(LiveCommand::Disconnect) => self.teardown().await,
                        Some(LiveCommand::Verify { hop_id, bundle_path, pubkey_path }) => {
                            self.verify(hop_id, bundle_path, pubkey_path).await;
                        }
                        Some(LiveCommand::Diag(request)) => self.start_diag(request),
                    }
                }
                _ = tick.tick(), if self.connected() => {
                    self.on_tick().await;
                }
            }
        }
        self.teardown().await;
    }

    /// Verifies and extracts every bundle, then connects the chain and
    /// starts the selected data plane. Any failure after the chain came
    /// up rolls everything back and reports `Error`.
    async fn connect(&mut self, request: ConnectRequest) {
        if self.connected() {
            self.log(
                LogLevel::Warn,
                "live",
                "already connected; disconnect first",
            );
            return;
        }
        // Verification/extraction can take a moment; show Connecting
        // now (the orchestrator publishes it again at chain start).
        self.emit(UiEvent::State(ConnectionState::Connecting));
        let extract_root = match extraction_root() {
            Ok(root) => root,
            Err(error) => {
                self.log(LogLevel::Error, "live", error.to_string());
                self.emit(UiEvent::State(ConnectionState::Error(error.to_string())));
                return;
            }
        };
        let (chain, commands) = match prepare_chain(&request.hops, &extract_root).await {
            Ok(prepared) => prepared,
            Err(error) => {
                self.log(LogLevel::Error, "plugins", error.to_string());
                self.emit(UiEvent::State(ConnectionState::Error(error.to_string())));
                if let Err(cleanup) = remove_tree(&extract_root).await {
                    self.log(
                        LogLevel::Warn,
                        "live",
                        format!("cleanup of {} failed: {cleanup}", extract_root.display()),
                    );
                }
                return;
            }
        };

        let bus = EventBus::new();
        let mut orchestrator = ChainOrchestrator::new(bus.clone(), extract_root.join("data"));
        self.bridge = Some(spawn_bridge(
            &bus,
            self.events.clone(),
            Arc::clone(&self.meter_active),
        ));
        self.extract_root = Some(extract_root);

        if let Err(error) = orchestrator.connect(&chain, &commands).await {
            self.log(LogLevel::Error, "chain", error.to_string());
            self.abort_bridge().await;
            self.cleanup_extract().await;
            // The orchestrator also published Error over the bus, but
            // aborting the bridge can drop that queued event; emit the
            // terminal state explicitly so the UI never sticks.
            self.emit(UiEvent::State(ConnectionState::Error(error.to_string())));
            return;
        }
        let Some(exit_addr) = orchestrator.exit_listen_addr() else {
            self.log(
                LogLevel::Error,
                "chain",
                "chain reported no exit listen address",
            );
            self.orchestrator = Some(orchestrator);
            self.teardown().await;
            self.emit(UiEvent::State(ConnectionState::Error(
                "chain reported no exit listen address".to_owned(),
            )));
            return;
        };
        self.orchestrator = Some(orchestrator);
        self.exit_addr = Some(exit_addr);
        self.speedometer = Speedometer::new();

        let started = match request.mode {
            TunnelMode::LocalProxy | TunnelMode::SystemProxy => {
                self.start_proxy(&request, exit_addr).await
            }
            TunnelMode::Tun => self.start_tun(&request, exit_addr).await,
            _ => Err(BackendError::Message(format!(
                "unknown tunnel mode {:?}",
                request.mode
            ))),
        };
        match started {
            Ok(()) => {
                self.meter_active.store(true, Ordering::SeqCst);
                self.log(
                    LogLevel::Info,
                    "live",
                    format!("connected via {:?} through {exit_addr}", request.mode),
                );
            }
            Err(error) => {
                self.log(LogLevel::Error, "live", error.to_string());
                self.teardown().await;
                self.emit(UiEvent::State(ConnectionState::Error(error.to_string())));
            }
        }
    }

    /// Binds the local proxy listener for the proxy modes.
    async fn start_proxy(
        &mut self,
        request: &ConnectRequest,
        exit_addr: SocketAddr,
    ) -> Result<(), BackendError> {
        let settings = &request.settings;
        let mut config = LocalProxyConfig::new(request.mode, exit_addr);
        config.listen_port = request.listen_port;
        if settings.lan_share {
            config.lan_share.enabled = true;
            config.lan_share.listen_port = request.listen_port;
        }
        let server =
            LocalProxyServer::bind_with_speedometer(config, self.speedometer.clone()).await?;
        let local = server.local_addr();
        if matches!(request.mode, TunnelMode::SystemProxy) {
            self.log(
                LogLevel::Info,
                "live",
                "system-proxy listener bound; point the OS proxy at it (this build does not change OS settings)",
            );
        }
        self.log(
            LogLevel::Info,
            "live",
            format!("local proxy listening on {local}"),
        );
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        self.proxy = Some((shutdown_tx, tokio::spawn(server.run(shutdown_rx))));
        self.emit(UiEvent::ProxyAddr(Some(local)));
        Ok(())
    }

    /// Opens the TUN through `corsax-netd` and runs the forwarder.
    #[cfg(unix)]
    async fn start_tun(
        &mut self,
        request: &ConnectRequest,
        exit_addr: SocketAddr,
    ) -> Result<(), BackendError> {
        let settings = &request.settings;
        let setup = settings.tun_setup().map_err(BackendError::Message)?;
        let socket_path = settings.netd_socket_path();
        let user_dns = settings
            .dns_config()
            .ok()
            .filter(|dns| !matches!(dns.mode, DnsMode::System));
        let setup_for_task = setup.clone();
        let opened = tokio::task::spawn_blocking(move || {
            open_netd_tun(&socket_path, &setup_for_task, exit_addr, user_dns.as_ref())
        })
        .await
        .map_err(|error| BackendError::Message(format!("netd task failed: {error}")))?;
        let opened = opened?;
        self.netd = Some(opened.client);
        let forwarder = corsax_net::TunForwarder::from_owned_fd_with_speedometer(
            opened.fd,
            setup.tun_config(exit_addr),
            self.speedometer.clone(),
        )
        .map_err(BackendError::Tun)?;
        if let Some(listen) = opened.dns_listen {
            self.log(
                LogLevel::Info,
                "live",
                format!("hosted DNS on {listen} tunnelled through {exit_addr}"),
            );
        }
        self.log(
            LogLevel::Warn,
            "live",
            "plugin socket protection is not wired yet; bypass a non-loopback exit server with a bypass CIDR in Settings",
        );
        // Bind the optional LAN listener before spawning the TUN task,
        // mirroring the CLI: a bind failure drops the unspawned
        // forwarder (closing the fd) before netd is closed in rollback.
        let lan_server = if settings.lan_share {
            let mut config = LocalProxyConfig::new(TunnelMode::Tun, exit_addr);
            config.listen_port = request.listen_port;
            config.lan_share.enabled = true;
            config.lan_share.listen_port = request.listen_port;
            Some(LocalProxyServer::bind_with_speedometer(config, self.speedometer.clone()).await?)
        } else {
            None
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        self.tun = Some((shutdown_tx, tokio::spawn(forwarder.run(shutdown_rx))));
        if let Some(server) = lan_server {
            let local = server.local_addr();
            self.log(
                LogLevel::Info,
                "live",
                format!("LAN proxy listening on {local}"),
            );
            self.emit(UiEvent::ProxyAddr(Some(local)));
            let (tx, rx) = watch::channel(false);
            self.lan_proxy = Some((tx, tokio::spawn(server.run(rx))));
        }
        Ok(())
    }

    /// TUN mode off Unix: the request builder already rejects it, so
    /// this only guards a hand-built request.
    #[cfg(not(unix))]
    async fn start_tun(
        &mut self,
        _request: &ConnectRequest,
        _exit_addr: SocketAddr,
    ) -> Result<(), BackendError> {
        Err(BackendError::Message(
            "TUN mode needs corsax-netd, which is Unix-only".to_owned(),
        ))
    }

    /// Tears the connection down in reverse order: TUN/proxy tasks,
    /// netd close, chain disconnect, extraction cleanup.
    async fn teardown(&mut self) {
        if let Some(task) = self.diag_task.take() {
            task.abort();
            if let Err(error) = task.await
                && !error.is_cancelled()
            {
                self.log(LogLevel::Warn, "diag", format!("diagnostics task: {error}"));
            }
        }
        #[cfg(unix)]
        if let Some((shutdown, task)) = self.tun.take() {
            if let Err(error) = shutdown.send(true) {
                self.log(
                    LogLevel::Warn,
                    "tun",
                    format!("TUN already stopped: {error}"),
                );
            }
            if let Err(error) = task.await {
                self.log(LogLevel::Warn, "tun", format!("TUN task ended: {error}"));
            }
        }
        if let Some((shutdown, task)) = self.lan_proxy.take() {
            if let Err(error) = shutdown.send(true) {
                self.log(
                    LogLevel::Warn,
                    "live",
                    format!("LAN proxy already stopped: {error}"),
                );
            }
            if let Err(error) = task.await {
                self.log(
                    LogLevel::Warn,
                    "live",
                    format!("LAN proxy task ended: {error}"),
                );
            }
        }
        if let Some((shutdown, task)) = self.proxy.take() {
            if let Err(error) = shutdown.send(true) {
                self.log(
                    LogLevel::Warn,
                    "live",
                    format!("local proxy already stopped: {error}"),
                );
            }
            match task.await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => self.log(LogLevel::Warn, "live", format!("proxy: {error}")),
                Err(error) => self.log(LogLevel::Warn, "live", format!("proxy task: {error}")),
            }
        }
        self.meter_active.store(false, Ordering::SeqCst);
        #[cfg(unix)]
        if let Some(mut client) = self.netd.take() {
            // No explicit DNS revert here: the daemon reverts the
            // hosted path itself inside its close dispatch.
            let joined = tokio::task::spawn_blocking(move || client.close_tun()).await;
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    self.log(LogLevel::Warn, "netd", format!("close TUN failed: {error}"));
                }
                Err(error) => self.log(LogLevel::Warn, "netd", format!("close task: {error}")),
            }
        }
        self.exit_addr = None;
        let had_chain = self.orchestrator.is_some();
        if let Some(mut orchestrator) = self.orchestrator.take()
            && let Err(error) = orchestrator.disconnect().await
        {
            self.log(LogLevel::Warn, "chain", format!("disconnect: {error}"));
        }
        self.abort_bridge().await;
        if had_chain {
            // As in connect(): never let a dropped bridge event stick
            // the UI in Disconnecting.
            self.emit(UiEvent::State(ConnectionState::Disconnected));
        }
        self.cleanup_extract().await;
        self.emit(UiEvent::ProxyAddr(None));
        self.emit(UiEvent::Telemetry(TelemetrySnapshot::default()));
    }

    /// One telemetry tick: sample the meter, and notice a data-plane
    /// task that ended on its own while we are connected.
    async fn on_tick(&mut self) {
        if let Some(failure) = self.task_failure().await {
            self.log(LogLevel::Error, "live", failure.clone());
            self.teardown().await;
            self.emit(UiEvent::State(ConnectionState::Error(failure)));
            return;
        }
        self.emit(UiEvent::Telemetry(self.speedometer.snapshot()));
    }

    /// If a running data-plane task has finished, returns why the
    /// connection can no longer be trusted.
    async fn task_failure(&mut self) -> Option<String> {
        #[cfg(unix)]
        if let Some((_, task)) = &mut self.tun
            && task.is_finished()
        {
            return Some(match self.tun.take()?.1.await {
                Ok(Ok(())) => "TUN forwarder stopped unexpectedly".to_owned(),
                Ok(Err(error)) => format!("TUN forwarder failed: {error}"),
                Err(error) => format!("TUN task failed: {error}"),
            });
        }
        if let Some((_, task)) = &mut self.proxy
            && task.is_finished()
        {
            return Some(match self.proxy.take()?.1.await {
                Ok(Ok(())) => "local proxy stopped unexpectedly".to_owned(),
                Ok(Err(error)) => format!("local proxy failed: {error}"),
                Err(error) => format!("proxy task failed: {error}"),
            });
        }
        if let Some((_, task)) = &mut self.lan_proxy
            && task.is_finished()
        {
            return Some(match self.lan_proxy.take()?.1.await {
                Ok(Ok(())) => "LAN proxy stopped unexpectedly".to_owned(),
                Ok(Err(error)) => format!("LAN proxy failed: {error}"),
                Err(error) => format!("LAN proxy task failed: {error}"),
            });
        }
        None
    }

    /// Verifies one bundle off the async path (zip + signature reads).
    async fn verify(&mut self, hop_id: u64, bundle_path: String, pubkey_path: String) {
        let event =
            tokio::task::spawn_blocking(move || verify_one(&bundle_path, &pubkey_path)).await;
        match event {
            Ok(Ok(info)) => self.emit(UiEvent::HopVerified {
                hop_id,
                plugin_id: info.plugin_id,
                schema_json: info.schema_json,
                note: info.note,
            }),
            Ok(Err(error)) => self.emit(UiEvent::HopVerifyFailed {
                hop_id,
                message: error.to_string(),
            }),
            Err(error) => self.emit(UiEvent::HopVerifyFailed {
                hop_id,
                message: format!("verification task failed: {error}"),
            }),
        }
    }

    /// Starts a diagnostics run as a tracked task, so a slow probe
    /// (up to the probes' timeouts) never blocks Disconnect.
    fn start_diag(&mut self, request: DiagRequest) {
        if let Some(task) = &self.diag_task
            && !task.is_finished()
        {
            self.log(LogLevel::Warn, "diag", "diagnostics already running");
            return;
        }
        let path = self.exit_addr.map_or_default(corsax_dns::ProbePath::Socks5);
        let events = self.events.clone();
        self.diag_task = Some(tokio::spawn(run_diag_probes(events, path, request.dns)));
    }

    /// Aborts the `EventBus` bridge task and waits for it to stop, so
    /// no queued bridge event can land after a terminal state emitted
    /// by the caller.
    async fn abort_bridge(&mut self) {
        if let Some(bridge) = self.bridge.take() {
            bridge.abort();
            if let Err(error) = bridge.await
                && !error.is_cancelled()
            {
                self.log(
                    LogLevel::Warn,
                    "live",
                    format!("event bridge task: {error}"),
                );
            }
        }
    }

    /// Removes the extraction tree of the current (or last) connect,
    /// warning (never failing) when removal does not succeed.
    async fn cleanup_extract(&mut self) {
        if let Some(root) = self.extract_root.take()
            && let Err(error) = remove_tree(&root).await
        {
            self.log(
                LogLevel::Warn,
                "live",
                format!("cleanup of {} failed: {error}", root.display()),
            );
        }
    }
}

/// Joins resolved addresses for a diag line.
fn join_ips(ips: &[std::net::IpAddr]) -> String {
    ips.iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The DNS half of a diagnostics run: one honest result line (see
/// `run_diag_probes` for what each case proves).
async fn dns_diag_lines(path: corsax_dns::ProbePath, dns: &DnsConfig) -> Vec<String> {
    use corsax_dns::{DnsProbeOptions, check_dns_leak, probe_dns};
    let mut lines = Vec::new();
    let servers: Vec<std::net::IpAddr> = dns
        .servers
        .iter()
        .copied()
        .filter(|ip| dns.enable_ipv6 || ip.is_ipv4())
        .collect();
    let baseline = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
        53,
    );
    match (dns.mode, servers.first().copied()) {
        (DnsMode::System, _) | (_, None) => {
            lines.push("DNS: skipped — system resolver (no custom DNS configured)".to_owned());
        }
        (DnsMode::DoQ, Some(_)) if matches!(path, corsax_dns::ProbePath::Socks5(_)) => {
            lines.push("DNS: skipped — DoQ cannot traverse SOCKS5".to_owned());
        }
        (_, Some(target_ip)) => {
            let target = SocketAddr::new(target_ip, 53);
            let plain = matches!(dns.mode, DnsMode::Plain);
            if plain && target != baseline {
                let report = check_dns_leak(
                    target,
                    corsax_dns::DEFAULT_PROBE_DOMAIN,
                    path,
                    Some(baseline),
                    &DnsProbeOptions::default(),
                )
                .await;
                match (report.status.as_str(), &report.target) {
                    ("pass", Some(result)) => lines.push(format!(
                        "DNS leak check: pass — {} resolved to {} ({} ms)",
                        result.domain,
                        join_ips(&result.ips),
                        result.latency_ms
                    )),
                    ("mismatch", Some(result)) => lines.push(format!(
                        "DNS leak check: mismatch — {} via {} differs from baseline ({} ms)",
                        result.domain, path, result.latency_ms
                    )),
                    _ => lines.push(format!(
                        "DNS leak check: error — {}",
                        report.error.unwrap_or_else(|| "probe failed".to_owned())
                    )),
                }
            } else {
                match probe_dns(
                    target,
                    corsax_dns::DEFAULT_PROBE_DOMAIN,
                    path,
                    &DnsProbeOptions::default(),
                )
                .await
                {
                    Ok(result) => {
                        let label = if plain {
                            "DNS probe".to_owned()
                        } else {
                            format!(
                                "DNS probe (plain DNS to {}; configured mode {} via {} not probed)",
                                result.server,
                                crate::app::settings::dns_mode_name(dns.mode),
                                dns.endpoint.as_deref().unwrap_or("—")
                            )
                        };
                        lines.push(format!(
                            "{label}: {} resolved to {} ({} ms via {})",
                            result.domain,
                            join_ips(&result.ips),
                            result.latency_ms,
                            path
                        ));
                    }
                    Err(error) => lines.push(format!("DNS probe: failed — {error}")),
                }
            }
        }
    }
    lines
}

/// Runs the exit-IP probe and the DNS check for one diag request,
/// emitting clean lines. The DNS part is honest about what it proves:
/// with no custom resolver it is skipped (system resolver), `DoQ` is
/// skipped over SOCKS5 (it cannot traverse it), other configured modes
/// are probed with plain DNS to the configured server and labelled as
/// such, and plain mode gets the target-vs-baseline leak verdict.
async fn run_diag_probes(
    events: mpsc::UnboundedSender<UiEvent>,
    path: corsax_dns::ProbePath,
    dns: DnsConfig,
) {
    use corsax_dns::{ExitIpOptions, probe_exit_ip};
    let mut lines = Vec::new();
    match probe_exit_ip(
        corsax_dns::DEFAULT_EXIT_IP_URL,
        path,
        &ExitIpOptions::default(),
    )
    .await
    {
        Ok(probe) => lines.push(format!(
            "Exit IP: {} ({} ms via {})",
            probe.ip, probe.latency_ms, path
        )),
        Err(error) => lines.push(format!("Exit IP: failed — {error}")),
    }
    lines.extend(dns_diag_lines(path, &dns).await);
    let _sent = events.send(UiEvent::Log(
        LogLevel::Info,
        "diag".to_owned(),
        "diagnostics finished".to_owned(),
    ));
    let _sent = events.send(UiEvent::DiagFinished(lines));
}

/// Forwards `EventBus` events to the UI pump. Plugin telemetry is
/// dropped while the local speedometer is authoritative, so the hero
/// numbers do not flicker between two meters.
fn spawn_bridge(
    bus: &EventBus,
    events: mpsc::UnboundedSender<UiEvent>,
    meter_active: Arc<AtomicBool>,
) -> JoinHandle<()> {
    // Subscribe synchronously, before spawning or connecting: events
    // published before the task first polls must not be dropped.
    let mut receiver = bus.subscribe();
    tokio::spawn(async move {
        loop {
            match receiver.recv().await {
                Ok(CorsaxEvent::StateChanged(state)) => {
                    let _sent = events.send(UiEvent::State(state));
                }
                Ok(CorsaxEvent::Telemetry(snapshot)) => {
                    if !meter_active.load(Ordering::SeqCst) {
                        let _sent = events.send(UiEvent::Telemetry(snapshot));
                    }
                }
                Ok(CorsaxEvent::Log(record)) => {
                    let _sent =
                        events.send(UiEvent::Log(record.level, record.target, record.message));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    let _sent = events.send(UiEvent::Log(
                        LogLevel::Warn,
                        "live".to_owned(),
                        format!("event bus lagged; skipped {skipped} events"),
                    ));
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                Ok(_) => {}
            }
        }
    })
}

/// Creates a fresh extraction root for one connect attempt: a
/// not-yet-existing directory under the temp dir with a random suffix
/// and owner-only permissions, retried on collision. A pre-planted
/// path is never written into — `create_dir` fails when it exists.
///
/// # Errors
///
/// Returns the I/O error when no fresh directory could be created.
fn extraction_root() -> Result<PathBuf, BackendError> {
    for _ in 0..16 {
        let ordinal = EXTRACT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let candidate = std::env::temp_dir().join(format!(
            "corsax-ui-{}-{ordinal}-{nanos:x}",
            std::process::id()
        ));
        match create_private_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(BackendError::Io(error)),
        }
    }
    Err(BackendError::Message(
        "cannot create a fresh extraction directory in temp".to_owned(),
    ))
}

/// Creates one directory, owner-only on Unix.
#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}

/// Creates one directory (permissions are Unix-only to express here).
#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir(path)
}

/// Removes a tree on a blocking thread.
///
/// # Errors
///
/// Returns why removal failed; callers log and continue teardown.
async fn remove_tree(path: &Path) -> Result<(), String> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        std::fs::remove_dir_all(&path)
            .map_err(|error| format!("cannot remove {}: {error}", path.display()))
    })
    .await
    .map_err(|error| format!("cleanup task failed: {error}"))?
}

/// Verifies every bundle first, then extracts, mirroring the CLI: a
/// rejected bundle leaves no extracted files behind.
async fn prepare_chain(
    hops: &[HopSnapshot],
    extract_root: &Path,
) -> Result<(ConnectionChain, Vec<HopCommand>), BackendError> {
    let owned: Vec<(String, String, String, serde_json::Value)> = hops
        .iter()
        .map(|hop| {
            (
                hop.bundle_path.clone(),
                hop.pubkey_path.clone(),
                hop.label.clone(),
                hop.params.clone(),
            )
        })
        .collect();
    let root = extract_root.to_path_buf();
    tokio::task::spawn_blocking(move || prepare_chain_sync(&owned, &root))
        .await
        .map_err(|error| BackendError::Message(format!("prepare task failed: {error}")))?
}

/// Synchronous core of `prepare_chain` (file reads belong on blocking).
fn prepare_chain_sync(
    hops: &[(String, String, String, serde_json::Value)],
    extract_root: &Path,
) -> Result<(ConnectionChain, Vec<HopCommand>), BackendError> {
    let mut verified = Vec::with_capacity(hops.len());
    for (bundle_path, pubkey_path, label, _params) in hops {
        let store = load_trust_store(pubkey_path, label)?;
        let plugin = store
            .verify_path(Path::new(bundle_path))
            .map_err(|error| BackendError::Message(format!("{label} ({bundle_path}): {error}")))?;
        verified.push(plugin);
    }
    let mut chain = ConnectionChain::default();
    let mut commands = Vec::with_capacity(verified.len());
    for (index, (plugin, (_bundle, _key, _label, params))) in
        verified.iter().zip(hops.iter()).enumerate()
    {
        let dest = extract_root.join(format!("hop-{}", index + 1));
        let program = plugin.extract_entrypoint(&dest)?;
        let mut hop = HopConfig::default();
        hop.hop_id = format!("{}-{}", plugin.manifest.id, index + 1);
        hop.plugin_id.clone_from(&plugin.manifest.id);
        hop.params.clone_from(params);
        chain.hops.push(hop);
        commands.push(HopCommand::new(program));
    }
    Ok((chain, commands))
}

/// Verification summary for one hop.
struct VerifiedInfo {
    /// Plugin identifier.
    plugin_id: String,
    /// Manifest config schema as JSON text.
    schema_json: String,
    /// `name version` note.
    note: String,
}

/// Verifies one bundle against its key file, synchronously.
fn verify_one(bundle_path: &str, pubkey_path: &str) -> Result<VerifiedInfo, BackendError> {
    if bundle_path.trim().is_empty() {
        return Err(BackendError::Message("set a bundle path first".to_owned()));
    }
    let store = load_trust_store(pubkey_path, "hop")?;
    let verified = store.verify_path(Path::new(bundle_path))?;
    Ok(VerifiedInfo {
        plugin_id: verified.manifest.id.clone(),
        schema_json: verified.manifest.config_schema.to_string(),
        note: format!("{} {}", verified.manifest.name, verified.manifest.version),
    })
}

/// Builds a trust store trusting exactly the key in `pubkey_path`.
fn load_trust_store(pubkey_path: &str, label: &str) -> Result<TrustStore, BackendError> {
    if pubkey_path.trim().is_empty() {
        return Err(BackendError::Message(format!(
            "hop {label} has no verifying pubkey path"
        )));
    }
    let path = Path::new(pubkey_path.trim());
    let mut store = TrustStore::new();
    store.add_trusted_key(read_key(path)?).map_err(|error| {
        BackendError::Message(format!("verifying key {}: {error}", path.display()))
    })?;
    Ok(store)
}

/// Reads one raw 32-byte key, bounded like the CLI key reads.
fn read_key(path: &Path) -> Result<[u8; KEY_LENGTH], BackendError> {
    let mut file = std::fs::File::open(path).map_err(|source| {
        BackendError::Message(format!(
            "cannot read verifying key {}: {source}",
            path.display()
        ))
    })?;
    let limit = u64::try_from(KEY_LENGTH + 1).unwrap_or(u64::MAX);
    let mut bytes = Vec::with_capacity(KEY_LENGTH);
    std::io::Read::take(&mut file, limit)
        .read_to_end(&mut bytes)
        .map_err(|source| {
            BackendError::Message(format!(
                "cannot read verifying key {}: {source}",
                path.display()
            ))
        })?;
    let found = bytes.len();
    bytes.try_into().map_err(|_bytes| BackendError::KeyFile {
        path: path.to_path_buf(),
        found,
    })
}

/// What the netd blocking startup hands back.
#[cfg(unix)]
struct NetdOpened {
    /// Client kept for the later close.
    client: corsax_net::NetdClient,
    /// TUN descriptor from the daemon.
    fd: std::os::fd::OwnedFd,
    /// Hosted-DNS listen address, when the daemon reported hosting.
    dns_listen: Option<SocketAddr>,
}

/// Connects to `corsax-netd`, switches hosted DNS to the tunnelled path
/// (when hosting), then opens the TUN — the CLI's fail-closed ordering.
/// Runs on a blocking thread; `NetdClient` is synchronous.
#[cfg(unix)]
fn open_netd_tun(
    socket_path: &Path,
    setup: &corsax_net::TunSetupConfig,
    exit_addr: SocketAddr,
    user_dns: Option<&corsax_domain::DnsConfig>,
) -> Result<NetdOpened, BackendError> {
    use corsax_net::{DnsUpstreamPath, NetdClient};

    let mut client = NetdClient::connect(socket_path)?;
    let status = client.status()?;
    let mut snapshot = None;
    if let Some(dns_status) = status.dns {
        if status.active {
            return Err(BackendError::Message(
                "another TUN session is already active in corsax-netd".to_owned(),
            ));
        }
        if user_dns.is_none() && matches!(dns_status.config.mode, DnsMode::DoQ) {
            return Err(BackendError::Message(
                "the daemon's DNS config uses DoQ, which cannot be tunnelled; pick a DNS mode in Settings".to_owned(),
            ));
        }
        let config = user_dns
            .cloned()
            .unwrap_or_else(|| dns_status.config.clone());
        client.set_dns(&config, DnsUpstreamPath::Socks5(exit_addr))?;
        snapshot = Some(dns_status);
    } else if user_dns.is_some() {
        return Err(BackendError::Message(
            "a DNS config is set but corsax-netd is not hosting DNS".to_owned(),
        ));
    }
    let dns_listen = snapshot.as_ref().map(|dns_status| dns_status.listen_addr);
    match client.open_tun(setup) {
        Ok(fd) => Ok(NetdOpened {
            client,
            fd,
            dns_listen,
        }),
        Err(error) => {
            if let Some(dns_status) = &snapshot
                && let Err(revert) = client.set_dns(&dns_status.config, dns_status.upstream_path)
            {
                return Err(BackendError::Message(format!(
                    "open_tun failed ({error}); restoring previous DNS also failed: {revert}"
                )));
            }
            Err(BackendError::Netd(error))
        }
    }
}
