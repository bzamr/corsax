//! Blocking plugin operations isolated on one background worker thread.
//!
//! Connections use the active plugin's local SOCKS5 endpoint in `proxy_only`
//! mode; in `tun` mode the same worker also owns the `corsax-netd` TUN session
//! and the unprivileged TUN → SOCKS5 forwarder for the connection lifetime.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(target_os = "android")]
use crate::android::{AndroidPluginHost, AndroidVpnSession};
#[cfg(all(unix, not(target_os = "android")))]
use corsax_core::{PluginHost, PluginState, StartParams};
#[cfg(target_os = "android")]
use corsax_core::{PluginState, StartParams};
use serde_json::{Map, Value};

#[cfg(unix)]
use crate::config::load_config_for_plugin_paths;
use crate::lifecycle::{ModeSwitchDecision, ReconnectPolicy, ReconnectState, plan_mode_switch};
use crate::netd::{ConnectionError, NetdConnectionError};
use crate::telemetry::{SessionTracker, TelemetryHandle, TrafficCounters};
#[cfg(all(test, target_os = "linux"))]
use crate::tunnel::ForwarderStart;
#[cfg(all(unix, target_os = "linux"))]
use crate::tunnel::{DEFAULT_NETD_SOCKET, TunnelSession};
use corsax_storage::logging::{LogLevel, LogService};
use corsax_storage::mode::RouteMode;
use corsax_storage::settings::{Settings, load_settings, save_settings};
use corsax_storage::state::{PersistedState, save_state};

const POLL_INTERVAL: Duration = Duration::from_millis(50);
const WORKER_NAME: &str = "corsax-plugin-worker";

/// The four states exposed by the minimal window and tray.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionStatus {
    Disconnected,
    Connecting,
    Connected,
    Error,
}

impl ConnectionStatus {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Disconnected => "Disconnected",
            Self::Connecting => "Connecting",
            Self::Connected => "Connected",
            Self::Error => "Error",
        }
    }
}

/// A command sent from the UI thread to the plugin worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    Connect,
    Disconnect,
    SelectPlugin {
        plugin_id: String,
        plugin_path: PathBuf,
    },
    SetMode(RouteMode),
    Quit,
}

/// A state or lifecycle event sent from the plugin worker to the UI thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorkerEvent {
    Status {
        status: ConnectionStatus,
        detail: Option<String>,
        netd_connection: Option<NetdConnectionError>,
    },
    QuitComplete,
}

/// The UI-side handles for the worker and its two std channels.
pub(crate) struct WorkerHandle {
    commands: Sender<Command>,
    events: Receiver<WorkerEvent>,
    #[allow(dead_code)]
    telemetry: TelemetryHandle,
    thread: Option<JoinHandle<()>>,
}

/// Options shared by the root store and the connection worker.
pub(crate) struct WorkerOptions {
    pub(crate) plugin_path: Option<PathBuf>,
    pub(crate) config: Option<Map<String, Value>>,
    pub(crate) mode: RouteMode,
    /// Optional socket path override used by isolated tests and embedders.
    pub(crate) netd_socket: Option<PathBuf>,
    pub(crate) state_path: Option<PathBuf>,
    /// Optional `settings.json` path; preferred over the legacy `state_path`.
    pub(crate) settings_path: Option<PathBuf>,
    /// Directory used by the root store to populate the plugin picker.
    pub(crate) discovery_root: Option<PathBuf>,
    /// Persisted or initially selected manifest id.
    pub(crate) selected_plugin_id: Option<String>,
    /// Fixed development plugin path; it wins over picker commands.
    pub(crate) plugin_override: Option<PathBuf>,
    /// Explicit CLI mode; it wins over picker commands and persisted state.
    pub(crate) mode_override: Option<RouteMode>,
    /// Shared Host log service (in-memory ring plus opt-in disk logging).
    pub(crate) logs: LogService,
}

/// Fixed per-worker settings shared by production and test constructors.
struct WorkerSettings {
    plugin_path: Option<PathBuf>,
    config: Option<Map<String, Value>>,
    state_path: Option<PathBuf>,
    settings_path: Option<PathBuf>,
    mode: RouteMode,
    #[cfg(target_os = "linux")]
    netd_socket: Option<PathBuf>,
    selected_plugin_id: Option<String>,
    plugin_override: Option<PathBuf>,
    mode_override: Option<RouteMode>,
    logs: LogService,
    reconnect_policy: ReconnectPolicy,
    telemetry: WorkerTelemetry,
    #[cfg(all(test, target_os = "linux"))]
    test_net: Option<TestNetwork>,
}

impl WorkerSettings {
    fn from_options(options: WorkerOptions) -> Self {
        // Discovery belongs to the root store, not the connection worker.
        let _discovery_root = options.discovery_root;
        let mode = options.mode_override.unwrap_or(options.mode);
        Self {
            plugin_path: options.plugin_path,
            config: options.config,
            state_path: options.state_path,
            settings_path: options.settings_path,
            mode,
            #[cfg(target_os = "linux")]
            netd_socket: options.netd_socket,
            selected_plugin_id: options.selected_plugin_id,
            plugin_override: options.plugin_override,
            mode_override: options.mode_override,
            logs: options.logs,
            reconnect_policy: ReconnectPolicy::standard(),
            telemetry: WorkerTelemetry::new(TelemetryHandle::new()),
            #[cfg(all(test, target_os = "linux"))]
            test_net: None,
        }
    }

    fn effective_mode(&self) -> RouteMode {
        self.mode_override.unwrap_or(self.mode)
    }

    fn runtime_settings(&self) -> Settings {
        self.settings_path
            .as_deref()
            .map_or_else(Settings::default, load_settings)
    }

    fn auto_reconnect_enabled(&self) -> bool {
        self.runtime_settings().auto_reconnect
    }

    fn allow_live_mode_switch(&self) -> bool {
        self.runtime_settings().allow_live_mode_switch
    }
}

/// Mutable per-worker lifecycle state shared across commands and polling.
struct WorkerState {
    active: Option<ActiveConnection>,
    reconnect: ReconnectState,
    /// True after a successful connection until the user explicitly
    /// disconnects or quits.
    user_intent_connected: bool,
}

impl WorkerState {
    fn new(policy: ReconnectPolicy) -> Self {
        Self {
            active: None,
            reconnect: ReconnectState::new(policy),
            user_intent_connected: false,
        }
    }
}

/// Connection metadata returned by a successful plugin connect.
struct ConnectionDetails {
    socks5_addr: String,
    protocol_name: Option<String>,
    plugin_name: Option<String>,
    counters: TrafficCounters,
}

/// Worker-side bridge that samples data-plane counters into shared telemetry.
struct WorkerTelemetry {
    shared: TelemetryHandle,
    tracker: SessionTracker,
    attached: bool,
}

impl WorkerTelemetry {
    fn new(shared: TelemetryHandle) -> Self {
        Self {
            shared,
            tracker: SessionTracker::new(),
            attached: false,
        }
    }

    fn on_connected(&mut self, details: &ConnectionDetails, now: Instant) {
        self.shared.set_connected(
            details.protocol_name.clone(),
            details.plugin_name.clone(),
            details.socks5_addr.parse().ok(),
        );
        self.tracker.attach(details.counters.clone(), now);
        self.attached = true;
    }

    fn on_disconnected(&mut self) {
        if !self.attached {
            return;
        }
        self.tracker.detach();
        self.shared.set_disconnected();
        self.attached = false;
    }

    fn sample_if_due(&mut self, now: Instant) {
        if self.attached
            && let Some(stats) = self.tracker.sample_if_due(now)
        {
            self.shared.publish_stats(stats);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
struct TestNetwork {
    netd_socket: PathBuf,
    forwarder_start: Option<ForwarderStart>,
}

impl WorkerHandle {
    pub(crate) fn spawn_with_options(options: WorkerOptions) -> Self {
        Self::spawn_settings(WorkerSettings::from_options(options))
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn spawn_with_test_network(
        plugin_path: Option<PathBuf>,
        config: Map<String, Value>,
        mode: RouteMode,
        netd_socket: PathBuf,
        forwarder_start: Option<ForwarderStart>,
    ) -> Self {
        let mut settings = WorkerSettings::from_options(WorkerOptions {
            plugin_path,
            config: Some(config),
            mode,
            netd_socket: None,
            state_path: None,
            settings_path: None,
            discovery_root: None,
            selected_plugin_id: None,
            plugin_override: None,
            mode_override: None,
            logs: LogService::disabled(),
        });
        settings.test_net = Some(TestNetwork {
            netd_socket,
            forwarder_start,
        });
        Self::spawn_settings(settings)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn spawn_with_options_and_policy(
        options: WorkerOptions,
        reconnect_policy: ReconnectPolicy,
    ) -> Self {
        let mut settings = WorkerSettings::from_options(options);
        settings.reconnect_policy = reconnect_policy;
        Self::spawn_settings(settings)
    }

    #[cfg(all(test, target_os = "linux"))]
    #[allow(dead_code)]
    pub(crate) fn spawn_with_test_network_options(
        options: WorkerOptions,
        netd_socket: PathBuf,
        forwarder_start: Option<ForwarderStart>,
        reconnect_policy: ReconnectPolicy,
    ) -> Self {
        let mut settings = WorkerSettings::from_options(options);
        settings.reconnect_policy = reconnect_policy;
        settings.test_net = Some(TestNetwork {
            netd_socket,
            forwarder_start,
        });
        Self::spawn_settings(settings)
    }

    fn spawn_settings(mut settings: WorkerSettings) -> Self {
        let telemetry = TelemetryHandle::new();
        settings.telemetry = WorkerTelemetry::new(telemetry.clone());
        let (command_sender, command_receiver) = mpsc::channel();
        let (event_sender, event_receiver) = mpsc::channel();
        let worker_events = event_sender.clone();
        let thread = thread::Builder::new()
            .name(WORKER_NAME.to_owned())
            .spawn(move || run_worker(settings, command_receiver, worker_events));
        let thread = match thread {
            Ok(handle) => Some(handle),
            Err(error) => {
                let _ = event_sender.send(WorkerEvent::Status {
                    status: ConnectionStatus::Error,
                    detail: Some(format!("failed to spawn connection worker: {error}")),
                    netd_connection: None,
                });
                None
            }
        };
        Self {
            commands: command_sender,
            events: event_receiver,
            telemetry,
            thread,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn telemetry(&self) -> TelemetryHandle {
        self.telemetry.clone()
    }

    pub(crate) fn send(&self, command: Command) -> Result<(), String> {
        self.commands
            .send(command)
            .map_err(|_| "connection worker is not running".to_owned())
    }

    pub(crate) fn drain_events(&self) -> Vec<WorkerEvent> {
        let mut events = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            events.push(event);
        }
        events
    }

    pub(crate) fn join(&mut self) {
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::warn!(target: "corsax", "connection worker panicked during shutdown");
        }
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        // Also covers owner disposal outside the explicit tray Quit path.
        let _ = self.commands.send(Command::Quit);
    }
}

#[cfg(all(unix, not(target_os = "android")))]
type Host = PluginHost;
#[cfg(target_os = "android")]
type Host = AndroidPluginHost;
#[cfg(not(unix))]
type Host = ();

/// A live connection owns the plugin host and an optional tun-mode session.
#[cfg(all(unix, target_os = "linux"))]
struct ActiveConnection {
    host: Host,
    tunnel: Option<TunnelSession>,
}

/// A live connection on Unix platforms without `corsax-netd`.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
struct ActiveConnection {
    host: Host,
}

/// A live connection on Android owns the plugin APK host and optional VpnService session.
#[cfg(target_os = "android")]
struct ActiveConnection {
    host: Host,
    tunnel: Option<AndroidVpnSession>,
    last_status_poll: Instant,
}

/// A live connection on platforms where the plugin host is unavailable.
#[cfg(not(unix))]
type ActiveConnection = ();

fn run_worker(
    mut settings: WorkerSettings,
    commands: Receiver<Command>,
    events: Sender<WorkerEvent>,
) {
    let mut state = WorkerState::new(settings.reconnect_policy);
    let mut quit = false;
    while !quit {
        let wait = state
            .reconnect
            .deadline()
            .map(|deadline| {
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(POLL_INTERVAL)
            })
            .unwrap_or(POLL_INTERVAL);
        match commands.recv_timeout(wait) {
            Ok(command) => quit = handle_command(command, &mut settings, &mut state, &events),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if !quit {
            monitor_connection(&mut settings, &mut state, &events);
            tick_reconnect(&mut settings, &mut state, &events);
            if state.active.is_none() {
                settings.telemetry.on_disconnected();
            } else {
                settings.telemetry.sample_if_due(Instant::now());
            }
        }
    }
    state.reconnect.cancel();
    state.user_intent_connected = false;
    if let Err(error) = stop_connection(&mut state.active) {
        tracing::warn!(target: "corsax", "connection cleanup during quit failed: {error}");
    }
    settings.telemetry.on_disconnected();
    if quit {
        let _ = events.send(WorkerEvent::QuitComplete);
    }
}

fn handle_command(
    command: Command,
    settings: &mut WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
) -> bool {
    match command {
        Command::Connect => {
            state.reconnect.cancel();
            state.user_intent_connected = false;
            send_status(events, ConnectionStatus::Connecting, None);
            if let Err(error) = stop_connection(&mut state.active) {
                send_status(
                    events,
                    ConnectionStatus::Error,
                    Some(ConnectionError::message(format!(
                        "could not clear the previous connection: {error}"
                    ))),
                );
                return false;
            }
            match connect(settings) {
                Ok((connection, details)) => {
                    install_connected(
                        settings,
                        state,
                        events,
                        connection,
                        details,
                        "plugin connected",
                    );
                }
                Err(detail) => {
                    tracing::error!(target: "corsax", "{detail}");
                    settings.logs.log_host(
                        LogLevel::Error,
                        format!("plugin connection failed: {detail}"),
                    );
                    send_status(events, ConnectionStatus::Error, Some(detail));
                }
            }
        }
        Command::Disconnect => {
            state.user_intent_connected = false;
            state.reconnect.cancel();
            match stop_connection(&mut state.active) {
                Ok(()) => {
                    send_status(events, ConnectionStatus::Disconnected, None);
                    tracing::info!(target: "corsax", "plugin disconnected");
                    settings
                        .logs
                        .log_host(LogLevel::Info, "plugin disconnected");
                }
                Err(error) => {
                    tracing::error!(target: "corsax", "plugin disconnect failed: {error}");
                    settings.logs.log_host(
                        LogLevel::Error,
                        format!("plugin disconnect failed: {error}"),
                    );
                    send_status(
                        events,
                        ConnectionStatus::Error,
                        Some(ConnectionError::message(error)),
                    );
                }
            }
        }
        Command::SelectPlugin {
            plugin_id,
            plugin_path,
        } => {
            if settings.plugin_override.is_some() {
                tracing::warn!(target: "corsax", "ignoring plugin selection while a development override is active");
                return false;
            }
            settings.plugin_path = Some(plugin_path);
            settings.selected_plugin_id = Some(plugin_id);
            persist_last_used(settings);
        }
        Command::SetMode(mode) => {
            if settings.mode_override.is_some() {
                tracing::warn!(target: "corsax", "ignoring mode selection while --mode is explicit");
                return false;
            }
            let current = settings.effective_mode();
            let connected = state.active.is_some();
            match plan_mode_switch(current, mode, connected, settings.allow_live_mode_switch()) {
                ModeSwitchDecision::NoChange => {}
                ModeSwitchDecision::Apply => {
                    settings.mode = mode;
                    persist_last_used(settings);
                    settings
                        .logs
                        .log_host(LogLevel::Info, format!("routing mode set to {mode}"));
                }
                ModeSwitchDecision::Rejected => {
                    tracing::warn!(
                        target: "corsax",
                        "live mode switch is disabled; disconnect before switching from {current} to {mode}"
                    );
                    settings.logs.log_host(
                        LogLevel::Warn,
                        format!(
                            "mode switch from {current} to {mode} blocked while connected; allow_live_mode_switch is false"
                        ),
                    );
                }
                ModeSwitchDecision::Restart => {
                    tracing::info!(
                        target: "corsax",
                        "restarting active connection for live mode switch from {current} to {mode}"
                    );
                    settings.logs.log_host(
                        LogLevel::Info,
                        format!(
                            "restarting active connection for mode switch from {current} to {mode}"
                        ),
                    );
                    if let Err(error) = stop_connection(&mut state.active) {
                        let detail =
                            format!("could not restart connection for mode switch: {error}");
                        tracing::error!(target: "corsax", "{detail}");
                        settings.logs.log_host(LogLevel::Error, &detail);
                        state.user_intent_connected = false;
                        state.reconnect.cancel();
                        send_status(
                            events,
                            ConnectionStatus::Error,
                            Some(ConnectionError::message(detail)),
                        );
                        return false;
                    }
                    settings.mode = mode;
                    persist_last_used(settings);
                    state.reconnect.cancel();
                    state.user_intent_connected = false;
                    send_status(events, ConnectionStatus::Connecting, None);
                    match connect(settings) {
                        Ok((connection, details)) => {
                            install_connected(
                                settings,
                                state,
                                events,
                                connection,
                                details,
                                "mode-switch connection restarted",
                            );
                        }
                        Err(detail) => {
                            tracing::error!(target: "corsax", "{detail}");
                            settings.logs.log_host(
                                LogLevel::Error,
                                format!("mode-switch restart failed: {detail}"),
                            );
                            send_status(events, ConnectionStatus::Error, Some(detail));
                        }
                    }
                }
            }
        }
        Command::Quit => {
            state.user_intent_connected = false;
            state.reconnect.cancel();
            return true;
        }
    }
    false
}

fn install_connected(
    settings: &mut WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
    connection: ActiveConnection,
    details: ConnectionDetails,
    message: &str,
) {
    state.active = Some(connection);
    state.user_intent_connected = true;
    state.reconnect.reset();
    settings.telemetry.on_connected(&details, Instant::now());
    send_status(events, ConnectionStatus::Connected, None);
    tracing::info!(
        target: "corsax",
        socks5_addr = %details.socks5_addr,
        mode = %settings.effective_mode(),
        "{message}"
    );
    settings.logs.log_host(
        LogLevel::Info,
        format!(
            "{message}: plugin {} mode {} at {}",
            details.plugin_name.as_deref().unwrap_or("unknown"),
            settings.effective_mode(),
            details.socks5_addr
        ),
    );
}

fn send_status(
    events: &Sender<WorkerEvent>,
    status: ConnectionStatus,
    error: Option<ConnectionError>,
) {
    let (detail, netd_connection) = match error {
        Some(ConnectionError {
            detail,
            netd_connection,
        }) => (Some(detail), netd_connection),
        None => (None, None),
    };
    let _ = events.send(WorkerEvent::Status {
        status,
        detail,
        netd_connection,
    });
}

#[cfg(all(unix, not(target_os = "android")))]
fn connect(
    settings: &mut WorkerSettings,
) -> Result<(ActiveConnection, ConnectionDetails), ConnectionError> {
    let path = settings
        .plugin_override
        .clone()
        .or_else(|| settings.plugin_path.clone())
        .ok_or_else(|| {
            "no plugin configured; install a plugin or pass --plugin <path>".to_owned()
        })?;
    let mut host = PluginHost::load(&path).map_err(|error| error.to_string())?;
    let logs = settings.logs.clone();
    host.set_log_hook(move |plugin_id, level, message| {
        logs.log_plugin(plugin_id, LogLevel::from(level), message);
    });
    let plugin_id = host.manifest().id.clone();
    let data_config = data_config_path(settings, &plugin_id);
    let config = load_config_for_plugin_paths(
        host.plugin_dir(),
        data_config.as_deref(),
        settings.config.as_ref(),
    )?;
    let mode = settings.effective_mode();
    let hello = match host.launch() {
        Ok(hello) => hello,
        Err(error) => {
            let detail = error.to_string();
            if let Err(cleanup_error) = stop_host_value(host) {
                tracing::warn!(
                    target: "corsax",
                    "plugin cleanup after launch failure failed: {cleanup_error}"
                );
            }
            return Err(ConnectionError::message(detail));
        }
    };
    let protocol_name = hello.protocol_name;
    let plugin_name = Some(host.manifest().name.clone());
    let start_params = StartParams {
        config,
        ..StartParams::default()
    };
    let (connection, socks5_addr) = match mode {
        RouteMode::ProxyOnly => {
            let result = match host.start(start_params) {
                Ok(result) => result,
                Err(error) => {
                    let detail = error.to_string();
                    if let Err(cleanup_error) = stop_host_value(host) {
                        tracing::warn!(
                            target: "corsax",
                            "plugin cleanup after start failure failed: {cleanup_error}"
                        );
                    }
                    return Err(ConnectionError::message(detail));
                }
            };
            #[cfg(target_os = "linux")]
            let connection = ActiveConnection { host, tunnel: None };
            #[cfg(not(target_os = "linux"))]
            let connection = ActiveConnection { host };
            (connection, result.socks5_addr)
        }
        RouteMode::Tun => start_tun_connection(host, start_params, settings)?,
    };
    settings.selected_plugin_id = Some(plugin_id);
    persist_last_used(settings);
    #[cfg(target_os = "linux")]
    let counters = connection
        .tunnel
        .as_ref()
        .map_or_else(TrafficCounters::new, TunnelSession::traffic_counters);
    #[cfg(not(target_os = "linux"))]
    let counters = TrafficCounters::new();
    Ok((
        connection,
        ConnectionDetails {
            socks5_addr,
            protocol_name,
            plugin_name,
            counters,
        },
    ))
}

fn persist_last_used(settings: &WorkerSettings) {
    let mode = settings.effective_mode();
    if let Some(path) = settings.settings_path.as_deref() {
        let mut stored = load_settings(path);
        stored.set_last_used(settings.selected_plugin_id.clone(), mode);
        if let Err(error) = save_settings(path, &stored) {
            tracing::warn!(target: "corsax", "could not persist last-used settings: {error}");
        }
        return;
    }
    let Some(path) = settings.state_path.as_deref() else {
        return;
    };
    let state = PersistedState::new(settings.selected_plugin_id.clone(), mode);
    if let Err(error) = save_state(path, &state) {
        tracing::warn!(target: "corsax", "could not persist last-used state: {error}");
    }
}

#[cfg(unix)]
fn data_config_path(settings: &WorkerSettings, plugin_id: &str) -> Option<PathBuf> {
    let root = settings.settings_path.as_deref()?.parent()?;
    let paths = corsax_storage::paths::CorsaxPaths::new(root);
    Some(paths.plugin_config_file(plugin_id))
}

#[cfg(not(unix))]
fn connect(
    settings: &mut WorkerSettings,
) -> Result<(ActiveConnection, ConnectionDetails), ConnectionError> {
    if settings.effective_mode() == RouteMode::Tun {
        return Err(ConnectionError::message(
            "TUN mode is only supported on Linux with corsax-netd",
        ));
    }
    Err(ConnectionError::message(
        "the out-of-process plugin host requires a Unix platform",
    ))
}

#[cfg(target_os = "android")]
const ANDROID_STATUS_POLL_INTERVAL: Duration = Duration::from_secs(1);

#[cfg(target_os = "android")]
fn connect(
    settings: &mut WorkerSettings,
) -> Result<(ActiveConnection, ConnectionDetails), ConnectionError> {
    let path = settings
        .plugin_override
        .clone()
        .or_else(|| settings.plugin_path.clone())
        .ok_or_else(|| {
            ConnectionError::message(
                "no plugin configured; install an Android plugin APK and reconnect",
            )
        })?;
    let mode = settings.effective_mode();
    if mode == RouteMode::Tun {
        AndroidVpnSession::request_permission().map_err(ConnectionError::message)?;
    }
    let mut host = match AndroidPluginHost::open(&path) {
        Ok(host) => host,
        Err(error) => {
            if mode == RouteMode::Tun {
                stop_android_vpn_best_effort("after plugin open failure");
            }
            return Err(ConnectionError::message(error.to_string()));
        }
    };
    let plugin_id = host.manifest().id.clone();
    let data_config = data_config_path(settings, &plugin_id);
    let config = match load_config_for_plugin_paths(
        host.plugin_dir(),
        data_config.as_deref(),
        settings.config.as_ref(),
    ) {
        Ok(config) => config,
        Err(error) => {
            cleanup_failed_android_connect(host, mode == RouteMode::Tun);
            return Err(ConnectionError::message(error));
        }
    };
    let hello = match host.launch() {
        Ok(hello) => hello,
        Err(error) => {
            let detail = error.to_string();
            cleanup_failed_android_connect(host, mode == RouteMode::Tun);
            return Err(ConnectionError::message(detail));
        }
    };
    let protocol_name = hello.protocol_name;
    let plugin_name = Some(host.manifest().name.clone());
    let start_params = StartParams {
        config,
        ..StartParams::default()
    };
    let (connection, socks5_addr) = match mode {
        RouteMode::ProxyOnly => match host.start(start_params) {
            Ok(result) => (
                ActiveConnection {
                    host,
                    tunnel: None,
                    last_status_poll: Instant::now(),
                },
                result.socks5_addr,
            ),
            Err(error) => {
                let detail = error.to_string();
                cleanup_failed_android_connect(host, false);
                return Err(ConnectionError::message(detail));
            }
        },
        RouteMode::Tun => {
            let active_plugin_package = host.package_name().to_owned();
            match AndroidVpnSession::start(&mut host, start_params, &active_plugin_package) {
                Ok((session, socks5_addr)) => (
                    ActiveConnection {
                        host,
                        tunnel: Some(session),
                        last_status_poll: Instant::now(),
                    },
                    socks5_addr,
                ),
                Err(detail) => {
                    cleanup_failed_android_connect(host, true);
                    return Err(ConnectionError::message(detail));
                }
            }
        }
    };
    settings.selected_plugin_id = Some(plugin_id);
    persist_last_used(settings);
    let counters = connection
        .tunnel
        .as_ref()
        .map_or_else(TrafficCounters::new, AndroidVpnSession::traffic_counters);
    Ok((
        connection,
        ConnectionDetails {
            socks5_addr,
            protocol_name,
            plugin_name,
            counters,
        },
    ))
}

#[cfg(target_os = "android")]
fn stop_android_vpn_best_effort(context: &str) {
    if let Err(error) = crate::android::jni::stop_vpn() {
        tracing::warn!(
            target: "corsax",
            "failed to stop Android VPN {context}: {error}"
        );
    }
}

#[cfg(target_os = "android")]
fn cleanup_failed_android_connect(mut host: AndroidPluginHost, vpn_mode: bool) {
    if let Err(error) = host.stop() {
        tracing::warn!(
            target: "corsax",
            "Android plugin stop during connect cleanup failed: {error}"
        );
    }
    if vpn_mode {
        stop_android_vpn_best_effort("during connect cleanup");
    }
    if let Err(error) = host.unbind() {
        tracing::warn!(
            target: "corsax",
            "Android plugin unbind during connect cleanup failed: {error}"
        );
    }
    drop(host);
}

#[cfg(all(target_os = "linux", test))]
fn connect_tun(
    host: &mut Host,
    start_params: StartParams,
    settings: &mut WorkerSettings,
) -> Result<(TunnelSession, String), ConnectionError> {
    let socket_path = settings
        .test_net
        .as_ref()
        .map(|test_net| test_net.netd_socket.clone())
        .or_else(|| settings.netd_socket.clone())
        .unwrap_or_else(|| PathBuf::from(DEFAULT_NETD_SOCKET));
    let forwarder_start = settings
        .test_net
        .as_mut()
        .and_then(|test_net| test_net.forwarder_start.take());
    match forwarder_start {
        Some(starter) => TunnelSession::connect_with(host, start_params, &socket_path, starter),
        None => TunnelSession::connect_at(host, start_params, &socket_path),
    }
}

#[cfg(all(target_os = "linux", not(test)))]
fn connect_tun(
    host: &mut Host,
    start_params: StartParams,
    settings: &mut WorkerSettings,
) -> Result<(TunnelSession, String), ConnectionError> {
    let socket_path = settings
        .netd_socket
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_NETD_SOCKET));
    TunnelSession::connect_at(host, start_params, &socket_path)
}

#[cfg(target_os = "linux")]
fn start_tun_connection(
    mut host: Host,
    start_params: StartParams,
    settings: &mut WorkerSettings,
) -> Result<(ActiveConnection, String), ConnectionError> {
    match connect_tun(&mut host, start_params, settings) {
        Ok((tunnel, socks5_addr)) => Ok((
            ActiveConnection {
                host,
                tunnel: Some(tunnel),
            },
            socks5_addr,
        )),
        Err(detail) => {
            if let Err(cleanup_error) = stop_host_value(host) {
                tracing::warn!(
                    target: "corsax",
                    "plugin cleanup after TUN failure failed: {cleanup_error}"
                );
            }
            Err(detail)
        }
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn start_tun_connection(
    host: Host,
    _start_params: StartParams,
    _settings: &mut WorkerSettings,
) -> Result<(ActiveConnection, String), ConnectionError> {
    let detail = "TUN mode is only supported on Linux with corsax-netd".to_owned();
    if let Err(cleanup_error) = stop_host_value(host) {
        tracing::warn!(
            target: "corsax",
            "plugin cleanup after TUN failure failed: {cleanup_error}"
        );
    }
    Err(ConnectionError::message(detail))
}

#[cfg(all(unix, not(target_os = "android")))]
fn stop_host_value(mut host: Host) -> Result<(), String> {
    let result = host.stop().map(|_| ()).map_err(|error| error.to_string());
    drop(host);
    result
}

/// Tears down a connection in order: data plane forwarder, netd stream (which
/// triggers netd cleanup), then the plugin host.
#[cfg(all(unix, not(target_os = "android")))]
fn stop_connection(active: &mut Option<ActiveConnection>) -> Result<(), String> {
    let Some(connection) = active.take() else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    let ActiveConnection { mut host, tunnel } = connection;
    #[cfg(not(target_os = "linux"))]
    let ActiveConnection { mut host } = connection;
    #[cfg(target_os = "linux")]
    if let Some(tunnel) = tunnel {
        tunnel.shutdown();
    }
    let result = host.stop().map(|_| ()).map_err(|error| error.to_string());
    drop(host);
    result
}

#[cfg(target_os = "android")]
fn stop_connection(active: &mut Option<ActiveConnection>) -> Result<(), String> {
    let Some(connection) = active.take() else {
        return Ok(());
    };
    let ActiveConnection {
        mut host, tunnel, ..
    } = connection;
    let mut first_error = None;
    // 1. Send `stop` to the plugin without unbinding yet.
    if let Err(error) = host.stop() {
        let message = error.to_string();
        tracing::warn!(target: "corsax", "Android plugin stop failed: {message}");
        first_error.get_or_insert(message);
    }
    // 2. Close the TUN forwarder/fd, then stop `CorsaxVpnService`.
    if let Some(session) = tunnel {
        session.shutdown();
    }
    // 3. Unbind the plugin APK service cleanly.
    if let Err(error) = host.unbind() {
        tracing::warn!(target: "corsax", "Android plugin unbind failed: {error}");
        first_error.get_or_insert(error);
    }
    drop(host);
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

#[cfg(not(unix))]
fn stop_connection(active: &mut Option<ActiveConnection>) -> Result<(), String> {
    active.take();
    Ok(())
}

#[cfg(all(unix, not(target_os = "android")))]
fn monitor_connection(
    settings: &mut WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
) {
    let Some(current) = state.active.as_ref() else {
        return;
    };
    if current.host.state() != PluginState::Error {
        return;
    }
    let detail = current
        .host
        .last_error()
        .unwrap_or_else(|| "plugin entered error state".to_owned());
    handle_unexpected_disconnect(settings, state, events, detail);
}

#[cfg(target_os = "android")]
fn monitor_connection(
    settings: &mut WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
) {
    let Some(current) = state.active.as_mut() else {
        return;
    };
    if current.host.state() != PluginState::Error
        && current.last_status_poll.elapsed() >= ANDROID_STATUS_POLL_INTERVAL
    {
        current.last_status_poll = Instant::now();
        if let Err(error) = current.host.poll_status() {
            tracing::warn!(
                target: "corsax",
                "Android plugin status poll failed: {error}"
            );
        }
    }
    if current.host.state() != PluginState::Error {
        return;
    }
    let detail = current
        .host
        .last_error()
        .unwrap_or_else(|| "plugin entered error state".to_owned());
    handle_unexpected_disconnect(settings, state, events, detail);
}

#[cfg(unix)]
fn handle_unexpected_disconnect(
    settings: &mut WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
    detail: String,
) {
    if let Err(error) = stop_connection(&mut state.active) {
        tracing::warn!(target: "corsax", "plugin error cleanup failed: {error}");
        settings.logs.log_host(
            LogLevel::Warn,
            format!("plugin error cleanup failed: {error}"),
        );
    }
    tracing::error!(target: "corsax", "{detail}");
    settings.logs.log_host(
        LogLevel::Error,
        format!("plugin disconnected unexpectedly: {detail}"),
    );

    if state.user_intent_connected
        && settings.auto_reconnect_enabled()
        && let Some(delay) = state.reconnect.schedule(Instant::now())
    {
        let attempt = state.reconnect.attempts();
        let max = state.reconnect.max_attempts();
        tracing::warn!(
            target: "corsax",
            "scheduling automatic reconnect attempt {attempt}/{max} in {} ms",
            delay.as_millis()
        );
        settings.logs.log_host(
            LogLevel::Warn,
            format!(
                "unexpected disconnect; reconnecting attempt {attempt}/{max} in {} ms",
                delay.as_millis()
            ),
        );
        send_status(events, ConnectionStatus::Connecting, None);
        return;
    }

    state.user_intent_connected = false;
    state.reconnect.cancel();
    send_status(
        events,
        ConnectionStatus::Error,
        Some(ConnectionError::message(detail)),
    );
}

#[cfg(unix)]
fn tick_reconnect(
    settings: &mut WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
) {
    if state.active.is_some() || !state.reconnect.is_pending() {
        return;
    }
    if !state.reconnect.take_if_due(Instant::now()) {
        return;
    }
    if !state.user_intent_connected || !settings.auto_reconnect_enabled() {
        state.user_intent_connected = false;
        state.reconnect.cancel();
        return;
    }

    let attempt = state.reconnect.attempts();
    let max = state.reconnect.max_attempts();
    tracing::info!(target: "corsax", "automatic reconnect attempt {attempt}/{max}");
    settings.logs.log_host(
        LogLevel::Info,
        format!("automatic reconnect attempt {attempt}/{max}"),
    );
    send_status(events, ConnectionStatus::Connecting, None);
    match connect(settings) {
        Ok((connection, details)) => {
            install_connected(
                settings,
                state,
                events,
                connection,
                details,
                "automatic reconnect succeeded",
            );
        }
        Err(detail) => {
            tracing::error!(target: "corsax", "{detail}");
            settings.logs.log_host(
                LogLevel::Error,
                format!("automatic reconnect attempt {attempt}/{max} failed: {detail}"),
            );
            if settings.auto_reconnect_enabled()
                && let Some(delay) = state.reconnect.schedule(Instant::now())
            {
                let next = state.reconnect.attempts();
                tracing::warn!(
                    target: "corsax",
                    "next automatic reconnect attempt {next}/{max} in {} ms",
                    delay.as_millis()
                );
                settings.logs.log_host(
                    LogLevel::Warn,
                    format!(
                        "next automatic reconnect attempt {next}/{max} in {} ms",
                        delay.as_millis()
                    ),
                );
                send_status(events, ConnectionStatus::Connecting, None);
                return;
            }
            state.user_intent_connected = false;
            state.reconnect.cancel();
            send_status(events, ConnectionStatus::Error, Some(detail));
        }
    }
}

#[cfg(not(unix))]
fn tick_reconnect(
    _settings: &mut WorkerSettings,
    _state: &mut WorkerState,
    _events: &Sender<WorkerEvent>,
) {
}

#[cfg(not(unix))]
fn monitor_connection(
    _settings: &mut WorkerSettings,
    _state: &mut WorkerState,
    _events: &Sender<WorkerEvent>,
) {
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::env;
    use std::fs;
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn test_network_constructor_quits_cleanly_without_a_plugin() {
        let mut worker = WorkerHandle::spawn_with_test_network(
            None,
            Map::new(),
            RouteMode::ProxyOnly,
            PathBuf::from("/tmp/corsax-unused-test-netd.sock"),
            None,
        );
        worker.send(Command::Quit).expect("send quit");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut quit_complete = false;
        while !quit_complete && Instant::now() < deadline {
            quit_complete = worker
                .drain_events()
                .iter()
                .any(|event| matches!(event, WorkerEvent::QuitComplete));
            if !quit_complete {
                thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(quit_complete, "worker did not report quit completion");
        worker.join();
    }

    #[test]
    fn worker_telemetry_publishes_stats_and_resets_on_disconnect() {
        let shared = TelemetryHandle::new();
        let mut telemetry = WorkerTelemetry::new(shared.clone());
        let counters = TrafficCounters::new();
        let details = ConnectionDetails {
            socks5_addr: "127.0.0.1:1080".to_owned(),
            protocol_name: Some("WireGuard".to_owned()),
            plugin_name: Some("Example Plugin".to_owned()),
            counters: counters.clone(),
        };
        let started = Instant::now();
        telemetry.on_connected(&details, started);
        counters.add_rx(2048);
        counters.add_tx(1024);
        telemetry.sample_if_due(started + Duration::from_secs(1));

        let connected = shared.snapshot();
        assert!(connected.connected);
        assert_eq!(connected.stats.rx_bytes, 2048);
        assert_eq!(connected.stats.tx_bytes, 1024);
        assert_eq!(connected.stats.rx_bps, 2048);
        assert_eq!(connected.stats.tx_bps, 1024);
        assert_eq!(connected.protocol_label, "WireGuard");
        assert_eq!(
            connected.socks5_addr,
            Some("127.0.0.1:1080".parse().expect("valid SOCKS5 address"))
        );

        telemetry.on_disconnected();
        let disconnected = shared.snapshot();
        assert!(!disconnected.connected);
        assert_eq!(
            disconnected.stats,
            crate::telemetry::SessionStats::default()
        );
        assert_eq!(disconnected.socks5_addr, None);
        assert_eq!(disconnected.protocol_label, "WireGuard");
    }

    #[test]
    fn status_event_preserves_netd_connection_kind() {
        let (events, receiver) = mpsc::channel();
        let error = ConnectionError::netd_connect(
            std::path::Path::new("/tmp/missing-netd.sock"),
            std::io::Error::new(std::io::ErrorKind::NotFound, "missing"),
        );
        send_status(&events, ConnectionStatus::Error, Some(error));

        let event = receiver.try_recv().expect("status event");
        match event {
            WorkerEvent::Status {
                detail,
                netd_connection,
                ..
            } => {
                assert!(
                    detail
                        .expect("error detail")
                        .contains("corsax-netd is not running")
                );
                let structured = netd_connection.expect("structured netd error");
                assert_eq!(structured.kind, std::io::ErrorKind::NotFound);
                assert!(structured.is_unavailable());
            }
            WorkerEvent::QuitComplete => panic!("expected an error status"),
        }
    }

    #[test]
    fn explicit_overrides_reject_setting_commands() {
        let (events, _events_receiver) = mpsc::channel();
        let mut settings = WorkerSettings::from_options(WorkerOptions {
            plugin_path: None,
            config: None,
            mode: RouteMode::ProxyOnly,
            netd_socket: None,
            state_path: None,
            settings_path: None,
            discovery_root: None,
            selected_plugin_id: None,
            plugin_override: Some(PathBuf::from("/tmp/development-plugin")),
            mode_override: Some(RouteMode::Tun),
            logs: LogService::disabled(),
        });
        let mut state = WorkerState::new(ReconnectPolicy::standard());

        assert!(!handle_command(
            Command::SetMode(RouteMode::ProxyOnly),
            &mut settings,
            &mut state,
            &events,
        ));
        assert_eq!(settings.effective_mode(), RouteMode::Tun);
        assert!(!handle_command(
            Command::SelectPlugin {
                plugin_id: "io.example.other".to_owned(),
                plugin_path: PathBuf::from("/tmp/other-plugin"),
            },
            &mut settings,
            &mut state,
            &events,
        ));
        assert_eq!(settings.plugin_path, None);
        assert_eq!(
            settings.plugin_override,
            Some(PathBuf::from("/tmp/development-plugin"))
        );
    }

    #[test]
    fn persist_last_used_writes_settings_json_and_preserves_preferences() {
        let dir = env::temp_dir().join(format!(
            "corsax-worker-settings-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create settings test dir");
        let settings_path = dir.join("settings.json");
        let state_path = dir.join("state.json");
        let initial = corsax_storage::settings::Settings {
            auto_connect: true,
            ping_target: Some("1.1.1.1".to_owned()),
            ..corsax_storage::settings::Settings::default()
        };
        corsax_storage::settings::save_settings(&settings_path, &initial)
            .expect("write initial settings");

        let mut settings = WorkerSettings::from_options(WorkerOptions {
            plugin_path: None,
            config: None,
            mode: RouteMode::ProxyOnly,
            netd_socket: None,
            state_path: Some(state_path.clone()),
            settings_path: Some(settings_path.clone()),
            discovery_root: None,
            selected_plugin_id: None,
            plugin_override: None,
            mode_override: None,
            logs: LogService::disabled(),
        });
        settings.selected_plugin_id = Some("io.example.vpn".to_owned());
        settings.mode = RouteMode::Tun;
        persist_last_used(&settings);

        let loaded = corsax_storage::settings::load_settings(&settings_path);
        assert!(
            loaded.auto_connect,
            "unrelated preferences must be preserved"
        );
        assert_eq!(loaded.ping_target.as_deref(), Some("1.1.1.1"));
        assert_eq!(loaded.selected_plugin(), Some("io.example.vpn"));
        assert_eq!(loaded.active_mode(), RouteMode::Tun);
        assert!(
            !state_path.exists(),
            "legacy state.json must not be written when settings.json is configured"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
