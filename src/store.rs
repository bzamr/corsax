//! Root-owned UI state and the non-blocking connection command channel.

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use corsax_core::{load_plugin_manifest, plugin_id_eq};
use nsh_core::file_dialog::{FileFilter, OpenDialog};

use crate::connection::{Command, ConnectionStatus, WorkerEvent, WorkerHandle, WorkerOptions};
use crate::discovery::{DiscoveredPlugin, discover_platform_plugins};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::lifecycle::close_should_quit;
use crate::lifecycle::{
    AutoConnectDecision, NotificationGate, plan_auto_connect, starts_minimized,
};
use crate::netd::NetdConnectionError;
use corsax_storage::logging::{LogLevel, LogService};
use corsax_storage::mode::RouteMode;
use corsax_storage::paths::CorsaxPaths;
use corsax_storage::settings::{Settings, load_settings};
use corsax_telemetry::{
    DEFAULT_IP_ENDPOINT, DEFAULT_PING_TARGET, DEFAULT_PROBE_TIMEOUT, ExitIpError, ExitIpState,
    PingError, PingScheduler, SessionStats, TelemetrySnapshot, UNKNOWN_PROTOCOL_LABEL,
};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use nsh_core::element::desktop::WindowRef;
use nsh_core::notifications::Notification;
use nsh_core::prelude::*;

const EVENT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Test/dev seams for the Linux helper installer, mirroring [`WorkerOptions`].
#[derive(Clone, Default)]
pub(crate) struct HelperOptions {
    #[cfg(target_os = "linux")]
    pub(crate) pkexec_program: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    pub(crate) helper_binary: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    pub(crate) helper_user: Option<String>,
}

/// The action represented by the single window button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionAction {
    Connect,
    Disconnect,
}

/// Copyable handles to all state shared by the window and tray.
#[derive(Clone, Copy)]
pub(crate) struct AppStore {
    status: Signal<ConnectionStatus>,
    error_detail: Signal<Option<SharedString>>,
    netd_connection_error: Signal<Option<NetdConnectionError>>,
    busy: Signal<bool>,
    disconnect_requested: Signal<bool>,
    quitting: Signal<bool>,
    window_open: Signal<bool>,
    plugins: Signal<Vec<DiscoveredPlugin>>,
    selected_plugin_id: Signal<Option<String>>,
    mode: Signal<RouteMode>,
    plugin_override: Stored<Option<PathBuf>>,
    mode_override: Stored<Option<RouteMode>>,
    discovery_root: Stored<Option<PathBuf>>,
    notice: Signal<Option<SharedString>>,
    notice_is_error: Signal<bool>,
    management_busy: Signal<bool>,
    helper_busy: Signal<bool>,
    netd_available: Signal<bool>,
    netd_socket: Stored<Option<PathBuf>>,
    #[cfg(target_os = "linux")]
    pkexec_program: Stored<Option<PathBuf>>,
    #[cfg(target_os = "linux")]
    helper_binary: Stored<Option<PathBuf>>,
    #[cfg(target_os = "linux")]
    helper_user: Stored<Option<String>>,
    telemetry_stats: Signal<SessionStats>,
    telemetry_protocol: Signal<SharedString>,
    telemetry_interface: Signal<Option<SharedString>>,
    telemetry_exit_ip: Signal<ExitIpState>,
    telemetry_ping_ms: Signal<Option<u64>>,
    telemetry_runtime: Stored<TelemetryRuntime>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    window_ref: Stored<Option<WindowRef>>,
    worker: Stored<WorkerHandle>,
}

/// Completion posted by a detached exit-IP lookup worker thread.
struct ExitIpCompletion {
    generation: u64,
    result: Result<IpAddr, ExitIpError>,
}

/// Completion posted by a detached ping probe worker thread.
struct PingCompletion {
    generation: u64,
    result: Result<u64, PingError>,
}

/// Engine-thread telemetry orchestration: one-shot exit IP lookups, the 5s
/// ping gate, and the last loaded `settings.json` preferences.
struct TelemetryRuntime {
    settings_path: Option<PathBuf>,
    settings: Settings,
    logs: LogService,
    auto_connect_gate: NotificationGate,
    exit_ip_generation: u64,
    exit_ip_tx: Sender<ExitIpCompletion>,
    exit_ip_rx: Receiver<ExitIpCompletion>,
    ping_generation: u64,
    ping_in_flight: bool,
    ping_tx: Sender<PingCompletion>,
    ping_rx: Receiver<PingCompletion>,
    ping_scheduler: PingScheduler,
}

impl TelemetryRuntime {
    fn new(settings_path: Option<PathBuf>, logs: LogService) -> Self {
        let settings = settings_path
            .as_deref()
            .map_or_else(Settings::default, load_settings);
        logs.set_disk_logging(settings.disk_logging);
        let (exit_ip_tx, exit_ip_rx) = mpsc::channel();
        let (ping_tx, ping_rx) = mpsc::channel();
        Self {
            settings_path,
            settings,
            logs,
            auto_connect_gate: NotificationGate::new(),
            exit_ip_generation: 0,
            exit_ip_tx,
            exit_ip_rx,
            ping_generation: 0,
            ping_in_flight: false,
            ping_tx,
            ping_rx,
            ping_scheduler: PingScheduler::new(),
        }
    }

    fn reload_settings(&mut self) {
        if let Some(path) = self.settings_path.as_deref() {
            self.settings = load_settings(path);
            self.logs.set_disk_logging(self.settings.disk_logging);
        }
    }

    fn allow_live_mode_switch(&mut self) -> bool {
        self.reload_settings();
        self.settings.allow_live_mode_switch
    }

    fn arm_auto_connect_gate(&mut self) {
        self.auto_connect_gate.arm();
    }

    fn disarm_auto_connect_gate(&mut self) {
        self.auto_connect_gate.disarm();
    }

    fn claim_auto_connect_notification(&mut self) -> bool {
        self.auto_connect_gate.claim()
    }

    fn ip_endpoint(&mut self) -> String {
        self.reload_settings();
        self.settings
            .ip_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|endpoint| !endpoint.is_empty())
            .unwrap_or(DEFAULT_IP_ENDPOINT)
            .to_owned()
    }

    fn ping_target(&mut self) -> String {
        self.reload_settings();
        self.settings
            .ping_target
            .as_deref()
            .map(str::trim)
            .filter(|target| !target.is_empty())
            .unwrap_or(DEFAULT_PING_TARGET)
            .to_owned()
    }

    /// Automatic background network probes are enabled when the Host has a
    /// configured settings source; explicit manual refresh still works without
    /// one and uses the sensible defaults.
    fn automatic_network_probes_enabled(&self) -> bool {
        self.settings_path.is_some()
    }
}

struct StoreSeed {
    worker: WorkerHandle,
    plugins: Vec<DiscoveredPlugin>,
    selected_plugin_id: Option<String>,
    mode: RouteMode,
    plugin_override: Option<PathBuf>,
    mode_override: Option<RouteMode>,
    discovery_root: Option<PathBuf>,
    settings_path: Option<PathBuf>,
    logs: LogService,
    start_minimized: bool,
    netd_socket: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    pkexec_program: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    helper_binary: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    helper_user: Option<String>,
}

fn netd_socket_available(override_path: Option<&Path>) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::FileTypeExt;

        let path = override_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(crate::tunnel::DEFAULT_NETD_SOCKET));
        fs::metadata(&path)
            .map(|metadata| metadata.is_file() || metadata.file_type().is_socket())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = override_path;
        true
    }
}

struct NormalizedPluginSelection {
    plugin_path: Option<PathBuf>,
    plugin_override: Option<PathBuf>,
    selected_plugin_id: Option<String>,
}

fn canonical_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn manifest_plugin_id(path: &Path) -> Option<String> {
    load_plugin_manifest(path)
        .ok()
        .map(|manifest| manifest.id)
        .filter(|id| corsax_core::is_safe_plugin_id(id))
}

/// Resolves the one plugin path and identity shared by the store and worker.
/// An explicit or unmatched path is never replaced by a discovered fallback.
fn normalize_plugin_selection(
    options: &WorkerOptions,
    plugins: &[DiscoveredPlugin],
) -> NormalizedPluginSelection {
    let requested_path = options
        .plugin_override
        .clone()
        .or_else(|| options.plugin_path.clone());
    let explicit_request = options.plugin_override.is_some()
        || options.config.is_some()
        || options.discovery_root.is_none();

    if let Some(requested_path) = requested_path {
        let requested_path = canonical_path(&requested_path);
        if !explicit_request
            && let Some(plugin) = plugins.iter().find(|plugin| plugin.path == requested_path)
        {
            return NormalizedPluginSelection {
                plugin_path: Some(plugin.path.clone()),
                plugin_override: None,
                selected_plugin_id: Some(plugin.id.clone()),
            };
        }
        return NormalizedPluginSelection {
            plugin_path: Some(requested_path.clone()),
            plugin_override: Some(requested_path.clone()),
            selected_plugin_id: manifest_plugin_id(&requested_path),
        };
    }

    let selected_plugin_id = options
        .selected_plugin_id
        .as_ref()
        .and_then(|id| {
            plugins
                .iter()
                .find(|plugin| plugin_id_eq(&plugin.id, id))
                .map(|plugin| plugin.id.clone())
        })
        .or_else(|| plugins.first().map(|plugin| plugin.id.clone()));
    let plugin = selected_plugin_id
        .as_ref()
        .and_then(|id| plugins.iter().find(|plugin| plugin_id_eq(&plugin.id, id)))
        .or_else(|| plugins.first());
    let plugin_path = plugin.map(|plugin| plugin.path.clone());
    let plugin_override = if options.config.is_some() {
        plugin_path.clone()
    } else {
        None
    };
    NormalizedPluginSelection {
        plugin_path,
        plugin_override,
        selected_plugin_id,
    }
}

impl AppStore {
    pub(crate) fn new(mut options: WorkerOptions, _helper: HelperOptions) -> Self {
        // Bounded-scope deferral: this is a one-shot scan of direct children of
        // one local directory, completed before the first frame. Background
        // discovery with loading/refresh state would be a separate UI
        // architecture change and is intentionally deferred here.
        let plugins = options
            .discovery_root
            .as_deref()
            .map(discover_platform_plugins)
            .unwrap_or_default();
        let selection = normalize_plugin_selection(&options, &plugins);
        let mode = options.mode_override.unwrap_or(options.mode);
        let discovery_root = options.discovery_root.clone();
        let settings_path = options.settings_path.clone();
        let netd_socket = options.netd_socket.clone();
        let initial_settings = settings_path
            .as_deref()
            .map_or_else(Settings::default, load_settings);
        let logs = settings_path
            .as_deref()
            .or(options.state_path.as_deref())
            .and_then(Path::parent)
            .map(|root| CorsaxPaths::new(root).logs_dir())
            .map_or_else(LogService::disabled, |logs_dir| {
                LogService::new(logs_dir, initial_settings.disk_logging)
            });
        options.logs = logs.clone();
        options.plugin_path = selection.plugin_path;
        options.plugin_override = selection.plugin_override.clone();
        options.selected_plugin_id = selection.selected_plugin_id.clone();
        options.mode = mode;
        let mode_override = options.mode_override;
        let worker = WorkerHandle::spawn_with_options(options);
        Self::from_worker(StoreSeed {
            worker,
            plugins,
            selected_plugin_id: selection.selected_plugin_id,
            mode,
            plugin_override: selection.plugin_override,
            mode_override,
            discovery_root,
            settings_path,
            logs,
            start_minimized: starts_minimized(&initial_settings),
            netd_socket,
            #[cfg(target_os = "linux")]
            pkexec_program: _helper.pkexec_program,
            #[cfg(target_os = "linux")]
            helper_binary: _helper.helper_binary,
            #[cfg(target_os = "linux")]
            helper_user: _helper.helper_user,
        })
    }

    fn from_worker(seed: StoreSeed) -> Self {
        let netd_available = netd_socket_available(seed.netd_socket.as_deref());
        Self {
            status: signal(ConnectionStatus::Disconnected),
            error_detail: signal(None),
            netd_connection_error: signal(None),
            busy: signal(false),
            disconnect_requested: signal(false),
            quitting: signal(false),
            window_open: signal(!seed.start_minimized),
            plugins: signal(seed.plugins),
            selected_plugin_id: signal(seed.selected_plugin_id),
            mode: signal(seed.mode),
            plugin_override: stored(seed.plugin_override),
            mode_override: stored(seed.mode_override),
            discovery_root: stored(seed.discovery_root),
            notice: signal(None),
            notice_is_error: signal(false),
            management_busy: signal(false),
            helper_busy: signal(false),
            netd_available: signal(netd_available),
            netd_socket: stored(seed.netd_socket),
            #[cfg(target_os = "linux")]
            pkexec_program: stored(seed.pkexec_program),
            #[cfg(target_os = "linux")]
            helper_binary: stored(seed.helper_binary),
            #[cfg(target_os = "linux")]
            helper_user: stored(seed.helper_user),
            telemetry_stats: signal(SessionStats::default()),
            telemetry_protocol: signal(SharedString::from(UNKNOWN_PROTOCOL_LABEL)),
            telemetry_interface: signal(None),
            telemetry_exit_ip: signal(ExitIpState::Unknown),
            telemetry_ping_ms: signal(None),
            telemetry_runtime: stored(TelemetryRuntime::new(seed.settings_path, seed.logs)),
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            window_ref: stored(None),
            worker: stored(seed.worker),
        }
    }

    /// Drains worker events without ever waiting on the plugin thread.
    pub(crate) fn start_polling(self) {
        self.start_interface_detection();
        if self.automatic_network_probes_enabled() {
            self.trigger_exit_ip_lookup(false);
        }
        self.initialize_startup_lifecycle();
        set_interval(EVENT_POLL_INTERVAL, move || {
            self.refresh_netd_availability();
            let quit_ready = self.poll_events();
            self.refresh_telemetry();
            if quit_ready {
                crate::platform::quit();
            }
        });
    }

    fn logs(self) -> LogService {
        self.telemetry_runtime.with(|runtime| runtime.logs.clone())
    }

    fn initialize_startup_lifecycle(self) {
        let settings = self.telemetry_runtime.with(|runtime| {
            runtime.reload_settings();
            runtime.settings.clone()
        });
        let target_valid = self.auto_connect_target_valid();
        match plan_auto_connect(&settings, target_valid) {
            AutoConnectDecision::Disabled => {}
            AutoConnectDecision::NotifyMissing => {
                self.telemetry_runtime
                    .with(|runtime| runtime.arm_auto_connect_gate());
                self.logs().log_host(
                    LogLevel::Warn,
                    "auto_connect skipped: no valid last-active plugin or configuration",
                );
                self.notify_auto_connect_failure(
                    "Automatic connection was skipped because no valid last-active plugin or configuration is available.",
                );
            }
            AutoConnectDecision::Attempt => {
                self.telemetry_runtime
                    .with(|runtime| runtime.arm_auto_connect_gate());
                self.logs().log_host(
                    LogLevel::Info,
                    "auto_connect: attempting the last-active plugin",
                );
                self.start_auto_connect_attempt();
            }
        }
    }

    /// Validates that the last-active plugin exists and its runtime bundle is
    /// usable. Missing settings or explicitly configured overrides fall back
    /// to the normalized plugin selection, but a stale plugin id never falls
    /// back to some other installed plugin.
    fn auto_connect_target_valid(self) -> bool {
        if let Some(path) = self.plugin_override.get() {
            return corsax_core::validate_plugin_folder(&path).is_ok();
        }
        let selected = self.telemetry_runtime.with(|runtime| {
            runtime.reload_settings();
            runtime.settings.selected_plugin().map(str::to_owned)
        });
        let Some(selected) = selected else {
            return false;
        };
        self.plugins.with(|plugins| {
            plugins
                .iter()
                .find(|plugin| plugin_id_eq(&plugin.id, &selected))
                .is_some_and(|plugin| corsax_core::validate_plugin_folder(&plugin.path).is_ok())
        })
    }

    fn start_auto_connect_attempt(self) {
        self.clear_notice();
        self.disconnect_requested.set(false);
        self.error_detail.set(None);
        self.netd_connection_error.set(None);
        self.busy.set(true);
        self.status.set(ConnectionStatus::Connecting);
        if let Err(error) = self.send_command(Command::Connect) {
            self.report_send_error(error.clone());
            self.notify_auto_connect_failure(&format!(
                "Automatic connection could not start: {error}"
            ));
        }
    }

    fn notify_auto_connect_failure(self, body: &str) {
        let should_notify = self
            .telemetry_runtime
            .with(|runtime| runtime.claim_auto_connect_notification());
        if !should_notify {
            return;
        }
        self.logs()
            .log_host(LogLevel::Warn, format!("auto_connect notification: {body}"));
        // Fire-and-forget: desktop notification failures are non-fatal and
        // must never block or panic the connection lifecycle.
        drop(show_notification(
            Notification::new("corsax-auto-connect", "Corsax", body).silent(true),
        ));
    }

    fn start_interface_detection(self) {
        spawn(async move {
            match blocking(corsax_telemetry::detect_active_interface).await {
                Ok(Some(interface)) => {
                    self.telemetry_interface
                        .set(Some(SharedString::from(interface.label())));
                }
                Ok(None) => {
                    self.telemetry_interface.set(None);
                }
                Err(error) if error.is_panic() => {
                    tracing::warn!(target: "corsax", "interface detection task panicked");
                }
                Err(_) => {}
            }
        });
    }

    fn automatic_network_probes_enabled(self) -> bool {
        self.telemetry_runtime
            .with(|runtime| runtime.automatic_network_probes_enabled())
    }

    fn refresh_telemetry(self) {
        let snapshot = self.worker.with(|worker| worker.telemetry().snapshot());
        self.telemetry_stats.set(snapshot.stats);
        if self.telemetry_protocol.get_untracked().as_str() != snapshot.protocol_label {
            self.telemetry_protocol
                .set(SharedString::from(snapshot.protocol_label.clone()));
        }
        self.apply_exit_ip_completions();
        self.apply_ping_completions();
        self.tick_ping_probe(snapshot);
    }

    fn apply_exit_ip_completions(self) {
        let results = self.telemetry_runtime.with(|runtime| {
            let mut accepted = Vec::new();
            while let Ok(completion) = runtime.exit_ip_rx.try_recv() {
                if completion.generation == runtime.exit_ip_generation {
                    accepted.push(completion.result);
                }
            }
            accepted
        });
        for result in results {
            let state = match result {
                Ok(ip) => ExitIpState::Available(ip),
                Err(error) => ExitIpState::Offline(error),
            };
            self.telemetry_exit_ip.set(state);
        }
    }

    fn apply_ping_completions(self) {
        let results = self.telemetry_runtime.with(|runtime| {
            let mut accepted = Vec::new();
            while let Ok(completion) = runtime.ping_rx.try_recv() {
                runtime.ping_in_flight = false;
                if completion.generation == runtime.ping_generation {
                    accepted.push(completion.result);
                }
            }
            accepted
        });
        let active = self.status.get_untracked() == ConnectionStatus::Connected
            && self.window_open.get_untracked();
        if !active {
            self.telemetry_ping_ms.set(None);
            return;
        }
        if let Some(result) = results.into_iter().last() {
            self.telemetry_ping_ms.set(result.ok());
        }
    }

    fn tick_ping_probe(self, snapshot: TelemetrySnapshot) {
        let now = Instant::now();
        let connected = self.status.get_untracked() == ConnectionStatus::Connected;
        let visible = self.window_open.get_untracked();
        let due = self.telemetry_runtime.with(|runtime| {
            if !runtime.automatic_network_probes_enabled() {
                runtime.ping_scheduler.set_connected(false);
                runtime.ping_scheduler.reset();
                return None;
            }
            runtime.ping_scheduler.set_gating(connected, visible);
            if !runtime.ping_scheduler.is_active() {
                runtime.ping_scheduler.reset();
                return None;
            }
            if runtime.ping_in_flight || !runtime.ping_scheduler.should_probe(now) {
                return None;
            }
            let proxy = snapshot.socks5_addr?;
            let target_text = runtime.ping_target();
            let target = corsax_telemetry::parse_ping_target(&target_text).ok()?;
            runtime.ping_generation += 1;
            runtime.ping_in_flight = true;
            runtime.ping_scheduler.record_probe(now);
            Some((
                runtime.ping_generation,
                runtime.ping_tx.clone(),
                proxy,
                target,
            ))
        });
        let Some((generation, tx, proxy, target)) = due else {
            return;
        };
        let spawned = thread::Builder::new()
            .name("corsax-telemetry-ping".to_owned())
            .spawn(move || {
                let result =
                    corsax_telemetry::measure_socks5_rtt(proxy, &target, DEFAULT_PROBE_TIMEOUT);
                let _ = tx.send(PingCompletion { generation, result });
            });
        if spawned.is_err() {
            self.telemetry_runtime
                .with(|runtime| runtime.ping_in_flight = false);
        }
    }

    fn trigger_exit_ip_lookup(self, through_proxy: bool) {
        let snapshot = self.worker.with(|worker| worker.telemetry().snapshot());
        let proxy = if through_proxy && snapshot.connected {
            snapshot.socks5_addr
        } else {
            None
        };
        let (generation, tx, endpoint) = self.telemetry_runtime.with(|runtime| {
            runtime.exit_ip_generation += 1;
            (
                runtime.exit_ip_generation,
                runtime.exit_ip_tx.clone(),
                runtime.ip_endpoint(),
            )
        });
        self.telemetry_exit_ip.set(ExitIpState::Loading);
        let spawned = thread::Builder::new()
            .name("corsax-telemetry-exit-ip".to_owned())
            .spawn(move || {
                let result = corsax_telemetry::lookup_exit_ip(&endpoint, proxy);
                let _ = tx.send(ExitIpCompletion { generation, result });
            });
        if spawned.is_err() {
            self.telemetry_exit_ip
                .set(ExitIpState::Offline(ExitIpError::RequestFailed(
                    "could not start lookup thread".to_owned(),
                )));
        }
    }

    /// Explicitly refreshes the exit IP through the active tunnel when
    /// connected, or directly when offline.
    #[allow(dead_code)]
    pub(crate) fn refresh_exit_ip(self) {
        let through_proxy = self.status.get_untracked() == ConnectionStatus::Connected;
        self.trigger_exit_ip_lookup(through_proxy);
    }

    #[allow(dead_code)]
    pub(crate) fn telemetry_stats(self) -> SessionStats {
        self.telemetry_stats.get()
    }

    #[allow(dead_code)]
    pub(crate) fn telemetry_protocol_label(self) -> SharedString {
        self.telemetry_protocol.get()
    }

    #[allow(dead_code)]
    pub(crate) fn telemetry_interface_label(self) -> Option<SharedString> {
        self.telemetry_interface.get()
    }

    #[allow(dead_code)]
    pub(crate) fn telemetry_exit_ip(self) -> ExitIpState {
        self.telemetry_exit_ip.get()
    }

    #[allow(dead_code)]
    pub(crate) fn telemetry_ping_ms(self) -> Option<u64> {
        self.telemetry_ping_ms.get()
    }

    fn refresh_netd_availability(self) {
        let socket = self.netd_socket.get();
        let available = netd_socket_available(socket.as_deref());
        self.netd_available.set(available);
    }

    fn poll_events(self) -> bool {
        let events = self.worker.with(|worker| worker.drain_events());
        let mut quit_ready = false;
        for event in events {
            match event {
                WorkerEvent::Status {
                    status,
                    detail,
                    netd_connection,
                } => self.apply_status(status, detail, netd_connection),
                WorkerEvent::QuitComplete => {
                    self.finish_quit();
                    quit_ready = true;
                }
            }
        }
        quit_ready
    }

    fn apply_status(
        self,
        status: ConnectionStatus,
        detail: Option<String>,
        netd_connection: Option<NetdConnectionError>,
    ) {
        self.netd_connection_error.set(netd_connection);
        let detail = detail.map(SharedString::from);
        match status {
            ConnectionStatus::Connecting => {
                self.status.set(ConnectionStatus::Connecting);
                self.error_detail.set(None);
                self.busy.set(true);
            }
            ConnectionStatus::Connected => {
                self.status.set(ConnectionStatus::Connected);
                self.error_detail.set(None);
                self.busy.set(self.disconnect_requested.get_untracked());
                self.telemetry_runtime
                    .with(|runtime| runtime.disarm_auto_connect_gate());
                self.on_telemetry_connected();
            }
            ConnectionStatus::Disconnected => {
                self.status.set(ConnectionStatus::Disconnected);
                self.error_detail.set(None);
                self.busy.set(false);
                self.disconnect_requested.set(false);
                self.telemetry_runtime
                    .with(|runtime| runtime.disarm_auto_connect_gate());
                self.on_telemetry_disconnected();
            }
            ConnectionStatus::Error => {
                let detail = detail.unwrap_or_else(|| SharedString::from("unknown plugin error"));
                tracing::error!(target: "corsax_ui", "{}", detail.as_str());
                self.error_detail.set(Some(detail));
                self.status.set(ConnectionStatus::Error);
                self.busy.set(false);
                self.disconnect_requested.set(false);
                self.on_telemetry_disconnected();
                let body = format!(
                    "Automatic connection failed: {}",
                    self.error_detail
                        .get_untracked()
                        .map_or_else(String::new, |detail| detail.as_str().to_owned())
                );
                self.notify_auto_connect_failure(&body);
            }
        }
    }

    fn on_telemetry_connected(self) {
        self.telemetry_runtime
            .with(|runtime| runtime.ping_scheduler.set_connected(true));
        if self.automatic_network_probes_enabled() {
            self.trigger_exit_ip_lookup(true);
        }
    }

    fn on_telemetry_disconnected(self) {
        self.telemetry_ping_ms.set(None);
        self.telemetry_runtime.with(|runtime| {
            runtime.ping_scheduler.set_connected(false);
            runtime.ping_scheduler.reset();
        });
        if self.automatic_network_probes_enabled() {
            self.trigger_exit_ip_lookup(false);
        }
    }

    fn send_command(self, command: Command) -> Result<(), String> {
        self.worker.with(|worker| worker.send(command))
    }

    pub(crate) fn plugins(self) -> Vec<DiscoveredPlugin> {
        self.plugins.get()
    }

    pub(crate) fn selected_plugin_id_signal(self) -> Signal<Option<String>> {
        self.selected_plugin_id
    }

    pub(crate) fn plugin_label(self) -> SharedString {
        if let Some(path) = self.plugin_override.get() {
            return SharedString::from(format!("{} (CLI)", path.display()));
        }
        if self.plugins.with(|plugins| plugins.is_empty()) {
            return SharedString::from("No plugins found");
        }
        self.selected_plugin_id
            .get()
            .map(SharedString::from)
            .unwrap_or_else(|| SharedString::from("No plugins found"))
    }

    pub(crate) fn mode(self) -> RouteMode {
        self.mode.get()
    }

    fn allow_live_mode_switch(self) -> bool {
        self.telemetry_runtime
            .with(|runtime| runtime.allow_live_mode_switch())
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn close_should_quit(self) -> bool {
        self.telemetry_runtime.with(|runtime| {
            runtime.reload_settings();
            close_should_quit(&runtime.settings)
        })
    }

    pub(crate) fn mode_label(self) -> SharedString {
        let mode = match self.mode.get() {
            RouteMode::ProxyOnly => "Proxy",
            RouteMode::Tun => "TUN",
        };
        if self.mode_override.get().is_some() {
            SharedString::from(format!("{mode} (CLI)"))
        } else {
            SharedString::from(mode)
        }
    }

    pub(crate) fn error_detail(self) -> Option<SharedString> {
        self.error_detail.get()
    }

    pub(crate) fn notice(self) -> Option<SharedString> {
        self.notice.get()
    }

    pub(crate) fn notice_is_error(self) -> bool {
        self.notice_is_error.get()
    }

    fn show_notice(self, message: impl Into<SharedString>, is_error: bool) {
        self.notice_is_error.set(is_error);
        self.notice.set(Some(message.into()));
    }

    fn clear_notice(self) {
        self.notice.set(None);
        self.notice_is_error.set(false);
    }

    fn selected_managed_plugin_id(self) -> Option<String> {
        if self.plugin_override.get().is_some() {
            return None;
        }
        let selected = self.selected_plugin_id.get()?;
        self.plugins.with(|plugins| {
            plugins
                .iter()
                .find(|plugin| plugin_id_eq(&plugin.id, &selected))
                .map(|plugin| plugin.id.clone())
        })
    }

    pub(crate) fn install_plugin_disabled(self) -> bool {
        self.connection_controls_disabled()
            || self.management_busy.get()
            || self.discovery_root.get().is_none()
    }

    pub(crate) fn import_config_disabled(self) -> bool {
        self.connection_controls_disabled()
            || self.management_busy.get()
            || self.discovery_root.get().is_none()
            || self.selected_managed_plugin_id().is_none()
    }

    pub(crate) fn request_install_plugin(self) {
        if self.install_plugin_disabled() {
            return;
        }
        let Some(plugins_root) = self.discovery_root.get() else {
            return;
        };
        let previous_selection = self.selected_plugin_id.get_untracked();
        let has_override = self.plugin_override.get().is_some();
        self.clear_notice();
        self.management_busy.set(true);
        spawn(async move {
            let picked = pick_paths(
                OpenDialog::folders()
                    .title("Install plugin folder")
                    .button_label("Install"),
            )
            .await;
            let source = match picked {
                Ok(Some(paths)) => match paths.into_iter().next() {
                    Some(path) => path,
                    None => {
                        self.management_busy.set(false);
                        return;
                    }
                },
                Ok(None) => {
                    self.management_busy.set(false);
                    return;
                }
                Err(error) => {
                    self.management_busy.set(false);
                    self.show_notice(
                        format!("Could not open the plugin folder picker: {error}"),
                        true,
                    );
                    return;
                }
            };
            let root = plugins_root.clone();
            let outcome = blocking(move || {
                let was_installed = load_plugin_manifest(&source)
                    .ok()
                    .filter(|manifest| corsax_core::is_safe_plugin_id(&manifest.id))
                    .is_some_and(|manifest| root.join(&manifest.id).is_dir());
                let result = crate::plugins::install_plugin(&source, &root);
                let refreshed = if result.is_ok() {
                    discover_platform_plugins(&root)
                } else {
                    Vec::new()
                };
                (result, was_installed, refreshed)
            })
            .await;
            self.management_busy.set(false);
            let (result, was_installed, refreshed) = match outcome {
                Ok(value) => value,
                Err(error) if error.is_panic() => {
                    self.show_notice("Plugin installation task panicked", true);
                    return;
                }
                Err(error) => {
                    self.show_notice(format!("Plugin installation task failed: {error}"), true);
                    return;
                }
            };
            match result {
                Ok(installed) => {
                    self.plugins.set(refreshed);
                    if !has_override && previous_selection.is_none() {
                        self.select_plugin(&installed.id);
                    }
                    let verb = if was_installed {
                        "Updated"
                    } else {
                        "Installed"
                    };
                    self.show_notice(format!("{verb} plugin {}", installed.id), false);
                }
                Err(error) => {
                    self.show_notice(format!("Plugin installation failed: {error}"), true);
                }
            }
        });
    }

    pub(crate) fn request_import_config(self) {
        if self.import_config_disabled() {
            return;
        }
        let Some(plugins_root) = self.discovery_root.get() else {
            return;
        };
        let Some(plugin_id) = self.selected_managed_plugin_id() else {
            return;
        };
        self.clear_notice();
        self.management_busy.set(true);
        spawn(async move {
            let picked = pick_paths(
                OpenDialog::files()
                    .filter(FileFilter::new("JSON", ["json"]))
                    .title("Import plugin config")
                    .button_label("Import"),
            )
            .await;
            let file = match picked {
                Ok(Some(paths)) => match paths.into_iter().next() {
                    Some(path) => path,
                    None => {
                        self.management_busy.set(false);
                        return;
                    }
                },
                Ok(None) => {
                    self.management_busy.set(false);
                    return;
                }
                Err(error) => {
                    self.management_busy.set(false);
                    self.show_notice(
                        format!("Could not open the config file picker: {error}"),
                        true,
                    );
                    return;
                }
            };
            let root = plugins_root.clone();
            let target_plugin = plugin_id.clone();
            let outcome = blocking(move || {
                crate::plugins::import_plugin_config(&file, &root, &target_plugin)
            })
            .await;
            self.management_busy.set(false);
            match outcome {
                Ok(Ok(_path)) => {
                    self.show_notice(format!("Config imported for {plugin_id}"), false);
                }
                Ok(Err(error)) => {
                    self.show_notice(format!("Config import failed: {error}"), true);
                }
                Err(error) if error.is_panic() => {
                    self.show_notice("Config import task panicked", true);
                }
                Err(error) => {
                    self.show_notice(format!("Config import task failed: {error}"), true);
                }
            }
        });
    }

    pub(crate) fn helper_visible(self) -> bool {
        cfg!(target_os = "linux") && self.mode.get() == RouteMode::Tun && !self.netd_available.get()
    }

    pub(crate) fn helper_in_error_row(self) -> bool {
        self.helper_visible() && self.show_proxy_fallback()
    }

    pub(crate) fn show_proactive_helper(self) -> bool {
        self.helper_visible() && !self.helper_in_error_row()
    }

    pub(crate) fn helper_disabled(self) -> bool {
        self.connection_controls_disabled() || self.helper_busy.get() || self.management_busy.get()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn request_install_helper(self) {
        if !self.helper_visible() || self.helper_disabled() {
            return;
        }
        self.clear_notice();
        self.helper_busy.set(true);
        let pkexec_program = self.pkexec_program.get();
        let helper_binary = self.helper_binary.get();
        let helper_user = self.helper_user.get();
        spawn(async move {
            let outcome = blocking(move || {
                crate::helper::install_helper(
                    pkexec_program.as_deref(),
                    helper_binary.as_deref(),
                    helper_user.as_deref(),
                )
            })
            .await;
            self.helper_busy.set(false);
            self.refresh_netd_availability();
            let result = match outcome {
                Ok(result) => result,
                Err(error) if error.is_panic() => {
                    self.show_notice("Helper installation task panicked", true);
                    return;
                }
                Err(error) => {
                    self.show_notice(format!("Helper installation task failed: {error}"), true);
                    return;
                }
            };
            match result {
                Ok(result) => {
                    self.clear_unavailable_netd_error();
                    if result.relogin_required {
                        self.show_notice(
                            "Helper installed. Log out and back in once for the corsax group to take effect.",
                            false,
                        );
                    } else {
                        self.show_notice("Helper installed.", false);
                    }
                }
                Err(error) => self.show_notice(error, true),
            }
        });
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn request_install_helper(self) {}

    #[cfg(target_os = "linux")]
    fn clear_unavailable_netd_error(self) {
        if self.status.get_untracked() == ConnectionStatus::Error
            && self.mode.get_untracked() == RouteMode::Tun
            && self
                .netd_connection_error
                .get_untracked()
                .is_some_and(|error| error.is_unavailable())
        {
            self.status.set(ConnectionStatus::Disconnected);
            self.error_detail.set(None);
            self.netd_connection_error.set(None);
            self.busy.set(false);
            self.disconnect_requested.set(false);
        }
    }

    pub(crate) fn show_proxy_fallback(self) -> bool {
        self.status.get() == ConnectionStatus::Error
            && self.mode.get() == RouteMode::Tun
            && self
                .netd_connection_error
                .get()
                .is_some_and(|error| error.is_unavailable())
    }

    pub(crate) fn can_use_proxy(self) -> bool {
        self.show_proxy_fallback()
            && self.mode_override.get().is_none()
            && !self.quitting.get()
            && !self.busy.get()
    }

    pub(crate) fn plugin_picker_disabled(self) -> bool {
        self.connection_controls_disabled()
            || self.plugin_override.get().is_some()
            || self.plugins.with(|plugins| plugins.is_empty())
    }

    pub(crate) fn mode_switch_disabled(self) -> bool {
        if self.quitting.get() || self.mode_override.get().is_some() {
            return true;
        }
        let status = self.status.get();
        if matches!(
            status,
            ConnectionStatus::Connecting | ConnectionStatus::Connected
        ) {
            if status == ConnectionStatus::Connecting
                || self.busy.get()
                || self.disconnect_requested.get()
            {
                return true;
            }
            return !self.allow_live_mode_switch();
        }
        self.busy.get()
    }

    fn connection_controls_disabled(self) -> bool {
        self.quitting.get()
            || self.busy.get()
            || matches!(
                self.status.get(),
                ConnectionStatus::Connecting | ConnectionStatus::Connected
            )
    }

    fn connection_settings_editable(self) -> bool {
        !self.quitting.get_untracked()
            && !self.busy.get_untracked()
            && matches!(
                self.status.get_untracked(),
                ConnectionStatus::Disconnected | ConnectionStatus::Error
            )
    }

    pub(crate) fn select_plugin(self, plugin_id: &str) {
        if !self.connection_settings_editable()
            || self.plugin_override.get().is_some()
            || self.plugins.with(|plugins| plugins.is_empty())
        {
            return;
        }
        let Some(plugin) = self.plugins.with(|plugins| {
            plugins
                .iter()
                .find(|plugin| plugin_id_eq(&plugin.id, plugin_id))
                .cloned()
        }) else {
            return;
        };
        let previous = self.selected_plugin_id.get_untracked();
        self.clear_notice();
        self.selected_plugin_id.set(Some(plugin.id.clone()));
        let command = Command::SelectPlugin {
            plugin_id: plugin.id,
            plugin_path: plugin.path,
        };
        if let Err(error) = self.send_command(command) {
            self.selected_plugin_id.set(previous);
            self.report_send_error(error);
        }
    }

    pub(crate) fn set_mode(self, mode: RouteMode) {
        if self.quitting.get_untracked()
            || self.mode_override.get().is_some()
            || self.mode.get_untracked() == mode
        {
            return;
        }
        let status = self.status.get_untracked();
        let connected = matches!(
            status,
            ConnectionStatus::Connecting | ConnectionStatus::Connected
        );
        if connected {
            if status == ConnectionStatus::Connecting
                || self.busy.get_untracked()
                || self.disconnect_requested.get_untracked()
                || !self.allow_live_mode_switch()
            {
                return;
            }
        } else if self.busy.get_untracked() || self.disconnect_requested.get_untracked() {
            return;
        }
        let previous = self.mode.get_untracked();
        self.clear_notice();
        self.mode.set(mode);
        self.refresh_netd_availability();
        self.error_detail.set(None);
        self.netd_connection_error.set(None);
        if let Err(error) = self.send_command(Command::SetMode(mode)) {
            self.mode.set(previous);
            self.refresh_netd_availability();
            self.report_send_error(error);
        }
    }

    fn report_send_error(self, error: String) {
        tracing::error!(target: "corsax_ui", "{error}");
        self.logs().log_host(
            LogLevel::Error,
            format!("could not send worker command: {error}"),
        );
        self.error_detail.set(Some(SharedString::from(error)));
        self.netd_connection_error.set(None);
        self.status.set(ConnectionStatus::Error);
        self.busy.set(false);
        self.disconnect_requested.set(false);
    }

    pub(crate) fn request_connect(self) {
        if self.quitting.get_untracked()
            || self.busy.get_untracked()
            || !matches!(
                self.status.get_untracked(),
                ConnectionStatus::Disconnected | ConnectionStatus::Error
            )
        {
            return;
        }
        self.clear_notice();
        self.disconnect_requested.set(false);
        self.error_detail.set(None);
        self.netd_connection_error.set(None);
        self.busy.set(true);
        self.status.set(ConnectionStatus::Connecting);
        if let Err(error) = self.send_command(Command::Connect) {
            self.report_send_error(error);
        }
    }

    /// Explicitly leaves TUN mode and retries the connection in Proxy mode.
    /// The two commands are sent in order so the worker uses Proxy for Connect.
    pub(crate) fn request_use_proxy(self) {
        if !self.can_use_proxy() {
            return;
        }
        let previous_mode = self.mode.get_untracked();
        self.clear_notice();
        self.mode.set(RouteMode::ProxyOnly);
        self.refresh_netd_availability();
        self.error_detail.set(None);
        self.netd_connection_error.set(None);
        self.disconnect_requested.set(false);
        self.busy.set(true);
        self.status.set(ConnectionStatus::Connecting);
        if let Err(error) = self.send_command(Command::SetMode(RouteMode::ProxyOnly)) {
            self.mode.set(previous_mode);
            self.refresh_netd_availability();
            self.report_send_error(error);
            return;
        }
        if let Err(error) = self.send_command(Command::Connect) {
            self.report_send_error(error);
        }
    }

    pub(crate) fn request_disconnect(self) {
        let status = self.status.get_untracked();
        if self.quitting.get_untracked()
            || self.disconnect_requested.get_untracked()
            || !matches!(
                status,
                ConnectionStatus::Connecting | ConnectionStatus::Connected
            )
            || (status == ConnectionStatus::Connected && self.busy.get_untracked())
        {
            return;
        }
        self.clear_notice();
        self.disconnect_requested.set(true);
        self.busy.set(true);
        if let Err(error) = self.send_command(Command::Disconnect) {
            self.report_send_error(error);
        }
    }

    /// Requests quit and returns true when the worker is already gone and the
    /// UI can quit immediately.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn request_quit(self) -> bool {
        if self.quitting.get_untracked() {
            return false;
        }
        self.quitting.set(true);
        self.disconnect_requested.set(false);
        self.busy.set(true);
        if self.send_command(Command::Quit).is_err() {
            self.finish_quit();
            return true;
        }
        false
    }

    fn finish_quit(self) {
        self.quitting.set(true);
        self.busy.set(false);
        self.worker.with(|worker| worker.join());
    }

    pub(crate) fn action(self) -> ConnectionAction {
        match self.status.get() {
            ConnectionStatus::Connecting | ConnectionStatus::Connected => {
                ConnectionAction::Disconnect
            }
            ConnectionStatus::Disconnected | ConnectionStatus::Error => ConnectionAction::Connect,
        }
    }

    pub(crate) fn action_label(self) -> &'static str {
        match self.action() {
            ConnectionAction::Connect => "Connect",
            ConnectionAction::Disconnect => "Disconnect",
        }
    }

    pub(crate) fn action_disabled(self) -> bool {
        if self.quitting.get() {
            return true;
        }
        match self.action() {
            ConnectionAction::Connect => self.busy.get(),
            ConnectionAction::Disconnect => {
                self.disconnect_requested.get()
                    || (self.busy.get() && self.status.get() != ConnectionStatus::Connecting)
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn connect_disabled(self) -> bool {
        self.quitting.get()
            || self.busy.get()
            || matches!(
                self.status.get(),
                ConnectionStatus::Connecting | ConnectionStatus::Connected
            )
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn disconnect_disabled(self) -> bool {
        let status = self.status.get();
        self.quitting.get()
            || self.disconnect_requested.get()
            || !matches!(
                status,
                ConnectionStatus::Connecting | ConnectionStatus::Connected
            )
            || (self.busy.get() && status != ConnectionStatus::Connecting)
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn quit_disabled(self) -> bool {
        self.quitting.get()
    }

    pub(crate) fn status(self) -> ConnectionStatus {
        self.status.get()
    }

    pub(crate) fn window_open_signal(self) -> Signal<bool> {
        self.window_open
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn set_window_ref(self, window: WindowRef) {
        self.window_ref.replace(Some(window));
    }

    pub(crate) fn mark_window_closed(self) {
        self.window_open.set(false);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        self.window_ref.replace(None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn show_window(self) {
        self.window_open.set(true);
        let window = self.window_ref.with(|window| window.clone());
        if let Some(window) = window {
            window.show();
            window.focus();
        }
    }
}
