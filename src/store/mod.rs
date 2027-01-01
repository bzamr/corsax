//! Root-owned UI state and the non-blocking connection command channel.
//!
//! `AppStore` is a copyable handle to all state shared by the window and tray.
//! Its methods are split across submodules by responsibility:
//! - `selection` — plugin/mode resolution at startup
//! - `telemetry` — stats, exit IP, ping, interface detection
//! - `events` — worker event polling and startup auto-connect
//! - `commands` — connect/disconnect/quit/select/mode commands
//! - `management` — plugin install/import and helper install
//! - `getters` — derived labels, disabled/visible predicates

use std::path::PathBuf;
use std::sync::Arc;

use nsh_core::prelude::*;

use crate::connection::{ConnectionStatus, PluginSettingsEvent, WorkerHandle, WorkerOptions};
use crate::discovery::DiscoveredPlugin;
use crate::netd::NetdConnectionError;
use corsax_storage::locations::LocationSelection;
use corsax_storage::mode::RouteMode;
use corsax_storage::paths::CorsaxPaths;
use corsax_telemetry::{ExitIpState, SessionStats};
use corsax_ui::LocationViewMode;

use crate::location::LocationState;

mod commands;
mod diagnostics;
mod events;
mod getters;
mod locations;
mod logs;
mod management;
mod plugin_settings;
mod selection;
mod settings;
mod telemetry;
mod window;

pub(crate) use plugin_settings::PluginSettingsContext;
pub(crate) use selection::normalize_plugin_selection;
pub(crate) use telemetry::TelemetryRuntime;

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
    window_visible: Signal<bool>,
    settings: Signal<corsax_storage::settings::Settings>,
    log_entries: Signal<Vec<corsax_storage::logging::LogEntry>>,
    log_revision: Signal<u64>,
    plugins: Signal<Vec<DiscoveredPlugin>>,
    selected_plugin_id: Signal<Option<String>>,
    location_state: Signal<LocationState>,
    active_location: Signal<Option<LocationSelection>>,
    location_paths: Stored<Option<CorsaxPaths>>,
    location_mode: Signal<LocationViewMode>,
    location_plugin_filter: Signal<SharedString>,
    location_query: Signal<SharedString>,
    location_runtime: Stored<locations::LocationRuntime>,
    mode: Signal<RouteMode>,
    plugin_override: Stored<Option<PathBuf>>,
    mode_override: Stored<Option<RouteMode>>,
    discovery_root: Stored<Option<PathBuf>>,
    notice: Signal<Option<SharedString>>,
    notice_is_error: Signal<bool>,
    plugin_settings_events: Signal<Vec<PluginSettingsEvent>>,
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
    telemetry_interface: Signal<Option<SharedString>>,
    telemetry_exit_ip: Signal<ExitIpState>,
    telemetry_ping_ms: Signal<Option<u64>>,
    telemetry_runtime: Stored<TelemetryRuntime>,
    diagnostics: Stored<diagnostics::DiagnosticsRuntime>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    window_ref: Stored<Option<nsh_core::element::desktop::WindowRef>>,
    worker: Stored<WorkerHandle>,
}

pub(crate) struct StoreSeed {
    worker: WorkerHandle,
    plugins: Vec<DiscoveredPlugin>,
    selected_plugin_id: Option<String>,
    location_state: LocationState,
    location_paths: Option<CorsaxPaths>,
    mode: RouteMode,
    plugin_override: Option<PathBuf>,
    mode_override: Option<RouteMode>,
    discovery_root: Option<PathBuf>,
    settings_path: Option<PathBuf>,
    logs: corsax_storage::logging::LogService,
    settings: corsax_storage::settings::Settings,
    start_minimized: bool,
    netd_socket: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    pkexec_program: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    helper_binary: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    helper_user: Option<String>,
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
            .map(crate::discovery::discover_platform_plugins)
            .unwrap_or_default();
        let selection = normalize_plugin_selection(&options, &plugins);
        let mode = options.mode_override.unwrap_or(options.mode);
        let discovery_root = options.discovery_root.clone();
        let settings_path = options.settings_path.clone();
        let netd_socket = options.netd_socket.clone();
        let location_paths = locations::paths_for_options(&options);
        let mut location_state = locations::initial_state(location_paths.as_ref(), &plugins);
        if let Some(selected) = options.selected_location.clone() {
            location_state.selected = Some(selected);
        } else if let Some(selected) = location_state.selected.clone() {
            if selection
                .selected_plugin_id
                .as_ref()
                .is_some_and(|id| corsax_core::plugin_id_eq(id, &selected.plugin_id))
            {
                options.selected_location = Some(selected);
            } else {
                location_state.selected = None;
            }
        }
        let initial_settings = settings_path.as_deref().map_or_else(
            corsax_storage::settings::Settings::default,
            corsax_storage::settings::load_settings,
        );
        let logs = settings_path
            .as_deref()
            .or(options.state_path.as_deref())
            .and_then(|p| p.parent())
            .map(|root| corsax_storage::paths::CorsaxPaths::new(root).logs_dir())
            .map_or_else(corsax_storage::logging::LogService::disabled, |logs_dir| {
                corsax_storage::logging::LogService::new(logs_dir, initial_settings.disk_logging)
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
            location_state,
            location_paths,
            mode,
            plugin_override: selection.plugin_override,
            mode_override,
            discovery_root,
            settings_path,
            logs,
            start_minimized: crate::lifecycle::starts_minimized(&initial_settings),
            settings: initial_settings,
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
        let netd_available = selection::netd_socket_available(seed.netd_socket.as_deref());
        let log_entries = seed.logs.entries();
        let log_revision = seed.logs.revision();
        Self {
            status: signal(ConnectionStatus::Disconnected),
            error_detail: signal(None),
            netd_connection_error: signal(None),
            busy: signal(false),
            disconnect_requested: signal(false),
            quitting: signal(false),
            window_open: signal(!seed.start_minimized),
            window_visible: signal(!seed.start_minimized),
            settings: signal(seed.settings),
            log_entries: signal(log_entries),
            log_revision: signal(log_revision),
            plugins: signal(seed.plugins),
            selected_plugin_id: signal(seed.selected_plugin_id),
            location_state: signal(seed.location_state),
            active_location: signal(None),
            location_paths: stored(seed.location_paths),
            location_mode: signal(LocationViewMode::All),
            location_plugin_filter: signal(SharedString::from("")),
            location_query: signal(SharedString::from("")),
            location_runtime: stored(locations::LocationRuntime::default()),
            mode: signal(seed.mode),
            plugin_override: stored(seed.plugin_override),
            mode_override: stored(seed.mode_override),
            discovery_root: stored(seed.discovery_root),
            notice: signal(None),
            notice_is_error: signal(false),
            plugin_settings_events: signal(Vec::new()),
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
            telemetry_interface: signal(None),
            telemetry_exit_ip: signal(ExitIpState::Unknown),
            telemetry_ping_ms: signal(None),
            telemetry_runtime: stored(TelemetryRuntime::new(seed.settings_path, seed.logs)),
            diagnostics: stored(diagnostics::DiagnosticsRuntime::new()),
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            window_ref: stored(None),
            worker: stored(seed.worker),
        }
    }
}

pub(crate) fn app_secret_store() -> Arc<dyn corsax_storage::secret_store::SecretStore> {
    #[cfg(target_os = "linux")]
    {
        Arc::new(corsax_storage::secret_store::KeyringSecretStore::new())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Arc::new(corsax_storage::secret_store::MemorySecretStore::new())
    }
}
