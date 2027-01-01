//! Blocking plugin operations isolated on one background worker thread.
//!
//! Connections use the active plugin's local SOCKS5 endpoint in `proxy_only`
//! mode; in `tun` mode the same worker also owns the `corsax-netd` TUN session
//! and the unprivileged TUN → SOCKS5 forwarder for the connection lifetime.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(target_os = "android")]
use crate::android::{AndroidPluginHost, AndroidVpnSession};
use corsax_core::InvokeActionParams;
#[cfg(all(unix, not(target_os = "android")))]
use corsax_core::PluginHost;
use serde_json::{Map, Value};

use crate::lifecycle::{ReconnectPolicy, ReconnectState};
use crate::netd::NetdConnectionError;
#[cfg(all(test, target_os = "linux"))]
use crate::tunnel::ForwarderStart;
#[cfg(all(unix, target_os = "linux"))]
use crate::tunnel::TunnelSession;
use corsax_storage::locations::LocationSelection;
use corsax_storage::logging::LogService;
use corsax_storage::mode::RouteMode;
use corsax_storage::secret_store::SecretStore;
use corsax_storage::settings::{Settings, load_settings};
use corsax_telemetry::{SessionTracker, TelemetryHandle, TrafficCounters};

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
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Command {
    Connect,
    Disconnect,
    SelectPlugin {
        plugin_id: String,
        plugin_path: PathBuf,
    },
    SelectLocation {
        plugin_path: PathBuf,
        selection: LocationSelection,
    },
    Locations {
        request_id: u64,
        plugin_path: PathBuf,
    },
    SetMode(RouteMode),
    ClearPlugin,
    PluginMetadata {
        request_id: u64,
        plugin_path: PathBuf,
    },
    PluginAction {
        request_id: u64,
        plugin_path: PathBuf,
        params: InvokeActionParams,
    },
    Quit,
}

/// A state or lifecycle event sent from the plugin worker to the UI thread.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum WorkerEvent {
    Status {
        status: ConnectionStatus,
        detail: Option<String>,
        netd_connection: Option<NetdConnectionError>,
    },
    PluginSettings(PluginSettingsEvent),
    Locations {
        request_id: u64,
        plugin_path: PathBuf,
        result: Result<LocationDiscovery, String>,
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
    /// Persisted location within the selected plugin, if any.
    pub(crate) selected_location: Option<LocationSelection>,
    /// Secret store used only to build in-memory RPC parameters.
    pub(crate) secret_store: Arc<dyn SecretStore>,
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
    selected_location: Option<LocationSelection>,
    secret_store: Arc<dyn SecretStore>,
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
            selected_location: options.selected_location,
            secret_store: options.secret_store,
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

#[path = "connection/commands.rs"]
mod commands;
#[path = "connection/handle.rs"]
mod handle;
#[path = "connection/locations.rs"]
mod locations;
#[path = "connection/monitor.rs"]
mod monitor;
#[path = "connection/platform.rs"]
mod platform;
#[path = "connection/session.rs"]
mod session;
#[path = "connection/settings.rs"]
pub(crate) mod settings;
#[path = "connection/worker.rs"]
mod worker;

pub(crate) use settings::{LocationDiscovery, PluginSettingsEvent};

#[cfg(all(test, target_os = "linux"))]
#[path = "connection/tests.rs"]
mod tests;
