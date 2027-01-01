//! Corsax desktop application and its native NSH root.

#[cfg(any(target_os = "android", test))]
mod android;
mod app;
mod cli;
mod config;
mod connection;
pub mod cxp;
mod discovery;
mod forwarder;
#[cfg(target_os = "linux")]
mod helper;
pub mod lifecycle;
mod location;
mod netd;
mod platform;
#[cfg(any(target_os = "android", test))]
mod plugin_rpc;
mod plugin_settings;
pub mod plugins;
mod store;
#[cfg(target_os = "linux")]
mod tunnel;
mod ui;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub use app::{DesktopPaths, DesktopStartup, desktop_paths, desktop_startup};
pub use app::{
    Root, RootProps, StartupOptions, root_with_config, root_with_config_and_mode, root_with_mode,
    root_with_plugin, root_with_startup,
};
pub use cli::{CliAction, CliInvocation, USAGE, parse_args, parse_invocation};
pub use config::{load_plugin_config, load_plugin_config_or_empty};
pub use corsax_storage::logging::{
    DiskLogger, LogEntry, LogFilter, LogLevel, LogRingBuffer, LogService, LogSource,
    redact_payload, redact_secrets,
};
pub use corsax_storage::mode::RouteMode;
pub use corsax_storage::paths::CorsaxPaths;
pub use corsax_storage::plugin_files::{
    delete_plugin_file, import_plugin_file, resolve_plugin_file,
};
#[cfg(target_os = "linux")]
pub use corsax_storage::secret_store::KeyringSecretStore;
pub use corsax_storage::secret_store::{MemorySecretStore, SecretStore};
pub use corsax_storage::settings::{
    CloseBehavior, MigrationReport, Settings, load_settings, migrate_legacy_layout, save_settings,
};
pub use corsax_storage::state::{PersistedState, load_state, save_state};
pub use corsax_storage::theme::ThemePreference;
pub use cxp::{
    CxpManifest, HostTarget, install as install_cxp, install_for_target as install_cxp_for_target,
    remove as remove_plugin, update as update_cxp, update_for_target as update_cxp_for_target,
};
pub use discovery::{DiscoveredPlugin, discover_plugins, select_plugin_path};
pub use lifecycle::{
    AutoConnectDecision, ModeSwitchDecision, NotificationGate, ReconnectPolicy, ReconnectState,
};
pub use plugins::{InstalledPlugin, import_plugin_config, install_plugin};

use nsh_core::prelude::*;

/// Required by `nsh` for crates listed in `nsh.json` "rust".
#[native_module("corsax/native")]
fn native(registry: &mut Registry) {
    // The app's `assets/`: the Roboto font (registered before the first
    // render), the tray and app icons.
    registry.assets(assets!());
    corsax_ui::register_assets(registry);
    registry.register::<Root>();
}
