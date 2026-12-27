//! Corsax desktop application and its native NSH root.

mod app;
mod cli;
mod config;
mod connection;
mod discovery;
mod forwarder;
#[cfg(target_os = "linux")]
mod helper;
mod mode;
mod netd;
mod platform;
pub mod plugins;
mod state;
mod store;
#[cfg(target_os = "linux")]
mod tunnel;
mod ui;

pub use app::{
    Root, RootProps, StartupOptions, root_with_config, root_with_config_and_mode, root_with_mode,
    root_with_plugin, root_with_startup,
};
pub use cli::{CliAction, CliInvocation, USAGE, parse_args, parse_invocation};
pub use config::{load_plugin_config, load_plugin_config_or_empty};
pub use discovery::{DiscoveredPlugin, discover_plugins, select_plugin_path};
pub use mode::RouteMode;
pub use plugins::{InstalledPlugin, import_plugin_config, install_plugin};
pub use state::{PersistedState, load_state, save_state};

use nsh_core::prelude::*;

/// Required by `nsh` for crates listed in `nsh.json` "rust".
#[native_module("corsax/native")]
fn native(registry: &mut Registry) {
    registry.register::<Root>();
}
