//! Corsax desktop application and its native NSH root.

mod app;
mod cli;
mod config;
mod connection;
mod forwarder;
mod mode;
mod platform;
mod store;
#[cfg(target_os = "linux")]
mod tunnel;
mod ui;

pub use app::{
    Root, RootProps, root_with_config, root_with_config_and_mode, root_with_mode, root_with_plugin,
};
pub use cli::{CliAction, USAGE, parse_args};
pub use config::load_plugin_config;
pub use mode::RouteMode;

use nsh_core::prelude::*;

/// Required by `nsh` for crates listed in `nsh.json` "rust".
#[native_module("corsax/native")]
fn native(registry: &mut Registry) {
    registry.register::<Root>();
}
