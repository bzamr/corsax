//! Corsax desktop application and its native NSH root.

mod app;
mod cli;
mod config;
mod connection;
mod platform;
mod store;
mod ui;

pub use app::{Root, RootProps, root_with_config, root_with_plugin};
pub use cli::{CliAction, USAGE, parse_args};
pub use config::load_plugin_config;

use nsh_core::prelude::*;

/// Required by `nsh` for crates listed in `nsh.json` "rust".
#[native_module("corsax/native")]
fn native(registry: &mut Registry) {
    registry.register::<Root>();
}
