//! Host-side plugin loader and JSON-RPC 2.0 client for Corsax plugins.
//!
//! This crate loads a single plugin folder, launches its executable, and speaks
//! newline-delimited JSON-RPC 2.0 over a user-only Unix domain socket as defined
//! in `docs/plugin-protocol.md`. It has no dependency on the UI stack or on an
//! async runtime.

mod error;
#[cfg(unix)]
mod host;
mod manifest;

pub use corsax_plugin_sdk::{
    ERROR_INTERNAL_ERROR, ERROR_INVALID_PARAMS, ERROR_INVALID_REQUEST, ERROR_METHOD_NOT_FOUND,
    ERROR_PARSE_ERROR, HelloResult, LogLevel, LogParams, METHOD_HELLO, METHOD_LOG, METHOD_START,
    METHOD_STATUS, METHOD_STOP, Manifest, PluginState, SDK_VERSION, StartParams, StartResult,
    StatusResult, StopResult, is_safe_plugin_id, plugin_id_eq, plugin_id_key,
};
pub use error::HostError;
#[cfg(unix)]
pub use host::PluginHost;
pub use manifest::{load_plugin_manifest, validate_plugin_folder};
