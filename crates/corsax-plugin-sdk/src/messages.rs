//! Payload types for the plugin JSON-RPC messages.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Result of the `hello` request.
///
/// The values mirror the plugin's `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloResult {
    /// Stable plugin identifier from the manifest.
    pub id: String,
    /// Plugin version from the manifest.
    pub version: String,
    /// Wire protocol version implemented by the plugin.
    pub sdk_version: u32,
}

/// Parameters of the `start` request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StartParams {
    /// Opaque, plugin-specific JSON configuration object.
    pub config: Map<String, Value>,
}

/// Result of the `start` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartResult {
    /// Loopback SOCKS5 endpoint in `127.0.0.1:<port>` form.
    pub socks5_addr: String,
}

/// Result of the `stop` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopResult {
    /// Always `true` when shutdown succeeded.
    pub ok: bool,
}

/// Lifecycle state reported by the `status` request.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginState {
    /// Not running; no SOCKS5 endpoint is active.
    Stopped,
    /// A `start` request is in progress.
    Starting,
    /// Tunnel is up and the SOCKS5 endpoint is accepting connections.
    Running,
    /// Startup or operation failed; see the status message.
    Error,
}

/// Result of the `status` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResult {
    /// Current plugin lifecycle state.
    pub state: PluginState,
    /// Optional human-readable detail, recommended when `state` is `error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Severity level of a `log` notification.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Verbose diagnostics.
    Debug,
    /// Normal informational events.
    Info,
    /// Recoverable problems.
    Warn,
    /// Failures.
    Error,
}

/// Parameters of the `log` notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogParams {
    /// Message severity.
    pub level: LogLevel,
    /// Human-readable log message.
    pub message: String,
}
