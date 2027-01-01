//! Payload types for the plugin JSON-RPC messages.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

fn is_false(value: &bool) -> bool {
    !*value
}

/// Descriptor of an action a plugin supports through `invoke_action`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionDescriptor {
    /// Action identifier used as `action_id` in `invoke_action`.
    pub id: String,
    /// Optional human-readable label for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Optional confirmation prompt for a destructive action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<String>,
}

/// Result of the `hello` request.
///
/// The required `id`, `version`, and `sdk_version` values mirror the plugin's
/// `manifest.json`. The remaining fields are optional protocol v1 additions
/// that existing plugins may omit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloResult {
    /// Stable plugin identifier from the manifest.
    pub id: String,
    /// Plugin version from the manifest.
    pub version: String,
    /// Wire protocol version implemented by the plugin.
    pub sdk_version: u32,
    /// Human-readable backend protocol name, for display and diagnostics only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_name: Option<String>,
    /// Whether `get_schemas` returns a non-null `config_schema`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_config_schema: bool,
    /// Whether `get_schemas` returns a non-null `ui_schema`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_ui_schema: bool,
    /// Whether the plugin offers locations through `list_locations`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_locations: bool,
    /// Action descriptors supported by the plugin.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ActionDescriptor>,
}

/// Result of the optional `get_schemas` request.
///
/// Each schema is `None` when the plugin omits it or returns `null`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GetSchemasResult {
    /// JSON Schema Draft 2020-12 document describing the plugin configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_schema: Option<Map<String, Value>>,
    /// JSON Forms UI Schema document describing the settings form layout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_schema: Option<Map<String, Value>>,
}

/// Parameters of the `start` request.
///
/// `secrets` are supplied in memory only. They are redacted from [`fmt::Debug`]
/// output and should never be written to disk or logged by the Host.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StartParams {
    /// Opaque, plugin-specific non-secret JSON configuration object.
    #[serde(default)]
    pub config: Map<String, Value>,
    /// Secret field values keyed by field name, in memory only.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub secrets: Map<String, Value>,
    /// Path to the plugin's copied-files directory, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_dir: Option<String>,
    /// Optional location identifier returned by `list_locations`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_id: Option<String>,
}

impl fmt::Debug for StartParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartParams")
            .field("config", &self.config)
            .field("secrets", &RedactedSecrets(self.secrets.len()))
            .field("files_dir", &self.files_dir)
            .field("location_id", &self.location_id)
            .finish()
    }
}

/// Parameters of the optional `invoke_action` request.
///
/// `secrets` are supplied in memory only. They are redacted from [`fmt::Debug`]
/// output and should never be written to disk or logged by the Host.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InvokeActionParams {
    /// Action identifier from an [`ActionDescriptor`] returned by `hello`.
    pub action_id: String,
    /// Current non-secret configuration; `{}` when empty.
    #[serde(default)]
    pub config: Map<String, Value>,
    /// Current secret values keyed by field name; `{}` when empty.
    #[serde(default)]
    pub secrets: Map<String, Value>,
    /// Optional action-specific user input, such as a response to `next_prompt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<Value>,
}

impl fmt::Debug for InvokeActionParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvokeActionParams")
            .field("action_id", &self.action_id)
            .field("config", &self.config)
            .field("secrets", &RedactedSecrets(self.secrets.len()))
            .field("input", &self.input)
            .finish()
    }
}

/// Result of the optional `invoke_action` request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InvokeActionResult {
    /// Whether the action succeeded. `false` is a normal action failure.
    pub ok: bool,
    /// Optional human-readable result detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Optional field updates to merge into stored state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_values: Option<Map<String, Value>>,
    /// Optional follow-up prompt shown to the user before calling the action again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_prompt: Option<String>,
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

/// Debug helper that never exposes secret values.
struct RedactedSecrets(usize);

impl fmt::Debug for RedactedSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted {} field(s)>", self.0)
    }
}
