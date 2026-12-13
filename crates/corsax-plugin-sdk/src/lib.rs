//! Wire protocol for Corsax `.cxp` plugin bundles.
//!
//! The Host and each plugin exchange [`PluginRequest`]s, [`PluginResponse`]s,
//! and [`PluginNotification`]s as JSON-RPC 2.0 messages over stdio or a local
//! socket. This crate deliberately depends only on data-format crates: it
//! contains no I/O and stays license-compatible with copyleft backends.
//!
//! Wire payloads use `serde_json::Value` directly. As in `corsax-domain`,
//! callers pin the same workspace `serde_json` version instead of relying on a
//! re-export from this crate.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// JSON-RPC 2.0 version string carried by every envelope.
pub const JSON_RPC_VERSION: &str = "2.0";

/// Manifest format version understood by this SDK and the Host.
pub const CURRENT_MANIFEST_VERSION: u32 = 1;

/// Deserialises the version field, rejecting anything but JSON-RPC 2.0.
fn deserialize_version<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let version = String::deserialize(deserializer)?;
    if version == JSON_RPC_VERSION {
        Ok(version)
    } else {
        Err(serde::de::Error::custom(format!(
            "unsupported JSON-RPC version: {version}"
        )))
    }
}

/// Keeps an explicitly present `result: null` distinct from an absent key.
fn deserialize_present_value<'de, D>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Value::deserialize(deserializer).map(Some)
}

/// Declarative description of a signed `.cxp` plugin bundle.
///
/// The Host verifies `manifest.sig` before loading a bundle, then uses this
/// manifest to decide whether the bundle can run on the current target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PluginManifest {
    /// Version of this manifest format; use [`CURRENT_MANIFEST_VERSION`].
    pub manifest_version: u32,
    /// Globally unique plugin identifier, e.g. `wireguard`.
    pub id: String,
    /// Human-readable plugin name.
    pub name: String,
    /// Semantic version of the plugin implementation.
    pub version: String,
    /// SPDX license expression covering the plugin code.
    pub license: String,
    /// Executable entrypoint inside the bundle.
    pub entrypoint: String,
    /// Rust target triple this bundle was built for.
    pub target_triple: String,
    /// JSON Schema describing valid [`PluginRequest::Start`] configuration.
    pub config_schema: serde_json::Value,
}

impl Default for PluginManifest {
    fn default() -> Self {
        Self {
            manifest_version: CURRENT_MANIFEST_VERSION,
            id: String::new(),
            name: String::new(),
            version: String::new(),
            license: String::new(),
            entrypoint: String::new(),
            target_triple: String::new(),
            config_schema: serde_json::Value::Null,
        }
    }
}

/// A command sent by the Host to a plugin process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum PluginRequest {
    /// Initialises plugin-owned persistent state under `data_dir`.
    Initialize {
        /// Writable directory reserved for this plugin's data.
        data_dir: String,
    },
    /// Starts the backend and asks it to expose a local proxy endpoint.
    Start {
        /// Address on which the plugin listens for SOCKS5 connections.
        socks_listen_addr: String,
        /// Optional upstream SOCKS5 address for chained hops.
        upstream_socks_addr: Option<String>,
        /// Plugin-specific configuration validated against the manifest schema.
        config: serde_json::Value,
    },
    /// Stops the backend and releases its resources.
    Stop,
    /// Checks that the plugin process is alive and responsive.
    HealthCheck,
    /// Protects a socket against Android `VpnService` routing loops.
    ///
    /// This is a Host-to-plugin *request*: the plugin process protects
    /// its own socket, so `fd` is interpreted in the plugin's
    /// descriptor table. There is deliberately no matching
    /// [`PluginNotification`] variant — a plugin cannot emit this over
    /// the JSON-RPC transport, and a bare descriptor number would be
    /// meaningless in the Host's table anyway. A Host-side seam that
    /// marks plugin-owned sockets (e.g. an `SCM_RIGHTS` channel into
    /// the Host plus a notification asking for protection) would be a
    /// new wire addition, not something this variant provides.
    ProtectSocket {
        /// Raw file descriptor handed to `VpnService.protect`.
        fd: i32,
    },
}

/// The result of handling a [`PluginRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum PluginResponse {
    /// The request succeeded, optionally carrying structured data.
    Ok {
        /// Plugin-specific result value, or `null` when there is none.
        payload: Option<serde_json::Value>,
    },
    /// The request failed with a machine-readable code and a message.
    Err {
        /// Plugin-specific error code.
        code: i32,
        /// Short, human-readable failure description.
        message: String,
    },
}

/// An unsolicited message sent by a plugin to the Host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum PluginNotification {
    /// The local proxy endpoint is ready to accept connections.
    ///
    /// Send this before answering the `start` request (plugins that
    /// also answer a follow-up `health_check` may send it up to that
    /// exchange completing): the Host adopts it as this hop's chain
    /// endpoint only when received within that window, preferring it
    /// over the requested `socks_listen_addr` — which is how a plugin
    /// that binds an ephemeral port reports where it actually
    /// listens. The Host accepts only a loopback address with a
    /// nonzero port (an unspecified address is rewritten to
    /// loopback); anything else, and any later `Ready`, is logged
    /// only.
    Ready {
        /// Address clients should connect to, e.g. `127.0.0.1:1080`.
        listen_addr: String,
    },
    /// A log record produced by the plugin.
    Log {
        /// Severity name chosen by the plugin, e.g. `warn`.
        level: String,
        /// Human-readable log message.
        message: String,
    },
    /// A throughput sample for the Host's speedometer.
    Telemetry {
        /// Download rate in bytes per second.
        rx_bytes_per_sec: u64,
        /// Upload rate in bytes per second.
        tx_bytes_per_sec: u64,
    },
    /// An asynchronous failure that is not tied to a request.
    Error {
        /// Human-readable failure description.
        message: String,
    },
}

/// A JSON-RPC 2.0 error object.
///
/// The [`Default`] value is a placeholder for struct construction, not a
/// wire-ready error.
#[must_use]
#[derive(Debug, Clone, PartialEq, Default, Error, Serialize, Deserialize)]
#[non_exhaustive]
#[error("{message} (code {code})")]
pub struct JsonRpcError {
    /// Standard or plugin-specific error code.
    pub code: i32,
    /// Short, human-readable error description.
    pub message: String,
    /// Optional structured error details.
    pub data: Option<serde_json::Value>,
}

impl JsonRpcError {
    /// Creates an error object without structured details.
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }
}

/// The mutually exclusive payload of a JSON-RPC 2.0 response.
///
/// The untagged representation emits exactly one of the `result` or `error`
/// keys, and [`JsonRpcResponse`] rejects frames that carry both. Its
/// [`Default`] is a placeholder, not a wire-ready payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(untagged)]
pub enum JsonRpcResult {
    /// A successful response, serialised under the `result` key.
    Result {
        /// Result value produced by the plugin.
        result: serde_json::Value,
    },
    /// A failed response, serialised under the `error` key.
    Error {
        /// Error object describing the failure.
        error: JsonRpcError,
    },
}

impl Default for JsonRpcResult {
    fn default() -> Self {
        Self::Result {
            result: serde_json::Value::Null,
        }
    }
}

/// A JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct JsonRpcRequest {
    /// Protocol version; always [`JSON_RPC_VERSION`].
    #[serde(deserialize_with = "deserialize_version")]
    pub jsonrpc: String,
    /// Identifier echoed by the corresponding response.
    pub id: u64,
    /// Name of the invoked method.
    pub method: String,
    /// Parameters for the method.
    pub params: serde_json::Value,
}

impl JsonRpcRequest {
    /// Creates a request envelope with the protocol version already set.
    #[must_use]
    pub fn new(id: u64, method: impl Into<String>, params: serde_json::Value) -> Self {
        Self {
            jsonrpc: JSON_RPC_VERSION.to_owned(),
            id,
            method: method.into(),
            params,
        }
    }
}

impl Default for JsonRpcRequest {
    fn default() -> Self {
        Self {
            jsonrpc: JSON_RPC_VERSION.to_owned(),
            id: 0,
            method: String::new(),
            params: serde_json::Value::Null,
        }
    }
}

/// A JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct JsonRpcResponse {
    /// Protocol version; always [`JSON_RPC_VERSION`].
    pub jsonrpc: String,
    /// Identifier copied from the request being answered.
    pub id: u64,
    /// Success or failure payload flattened onto the envelope.
    #[serde(flatten)]
    pub payload: JsonRpcResult,
}

impl<'de> serde::Deserialize<'de> for JsonRpcResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawResponse {
            #[serde(deserialize_with = "deserialize_version")]
            jsonrpc: String,
            id: u64,
            #[serde(default, deserialize_with = "deserialize_present_value")]
            result: Option<serde_json::Value>,
            error: Option<JsonRpcError>,
        }

        let raw = RawResponse::deserialize(deserializer)?;
        let payload = match (raw.result, raw.error) {
            (Some(result), None) => JsonRpcResult::Result { result },
            (None, Some(error)) => JsonRpcResult::Error { error },
            _ => {
                return Err(serde::de::Error::custom(
                    "response must have exactly one of 'result' or 'error'",
                ));
            }
        };
        Ok(Self {
            jsonrpc: raw.jsonrpc,
            id: raw.id,
            payload,
        })
    }
}

impl JsonRpcResponse {
    /// Creates a successful response envelope.
    #[must_use]
    pub fn ok(id: u64, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: JSON_RPC_VERSION.to_owned(),
            id,
            payload: JsonRpcResult::Result { result },
        }
    }

    /// Creates a failed response envelope.
    #[must_use]
    pub fn err(id: u64, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: JSON_RPC_VERSION.to_owned(),
            id,
            payload: JsonRpcResult::Error { error },
        }
    }
}

impl Default for JsonRpcResponse {
    fn default() -> Self {
        Self {
            jsonrpc: JSON_RPC_VERSION.to_owned(),
            id: 0,
            payload: JsonRpcResult::default(),
        }
    }
}

/// A JSON-RPC 2.0 notification envelope, which carries no `id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct JsonRpcNotification {
    /// Protocol version; always [`JSON_RPC_VERSION`].
    #[serde(deserialize_with = "deserialize_version")]
    pub jsonrpc: String,
    /// Name of the notified method.
    pub method: String,
    /// Parameters for the method.
    pub params: serde_json::Value,
}

impl JsonRpcNotification {
    /// Creates a notification envelope with the protocol version already set.
    #[must_use]
    pub fn new(method: impl Into<String>, params: serde_json::Value) -> Self {
        Self {
            jsonrpc: JSON_RPC_VERSION.to_owned(),
            method: method.into(),
            params,
        }
    }
}

impl Default for JsonRpcNotification {
    fn default() -> Self {
        Self {
            jsonrpc: JSON_RPC_VERSION.to_owned(),
            method: String::new(),
            params: serde_json::Value::Null,
        }
    }
}
