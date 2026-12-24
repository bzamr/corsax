//! Error types for plugin host operations.

use std::io;
use std::path::PathBuf;

use corsax_plugin_sdk::PluginState;
use thiserror::Error;

/// Errors returned by [`crate::PluginHost`] operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HostError {
    /// The plugin folder does not exist or could not be resolved.
    #[error("invalid plugin directory {path}: {source}")]
    PluginDirectory {
        /// Plugin directory that could not be resolved.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The plugin manifest could not be read.
    #[error("failed to read plugin manifest {path}: {source}")]
    ManifestRead {
        /// Manifest path that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The plugin manifest is invalid.
    #[error("invalid plugin manifest {path}: {reason}")]
    InvalidManifest {
        /// Manifest path containing the invalid data.
        path: PathBuf,
        /// Description of the validation failure.
        reason: String,
    },
    /// The manifest entrypoint is invalid.
    #[error("invalid plugin entrypoint {path}: {reason}")]
    InvalidEntrypoint {
        /// Entrypoint path that failed validation.
        path: PathBuf,
        /// Description of the validation failure.
        reason: String,
    },
    /// An I/O operation failed outside a more specific error path.
    #[error("{context}: {source}")]
    Io {
        /// Description of the operation being attempted.
        context: &'static str,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The plugin executable could not be spawned.
    #[error("failed to spawn plugin executable {path}: {source}")]
    Spawn {
        /// Executable path that could not be spawned.
        path: PathBuf,
        /// Underlying spawn error.
        #[source]
        source: io::Error,
    },
    /// The control socket could not be created or configured.
    #[error("failed to create control socket {path}: {source}")]
    Socket {
        /// Socket path that could not be prepared.
        path: PathBuf,
        /// Underlying socket error.
        #[source]
        source: io::Error,
    },
    /// A plugin operation timed out.
    #[error("timed out waiting for plugin during `{operation}`")]
    Timeout {
        /// Operation that timed out.
        operation: &'static str,
    },
    /// The plugin control connection closed unexpectedly.
    #[error("plugin control connection closed: {reason}")]
    Disconnected {
        /// Reason reported by the host or plugin.
        reason: String,
    },
    /// The plugin returned a JSON-RPC error response.
    #[error("plugin returned JSON-RPC error {code}: {message}")]
    Rpc {
        /// JSON-RPC error code.
        code: i64,
        /// JSON-RPC error message.
        message: String,
    },
    /// A JSON-RPC request could not be serialized.
    #[error("failed to serialize JSON-RPC request `{method}`: {source}")]
    Serialize {
        /// Method whose parameters failed to serialize.
        method: &'static str,
        /// Underlying serialization error.
        #[source]
        source: serde_json::Error,
    },
    /// A plugin response could not be decoded into the expected type.
    #[error("invalid plugin response to `{method}`: {source}")]
    InvalidResponse {
        /// Method whose response failed to decode.
        method: &'static str,
        /// Underlying deserialization error.
        #[source]
        source: serde_json::Error,
    },
    /// The plugin reported an incompatible `sdk_version`.
    #[error("plugin sdk_version mismatch: host expects {expected}, plugin reported {actual}")]
    SdkVersionMismatch {
        /// Version implemented by the host.
        expected: u32,
        /// Version reported by the plugin.
        actual: u32,
    },
    /// The `hello` response disagreed with the manifest.
    #[error("plugin handshake mismatch: {detail}")]
    HandshakeMismatch {
        /// Description of the disagreed value.
        detail: String,
    },
    /// The operation is not allowed in the current lifecycle state.
    #[error("plugin is in state {state:?}; `{operation}` is not allowed")]
    InvalidState {
        /// Operation that was rejected.
        operation: &'static str,
        /// Current plugin lifecycle state.
        state: PluginState,
    },
    /// A plugin host is already launched.
    #[error("plugin is already launched")]
    AlreadyLaunched,
    /// The operation requires a launched plugin host.
    #[error("plugin is not launched")]
    NotLaunched,
}
