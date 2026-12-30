//! Transport-agnostic JSON-RPC 2.0 client for Android plugin services.
//!
//! The Android plugin control plane carries the same JSON-RPC 2.0 envelopes as
//! the Unix-domain-socket plugin protocol, but each envelope is delivered as one
//! Messenger message string. This module keeps envelope construction, response
//! matching, progress/log notifications, error mapping, and `hello` validation
//! independent from the JNI transport so it can be unit-tested on the host with
//! a mock transport.

use std::time::Duration;

use corsax_core::{
    HelloResult, METHOD_HELLO, METHOD_START, METHOD_STATUS, METHOD_STOP, SDK_VERSION, StartParams,
    StartResult, StatusResult, StopResult, is_safe_plugin_id,
};
use thiserror::Error;

/// One receive operation performed by a transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TransportReceive {
    /// A complete JSON-RPC envelope string arrived.
    Message(String),
    /// The receive timeout elapsed with no message.
    Timeout,
    /// The plugin control connection disconnected (the Java `""` sentinel).
    Disconnected,
}

/// Minimal byte-envelope transport used by [`RpcClient`].
pub(crate) trait RpcTransport {
    /// Sends one JSON-RPC envelope string.
    fn send(&mut self, message: &str) -> Result<(), String>;

    /// Waits up to `timeout` for the next envelope or disconnect signal.
    fn receive(&mut self, timeout: Duration) -> Result<TransportReceive, String>;
}

/// Failure while talking to a plugin over the control transport.
#[derive(Debug, Error)]
pub(crate) enum RpcError {
    /// The operation did not receive a matching response before its deadline.
    #[error("timed out waiting for plugin during `{operation}`")]
    Timeout {
        /// Method or operation that timed out.
        operation: &'static str,
    },
    /// The plugin control connection disconnected.
    #[error("plugin control connection closed: {reason}")]
    Disconnected {
        /// Human-readable disconnect reason.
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
    /// A request could not be serialized.
    #[error("failed to serialize JSON-RPC request `{method}`: {source}")]
    Serialize {
        /// Request method name.
        method: &'static str,
        /// Underlying serialization error.
        #[source]
        source: serde_json::Error,
    },
    /// The transport delivered malformed JSON or an invalid JSON-RPC envelope.
    #[error("invalid JSON-RPC message from plugin: {detail}")]
    Malformed {
        /// Description of the malformed message.
        detail: String,
    },
    /// A response could not be decoded into the expected payload type.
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
    /// The `hello` response disagreed with the expected plugin identity.
    #[error("plugin handshake mismatch: {detail}")]
    HandshakeMismatch {
        /// Description of the disagreed value.
        detail: String,
    },
    /// The transport itself failed to send or receive.
    #[error("{context}: {message}")]
    Transport {
        /// Operation being attempted.
        context: &'static str,
        /// Transport error message.
        message: String,
    },
}

/// JSON-RPC client bound to one transport.
pub(crate) struct RpcClient<T> {
    transport: T,
    plugin_id: String,
    next_id: i64,
}

impl<T: RpcTransport> RpcClient<T> {
    /// Creates a client whose first request id is `1`.
    pub(crate) fn new(plugin_id: impl Into<String>, transport: T) -> Self {
        Self {
            transport,
            plugin_id: plugin_id.into(),
            next_id: 1,
        }
    }

    /// Returns the id that the next request will use.
    #[allow(dead_code)]
    pub(crate) fn next_request_id(&self) -> i64 {
        self.next_id
    }

    /// Sends `hello` and validates the plugin's protocol/identity response.
    pub(crate) fn hello(
        &mut self,
        expected_id: Option<&str>,
        timeout: Duration,
    ) -> Result<HelloResult, RpcError> {
        let value = self.call(METHOD_HELLO, serde_json::json!({}), timeout)?;
        let hello: HelloResult =
            serde_json::from_value(value).map_err(|source| RpcError::InvalidResponse {
                method: METHOD_HELLO,
                source,
            })?;
        if hello.sdk_version != SDK_VERSION {
            return Err(RpcError::SdkVersionMismatch {
                expected: SDK_VERSION,
                actual: hello.sdk_version,
            });
        }
        if !is_safe_plugin_id(&hello.id) {
            return Err(RpcError::HandshakeMismatch {
                detail: format!(
                    "hello id {:?} does not satisfy the plugin-id contract",
                    hello.id
                ),
            });
        }
        if hello.version.trim().is_empty() {
            return Err(RpcError::HandshakeMismatch {
                detail: "hello version must not be empty".to_owned(),
            });
        }
        if let Some(expected) = expected_id
            && hello.id != expected
        {
            return Err(RpcError::HandshakeMismatch {
                detail: format!(
                    "hello id {:?} does not match expected id {:?}",
                    hello.id, expected
                ),
            });
        }
        Ok(hello)
    }

    /// Sends `start` with the supplied configuration object.
    pub(crate) fn start(
        &mut self,
        params: StartParams,
        timeout: Duration,
    ) -> Result<StartResult, RpcError> {
        let params_value = serde_json::to_value(&params).map_err(|source| RpcError::Serialize {
            method: METHOD_START,
            source,
        })?;
        let value = self.call(METHOD_START, params_value, timeout)?;
        serde_json::from_value(value).map_err(|source| RpcError::InvalidResponse {
            method: METHOD_START,
            source,
        })
    }

    /// Sends `status` with empty params.
    pub(crate) fn status(&mut self, timeout: Duration) -> Result<StatusResult, RpcError> {
        let value = self.call(METHOD_STATUS, serde_json::json!({}), timeout)?;
        serde_json::from_value(value).map_err(|source| RpcError::InvalidResponse {
            method: METHOD_STATUS,
            source,
        })
    }

    /// Sends `stop` with empty params.
    pub(crate) fn stop(&mut self, timeout: Duration) -> Result<StopResult, RpcError> {
        let value = self.call(METHOD_STOP, serde_json::json!({}), timeout)?;
        serde_json::from_value(value).map_err(|source| RpcError::InvalidResponse {
            method: METHOD_STOP,
            source,
        })
    }
}

#[path = "plugin_rpc/client.rs"]
mod client;

#[cfg(test)]
mod tests;
