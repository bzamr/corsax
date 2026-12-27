//! Transport-agnostic JSON-RPC 2.0 client for Android plugin services.
//!
//! The Android plugin control plane carries the same JSON-RPC 2.0 envelopes as
//! the Unix-domain-socket plugin protocol, but each envelope is delivered as one
//! Messenger message string. This module keeps envelope construction, response
//! matching, progress/log notifications, error mapping, and `hello` validation
//! independent from the JNI transport so it can be unit-tested on the host with
//! a mock transport.

use std::time::{Duration, Instant};

use corsax_core::{
    HelloResult, LogParams, METHOD_HELLO, METHOD_LOG, METHOD_START, METHOD_STATUS, METHOD_STOP,
    SDK_VERSION, StartParams, StartResult, StatusResult, StopResult, is_safe_plugin_id,
};
use serde_json::Value;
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

    fn call(
        &mut self,
        method: &'static str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, RpcError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let message = serde_json::to_string(&request)
            .map_err(|source| RpcError::Serialize { method, source })?;
        self.transport
            .send(&message)
            .map_err(|message| RpcError::Transport {
                context: "sending JSON-RPC request",
                message,
            })?;

        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_default();
            if remaining.is_zero() {
                return Err(RpcError::Timeout { operation: method });
            }
            let received =
                self.transport
                    .receive(remaining)
                    .map_err(|message| RpcError::Transport {
                        context: "receiving JSON-RPC response",
                        message,
                    })?;
            let raw = match received {
                TransportReceive::Message(raw) => raw,
                TransportReceive::Timeout => {
                    return Err(RpcError::Timeout { operation: method });
                }
                TransportReceive::Disconnected => {
                    return Err(RpcError::Disconnected {
                        reason: "plugin disconnected".to_owned(),
                    });
                }
            };
            let parsed: Value =
                serde_json::from_str(&raw).map_err(|error| RpcError::Malformed {
                    detail: format!("invalid JSON: {error}"),
                })?;
            let Some(object) = parsed.as_object() else {
                return Err(RpcError::Malformed {
                    detail: "JSON-RPC message must be an object".to_owned(),
                });
            };
            if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                return Err(RpcError::Malformed {
                    detail: "missing or unsupported jsonrpc version".to_owned(),
                });
            }

            let response_id = object.get("id");
            let has_id = response_id.is_some_and(|value| !value.is_null());
            if !has_id {
                if let Some(notification_method) = object.get("method").and_then(Value::as_str) {
                    if notification_method == METHOD_LOG {
                        let params = object.get("params").cloned().unwrap_or(Value::Null);
                        match serde_json::from_value::<LogParams>(params) {
                            Ok(params) => tracing::trace!(
                                target: "corsax_rpc",
                                plugin = %self.plugin_id,
                                level = ?params.level,
                                message = %params.message,
                                "plugin log notification"
                            ),
                            Err(error) => tracing::warn!(
                                target: "corsax_rpc",
                                plugin = %self.plugin_id,
                                "plugin sent invalid log notification: {error}"
                            ),
                        }
                    } else {
                        tracing::warn!(
                            target: "corsax_rpc",
                            plugin = %self.plugin_id,
                            method = %notification_method,
                            "ignoring unknown plugin notification"
                        );
                    }
                    continue;
                }
                return Err(RpcError::Malformed {
                    detail: "JSON-RPC message has neither id nor method".to_owned(),
                });
            }

            if object.contains_key("method") {
                tracing::warn!(
                    target: "corsax_rpc",
                    plugin = %self.plugin_id,
                    "ignoring unexpected request from plugin"
                );
                continue;
            }

            let expected_id = Value::from(id);
            if response_id != Some(&expected_id) {
                tracing::warn!(
                    target: "corsax_rpc",
                    plugin = %self.plugin_id,
                    expected = id,
                    "ignoring response with unexpected id"
                );
                continue;
            }

            if let Some(error) = object.get("error").filter(|value| !value.is_null()) {
                let code = error.get("code").and_then(Value::as_i64).ok_or_else(|| {
                    RpcError::Malformed {
                        detail: "JSON-RPC error is missing an integer code".to_owned(),
                    }
                })?;
                let message = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("plugin error")
                    .to_owned();
                return Err(RpcError::Rpc { code, message });
            }
            if let Some(result) = object.get("result") {
                return Ok(result.clone());
            }
            return Err(RpcError::Malformed {
                detail: "JSON-RPC response has neither result nor error".to_owned(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use corsax_core::PluginState;
    use serde_json::json;

    use super::*;

    struct MockTransport {
        sent: Vec<String>,
        incoming: VecDeque<Result<TransportReceive, String>>,
        receive_calls: usize,
    }

    impl MockTransport {
        fn new(incoming: impl IntoIterator<Item = TransportReceive>) -> Self {
            Self {
                sent: Vec::new(),
                incoming: incoming.into_iter().map(Ok).collect(),
                receive_calls: 0,
            }
        }
    }

    impl RpcTransport for MockTransport {
        fn send(&mut self, message: &str) -> Result<(), String> {
            self.sent.push(message.to_owned());
            Ok(())
        }

        fn receive(&mut self, _timeout: Duration) -> Result<TransportReceive, String> {
            self.receive_calls += 1;
            Ok(self
                .incoming
                .pop_front()
                .transpose()?
                .unwrap_or(TransportReceive::Timeout))
        }
    }

    fn response(id: i64, result: Value) -> TransportReceive {
        TransportReceive::Message(json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string())
    }

    fn error_response(id: i64, code: i64, message: &str) -> TransportReceive {
        TransportReceive::Message(
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": code, "message": message}
            })
            .to_string(),
        )
    }

    fn hello_result(id: &str, version: &str, sdk_version: u32) -> Value {
        json!({"id": id, "version": version, "sdk_version": sdk_version})
    }

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn envelopes_use_exact_json_rpc_shape_and_increment_ids() {
        let transport = MockTransport::new([
            response(1, hello_result("io.example.vpn", "0.1.0", 1)),
            response(2, json!({"socks5_addr": "127.0.0.1:1080"})),
            response(3, json!({"state": "running"})),
            response(4, json!({"ok": true})),
        ]);
        let mut client = RpcClient::new("io.example.vpn", transport);
        assert_eq!(client.next_request_id(), 1);

        let hello = client
            .hello(Some("io.example.vpn"), TEST_TIMEOUT)
            .expect("hello");
        assert_eq!(hello.id, "io.example.vpn");

        let mut config = serde_json::Map::new();
        config.insert("region".to_owned(), Value::from("eu"));
        let start = client
            .start(
                StartParams {
                    config,
                    ..StartParams::default()
                },
                TEST_TIMEOUT,
            )
            .expect("start");
        assert_eq!(start.socks5_addr, "127.0.0.1:1080");

        let status = client.status(TEST_TIMEOUT).expect("status");
        assert_eq!(status.state, PluginState::Running);

        let stop = client.stop(TEST_TIMEOUT).expect("stop");
        assert!(stop.ok);
        assert_eq!(client.next_request_id(), 5);

        let sent = &client.transport.sent;
        assert_eq!(sent.len(), 4);
        let decoded: Vec<Value> = sent
            .iter()
            .map(|message| serde_json::from_str(message).expect("request JSON"))
            .collect();

        assert_eq!(
            decoded[0],
            json!({"jsonrpc": "2.0", "id": 1, "method": "hello", "params": {}})
        );
        assert_eq!(
            decoded[1],
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "start",
                "params": {"config": {"region": "eu"}}
            })
        );
        assert_eq!(
            decoded[2],
            json!({"jsonrpc": "2.0", "id": 3, "method": "status", "params": {}})
        );
        assert_eq!(
            decoded[3],
            json!({"jsonrpc": "2.0", "id": 4, "method": "stop", "params": {}})
        );
    }

    #[test]
    fn start_serializes_an_empty_config_object_by_default() {
        let transport = MockTransport::new([response(1, json!({"socks5_addr": "127.0.0.1:9"}))]);
        let mut client = RpcClient::new("io.example.vpn", transport);
        client
            .start(StartParams::default(), TEST_TIMEOUT)
            .expect("start");
        let sent: Value =
            serde_json::from_str(&client.transport.sent[0]).expect("start request JSON");
        assert_eq!(sent["params"], json!({"config": {}}));
    }

    #[test]
    fn hello_rejects_sdk_version_mismatch_and_identity_problems() {
        let cases = [
            (
                hello_result("io.example.vpn", "0.1.0", 2),
                None,
                "sdk_version",
            ),
            (
                hello_result("../escape", "0.1.0", 1),
                None,
                "plugin-id contract",
            ),
            (
                hello_result("io.example.vpn", "  ", 1),
                None,
                "version must not be empty",
            ),
            (
                hello_result("io.example.other", "0.1.0", 1),
                Some("io.example.vpn"),
                "does not match expected id",
            ),
        ];
        for (result, expected_id, needle) in cases {
            let transport = MockTransport::new([response(1, result)]);
            let mut client = RpcClient::new("test", transport);
            let error = client
                .hello(expected_id, TEST_TIMEOUT)
                .expect_err("hello must be rejected");
            let message = error.to_string();
            assert!(
                message.contains(needle),
                "{message} does not contain {needle:?}"
            );
            match error {
                RpcError::SdkVersionMismatch { expected, actual } => {
                    assert_eq!(expected, SDK_VERSION);
                    assert_eq!(actual, 2);
                }
                RpcError::HandshakeMismatch { .. } => {}
                other => panic!("unexpected error variant: {other:?}"),
            }
        }
    }

    #[test]
    fn log_notifications_are_skipped_and_not_returned_as_responses() {
        let transport = MockTransport::new([
            TransportReceive::Message(
                json!({
                    "jsonrpc": "2.0",
                    "method": "log",
                    "params": {"level": "info", "message": "tunnel established"}
                })
                .to_string(),
            ),
            TransportReceive::Message(
                json!({
                    "jsonrpc": "2.0",
                    "method": "log",
                    "params": {"level": "debug", "message": "second log"}
                })
                .to_string(),
            ),
            response(1, hello_result("io.example.vpn", "0.1.0", 1)),
        ]);
        let mut client = RpcClient::new("io.example.vpn", transport);
        let hello = client
            .hello(Some("io.example.vpn"), TEST_TIMEOUT)
            .expect("hello after logs");
        assert_eq!(hello.id, "io.example.vpn");
        assert_eq!(client.transport.receive_calls, 3);
        assert_eq!(client.transport.sent.len(), 1);
    }

    #[test]
    fn invalid_log_notification_is_ignored_but_valid_response_still_returns() {
        let transport = MockTransport::new([
            TransportReceive::Message(
                json!({
                    "jsonrpc": "2.0",
                    "method": "log",
                    "params": {"level": "verbose", "message": "bad level"}
                })
                .to_string(),
            ),
            response(1, json!({"state": "stopped"})),
        ]);
        let mut client = RpcClient::new("io.example.vpn", transport);
        let status = client.status(TEST_TIMEOUT).expect("status");
        assert_eq!(status.state, PluginState::Stopped);
        assert_eq!(client.transport.receive_calls, 2);
    }

    #[test]
    fn response_with_unexpected_id_is_skipped_before_matching_response() {
        let transport = MockTransport::new([
            response(99, json!({"state": "error"})),
            response(1, json!({"state": "running"})),
        ]);
        let mut client = RpcClient::new("io.example.vpn", transport);
        let status = client.status(TEST_TIMEOUT).expect("status");
        assert_eq!(status.state, PluginState::Running);
        assert_eq!(client.transport.receive_calls, 2);
    }

    #[test]
    fn json_rpc_error_response_is_mapped() {
        let transport = MockTransport::new([error_response(1, -32001, "tunnel setup failed")]);
        let mut client = RpcClient::new("io.example.vpn", transport);
        let error = client.status(TEST_TIMEOUT).expect_err("error response");
        match error {
            RpcError::Rpc { code, message } => {
                assert_eq!(code, -32001);
                assert_eq!(message, "tunnel setup failed");
            }
            other => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn timeout_disconnect_and_transport_failures_are_mapped() {
        let mut client = RpcClient::new("io.example.vpn", MockTransport::new([]));
        match client.status(TEST_TIMEOUT).expect_err("timeout") {
            RpcError::Timeout { operation } => assert_eq!(operation, "status"),
            other => panic!("unexpected error variant: {other:?}"),
        }

        let mut client = RpcClient::new(
            "io.example.vpn",
            MockTransport::new([TransportReceive::Disconnected]),
        );
        assert!(matches!(
            client.status(TEST_TIMEOUT).expect_err("disconnect"),
            RpcError::Disconnected { .. }
        ));

        struct SendFailure;
        impl RpcTransport for SendFailure {
            fn send(&mut self, _message: &str) -> Result<(), String> {
                Err("messenger not connected".to_owned())
            }
            fn receive(&mut self, _timeout: Duration) -> Result<TransportReceive, String> {
                Ok(TransportReceive::Timeout)
            }
        }
        let mut client = RpcClient::new("io.example.vpn", SendFailure);
        match client.status(TEST_TIMEOUT).expect_err("send failure") {
            RpcError::Transport { context, message } => {
                assert_eq!(context, "sending JSON-RPC request");
                assert_eq!(message, "messenger not connected");
            }
            other => panic!("unexpected error variant: {other:?}"),
        }

        struct ReceiveFailure;
        impl RpcTransport for ReceiveFailure {
            fn send(&mut self, _message: &str) -> Result<(), String> {
                Ok(())
            }
            fn receive(&mut self, _timeout: Duration) -> Result<TransportReceive, String> {
                Err("receive failed".to_owned())
            }
        }
        let mut client = RpcClient::new("io.example.vpn", ReceiveFailure);
        match client.status(TEST_TIMEOUT).expect_err("receive failure") {
            RpcError::Transport { context, message } => {
                assert_eq!(context, "receiving JSON-RPC response");
                assert_eq!(message, "receive failed");
            }
            other => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn malformed_json_and_envelopes_are_mapped() {
        let cases = [
            (
                TransportReceive::Message("not json".to_owned()),
                "invalid JSON",
            ),
            (
                TransportReceive::Message(json!({"id": 1, "result": {}}).to_string()),
                "jsonrpc version",
            ),
            (
                TransportReceive::Message(json!({"jsonrpc": "2.0", "result": {}}).to_string()),
                "neither id nor method",
            ),
            (
                TransportReceive::Message(json!({"jsonrpc": "2.0", "id": 1}).to_string()),
                "neither result nor error",
            ),
            (
                TransportReceive::Message(json!([1, 2, 3]).to_string()),
                "must be an object",
            ),
        ];
        for (incoming, needle) in cases {
            let transport = MockTransport::new([incoming.clone()]);
            let mut client = RpcClient::new("io.example.vpn", transport);
            let error = client
                .status(TEST_TIMEOUT)
                .expect_err("malformed message must fail");
            match error {
                RpcError::Malformed { detail } => {
                    assert!(
                        detail.contains(needle),
                        "{detail:?} does not contain {needle:?} for {incoming:?}"
                    );
                }
                other => panic!("unexpected error variant for {incoming:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn error_response_without_integer_code_is_malformed() {
        let transport = MockTransport::new([TransportReceive::Message(
            json!({"jsonrpc": "2.0", "id": 1, "error": {"message": "bad"}}).to_string(),
        )]);
        let mut client = RpcClient::new("io.example.vpn", transport);
        assert!(matches!(
            client.status(TEST_TIMEOUT).expect_err("malformed error"),
            RpcError::Malformed { .. }
        ));
    }

    #[test]
    fn invalid_start_response_maps_to_invalid_response() {
        let transport = MockTransport::new([response(1, json!({"not_socks5_addr": "x"}))]);
        let mut client = RpcClient::new("io.example.vpn", transport);
        match client
            .start(StartParams::default(), TEST_TIMEOUT)
            .expect_err("missing socks5_addr")
        {
            RpcError::InvalidResponse { method, .. } => assert_eq!(method, "start"),
            other => panic!("unexpected error variant: {other:?}"),
        }
    }
}
