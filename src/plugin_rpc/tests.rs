use std::collections::VecDeque;

use corsax_core::PluginState;
use serde_json::json;

use super::*;
use serde_json::Value;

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
    let sent: Value = serde_json::from_str(&client.transport.sent[0]).expect("start request JSON");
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
