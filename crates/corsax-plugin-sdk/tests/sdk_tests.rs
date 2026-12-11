//! Public-API integration tests for `corsax-plugin-sdk`.
//!
//! The test crate is external to the library, so it also exercises the
//! `#[non_exhaustive]` construction path available to plugin authors:
//! `Default` plus field assignment for structs.

use corsax_plugin_sdk::{
    CURRENT_MANIFEST_VERSION, JSON_RPC_VERSION, JsonRpcError, JsonRpcNotification, JsonRpcRequest,
    JsonRpcResponse, JsonRpcResult, PluginManifest, PluginNotification, PluginRequest,
    PluginResponse,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

fn roundtrip<T>(value: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let json = serde_json::to_string(value).expect("value should serialize");
    let back: T = serde_json::from_str(&json).expect("serialized value should deserialize");
    assert_eq!(&back, value, "round-trip mismatch for {json}");
}

#[test]
fn manifest_default_can_be_filled_from_outside_the_crate() {
    let mut manifest = PluginManifest::default();
    manifest.id = "wireguard".to_owned();
    manifest.name = "WireGuard".to_owned();
    manifest.version = "1.2.3".to_owned();
    manifest.license = "GPL-3.0-only".to_owned();
    manifest.entrypoint = "bin/wireguard".to_owned();
    manifest.target_triple = "x86_64-unknown-linux-gnu".to_owned();
    manifest.config_schema = serde_json::json!({ "type": "object" });

    assert_eq!(manifest.id, "wireguard");
    assert_eq!(manifest.license, "GPL-3.0-only");
    assert_eq!(manifest.manifest_version, CURRENT_MANIFEST_VERSION);
    roundtrip(&manifest);
}

#[test]
fn default_manifest_is_empty_but_current_version() {
    let manifest = PluginManifest::default();
    assert_eq!(manifest.id, "");
    assert!(manifest.config_schema.is_null());
    assert_eq!(manifest.manifest_version, 1);
    assert_eq!(manifest.manifest_version, CURRENT_MANIFEST_VERSION);
    roundtrip(&manifest);
}

#[test]
fn manifest_version_roundtrips() {
    let mut manifest = PluginManifest::default();
    manifest.manifest_version = 2;

    let wire = serde_json::to_value(&manifest).expect("manifest should serialize");
    assert_eq!(wire["manifest_version"], 2);

    roundtrip(&manifest);
}

#[test]
fn all_plugin_requests_roundtrip() {
    let requests = [
        PluginRequest::Initialize {
            data_dir: "/var/lib/corsax/plugins/wireguard".to_owned(),
        },
        PluginRequest::Start {
            socks_listen_addr: "127.0.0.1:1080".to_owned(),
            upstream_socks_addr: Some("127.0.0.1:1081".to_owned()),
            config: serde_json::json!({ "token": "secret", "udp": true }),
        },
        PluginRequest::Start {
            socks_listen_addr: "127.0.0.1:1082".to_owned(),
            upstream_socks_addr: None,
            config: serde_json::Value::Null,
        },
        PluginRequest::Stop,
        PluginRequest::HealthCheck,
        PluginRequest::ProtectSocket { fd: 42 },
    ];
    for request in &requests {
        roundtrip(request);
    }
}

#[test]
fn request_variants_use_snake_case_wire_names() {
    let init = serde_json::to_value(PluginRequest::Initialize {
        data_dir: "/tmp/corsax".to_owned(),
    })
    .expect("Initialize should serialize");
    assert_eq!(
        init,
        serde_json::json!({ "initialize": { "data_dir": "/tmp/corsax" } })
    );

    let protect = serde_json::to_value(PluginRequest::ProtectSocket { fd: 7 })
        .expect("ProtectSocket should serialize");
    assert_eq!(
        protect,
        serde_json::json!({ "protect_socket": { "fd": 7 } })
    );
}

#[test]
fn all_plugin_responses_roundtrip() {
    let responses = [
        PluginResponse::Ok { payload: None },
        PluginResponse::Ok {
            payload: Some(serde_json::json!({ "public_ip": "203.0.113.7" })),
        },
        PluginResponse::Err {
            code: -32000,
            message: "handshake failed".to_owned(),
        },
    ];
    for response in &responses {
        roundtrip(response);
    }
}

#[test]
fn all_plugin_notifications_roundtrip() {
    let notifications = [
        PluginNotification::Ready {
            listen_addr: "127.0.0.1:1080".to_owned(),
        },
        PluginNotification::Log {
            level: "warn".to_owned(),
            message: "reconnecting".to_owned(),
        },
        PluginNotification::Telemetry {
            rx_bytes_per_sec: 1_250_000,
            tx_bytes_per_sec: 40_000,
        },
        PluginNotification::Error {
            message: "tunnel closed unexpectedly".to_owned(),
        },
    ];
    for notification in &notifications {
        roundtrip(notification);
    }
}

#[test]
fn json_rpc_request_roundtrips_with_clean_wire_shape() {
    let request = JsonRpcRequest::new(
        7,
        "initialize",
        serde_json::to_value(PluginRequest::Initialize {
            data_dir: "/tmp/corsax".to_owned(),
        })
        .expect("Initialize should serialize"),
    );
    roundtrip(&request);

    let wire = serde_json::to_value(&request).expect("request should serialize");
    assert_eq!(wire["jsonrpc"], JSON_RPC_VERSION);
    assert_eq!(wire["id"], 7);
    assert_eq!(wire["method"], "initialize");
    assert_eq!(wire["params"]["initialize"]["data_dir"], "/tmp/corsax");
    assert_eq!(wire.as_object().map_or(0, object_len), 4);
}

#[test]
fn json_rpc_success_response_roundtrips_without_error_key() {
    let response = JsonRpcResponse::ok(7, serde_json::json!({ "ok": true }));
    roundtrip(&response);

    let wire = serde_json::to_value(&response).expect("response should serialize");
    assert_eq!(wire["jsonrpc"], JSON_RPC_VERSION);
    assert_eq!(wire["id"], 7);
    assert_eq!(wire["result"], serde_json::json!({ "ok": true }));
    assert!(wire.get("error").is_none());
    assert_eq!(wire.as_object().map_or(0, object_len), 3);
}

#[test]
fn json_rpc_error_response_roundtrips_without_result_key() {
    let response = JsonRpcResponse::err(8, JsonRpcError::new(-32000, "handshake failed"));
    roundtrip(&response);

    let wire = serde_json::to_value(&response).expect("response should serialize");
    assert_eq!(wire["id"], 8);
    assert_eq!(wire["error"]["code"], -32000);
    assert_eq!(wire["error"]["message"], "handshake failed");
    assert!(wire["error"]["data"].is_null());
    assert!(wire.get("result").is_none());
    assert_eq!(wire.as_object().map_or(0, object_len), 3);
}

#[test]
fn json_rpc_notification_roundtrips_without_id() {
    let notification = JsonRpcNotification::new(
        "plugin_notification",
        serde_json::to_value(PluginNotification::Telemetry {
            rx_bytes_per_sec: 1_250_000,
            tx_bytes_per_sec: 40_000,
        })
        .expect("Telemetry should serialize"),
    );
    roundtrip(&notification);

    let wire = serde_json::to_value(&notification).expect("notification should serialize");
    assert_eq!(wire["jsonrpc"], JSON_RPC_VERSION);
    assert_eq!(wire["method"], "plugin_notification");
    assert_eq!(wire["params"]["telemetry"]["rx_bytes_per_sec"], 1_250_000);
    assert!(wire.get("id").is_none());
    assert_eq!(wire.as_object().map_or(0, object_len), 3);
}

#[test]
fn canonical_json_rpc_frames_decode() {
    let request: JsonRpcRequest =
        serde_json::from_str(r#"{"jsonrpc":"2.0","id":1,"method":"health_check","params":null}"#)
            .expect("canonical request should decode");
    assert_eq!(
        request,
        JsonRpcRequest::new(1, "health_check", serde_json::Value::Null)
    );

    let success: JsonRpcResponse =
        serde_json::from_str(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#)
            .expect("canonical success response should decode");
    assert_eq!(
        success,
        JsonRpcResponse::ok(1, serde_json::json!({ "ok": true }))
    );

    let failure: JsonRpcResponse = serde_json::from_str(
        r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"boom","data":null}}"#,
    )
    .expect("canonical error response should decode");
    assert_eq!(
        failure,
        JsonRpcResponse::err(2, JsonRpcError::new(-32000, "boom"))
    );

    let notification: JsonRpcNotification = serde_json::from_str(
        r#"{"jsonrpc":"2.0","method":"ready","params":{"listen_addr":"127.0.0.1:1080"}}"#,
    )
    .expect("canonical notification should decode");
    assert_eq!(
        notification,
        JsonRpcNotification::new(
            "ready",
            serde_json::json!({ "listen_addr": "127.0.0.1:1080" })
        )
    );
}

#[test]
fn malformed_json_rpc_frames_are_rejected() {
    let both =
        r#"{"jsonrpc":"2.0","id":1,"result":5,"error":{"code":-1,"message":"x","data":null}}"#;
    assert!(
        serde_json::from_str::<JsonRpcResponse>(both).is_err(),
        "a response with both result and error must be rejected"
    );

    let neither = r#"{"jsonrpc":"2.0","id":1}"#;
    assert!(
        serde_json::from_str::<JsonRpcResponse>(neither).is_err(),
        "a response without result or error must be rejected"
    );

    let bad_request = r#"{"jsonrpc":"1.0","id":1,"method":"health_check","params":null}"#;
    assert!(
        serde_json::from_str::<JsonRpcRequest>(bad_request).is_err(),
        "an unsupported request version must be rejected"
    );

    let bad_response = r#"{"jsonrpc":"1.0","id":1,"result":5}"#;
    assert!(
        serde_json::from_str::<JsonRpcResponse>(bad_response).is_err(),
        "an unsupported response version must be rejected"
    );

    let bad_notification = r#"{"jsonrpc":"1.0","method":"ready","params":null}"#;
    assert!(
        serde_json::from_str::<JsonRpcNotification>(bad_notification).is_err(),
        "an unsupported notification version must be rejected"
    );
}

#[test]
fn defaults_are_constructible_outside_the_crate_and_carry_the_version() {
    let request = JsonRpcRequest::default();
    let response = JsonRpcResponse::default();
    let notification = JsonRpcNotification::default();
    let error = JsonRpcError::default();
    let result = JsonRpcResult::default();

    assert_eq!(request.jsonrpc, JSON_RPC_VERSION);
    assert_eq!(request.id, 0);
    assert_eq!(response.jsonrpc, JSON_RPC_VERSION);
    assert_eq!(
        response.payload,
        JsonRpcResult::Result {
            result: serde_json::Value::Null,
        }
    );
    assert_eq!(notification.jsonrpc, JSON_RPC_VERSION);
    assert_eq!(error.code, 0);
    assert_eq!(error.message, "");
    assert!(error.data.is_none());
    assert_eq!(
        result,
        JsonRpcResult::Result {
            result: serde_json::Value::Null,
        }
    );

    roundtrip(&request);
    roundtrip(&response);
    roundtrip(&notification);
    roundtrip(&error);
    roundtrip(&result);
}

fn object_len(map: &serde_json::Map<String, serde_json::Value>) -> usize {
    map.len()
}
