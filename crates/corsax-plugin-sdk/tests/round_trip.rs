use corsax_plugin_sdk::{
    ActionDescriptor, ERROR_INTERNAL_ERROR, ERROR_INVALID_PARAMS, ERROR_INVALID_REQUEST,
    ERROR_METHOD_NOT_FOUND, ERROR_PARSE_ERROR, GetSchemasResult, HelloResult, InvokeActionParams,
    InvokeActionResult, LogLevel, LogParams, METHOD_GET_SCHEMAS, METHOD_HELLO,
    METHOD_INVOKE_ACTION, METHOD_LOG, METHOD_START, METHOD_STATUS, METHOD_STOP, Manifest,
    PluginState, SDK_VERSION, StartParams, StartResult, StatusResult, StopResult,
    is_safe_plugin_id, plugin_id_eq, plugin_id_key,
};
use serde_json::{Value, json};

#[test]
fn manifest_round_trip() {
    let manifest = Manifest {
        id: "io.example.vpn".to_owned(),
        name: "Example VPN".to_owned(),
        version: "1.2.3".to_owned(),
        sdk_version: SDK_VERSION,
        entrypoint: "bin/plugin".to_owned(),
    };

    let value = serde_json::to_value(&manifest).expect("serialize manifest");
    assert_eq!(
        value,
        json!({
            "id": "io.example.vpn",
            "name": "Example VPN",
            "version": "1.2.3",
            "sdk_version": 1,
            "entrypoint": "bin/plugin",
        })
    );

    let decoded: Manifest = serde_json::from_value(value).expect("deserialize manifest");
    assert_eq!(decoded, manifest);
}

#[test]
fn manifest_ignores_unknown_fields() {
    let manifest: Manifest = serde_json::from_value(json!({
        "id": "io.example.vpn",
        "name": "Example VPN",
        "version": "1.2.3",
        "sdk_version": 1,
        "entrypoint": "bin/plugin",
        "future_field": true,
    }))
    .expect("manifest with unknown field");

    assert_eq!(manifest.id, "io.example.vpn");
    assert_eq!(manifest.sdk_version, SDK_VERSION);
}

#[test]
fn plugin_ids_follow_the_portable_filename_contract() {
    for id in [
        "io.example.vpn",
        "plugin-with_dots.and-dashes",
        "plugin with spaces",
        "COM10",
        "plugin.CON",
    ] {
        assert!(is_safe_plugin_id(id), "valid id was rejected: {id:?}");
    }
    for id in [
        "",
        ".",
        "..",
        " leading",
        "trailing ",
        "trailing.",
        "bad/id",
        "bad\\id",
        "bad:id",
        "bad?id",
        "bad*id",
        "bad|id",
        "bad<id",
        "bad>id",
        "bad\"id",
        "bad\nid",
        "CON",
        "con.txt",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "conout$.log",
        "CLOCK$",
        "COM1",
        "com9.log",
        "COM¹",
        "LPT1",
        "lpt9.txt",
        "lpt³.txt",
    ] {
        assert!(!is_safe_plugin_id(id), "unsafe id was accepted: {id:?}");
    }

    assert_eq!(plugin_id_key("Io.Example.VPN"), "io.example.vpn");
    assert!(plugin_id_eq("Io.Example.VPN", "io.example.vpn"));
    assert!(!plugin_id_eq("io.example.vpn", "io.example.other"));
}

#[test]
fn hello_round_trip() {
    let result = HelloResult {
        id: "io.example.vpn".to_owned(),
        version: "1.2.3".to_owned(),
        sdk_version: SDK_VERSION,
        ..HelloResult::default()
    };

    let value = serde_json::to_value(&result).expect("serialize hello result");
    assert_eq!(
        value,
        json!({
            "id": "io.example.vpn",
            "version": "1.2.3",
            "sdk_version": 1,
        })
    );

    let decoded: HelloResult = serde_json::from_value(value).expect("deserialize hello result");
    assert_eq!(decoded, result);
}

#[test]
fn hello_optional_fields_round_trip() {
    let result = HelloResult {
        id: "io.example.vpn".to_owned(),
        version: "1.2.3".to_owned(),
        sdk_version: SDK_VERSION,
        protocol_name: Some("Example Backend".to_owned()),
        has_config_schema: true,
        has_ui_schema: true,
        has_locations: false,
        actions: vec![
            ActionDescriptor {
                id: "refresh".to_owned(),
                label: Some("Refresh session".to_owned()),
                confirm: None,
            },
            ActionDescriptor {
                id: "diagnostics".to_owned(),
                label: None,
                confirm: None,
            },
        ],
    };

    let value = serde_json::to_value(&result).expect("serialize hello result");
    assert_eq!(
        value,
        json!({
            "id": "io.example.vpn",
            "version": "1.2.3",
            "sdk_version": 1,
            "protocol_name": "Example Backend",
            "has_config_schema": true,
            "has_ui_schema": true,
            "actions": [
                {"id": "refresh", "label": "Refresh session"},
                {"id": "diagnostics"},
            ],
        })
    );

    let decoded: HelloResult = serde_json::from_value(value).expect("deserialize hello result");
    assert_eq!(decoded, result);
}

#[test]
fn action_confirmation_is_optional_v1_metadata() {
    let decoded: HelloResult = serde_json::from_value(json!({
        "id": "io.example.vpn",
        "version": "1.2.3",
        "sdk_version": 1,
        "actions": [{
            "id": "delete",
            "label": "Delete session",
            "confirm": "Delete this session?"
        }]
    }))
    .expect("hello with confirmation");
    assert_eq!(
        decoded.actions[0].confirm.as_deref(),
        Some("Delete this session?")
    );
}

#[test]
fn legacy_v1_hello_payload_deserializes() {
    let decoded: HelloResult = serde_json::from_value(json!({
        "id": "io.example.vpn",
        "version": "1.2.3",
        "sdk_version": 1,
        "unknown_field": true,
    }))
    .expect("legacy hello payload");
    assert_eq!(decoded.id, "io.example.vpn");
    assert_eq!(decoded.version, "1.2.3");
    assert_eq!(decoded.sdk_version, SDK_VERSION);
    assert_eq!(decoded.protocol_name, None);
    assert!(!decoded.has_config_schema);
    assert!(!decoded.has_ui_schema);
    assert!(decoded.actions.is_empty());
}

#[test]
fn get_schemas_round_trip() {
    let result = GetSchemasResult {
        config_schema: Some(
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"region": {"type": "string"}},
            })
            .as_object()
            .expect("config schema object")
            .clone(),
        ),
        ui_schema: Some(
            json!({
                "type": "VerticalLayout",
                "elements": [{"type": "Control", "scope": "#/properties/region"}],
            })
            .as_object()
            .expect("ui schema object")
            .clone(),
        ),
    };

    let value = serde_json::to_value(&result).expect("serialize get_schemas result");
    assert_eq!(
        value,
        json!({
            "config_schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"region": {"type": "string"}},
            },
            "ui_schema": {
                "type": "VerticalLayout",
                "elements": [{"type": "Control", "scope": "#/properties/region"}],
            },
        })
    );

    let decoded: GetSchemasResult =
        serde_json::from_value(value).expect("deserialize get_schemas result");
    assert_eq!(decoded, result);

    let absent: GetSchemasResult = serde_json::from_value(json!({
        "config_schema": null,
        "ui_schema": null,
    }))
    .expect("null schemas");
    assert_eq!(absent, GetSchemasResult::default());

    let omitted: GetSchemasResult =
        serde_json::from_value(json!({})).expect("omitted schemas default to null");
    assert_eq!(omitted, GetSchemasResult::default());
}

#[test]
fn invoke_action_round_trip() {
    let params = InvokeActionParams {
        action_id: "refresh".to_owned(),
        config: json!({"region": "eu"})
            .as_object()
            .expect("config object")
            .clone(),
        secrets: json!({"token": "in-memory-secret"})
            .as_object()
            .expect("secrets object")
            .clone(),
        input: Some(json!("123456")),
    };

    let value = serde_json::to_value(&params).expect("serialize invoke_action params");
    assert_eq!(
        value,
        json!({
            "action_id": "refresh",
            "config": {"region": "eu"},
            "secrets": {"token": "in-memory-secret"},
            "input": "123456",
        })
    );

    let decoded: InvokeActionParams =
        serde_json::from_value(value).expect("deserialize invoke_action params");
    assert_eq!(decoded, params);

    let debug = format!("{params:?}");
    assert!(!debug.contains("in-memory-secret"), "{debug}");
    assert!(debug.contains("redacted"), "{debug}");

    let without_input = InvokeActionParams {
        action_id: "refresh".to_owned(),
        config: serde_json::Map::new(),
        secrets: serde_json::Map::new(),
        input: None,
    };
    let value = serde_json::to_value(&without_input).expect("serialize minimal params");
    assert_eq!(
        value,
        json!({
            "action_id": "refresh",
            "config": {},
            "secrets": {},
        })
    );

    let result = InvokeActionResult {
        ok: true,
        message: Some("session refreshed".to_owned()),
        updated_values: Some(
            json!({"region": "us"})
                .as_object()
                .expect("updated values object")
                .clone(),
        ),
        next_prompt: Some("Enter the verification code".to_owned()),
    };

    let value = serde_json::to_value(&result).expect("serialize invoke_action result");
    assert_eq!(
        value,
        json!({
            "ok": true,
            "message": "session refreshed",
            "updated_values": {"region": "us"},
            "next_prompt": "Enter the verification code",
        })
    );

    let decoded: InvokeActionResult =
        serde_json::from_value(value).expect("deserialize invoke_action result");
    assert_eq!(decoded, result);

    let minimal: InvokeActionResult =
        serde_json::from_value(json!({"ok": false})).expect("minimal action result");
    assert_eq!(
        minimal,
        InvokeActionResult {
            ok: false,
            message: None,
            updated_values: None,
            next_prompt: None,
        }
    );
}

#[test]
fn start_round_trip() {
    let config = json!({
        "mode": "fast",
        "retries": 2,
        "nested": { "enabled": true },
    });
    let params = StartParams {
        config: config.as_object().expect("config is an object").clone(),
        ..StartParams::default()
    };

    let value = serde_json::to_value(&params).expect("serialize start params");
    assert_eq!(
        value,
        json!({
            "config": {
                "mode": "fast",
                "retries": 2,
                "nested": { "enabled": true },
            },
        })
    );

    let decoded: StartParams = serde_json::from_value(value).expect("deserialize start params");
    assert_eq!(decoded, params);

    let defaulted: StartParams =
        serde_json::from_value(json!({})).expect("start params default from empty object");
    assert_eq!(defaulted, StartParams::default());
    assert!(defaulted.config.is_empty());
    assert!(defaulted.secrets.is_empty());
    assert_eq!(defaulted.files_dir, None);
    assert_eq!(defaulted.location_id, None);

    let legacy: StartParams = serde_json::from_value(json!({
        "config": {"region": "eu"},
        "unknown_field": true,
    }))
    .expect("legacy v1 start payload");
    assert_eq!(legacy.config.get("region"), Some(&Value::from("eu")));
    assert!(legacy.secrets.is_empty());
    assert_eq!(legacy.files_dir, None);
    assert_eq!(legacy.location_id, None);

    let extended = StartParams {
        config: json!({"region": "eu"})
            .as_object()
            .expect("config object")
            .clone(),
        secrets: json!({"token": "top-secret"})
            .as_object()
            .expect("secrets object")
            .clone(),
        files_dir: Some("/home/user/.corsax/data/io.example.vpn/files".to_owned()),
        location_id: None,
    };
    let value = serde_json::to_value(&extended).expect("serialize extended start params");
    assert_eq!(
        value,
        json!({
            "config": {"region": "eu"},
            "secrets": {"token": "top-secret"},
            "files_dir": "/home/user/.corsax/data/io.example.vpn/files",
        })
    );
    let decoded: StartParams =
        serde_json::from_value(value).expect("deserialize extended start params");
    assert_eq!(decoded, extended);
    let debug = format!("{extended:?}");
    assert!(!debug.contains("top-secret"), "{debug}");
    assert!(debug.contains("redacted"), "{debug}");

    let result = StartResult {
        socks5_addr: "127.0.0.1:1080".to_owned(),
    };
    let value = serde_json::to_value(&result).expect("serialize start result");
    assert_eq!(value, json!({ "socks5_addr": "127.0.0.1:1080" }));

    let decoded: StartResult = serde_json::from_value(value).expect("deserialize start result");
    assert_eq!(decoded, result);
}

#[test]
fn stop_round_trip() {
    let result = StopResult { ok: true };

    let value = serde_json::to_value(result).expect("serialize stop result");
    assert_eq!(value, json!({ "ok": true }));

    let decoded: StopResult = serde_json::from_value(value).expect("deserialize stop result");
    assert_eq!(decoded, result);
}

#[test]
fn status_round_trip() {
    let states = [
        (PluginState::Stopped, "stopped"),
        (PluginState::Starting, "starting"),
        (PluginState::Running, "running"),
        (PluginState::Error, "error"),
    ];

    for (state, wire) in states {
        let result = StatusResult {
            state,
            message: Some("detail".to_owned()),
        };

        let value = serde_json::to_value(&result).expect("serialize status result");
        assert_eq!(value, json!({ "state": wire, "message": "detail" }));

        let decoded: StatusResult =
            serde_json::from_value(value).expect("deserialize status result");
        assert_eq!(decoded, result);
    }

    let running = StatusResult {
        state: PluginState::Running,
        message: None,
    };
    let value = serde_json::to_value(&running).expect("serialize status result without message");
    assert_eq!(value, json!({ "state": "running" }));

    let decoded: StatusResult =
        serde_json::from_value(value).expect("deserialize status result without message");
    assert_eq!(decoded, running);
}

#[test]
fn log_round_trip() {
    let levels = [
        (LogLevel::Debug, "debug"),
        (LogLevel::Info, "info"),
        (LogLevel::Warn, "warn"),
        (LogLevel::Error, "error"),
    ];

    for (level, wire) in levels {
        let params = LogParams {
            level,
            message: "tunnel established".to_owned(),
        };

        let value = serde_json::to_value(&params).expect("serialize log params");
        assert_eq!(
            value,
            json!({ "level": wire, "message": "tunnel established" })
        );

        let decoded: LogParams = serde_json::from_value(value).expect("deserialize log params");
        assert_eq!(decoded, params);
    }
}

#[test]
fn protocol_constants_match_spec() {
    assert_eq!(
        [
            METHOD_HELLO,
            METHOD_START,
            METHOD_STOP,
            METHOD_STATUS,
            METHOD_LOG,
            METHOD_GET_SCHEMAS,
            METHOD_INVOKE_ACTION,
            corsax_plugin_sdk::METHOD_LIST_LOCATIONS,
        ],
        [
            "hello",
            "start",
            "stop",
            "status",
            "log",
            "get_schemas",
            "invoke_action",
            "list_locations",
        ]
    );
    assert_eq!(
        [
            ERROR_PARSE_ERROR,
            ERROR_INVALID_REQUEST,
            ERROR_METHOD_NOT_FOUND,
            ERROR_INVALID_PARAMS,
            ERROR_INTERNAL_ERROR,
        ],
        [-32700, -32600, -32601, -32602, -32603]
    );
}
