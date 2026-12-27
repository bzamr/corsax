use corsax_plugin_sdk::{
    ERROR_INTERNAL_ERROR, ERROR_INVALID_PARAMS, ERROR_INVALID_REQUEST, ERROR_METHOD_NOT_FOUND,
    ERROR_PARSE_ERROR, HelloResult, LogLevel, LogParams, METHOD_HELLO, METHOD_LOG, METHOD_START,
    METHOD_STATUS, METHOD_STOP, Manifest, PluginState, SDK_VERSION, StartParams, StartResult,
    StatusResult, StopResult, is_safe_plugin_id, plugin_id_eq, plugin_id_key,
};
use serde_json::json;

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
fn start_round_trip() {
    let config = json!({
        "mode": "fast",
        "retries": 2,
        "nested": { "enabled": true },
    });
    let params = StartParams {
        config: config.as_object().expect("config is an object").clone(),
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

    let missing_config: Result<StartParams, _> = serde_json::from_value(json!({}));
    assert!(missing_config.is_err(), "config is a required field");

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
        ],
        ["hello", "start", "stop", "status", "log"]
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
