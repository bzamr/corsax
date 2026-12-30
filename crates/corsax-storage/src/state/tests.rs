use std::env;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;

use super::*;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            env::temp_dir().join(format!("corsax-state-test-{}-{index}", std::process::id()));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale state test dir");
        }
        fs::create_dir_all(&path).expect("create state test dir");
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn state_round_trip_preserves_only_selection_and_mode() {
    let temp = TestDir::new();
    let path = temp.0.join("nested").join("state.json");
    assert_eq!(load_state(&path), PersistedState::default());

    let expected = PersistedState::new(Some("io.example.vpn".to_owned()), RouteMode::Tun);
    save_state(&path, &expected).expect("save state");
    assert_eq!(load_state(&path), expected);

    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("read state")).expect("state JSON");
    assert_eq!(
        value,
        json!({"selected_plugin_id": "io.example.vpn", "mode": "tun"})
    );
}

#[test]
fn missing_invalid_and_unknown_state_fall_back_safely() {
    let temp = TestDir::new();
    let path = temp.0.join("state.json");
    assert_eq!(load_state(&path), PersistedState::default());

    let invalid_contents = [
        r#"{"selected_plugin_id":"io.example.vpn","mode":"not-a-mode","password":"hunter2"}"#,
        r#"{"selected_plugin_id":"","mode":"proxy_only"}"#,
        r#"{"selected_plugin_id":"bad:id","mode":"proxy_only"}"#,
        r#"{"selected_plugin_id":"io.example.vpn","mode":"tun","extra":true}"#,
        "not json",
    ];
    for contents in invalid_contents {
        fs::write(&path, contents).expect("write invalid state");
        let state = load_state(&path);
        assert_eq!(state, PersistedState::default(), "input {contents:?}");
        assert!(!format!("{state:?}").contains("hunter2"));
    }
}

#[test]
fn unsafe_state_ids_are_not_persisted_or_debugged() {
    let temp = TestDir::new();
    let path = temp.0.join("state.json");
    let state = PersistedState::new(Some("bad:id".to_owned()), RouteMode::ProxyOnly);
    assert!(save_state(&path, &state).is_err());
    assert!(!path.exists());
    let debug = format!("{state:?}");
    assert!(!debug.contains("bad:id"), "unsafe id leaked: {debug}");
    assert!(
        debug.contains("<invalid>"),
        "invalid id was not marked: {debug}"
    );
}

#[test]
fn proxy_only_mode_round_trip_uses_canonical_spelling() {
    let temp = TestDir::new();
    let path = temp.0.join("state.json");
    let state = PersistedState::new(None, RouteMode::ProxyOnly);
    save_state(&path, &state).expect("save state");
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("read state")).expect("state JSON");
    assert_eq!(value["mode"], "proxy_only");
    assert_eq!(load_state(&path), state);
}
