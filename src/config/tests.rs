use std::env;
use std::fs;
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
            env::temp_dir().join(format!("corsax-config-test-{}-{index}", std::process::id()));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale config test dir");
        }
        fs::create_dir_all(&path).expect("create config test dir");
        Self(path)
    }

    fn file(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, contents).expect("write temp config");
        path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_file(contents: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let index = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = env::temp_dir().join(format!(
        "corsax-config-test-{}-{index}.json",
        std::process::id()
    ));
    fs::write(&path, contents).expect("write temp config");
    path
}

#[test]
fn loads_json_object() {
    let path = temp_file(r#"{"ovpn_path": "/tmp/profile.ovpn", "retries": 2}"#);
    let config = load_plugin_config(&path).expect("valid config");
    fs::remove_file(&path).ok();
    assert_eq!(
        Value::Object(config),
        json!({"ovpn_path": "/tmp/profile.ovpn", "retries": 2})
    );
}

#[test]
fn loads_empty_object() {
    let path = temp_file("{}");
    let config = load_plugin_config(&path).expect("empty object");
    fs::remove_file(&path).ok();
    assert!(config.is_empty());
}

#[test]
fn reports_missing_file_without_contents() {
    let path = env::temp_dir().join(format!("corsax-config-missing-{}.json", std::process::id()));
    let error = load_plugin_config(&path).expect_err("missing file");
    assert!(error.contains("failed to read config file"), "{error}");
    assert!(error.contains(&path.display().to_string()), "{error}");
}

#[test]
fn rejects_invalid_json_without_echoing_contents() {
    let path = temp_file(r#"{"secret": "hunter2""#);
    let error = load_plugin_config(&path).expect_err("invalid JSON");
    fs::remove_file(&path).ok();
    assert!(error.contains("invalid JSON in config file"), "{error}");
    assert!(
        !error.contains("hunter2"),
        "error leaked file contents: {error}"
    );
}

#[test]
fn rejects_non_object_json() {
    let path = temp_file(r#"["ovpn_path", "/tmp/profile.ovpn"]"#);
    let error = load_plugin_config(&path).expect_err("array");
    fs::remove_file(&path).ok();
    assert!(error.contains("must contain a JSON object"), "{error}");
}

fn make_plugin_dir(parent: &TestDir, name: &str) -> PathBuf {
    let dir = parent.0.join(name);
    fs::create_dir_all(&dir).expect("create plugin dir");
    dir
}

#[test]
fn missing_automatic_config_becomes_empty_object() {
    let temp = TestDir::new();
    let plugin_dir = make_plugin_dir(&temp, "io.example.missing");
    let config = load_config_for_plugin_paths(&plugin_dir, None, None)
        .expect("missing config is not an error");
    assert!(config.is_empty());
}

#[test]
fn automatic_config_is_loaded_from_the_plugin_directory() {
    let temp = TestDir::new();
    let plugin_dir = make_plugin_dir(&temp, "io.example.vpn");
    temp.file(
        "io.example.vpn/config.json",
        r#"{"region": "eu", "retries": 2}"#,
    );
    let config =
        load_config_for_plugin_paths(&plugin_dir, None, None).expect("read automatic config");
    assert_eq!(Value::Object(config), json!({"region": "eu", "retries": 2}));
}

#[test]
fn automatic_config_is_not_looked_up_by_plugin_id() {
    let temp = TestDir::new();
    make_plugin_dir(&temp, "io.example.vpn");
    temp.file("io.example.vpn/config.json", r#"{"source": "nested"}"#);
    let config = load_config_for_plugin_paths(&temp.0, None, None)
        .expect("the parent directory has no config.json");
    assert!(
        config.is_empty(),
        "config must come from the exact plugin directory"
    );
}

#[test]
fn explicit_config_overrides_automatic_config() {
    let temp = TestDir::new();
    let plugin_dir = make_plugin_dir(&temp, "io.example.vpn");
    // An invalid plugin config proves that the override is not read.
    temp.file("io.example.vpn/config.json", "not json");
    let explicit = json!({"source": "development"})
        .as_object()
        .expect("config object")
        .clone();
    let config = load_config_for_plugin_paths(&plugin_dir, None, Some(&explicit))
        .expect("explicit config wins");
    assert_eq!(Value::Object(config), json!({"source": "development"}));
}

#[test]
fn data_config_precedes_legacy_config_and_falls_back_when_missing() {
    let temp = TestDir::new();
    let plugin_dir = make_plugin_dir(&temp, "io.example.vpn");
    temp.file("io.example.vpn/config.json", r#"{"source": "legacy"}"#);
    let data_config = temp.file("data-config.json", r#"{"source": "data"}"#);

    let config = load_config_for_plugin_paths(&plugin_dir, Some(&data_config), None)
        .expect("load data config");
    assert_eq!(Value::Object(config), json!({"source": "data"}));

    let missing_data = temp.0.join("missing-data-config.json");
    let config = load_config_for_plugin_paths(&plugin_dir, Some(&missing_data), None)
        .expect("fall back to legacy config");
    assert_eq!(Value::Object(config), json!({"source": "legacy"}));

    let explicit = json!({"source": "explicit"})
        .as_object()
        .expect("config object")
        .clone();
    let config = load_config_for_plugin_paths(&plugin_dir, Some(&data_config), Some(&explicit))
        .expect("explicit config wins");
    assert_eq!(Value::Object(config), json!({"source": "explicit"}));
}
