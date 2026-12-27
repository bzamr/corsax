//! Loading the JSON object passed to a plugin's `start` request.

use std::fs;
use std::path::Path;

use serde_json::{Map, Value};

/// Name of the optional per-plugin configuration file inside a plugin folder.
pub(crate) const PLUGIN_CONFIG_FILE: &str = "config.json";

/// Loads a plugin start configuration object from a JSON file.
///
/// The file must contain a JSON object at the top level. Error messages include
/// the file path and parse location but never the file contents.
///
/// # Errors
///
/// Returns a message when the file cannot be read, is not valid JSON, or does
/// not contain a JSON object.
pub fn load_plugin_config(path: &Path) -> Result<Map<String, Value>, String> {
    let contents = fs::read_to_string(path)
        .map_err(|error| format!("failed to read config file {}: {error}", path.display()))?;
    parse_plugin_config(&contents, path)
}

/// Loads a plugin start configuration, using an empty object when it is absent.
///
/// Other read errors and invalid JSON are still reported without including the
/// file contents.
///
/// # Errors
///
/// Returns a message when the file exists but cannot be read or parsed, or does
/// not contain a JSON object.
pub fn load_plugin_config_or_empty(path: &Path) -> Result<Map<String, Value>, String> {
    match fs::read_to_string(path) {
        Ok(contents) => parse_plugin_config(&contents, path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
        Err(error) => Err(format!(
            "failed to read config file {}: {error}",
            path.display()
        )),
    }
}

/// Selects an explicit config or loads `<plugin folder>/config.json`.
#[cfg(any(target_os = "android", test))]
pub(crate) fn load_config_for_plugin(
    plugin_dir: &Path,
    explicit_config: Option<&Map<String, Value>>,
) -> Result<Map<String, Value>, String> {
    load_config_for_plugin_paths(plugin_dir, None, explicit_config)
}

/// Selects an explicit config, an optional persistent `data/<plugin_id>/config.json`,
/// and finally the legacy `<plugin folder>/config.json`.
pub(crate) fn load_config_for_plugin_paths(
    plugin_dir: &Path,
    data_config: Option<&Path>,
    explicit_config: Option<&Map<String, Value>>,
) -> Result<Map<String, Value>, String> {
    if let Some(config) = explicit_config {
        return Ok(config.clone());
    }
    if let Some(path) = data_config {
        match fs::read_to_string(path) {
            Ok(contents) => return parse_plugin_config(&contents, path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "failed to read config file {}: {error}",
                    path.display()
                ));
            }
        }
    }
    load_plugin_config_or_empty(&plugin_dir.join(PLUGIN_CONFIG_FILE))
}

/// Parses config bytes with the same rules as [`load_plugin_config`].
pub(crate) fn parse_plugin_config_bytes(
    contents: &[u8],
    path: &Path,
) -> Result<Map<String, Value>, String> {
    let value: Value = serde_json::from_slice(contents)
        .map_err(|error| format!("invalid JSON in config file {}: {error}", path.display()))?;
    config_object(value, path)
}

fn parse_plugin_config(contents: &str, path: &Path) -> Result<Map<String, Value>, String> {
    parse_plugin_config_bytes(contents.as_bytes(), path)
}

fn config_object(value: Value, path: &Path) -> Result<Map<String, Value>, String> {
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(format!(
            "config file {} must contain a JSON object",
            path.display()
        )),
    }
}

#[cfg(test)]
mod tests {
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
        let path =
            env::temp_dir().join(format!("corsax-config-missing-{}.json", std::process::id()));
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
        let config =
            load_config_for_plugin(&plugin_dir, None).expect("missing config is not an error");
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
        let config = load_config_for_plugin(&plugin_dir, None).expect("read automatic config");
        assert_eq!(Value::Object(config), json!({"region": "eu", "retries": 2}));
    }

    #[test]
    fn automatic_config_is_not_looked_up_by_plugin_id() {
        let temp = TestDir::new();
        make_plugin_dir(&temp, "io.example.vpn");
        temp.file("io.example.vpn/config.json", r#"{"source": "nested"}"#);
        let config =
            load_config_for_plugin(&temp.0, None).expect("the parent directory has no config.json");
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
        let config =
            load_config_for_plugin(&plugin_dir, Some(&explicit)).expect("explicit config wins");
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
}
