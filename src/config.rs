//! Loading the JSON object passed to a plugin's `start` request.

use std::fs;
use std::path::Path;

use serde_json::{Map, Value};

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
    let value: Value = serde_json::from_str(&contents)
        .map_err(|error| format!("invalid JSON in config file {}: {error}", path.display()))?;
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
}
