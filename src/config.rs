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
#[path = "config/tests.rs"]
mod tests;
