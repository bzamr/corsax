//! Plugin manifest wire type and portable identifier validation.

use serde::{Deserialize, Serialize};

/// Contents of a plugin's `manifest.json`.
///
/// Unknown fields are ignored so newer manifests remain readable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Stable, unique plugin identifier echoed by the `hello` response.
    ///
    /// The host validates this with [`is_safe_plugin_id`]. Discovery treats ids
    /// that differ only by case as duplicates; the wire value itself is never
    /// normalized.
    pub id: String,
    /// Human-readable plugin name.
    pub name: String,
    /// Plugin version string.
    pub version: String,
    /// Wire protocol version implemented by the plugin; see [`crate::SDK_VERSION`].
    pub sdk_version: u32,
    /// Executable path relative to the plugin folder.
    pub entrypoint: String,
}

/// Returns whether an id is one safe, portable configuration-file component.
///
/// Plugin ids are used in picker values, state files, and `<id>.json` config
/// paths. The contract rejects path syntax, Windows filename-invalid characters,
/// control characters, trailing dots or whitespace, and Windows device names.
/// Validation does not normalize the id; plugins must echo the exact value.
#[must_use]
pub fn is_safe_plugin_id(id: &str) -> bool {
    if id.is_empty()
        || matches!(id, "." | "..")
        || id.trim() != id
        || id.ends_with('.')
        || id.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'
                )
        })
    {
        return false;
    }
    !is_windows_device_name(id)
}

/// Returns the host-side case-insensitive comparison key for a plugin id.
///
/// This is used for discovery uniqueness and local selection. It does not
/// change the id sent in the plugin protocol or stored in a manifest.
#[must_use]
pub fn plugin_id_key(id: &str) -> String {
    id.to_lowercase()
}

/// Returns whether two plugin ids match under the host's portable comparison.
#[must_use]
pub fn plugin_id_eq(left: &str, right: &str) -> bool {
    plugin_id_key(left) == plugin_id_key(right)
}

fn is_windows_device_name(id: &str) -> bool {
    // Windows also reserves device names followed by an extension. Treat a
    // space before that extension as significant too, since some filesystems
    // normalize it away.
    let stem = id.split('.').next().unwrap_or(id);
    let stem = stem.trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(suffix) = stem.strip_prefix(prefix)
            && matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        {
            return true;
        }
    }
    false
}
