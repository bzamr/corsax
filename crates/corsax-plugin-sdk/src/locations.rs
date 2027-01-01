//! Optional multi-location payloads for protocol v1 plugins.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// One location offered by a plugin through `list_locations`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    /// Stable identifier within this plugin.
    pub id: String,
    /// Human-readable location label.
    pub label: String,
    /// Optional ISO 3166-1 alpha-2 country code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    /// Optional human-readable country name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_name: Option<String>,
    /// Optional city name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Optional search and display tags. Omitted and empty are equivalent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Parameters of the optional `list_locations` request.
///
/// Secrets are supplied in memory only and redacted from [`fmt::Debug`].
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ListLocationsParams {
    /// Opaque, plugin-specific non-secret JSON configuration object.
    #[serde(default)]
    pub config: Map<String, Value>,
    /// Secret field values keyed by field name, in memory only.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub secrets: Map<String, Value>,
    /// Path to the plugin's copied-files directory, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_dir: Option<String>,
}

impl fmt::Debug for ListLocationsParams {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ListLocationsParams")
            .field("config", &self.config)
            .field("secrets", &RedactedSecrets(self.secrets.len()))
            .field("files_dir", &self.files_dir)
            .finish()
    }
}

/// Result of the optional `list_locations` request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListLocationsResult {
    /// Locations offered by the plugin. Omitted means no locations.
    #[serde(default)]
    pub locations: Vec<Location>,
}

/// Debug helper that never exposes secret values.
struct RedactedSecrets(usize);

impl fmt::Debug for RedactedSecrets {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "<redacted {} field(s)>", self.0)
    }
}
