//! Plugin manifest wire type.

use serde::{Deserialize, Serialize};

/// Contents of a plugin's `manifest.json`.
///
/// Unknown fields are ignored so newer manifests remain readable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Stable, unique plugin identifier echoed by the `hello` response.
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
