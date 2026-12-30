//! Best-effort persistence of the last-used plugin and routing mode.

use std::fmt;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::mode::RouteMode;

/// The small, non-secret state restored at desktop startup.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selected_plugin_id: Option<String>,
    #[serde(default)]
    mode: RouteMode,
}

impl PersistedState {
    /// Creates a state value containing only the last-used selection and mode.
    #[must_use]
    pub fn new(selected_plugin_id: Option<String>, mode: RouteMode) -> Self {
        Self {
            selected_plugin_id,
            mode,
        }
    }

    /// Returns the persisted plugin identifier, if one was selected.
    #[must_use]
    pub fn selected_plugin_id(&self) -> Option<&str> {
        self.selected_plugin_id.as_deref()
    }

    /// Returns the persisted routing mode.
    #[must_use]
    pub const fn mode(&self) -> RouteMode {
        self.mode
    }

    fn is_valid(&self) -> bool {
        self.selected_plugin_id
            .as_deref()
            .is_none_or(corsax_core::is_safe_plugin_id)
    }
}

impl fmt::Debug for PersistedState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let selected_plugin_id = self.selected_plugin_id.as_deref().map(|id| {
            if corsax_core::is_safe_plugin_id(id) {
                id
            } else {
                "<invalid>"
            }
        });
        formatter
            .debug_struct("PersistedState")
            .field("selected_plugin_id", &selected_plugin_id)
            .field("mode", &self.mode)
            .finish()
    }
}

/// Loads persisted state, falling back to defaults for missing or invalid data.
///
/// The input is never included in logs or errors, so a corrupt state file cannot
/// expose credentials that may have been placed in it by another application.
#[must_use]
pub fn load_state(path: &Path) -> PersistedState {
    let Ok(bytes) = fs::read(path) else {
        return PersistedState::default();
    };
    let Ok(state) = serde_json::from_slice::<PersistedState>(&bytes) else {
        return PersistedState::default();
    };
    if state.is_valid() {
        state
    } else {
        PersistedState::default()
    }
}

/// Atomically persists the last-used plugin id and mode.
///
/// # Errors
///
/// Returns a message containing only the state path and an I/O or serialization
/// description; the state value itself is never included in the error.
pub fn save_state(path: &Path, state: &PersistedState) -> Result<(), String> {
    if !state.is_valid() {
        return Err("refusing to persist an unsafe plugin id".to_owned());
    }
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|error| format!("failed to serialize state: {error}"))?;
    crate::atomic_file::write_atomic(path, &bytes, "state")
}

#[cfg(test)]
mod tests;
