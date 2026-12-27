//! Best-effort persistence of the last-used plugin and routing mode.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| {
        format!(
            "failed to create state directory {}: {error}",
            parent.display()
        )
    })?;

    let temp = temp_path(path);
    let result = (|| -> Result<(), String> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp).map_err(|error| {
            format!(
                "failed to create temporary state file {}: {error}",
                temp.display()
            )
        })?;
        file.write_all(&bytes).map_err(|error| {
            format!(
                "failed to write temporary state file {}: {error}",
                temp.display()
            )
        })?;
        file.sync_all().map_err(|error| {
            format!(
                "failed to sync temporary state file {}: {error}",
                temp.display()
            )
        })?;
        fs::rename(&temp, path)
            .map_err(|error| format!("failed to replace state file {}: {error}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn temp_path(path: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let index = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".tmp.{}.{index}", std::process::id()));
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use std::env;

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
}
