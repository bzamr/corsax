//! Legacy Android private storage layout helpers.
//!
//! New code resolves paths through [`crate::paths::CorsaxPaths`] rooted at the
//! app-private `filesDir`. These helpers keep the earlier layout (state.json
//! and plugin-local config.json) available for backwards compatibility and
//! host tests.

#![cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]

use std::path::{Path, PathBuf};

/// Directory under the app files dir that holds per-plugin folders.
const PLUGINS_DIR_NAME: &str = "plugins";
/// Persisted Host selection and routing mode file name.
const STATE_FILE_NAME: &str = "state.json";

/// Returns `<app_files>/plugins`, the discovery root for plugin folders.
#[must_use]
pub(crate) fn plugins_root(files_dir: &Path) -> PathBuf {
    files_dir.join(PLUGINS_DIR_NAME)
}

/// Returns `<app_files>/state.json`.
#[must_use]
pub(crate) fn state_path(files_dir: &Path) -> PathBuf {
    files_dir.join(STATE_FILE_NAME)
}

/// Returns `<app_files>/plugins/<plugin_id>`.
#[must_use]
#[allow(dead_code)]
pub(crate) fn plugin_dir(files_dir: &Path, plugin_id: &str) -> PathBuf {
    plugins_root(files_dir).join(plugin_id)
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;

    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let index = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "corsax-android-storage-test-{}-{index}",
                std::process::id()
            ));
            if path.exists() {
                fs::remove_dir_all(&path).expect("remove stale Android storage test dir");
            }
            fs::create_dir_all(&path).expect("create Android storage test dir");
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn android_private_storage_uses_the_required_plugin_and_state_paths() {
        let files = Path::new("/data/user/0/io.github.bzamr.corsax/files");
        assert_eq!(
            plugins_root(files),
            PathBuf::from("/data/user/0/io.github.bzamr.corsax/files/plugins")
        );
        assert_eq!(
            state_path(files),
            PathBuf::from("/data/user/0/io.github.bzamr.corsax/files/state.json")
        );
        let plugin = plugin_dir(files, "io.example.vpn");
        assert_eq!(
            plugin,
            PathBuf::from("/data/user/0/io.github.bzamr.corsax/files/plugins/io.example.vpn")
        );
        assert_eq!(
            plugin.join(crate::config::PLUGIN_CONFIG_FILE),
            PathBuf::from(
                "/data/user/0/io.github.bzamr.corsax/files/plugins/io.example.vpn/config.json"
            )
        );
    }

    #[test]
    fn automatic_config_is_read_from_files_plugins_id_config_json() {
        let temp = TestDir::new();
        let plugin = plugin_dir(&temp.0, "io.example.vpn");
        fs::create_dir_all(&plugin).expect("create plugin dir");
        fs::write(
            plugin.join("config.json"),
            serde_json::to_vec(&json!({"region": "eu"})).expect("serialize config"),
        )
        .expect("write config");

        let config =
            crate::config::load_config_for_plugin(&plugin, None).expect("load plugin config");
        assert_eq!(json!(config), json!({"region": "eu"}));

        let explicit = json!({"region": "us"}).as_object().expect("object").clone();
        let config = crate::config::load_config_for_plugin(&plugin, Some(&explicit))
            .expect("explicit config");
        assert_eq!(json!(config), json!({"region": "us"}));
    }

    #[test]
    fn state_path_supports_the_existing_state_persistence_plumbing() {
        let temp = TestDir::new();
        let path = state_path(&temp.0);
        assert_eq!(path, temp.0.join("state.json"));
        let state = crate::state::PersistedState::new(
            Some("io.example.vpn".to_owned()),
            crate::RouteMode::Tun,
        );
        crate::state::save_state(&path, &state).expect("save state");
        assert_eq!(crate::state::load_state(&path), state);
    }
}
