//! Discovery and deterministic selection of installed plugins.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use corsax_core::{is_safe_plugin_id, load_plugin_manifest, plugin_id_eq, plugin_id_key};

/// A plugin folder whose `manifest.json` matches the plugin schema.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiscoveredPlugin {
    /// Stable identifier declared by the manifest.
    pub id: String,
    /// Folder containing the manifest and plugin executable.
    pub path: PathBuf,
}

/// Returns valid plugin subfolders directly beneath `discovery_root`.
///
/// Missing directories, unreadable entries, invalid manifests, unsafe ids, and
/// candidates outside the canonical discovery root are skipped. Duplicate ids,
/// compared case-insensitively, are reduced to the lexicographically first path
/// so picker values stay unique on case-insensitive filesystems. Results are
/// sorted by manifest id and then path so startup selection is deterministic.
/// Entrypoint validation remains part of plugin launch.
#[must_use]
pub fn discover_plugins(discovery_root: &Path) -> Vec<DiscoveredPlugin> {
    let root = match fs::canonicalize(discovery_root) {
        Ok(root) if root.is_dir() => root,
        _ => return Vec::new(),
    };
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut plugins = entries
        .filter_map(|entry| {
            let entry = entry.ok()?;
            // Do not follow directory symlinks outside the discovery root.
            if !entry.file_type().ok()?.is_dir() {
                return None;
            }
            let path = fs::canonicalize(entry.path()).ok()?;
            if !path.starts_with(&root) || path.parent() != Some(root.as_path()) {
                return None;
            }
            let manifest = load_plugin_manifest(&path).ok()?;
            if !is_safe_plugin_id(&manifest.id) {
                return None;
            }
            Some(DiscoveredPlugin {
                id: manifest.id,
                path,
            })
        })
        .collect::<Vec<_>>();
    // Select the duplicate winner by path first, then restore the public id
    // ordering. This makes case-only duplicates deterministic as well.
    plugins.sort_by(|left, right| left.path.cmp(&right.path));
    let mut seen = BTreeSet::new();
    plugins.retain(|plugin| seen.insert(plugin_id_key(&plugin.id)));
    plugins.sort_by(|left, right| {
        left.id
            .cmp(&right.id)
            .then_with(|| left.path.cmp(&right.path))
    });
    plugins
}

/// Returns installed plugins using the platform's discovery mechanism.
///
/// Desktop platforms scan folders beneath `discovery_root` through
/// [`discover_plugins`]. Android queries plugin APK services and returns
/// synthetic folders under the same root.
#[must_use]
pub(crate) fn discover_platform_plugins(discovery_root: &Path) -> Vec<DiscoveredPlugin> {
    #[cfg(target_os = "android")]
    {
        crate::android::discover_plugins(discovery_root)
    }
    #[cfg(not(target_os = "android"))]
    {
        discover_plugins(discovery_root)
    }
}

/// Selects a plugin path, giving an explicit development override precedence.
///
/// Without an override, the persisted id is preferred when it is still
/// installed; otherwise the first deterministically discovered plugin is used.
#[must_use]
pub fn select_plugin_path(
    plugin_override: Option<&Path>,
    discovery_root: &Path,
    selected_plugin_id: Option<&str>,
) -> Option<PathBuf> {
    if let Some(path) = plugin_override {
        return Some(path.to_path_buf());
    }
    let plugins = discover_plugins(discovery_root);
    selected_plugin_id
        .and_then(|id| plugins.iter().find(|plugin| plugin_id_eq(&plugin.id, id)))
        .or_else(|| plugins.first())
        .map(|plugin| plugin.path.clone())
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;

    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let index = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "corsax-discovery-test-{}-{index}",
                std::process::id()
            ));
            if path.exists() {
                fs::remove_dir_all(&path).expect("remove stale discovery test dir");
            }
            fs::create_dir_all(&path).expect("create discovery test dir");
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_manifest(plugin_dir: &Path, id: &str) {
        fs::create_dir_all(plugin_dir).expect("create plugin folder");
        let manifest = json!({
            "id": id,
            "name": "Test Plugin",
            "version": "1.0.0",
            "sdk_version": 1,
            "entrypoint": "bin/plugin",
            "unknown_field": "ignored"
        });
        fs::write(
            plugin_dir.join("manifest.json"),
            serde_json::to_vec(&manifest).expect("serialize manifest"),
        )
        .expect("write manifest");
    }

    #[test]
    fn discovers_valid_manifest_ids_and_skips_invalid_folders() {
        let temp = TestDir::new();
        let valid = temp.0.join("valid");
        write_manifest(&valid, "io.example.valid");
        let invalid = temp.0.join("invalid");
        fs::create_dir_all(&invalid).expect("create invalid plugin folder");
        fs::write(invalid.join("manifest.json"), "{not json").expect("write invalid manifest");
        let empty_id = temp.0.join("empty-id");
        write_manifest(&empty_id, " ");
        let missing_manifest = temp.0.join("missing-manifest");
        fs::create_dir_all(&missing_manifest).expect("create folder without manifest");
        let missing_field = temp.0.join("missing-field");
        fs::create_dir_all(&missing_field).expect("create incomplete plugin folder");
        fs::write(
            missing_field.join("manifest.json"),
            r#"{"id":"io.example.incomplete","name":"Incomplete","sdk_version":1,"entrypoint":"bin/plugin"}"#,
        )
        .expect("write incomplete manifest");
        fs::write(temp.0.join("not-a-folder"), "ignored").expect("write plain file");

        let plugins = discover_plugins(&temp.0);
        assert_eq!(plugins.len(), 1, "invalid folders must be skipped");
        assert_eq!(plugins[0].id, "io.example.valid");
        assert_eq!(plugins[0].path, valid);
    }

    #[test]
    fn selection_prefers_persisted_id_then_deterministic_fallback() {
        let temp = TestDir::new();
        let first = temp.0.join("first-folder");
        let second = temp.0.join("second-folder");
        write_manifest(&first, "io.example.first");
        write_manifest(&second, "io.example.second");

        assert_eq!(
            select_plugin_path(None, &temp.0, Some("io.example.second")),
            Some(second.clone())
        );
        assert_eq!(
            select_plugin_path(None, &temp.0, Some("io.example.missing")),
            Some(first.clone())
        );
        assert_eq!(
            select_plugin_path(None, &temp.0, None),
            Some(first),
            "fallback order must not depend on directory iteration order"
        );
    }

    #[test]
    fn explicit_plugin_override_takes_precedence_over_discovery() {
        let temp = TestDir::new();
        let discovered = temp.0.join("discovered");
        write_manifest(&discovered, "io.example.discovered");
        let override_path = temp.0.join("development-override");

        assert_eq!(
            select_plugin_path(Some(&override_path), &temp.0, Some("io.example.discovered")),
            Some(override_path.clone())
        );
    }

    #[test]
    fn duplicate_and_unsafe_ids_are_not_discovered() {
        let temp = TestDir::new();
        let first = temp.0.join("a-first");
        let second = temp.0.join("b-second");
        write_manifest(&first, "io.example.duplicate");
        write_manifest(&second, "io.example.duplicate");
        write_manifest(&temp.0.join("unsafe"), "../outside");

        let plugins = discover_plugins(&temp.0);
        assert_eq!(
            plugins.len(),
            1,
            "duplicate and unsafe ids must be rejected"
        );
        assert_eq!(plugins[0].id, "io.example.duplicate");
        assert_eq!(
            plugins[0].path,
            fs::canonicalize(first).expect("canonical first")
        );
    }

    #[test]
    fn case_insensitive_duplicate_ids_keep_one_deterministic_plugin() {
        let temp = TestDir::new();
        let first = temp.0.join("a-first");
        let second = temp.0.join("b-second");
        write_manifest(&first, "io.example.Duplicate");
        write_manifest(&second, "io.example.duplicate");

        let plugins = discover_plugins(&temp.0);
        assert_eq!(plugins.len(), 1, "case variants must not both be offered");
        assert_eq!(plugins[0].id, "io.example.Duplicate");
        assert_eq!(
            plugins[0].path,
            fs::canonicalize(&first).expect("canonical first")
        );
        assert_eq!(
            select_plugin_path(None, &temp.0, Some("IO.EXAMPLE.DUPLICATE")),
            Some(fs::canonicalize(first).expect("canonical first")),
            "local selection uses the same portable id comparison"
        );
    }
}
