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
    /// Human-readable name declared by the manifest.
    pub name: String,
    /// Plugin version declared by the manifest or reported by the plugin.
    pub version: String,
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
                name: manifest.name,
                version: manifest.version,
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
mod tests;
