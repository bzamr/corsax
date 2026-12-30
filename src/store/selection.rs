//! Plugin and mode selection normalization at startup.
//!
//! Resolves the one plugin path and identity shared by the store and worker.
//! An explicit or unmatched path is never replaced by a discovered fallback.

use std::fs;
use std::path::{Path, PathBuf};

use corsax_core::{load_plugin_manifest, plugin_id_eq};

use crate::connection::WorkerOptions;
use crate::discovery::DiscoveredPlugin;

pub(crate) struct NormalizedPluginSelection {
    pub(crate) plugin_path: Option<PathBuf>,
    pub(crate) plugin_override: Option<PathBuf>,
    pub(crate) selected_plugin_id: Option<String>,
}

pub(crate) fn netd_socket_available(override_path: Option<&Path>) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::FileTypeExt;

        let path = override_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(crate::tunnel::DEFAULT_NETD_SOCKET));
        fs::metadata(&path)
            .map(|metadata| metadata.is_file() || metadata.file_type().is_socket())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = override_path;
        true
    }
}

fn canonical_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn manifest_plugin_id(path: &Path) -> Option<String> {
    load_plugin_manifest(path)
        .ok()
        .map(|manifest| manifest.id)
        .filter(|id| corsax_core::is_safe_plugin_id(id))
}

pub(crate) fn normalize_plugin_selection(
    options: &WorkerOptions,
    plugins: &[DiscoveredPlugin],
) -> NormalizedPluginSelection {
    let requested_path = options
        .plugin_override
        .clone()
        .or_else(|| options.plugin_path.clone());
    let explicit_request = options.plugin_override.is_some()
        || options.config.is_some()
        || options.discovery_root.is_none();

    if let Some(requested_path) = requested_path {
        let requested_path = canonical_path(&requested_path);
        if !explicit_request
            && let Some(plugin) = plugins.iter().find(|plugin| plugin.path == requested_path)
        {
            return NormalizedPluginSelection {
                plugin_path: Some(plugin.path.clone()),
                plugin_override: None,
                selected_plugin_id: Some(plugin.id.clone()),
            };
        }
        return NormalizedPluginSelection {
            plugin_path: Some(requested_path.clone()),
            plugin_override: Some(requested_path.clone()),
            selected_plugin_id: manifest_plugin_id(&requested_path),
        };
    }

    let selected_plugin_id = options
        .selected_plugin_id
        .as_ref()
        .and_then(|id| {
            plugins
                .iter()
                .find(|plugin| plugin_id_eq(&plugin.id, id))
                .map(|plugin| plugin.id.clone())
        })
        .or_else(|| plugins.first().map(|plugin| plugin.id.clone()));
    let plugin = selected_plugin_id
        .as_ref()
        .and_then(|id| plugins.iter().find(|plugin| plugin_id_eq(&plugin.id, id)))
        .or_else(|| plugins.first());
    let plugin_path = plugin.map(|plugin| plugin.path.clone());
    let plugin_override = if options.config.is_some() {
        plugin_path.clone()
    } else {
        None
    };
    NormalizedPluginSelection {
        plugin_path,
        plugin_override,
        selected_plugin_id,
    }
}
