//! Location selection, RPC parameter paths, and persistence adapters.

use std::path::PathBuf;

use corsax_core::{StartParams, plugin_id_eq};
use corsax_storage::locations::{
    clear_location_selection as clear_selection_file, save_location_selection,
};
use corsax_storage::paths::CorsaxPaths;
use serde_json::{Map, Value};

use super::WorkerSettings;

pub(super) fn root(settings: &WorkerSettings) -> Option<PathBuf> {
    settings
        .settings_path
        .as_deref()
        .or(settings.state_path.as_deref())
        .and_then(|path| path.parent())
        .map(PathBuf::from)
}

pub(super) fn paths(settings: &WorkerSettings) -> Option<CorsaxPaths> {
    root(settings).map(CorsaxPaths::new)
}

pub(super) fn data_config_path(settings: &WorkerSettings, plugin_id: &str) -> Option<PathBuf> {
    paths(settings).map(|paths| paths.plugin_config_file(plugin_id))
}

pub(super) fn files_dir(settings: &WorkerSettings, plugin_id: &str) -> Option<String> {
    paths(settings).map(|paths| {
        paths
            .plugin_files_dir(plugin_id)
            .to_string_lossy()
            .into_owned()
    })
}

pub(super) fn start_params(
    settings: &WorkerSettings,
    plugin_id: &str,
    config: Map<String, Value>,
) -> StartParams {
    let location_id = settings
        .selected_location
        .as_ref()
        .filter(|selection| plugin_id_eq(&selection.plugin_id, plugin_id))
        .and_then(|selection| selection.location_id.clone());
    StartParams {
        config,
        location_id,
        ..StartParams::default()
    }
}

pub(super) fn persist_location_selection(settings: &WorkerSettings) {
    let Some(paths) = paths(settings) else {
        return;
    };
    let result = match settings.selected_location.as_ref() {
        Some(selection) => save_location_selection(&paths, selection),
        None => clear_selection_file(&paths),
    };
    if let Err(error) = result {
        tracing::warn!(target: "corsax", "could not persist location selection: {error}");
    }
}
