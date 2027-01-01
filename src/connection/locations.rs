//! Location selection, RPC parameter paths, and persistence adapters.

use std::path::{Path, PathBuf};

use corsax_core::{ConfigSchema, GetSchemasResult, StartParams, plugin_id_eq};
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

pub(super) struct PluginParams {
    pub(super) config: Map<String, Value>,
    pub(super) secrets: Map<String, Value>,
    pub(super) files_dir: Option<String>,
}

pub(super) fn load_plugin_params(
    settings: &WorkerSettings,
    plugin_id: &str,
    plugin_dir: &Path,
    schemas: GetSchemasResult,
) -> Result<PluginParams, String> {
    let data_config = data_config_path(settings, plugin_id);
    let config = crate::config::load_config_for_plugin_paths(
        plugin_dir,
        data_config.as_deref(),
        settings.config.as_ref(),
    )?;
    let secret_keys = schemas
        .config_schema
        .as_ref()
        .and_then(|schema| ConfigSchema::from_value(Value::Object(schema.clone())).ok())
        .map(|schema| {
            schema
                .fields()
                .iter()
                .filter(|field| field.secret)
                .map(|field| field.name.clone())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let secret_refs = secret_keys.iter().map(String::as_str).collect::<Vec<_>>();
    let secrets = settings
        .secret_store
        .load_secrets(plugin_id, &secret_refs)
        .map_err(|error| format!("could not load plugin secrets: {error}"))?
        .into_iter()
        .map(|(key, value)| (key, Value::String(value)))
        .collect();
    Ok(PluginParams {
        config,
        secrets,
        files_dir: files_dir(settings, plugin_id),
    })
}

pub(super) fn start_params(
    settings: &WorkerSettings,
    plugin_id: &str,
    plugin_dir: &Path,
    schemas: GetSchemasResult,
) -> Result<StartParams, String> {
    let params = load_plugin_params(settings, plugin_id, plugin_dir, schemas)?;
    let location_id = settings
        .selected_location
        .as_ref()
        .filter(|selection| plugin_id_eq(&selection.plugin_id, plugin_id))
        .and_then(|selection| selection.location_id.clone());
    Ok(StartParams {
        config: params.config,
        secrets: params.secrets,
        files_dir: params.files_dir,
        location_id,
    })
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

#[cfg(test)]
#[path = "locations/tests.rs"]
mod tests;
