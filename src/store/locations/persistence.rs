//! Location storage paths and initial state loading.

use std::path::{Path, PathBuf};

use crate::connection::WorkerOptions;
use crate::discovery::DiscoveredPlugin;
use crate::location::{LocationState, PluginLocations};
use corsax_storage::locations::{
    load_country_overrides, load_detected_countries, load_location_selection,
};
use corsax_storage::paths::CorsaxPaths;

pub(crate) fn paths_for_options(options: &WorkerOptions) -> Option<CorsaxPaths> {
    options
        .settings_path
        .as_deref()
        .and_then(root_from_file)
        .or_else(|| options.state_path.as_deref().and_then(root_from_file))
        .or_else(|| options.discovery_root.as_deref().and_then(root_from_file))
        .map(CorsaxPaths::new)
}

fn root_from_file(path: &Path) -> Option<PathBuf> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(PathBuf::from)
}

pub(crate) fn initial_state(
    paths: Option<&CorsaxPaths>,
    plugins: &[DiscoveredPlugin],
) -> LocationState {
    let mut state = LocationState {
        plugins: plugins.iter().map(PluginLocations::pending).collect(),
        ..LocationState::default()
    };
    if let Some(paths) = paths {
        state.selected = load_location_selection(paths);
        state.overrides = load_country_overrides(paths);
        state.detected = load_detected_countries(paths);
    }
    state
}
