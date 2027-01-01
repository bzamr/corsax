//! Atomic persistence for country maps and the selected location.

use std::fs;
use std::path::Path;

use super::{CountryMap, LocationSelection, normalize_country_code, validate_selection};
use crate::atomic_file::write_atomic;
use crate::paths::CorsaxPaths;

/// Loads detected countries from the cache, ignoring malformed entries.
#[must_use]
pub fn load_detected_countries(paths: &CorsaxPaths) -> CountryMap {
    load_country_map(&paths.detected_countries_file())
}

/// Saves detected countries atomically in the cache.
///
/// # Errors
///
/// Returns a path-based serialization or I/O error.
pub fn save_detected_countries(paths: &CorsaxPaths, countries: &CountryMap) -> Result<(), String> {
    save_country_map(
        &paths.detected_countries_file(),
        countries,
        "detected countries",
    )
}

/// Loads user country overrides, ignoring malformed entries.
#[must_use]
pub fn load_country_overrides(paths: &CorsaxPaths) -> CountryMap {
    load_country_map(&paths.country_overrides_file())
}

/// Saves user country overrides atomically in persistent data.
///
/// # Errors
///
/// Returns a path-based serialization or I/O error.
pub fn save_country_overrides(paths: &CorsaxPaths, countries: &CountryMap) -> Result<(), String> {
    save_country_map(
        &paths.country_overrides_file(),
        countries,
        "country overrides",
    )
}

/// Loads the last selected location, returning `None` for invalid data.
#[must_use]
pub fn load_location_selection(paths: &CorsaxPaths) -> Option<LocationSelection> {
    let bytes = fs::read(paths.location_selection_file()).ok()?;
    let selection = serde_json::from_slice::<LocationSelection>(&bytes).ok()?;
    validate_selection(&selection).ok().map(|()| selection)
}

/// Saves the last selected location atomically.
///
/// # Errors
///
/// Returns an error for an unsafe selection or an I/O failure.
pub fn save_location_selection(
    paths: &CorsaxPaths,
    selection: &LocationSelection,
) -> Result<(), String> {
    validate_selection(selection)?;
    let bytes = serde_json::to_vec_pretty(selection)
        .map_err(|error| format!("failed to serialize location selection: {error}"))?;
    write_atomic(
        &paths.location_selection_file(),
        &bytes,
        "location selection",
    )
}

/// Clears the persisted location selection without affecting other settings.
///
/// # Errors
///
/// Returns an error when the selection file cannot be removed.
pub fn clear_location_selection(paths: &CorsaxPaths) -> Result<(), String> {
    let path = paths.location_selection_file();
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("failed to clear location selection: {error}")),
    }
}

fn load_country_map(path: &Path) -> CountryMap {
    let Ok(bytes) = fs::read(path) else {
        return CountryMap::new();
    };
    let Ok(mut countries) = serde_json::from_slice::<CountryMap>(&bytes) else {
        return CountryMap::new();
    };
    countries.retain(|plugin_id, plugin_countries| {
        corsax_core::is_safe_plugin_id(plugin_id) && {
            plugin_countries.retain(|location_id, code| {
                (location_id.is_empty() || !location_id.chars().any(char::is_control))
                    && normalize_country_code(Some(code)).is_some()
            });
            !plugin_countries.is_empty()
        }
    });
    countries
}

fn save_country_map(path: &Path, countries: &CountryMap, kind: &str) -> Result<(), String> {
    for (plugin_id, plugin_countries) in countries {
        if !corsax_core::is_safe_plugin_id(plugin_id)
            || plugin_countries
                .keys()
                .any(|id| !id.is_empty() && id.chars().any(char::is_control))
            || plugin_countries
                .values()
                .any(|code| normalize_country_code(Some(code)).is_none())
        {
            return Err(format!("refusing to persist invalid {kind}"));
        }
    }
    let bytes = serde_json::to_vec_pretty(countries)
        .map_err(|error| format!("failed to serialize {kind}: {error}"))?;
    write_atomic(path, &bytes, kind)
}
