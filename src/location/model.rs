use corsax_core::Location;
use corsax_storage::locations::{
    CountryMap, CountrySource, LocationSelection, location_key, normalize_country_code,
    resolve_country,
};
use corsax_ui::LocationTarget;

use crate::discovery::DiscoveredPlugin;

pub(crate) const DEFAULT_PROFILE_LABEL: &str = "Default / Configured profile";
pub(crate) const IMPORTED_CUSTOM_TITLE: &str = "Imported / Custom";

/// Discovery state for one installed plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PluginLocations {
    pub(crate) plugin_id: String,
    pub(crate) plugin_name: String,
    pub(crate) discovered: bool,
    pub(crate) has_locations: bool,
    pub(crate) locations: Vec<Location>,
    pub(crate) error: Option<String>,
}

impl PluginLocations {
    pub(crate) fn pending(plugin: &DiscoveredPlugin) -> Self {
        Self {
            plugin_id: plugin.id.clone(),
            plugin_name: plugin.name.clone(),
            discovered: false,
            has_locations: false,
            locations: Vec::new(),
            error: None,
        }
    }

    pub(crate) fn discovered(
        plugin: &DiscoveredPlugin,
        has_locations: bool,
        locations: Vec<Location>,
    ) -> Self {
        Self {
            plugin_id: plugin.id.clone(),
            plugin_name: plugin.name.clone(),
            discovered: true,
            has_locations,
            locations,
            error: None,
        }
    }

    pub(crate) fn failed(plugin: &DiscoveredPlugin, error: String) -> Self {
        Self {
            plugin_id: plugin.id.clone(),
            plugin_name: plugin.name.clone(),
            discovered: true,
            has_locations: false,
            locations: Vec::new(),
            error: Some(error),
        }
    }
}

/// All location-related state owned by the app store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LocationState {
    pub(crate) plugins: Vec<PluginLocations>,
    pub(crate) selected: Option<LocationSelection>,
    pub(crate) overrides: CountryMap,
    pub(crate) detected: CountryMap,
}

/// A resolved location row before presentation conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocationEntry {
    pub(crate) plugin_id: String,
    pub(crate) plugin_name: String,
    pub(crate) location_id: Option<String>,
    pub(crate) label: String,
    pub(crate) country_code: Option<String>,
    pub(crate) country_name: Option<String>,
    pub(crate) city: Option<String>,
    pub(crate) tags: Vec<String>,
    pub(crate) source: CountrySource,
    pub(crate) selected: bool,
    pub(crate) user_country_code: Option<String>,
}

impl LocationEntry {
    pub(crate) fn target(&self) -> LocationTarget {
        LocationTarget {
            plugin_id: self.plugin_id.clone().into(),
            location_id: self.location_id.clone().map(Into::into),
        }
    }

    pub(crate) fn matches_query(&self, query: &str) -> bool {
        let query = query.trim().to_lowercase();
        if query.is_empty() {
            return true;
        }
        let mut fields = vec![
            self.plugin_id.as_str(),
            self.plugin_name.as_str(),
            self.label.as_str(),
            self.location_id.as_deref().unwrap_or_default(),
            self.country_code.as_deref().unwrap_or_default(),
            self.country_name.as_deref().unwrap_or_default(),
            self.city.as_deref().unwrap_or_default(),
        ];
        fields.extend(self.tags.iter().map(String::as_str));
        fields
            .into_iter()
            .any(|field| field.to_lowercase().contains(&query))
    }
}

pub(crate) fn entries(
    plugins: &[DiscoveredPlugin],
    state: &LocationState,
    selected_plugin_id: Option<&str>,
) -> Vec<LocationEntry> {
    let mut entries = Vec::new();
    for plugin in plugins {
        let info = state
            .plugins
            .iter()
            .find(|info| corsax_core::plugin_id_eq(&info.plugin_id, &plugin.id));
        match info {
            Some(info) if info.error.is_some() => {}
            Some(info) if info.discovered && info.has_locations => {
                for location in &info.locations {
                    entries.push(location_entry(
                        plugin,
                        Some(location),
                        state,
                        selected_plugin_id,
                    ));
                }
            }
            Some(info) if info.discovered => {
                entries.push(location_entry(plugin, None, state, selected_plugin_id));
            }
            _ => {}
        }
    }
    entries
}

fn location_entry(
    plugin: &DiscoveredPlugin,
    location: Option<&Location>,
    state: &LocationState,
    selected_plugin_id: Option<&str>,
) -> LocationEntry {
    let location_id = location.map(|location| location.id.clone());
    let selection = LocationSelection {
        plugin_id: plugin.id.clone(),
        location_id: location_id.clone(),
    };
    let provider_code = location.and_then(|location| location.country_code.as_deref());
    let resolved = resolve_country(&selection, provider_code, &state.overrides, &state.detected);
    let selected = match state.selected.as_ref() {
        Some(selected) => {
            corsax_core::plugin_id_eq(&selected.plugin_id, &plugin.id)
                && selected.location_id == location_id
        }
        None => {
            location_id.is_none()
                && selected_plugin_id.is_some_and(|id| corsax_core::plugin_id_eq(id, &plugin.id))
        }
    };
    let (plugin_key, location_key) = location_key(&selection);
    let user_country_code = state
        .overrides
        .get(plugin_key)
        .and_then(|countries| countries.get(location_key))
        .and_then(|code| normalize_country_code(Some(code)));
    let country_name = (resolved.source == CountrySource::Provider)
        .then(|| location.and_then(|location| location.country_name.clone()))
        .flatten();
    LocationEntry {
        plugin_id: plugin.id.clone(),
        plugin_name: if plugin.name.trim().is_empty() {
            plugin.id.clone()
        } else {
            plugin.name.clone()
        },
        location_id,
        label: location.map_or_else(
            || DEFAULT_PROFILE_LABEL.to_owned(),
            |location| location.label.clone(),
        ),
        country_code: resolved.code,
        country_name,
        city: location.and_then(|location| location.city.clone()),
        tags: location.map_or_else(Vec::new, |location| location.tags.clone()),
        source: resolved.source,
        selected,
        user_country_code,
    }
}
