//! Plugin lookup helpers for location discovery and row targets.

use std::path::Path;

use corsax_storage::locations::LocationSelection;
use corsax_ui::{LocationTarget, LocationViewMode};

use super::AppStore;
use crate::discovery::DiscoveredPlugin;

impl AppStore {
    pub(super) fn selected_location_request_plugin(self) -> Option<DiscoveredPlugin> {
        let plugins = self.plugins.get();
        let selected = self.selected_plugin_id.get();
        selected
            .as_deref()
            .and_then(|id| {
                plugins
                    .iter()
                    .find(|plugin| corsax_core::plugin_id_eq(&plugin.id, id))
                    .cloned()
            })
            .or_else(|| plugins.first().cloned())
            .or_else(|| self.override_plugin())
    }

    pub(super) fn location_request_plugin(self) -> Option<DiscoveredPlugin> {
        let plugins = self.plugins.get();
        let requested = if self.location_mode.get() == LocationViewMode::PerPlugin {
            let filter = self.location_plugin_filter.get();
            if filter.is_empty() {
                self.selected_plugin_id.get()
            } else {
                Some(filter.to_string())
            }
        } else {
            self.selected_plugin_id.get()
        };
        let requested = requested.or_else(|| plugins.first().map(|plugin| plugin.id.clone()));
        requested
            .as_deref()
            .and_then(|id| {
                plugins
                    .iter()
                    .find(|plugin| corsax_core::plugin_id_eq(&plugin.id, id))
                    .cloned()
            })
            .or_else(|| self.override_plugin())
    }

    pub(super) fn plugin_for_location_path(self, path: &Path) -> Option<DiscoveredPlugin> {
        self.plugins
            .get()
            .into_iter()
            .find(|plugin| location_path_matches(&plugin.path, path))
            .or_else(|| {
                self.override_plugin()
                    .filter(|plugin| location_path_matches(&plugin.path, path))
            })
    }

    pub(super) fn override_plugin(self) -> Option<DiscoveredPlugin> {
        let path = self.plugin_override.get()?;
        let manifest = corsax_core::load_plugin_manifest(&path).ok()?;
        Some(DiscoveredPlugin {
            id: manifest.id,
            name: manifest.name,
            version: manifest.version,
            path,
        })
    }

    pub(super) fn location_selection_for_target(
        self,
        target: &LocationTarget,
    ) -> Option<(DiscoveredPlugin, LocationSelection)> {
        let plugin = self
            .plugins
            .get()
            .into_iter()
            .find(|plugin| corsax_core::plugin_id_eq(&plugin.id, target.plugin_id.as_str()))
            .or_else(|| {
                self.override_plugin().filter(|plugin| {
                    corsax_core::plugin_id_eq(&plugin.id, target.plugin_id.as_str())
                })
            })?;
        let location_id = target.location_id.as_ref().map(|id| id.to_string());
        if location_id
            .as_deref()
            .is_some_and(|id| id.is_empty() || id.chars().any(char::is_control))
        {
            return None;
        }
        let selection = LocationSelection {
            plugin_id: plugin.id.clone(),
            location_id,
        };
        Some((plugin, selection))
    }
}

fn location_path_matches(plugin_path: &Path, requested: &Path) -> bool {
    if plugin_path == requested {
        return true;
    }
    if requested.components().count() != 1 {
        return false;
    }
    let (Some(requested), Some(plugin)) = (
        requested.to_str(),
        plugin_path.file_name().and_then(|name| name.to_str()),
    ) else {
        return false;
    };
    corsax_core::plugin_id_eq(requested, plugin)
}
