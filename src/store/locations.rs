//! Location discovery, selection, country overrides, and passive detection state.

use std::collections::BTreeMap;
use std::path::PathBuf;

use nsh_core::prelude::*;

use crate::connection::{Command, ConnectionStatus, LocationDiscovery, WorkerEvent};
use crate::discovery::DiscoveredPlugin;
use corsax_storage::locations::{
    LocationSelection, save_country_overrides, save_detected_countries, set_detected_country,
    set_user_country,
};
use corsax_ui::{LocationSelectorGroup, LocationTarget, LocationViewMode};

use super::AppStore;
use crate::location::PluginLocations;

mod persistence;
mod plugins;

pub(crate) use persistence::{initial_state, paths_for_options};

#[derive(Default)]
pub(crate) struct LocationRuntime {
    next_request_id: u64,
    pending: BTreeMap<u64, PathBuf>,
}

impl AppStore {
    pub(crate) fn location_groups(self) -> Vec<LocationSelectorGroup> {
        let plugins = self.plugins.get();
        let state = self.location_state.get();
        let selected_plugin_id = self.selected_plugin_id.get();
        let selected_plugin = self.location_selected_plugin();
        crate::location::location_groups(
            &plugins,
            &state,
            selected_plugin_id.as_deref(),
            self.location_mode.get(),
            selected_plugin.as_str(),
            self.location_query.get().as_str(),
        )
    }

    pub(crate) fn location_mode(self) -> LocationViewMode {
        self.location_mode.get()
    }

    pub(crate) fn set_location_mode(self, mode: LocationViewMode) {
        self.location_mode.set(mode);
    }

    pub(crate) fn location_selected_plugin(self) -> SharedString {
        let current = self.location_plugin_filter.get();
        let plugins = self.plugins.get();
        if !current.is_empty()
            && plugins
                .iter()
                .any(|plugin| corsax_core::plugin_id_eq(&plugin.id, current.as_str()))
        {
            return current;
        }
        self.selected_plugin_id
            .get()
            .or_else(|| plugins.first().map(|plugin| plugin.id.clone()))
            .unwrap_or_default()
            .into()
    }

    pub(crate) fn set_location_plugin(self, plugin_id: &str) {
        self.location_plugin_filter
            .set(SharedString::from(plugin_id.to_owned()));
    }

    pub(crate) fn location_query(self) -> SharedString {
        self.location_query.get()
    }

    pub(crate) fn set_location_query(self, query: &str) {
        self.location_query
            .set(SharedString::from(query.to_owned()));
    }

    pub(crate) fn location_disabled(self) -> bool {
        self.quitting.get() || self.plugin_override.get().is_some()
    }

    /// Explicit Refresh discovers every plugin in the merged view, or only
    /// the selected plugin in the per-plugin view. Automatic discovery is
    /// handled separately and never launches every plugin at startup.
    pub(crate) fn refresh_locations(self) {
        if self.quitting.get_untracked() {
            return;
        }
        if self.location_mode.get() == LocationViewMode::All {
            let plugins = self.plugins.get();
            if plugins.is_empty() {
                if let Some(plugin) = self.override_plugin() {
                    self.request_locations_for(plugin);
                }
            } else {
                for plugin in plugins {
                    self.request_locations_for(plugin);
                }
            }
        } else if let Some(plugin) = self.location_request_plugin() {
            self.request_locations_for(plugin);
        }
    }

    pub(crate) fn discover_connected_locations(self) {
        if let Some(plugin) = self.selected_location_request_plugin() {
            self.request_locations_for(plugin);
        }
    }

    pub(crate) fn apply_locations(self, event: WorkerEvent) {
        let WorkerEvent::Locations {
            request_id,
            plugin_path,
            result,
        } = event
        else {
            return;
        };
        let accepted = self.location_runtime.with(|runtime| {
            let matches = runtime
                .pending
                .get(&request_id)
                .is_some_and(|path| path == &plugin_path);
            if matches {
                runtime.pending.remove(&request_id);
            }
            matches
        });
        if !accepted {
            return;
        }
        let Some(plugin) = self.plugin_for_location_path(&plugin_path) else {
            return;
        };
        let info = match result {
            Ok(LocationDiscovery {
                has_locations,
                locations,
            }) => PluginLocations::discovered(&plugin, has_locations, locations),
            Err(error) => {
                self.show_notice(
                    format!("Could not load locations for {}: {error}", plugin.name),
                    true,
                );
                PluginLocations::failed(&plugin, error)
            }
        };
        self.location_state.update(|state| {
            if let Some(index) = state
                .plugins
                .iter()
                .position(|info| corsax_core::plugin_id_eq(&info.plugin_id, &plugin.id))
            {
                state.plugins[index] = info;
            } else {
                state.plugins.push(info);
            }
        });
    }

    pub(crate) fn select_location(self, target: &LocationTarget) {
        if self.quitting.get_untracked() || self.plugin_override.get().is_some() {
            return;
        }
        let Some((plugin, selection)) = self.location_selection_for_target(target) else {
            return;
        };
        if self.status.get_untracked() == ConnectionStatus::Connected
            && !self
                .selected_plugin_id
                .get_untracked()
                .as_deref()
                .is_some_and(|id| corsax_core::plugin_id_eq(id, &selection.plugin_id))
        {
            self.show_notice("Disconnect before changing plugins", true);
            return;
        }
        let previous_plugin = self.selected_plugin_id.get_untracked();
        let previous_location = self.location_state.get_untracked().selected;
        if previous_plugin
            .as_deref()
            .is_some_and(|id| corsax_core::plugin_id_eq(id, &selection.plugin_id))
            && previous_location.as_ref() == Some(&selection)
        {
            return;
        }
        self.selected_plugin_id.set(Some(plugin.id.clone()));
        self.location_state
            .update(|state| state.selected = Some(selection.clone()));
        if let Err(error) = self.send_command(Command::SelectLocation {
            plugin_path: plugin.path,
            selection,
        }) {
            self.selected_plugin_id.set(previous_plugin);
            self.location_state
                .update(|state| state.selected = previous_location);
            self.report_send_error(error);
        }
    }

    pub(crate) fn set_location_country(
        self,
        target: &LocationTarget,
        country_code: Option<String>,
    ) {
        let Some((_plugin, selection)) = self.location_selection_for_target(target) else {
            return;
        };
        let mut overrides = self.location_state.get_untracked().overrides;
        if let Err(error) = set_user_country(&mut overrides, &selection, country_code.as_deref()) {
            self.show_notice(error, true);
            return;
        }
        if let Some(paths) = self.location_paths.get()
            && let Err(error) = save_country_overrides(&paths, &overrides)
        {
            self.show_notice(format!("Could not save country override: {error}"), true);
            return;
        }
        self.location_state
            .update(|state| state.overrides = overrides);
    }

    pub(crate) fn capture_active_location(self) {
        let selection = self.current_location_selection();
        self.active_location.set(selection);
    }

    pub(crate) fn clear_active_location(self) {
        self.active_location.set(None);
    }

    pub(crate) fn active_location_selection(self) -> Option<LocationSelection> {
        self.active_location.get_untracked()
    }

    fn current_location_selection(self) -> Option<LocationSelection> {
        let plugin_id = self.selected_plugin_id.get_untracked()?;
        let selected = self.location_state.get_untracked().selected;
        let location_id = selected
            .as_ref()
            .filter(|selection| corsax_core::plugin_id_eq(&selection.plugin_id, &plugin_id))
            .and_then(|selection| selection.location_id.clone());
        Some(LocationSelection {
            plugin_id,
            location_id,
        })
    }

    pub(crate) fn record_detected_country(self, selection: &LocationSelection, country_code: &str) {
        let mut detected = self.location_state.get_untracked().detected;
        if let Err(error) = set_detected_country(&mut detected, selection, country_code) {
            self.logs().log_host(
                corsax_storage::logging::LogLevel::Warn,
                format!("could not record detected country: {error}"),
            );
            return;
        }
        if let Some(paths) = self.location_paths.get()
            && let Err(error) = save_detected_countries(&paths, &detected)
        {
            self.logs().log_host(
                corsax_storage::logging::LogLevel::Warn,
                format!("could not save detected countries: {error}"),
            );
            return;
        }
        self.location_state
            .update(|state| state.detected = detected);
    }

    fn request_locations_for(self, plugin: DiscoveredPlugin) {
        let request_id = self.location_runtime.with(|runtime| {
            runtime.next_request_id = runtime.next_request_id.wrapping_add(1);
            runtime.next_request_id
        });
        self.location_runtime.with(|runtime| {
            runtime.pending.insert(request_id, plugin.path.clone());
        });
        if let Err(error) = self.send_command(Command::Locations {
            request_id,
            plugin_path: plugin.path,
        }) {
            self.location_runtime
                .with(|runtime| runtime.pending.remove(&request_id));
            self.report_send_error(error);
        }
    }
}
