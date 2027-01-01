use std::path::{Path, PathBuf};

use crate::connection::{Command, ConnectionStatus, PluginSettingsEvent};
use corsax_core::InvokeActionParams;
use corsax_storage::paths::CorsaxPaths;

use super::AppStore;

/// Everything the settings controller needs to load and save one plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PluginSettingsContext {
    pub(crate) plugin_id: String,
    pub(crate) plugin_name: String,
    pub(crate) plugin_path: PathBuf,
    pub(crate) paths: CorsaxPaths,
    pub(crate) connected: bool,
}

impl AppStore {
    pub(crate) fn plugin_settings_context(self) -> Option<PluginSettingsContext> {
        let (plugin_id, plugin_name, plugin_path) = self.settings_plugin()?;
        let root = self.settings_root(&plugin_path)?;
        let connected = matches!(
            self.status.get_untracked(),
            ConnectionStatus::Connected | ConnectionStatus::Connecting
        );
        Some(PluginSettingsContext {
            plugin_id,
            plugin_name,
            plugin_path,
            paths: CorsaxPaths::new(root),
            connected,
        })
    }

    pub(crate) fn request_plugin_metadata(
        self,
        request_id: u64,
        context: &PluginSettingsContext,
    ) -> Result<(), String> {
        self.send_command(Command::PluginMetadata {
            request_id,
            plugin_path: context.plugin_path.clone(),
        })
    }

    pub(crate) fn request_plugin_action(
        self,
        request_id: u64,
        context: &PluginSettingsContext,
        params: InvokeActionParams,
    ) -> Result<(), String> {
        self.send_command(Command::PluginAction {
            request_id,
            plugin_path: context.plugin_path.clone(),
            params,
        })
    }

    pub(crate) fn take_plugin_settings_events(self) -> Vec<PluginSettingsEvent> {
        let events = self.plugin_settings_events.get();
        self.plugin_settings_events.set(Vec::new());
        events
    }

    fn settings_plugin(self) -> Option<(String, String, PathBuf)> {
        if let Some(path) = self.plugin_override.get() {
            let manifest = corsax_core::load_plugin_manifest(&path).ok()?;
            return Some((manifest.id, manifest.name, path));
        }
        let selected = self.selected_plugin_id.get_untracked()?;
        self.plugins.with(|plugins| {
            plugins
                .iter()
                .find(|plugin| corsax_core::plugin_id_eq(&plugin.id, &selected))
                .map(|plugin| (plugin.id.clone(), plugin.name.clone(), plugin.path.clone()))
        })
    }

    fn settings_root(self, plugin_path: &Path) -> Option<PathBuf> {
        self.telemetry_runtime
            .with(|runtime| runtime.settings_path.clone())
            .and_then(|path| path.parent().map(Path::to_path_buf))
            .or_else(|| {
                self.discovery_root
                    .get()
                    .and_then(|path| path.parent().map(Path::to_path_buf))
            })
            .or_else(|| {
                plugin_path
                    .parent()
                    .and_then(|path| path.parent())
                    .map(Path::to_path_buf)
            })
    }
}
