use super::AppStore;
use corsax_storage::settings::{CloseBehavior, Settings, load_settings, save_settings};
use corsax_storage::theme::{AppearancePreference, ThemePreference};
use corsax_telemetry::{DEFAULT_IP_ENDPOINT, DEFAULT_PING_TARGET};

impl AppStore {
    pub(crate) fn theme_preference(self) -> ThemePreference {
        self.settings.with(|settings| settings.theme)
    }

    pub(crate) fn appearance_preference(self) -> AppearancePreference {
        self.settings.with(|settings| settings.appearance)
    }

    pub(crate) fn update_settings(self, edit: impl FnOnce(&mut Settings)) -> bool {
        let mut next = self.settings.get();
        edit(&mut next);
        let path = self.telemetry_runtime.with(|rt| rt.settings_path.clone());
        if let Some(path) = path
            && let Err(error) = save_settings(&path, &next)
        {
            self.show_notice(format!("Could not save settings: {error}"), true);
            return false;
        }
        self.settings.set(next.clone());
        self.telemetry_runtime.with(|rt| {
            rt.settings = next.clone();
            rt.logs.set_disk_logging(next.disk_logging);
        });
        true
    }

    pub(crate) fn reload_settings_snapshot(self) {
        let path = self.telemetry_runtime.with(|rt| rt.settings_path.clone());
        let Some(path) = path else {
            return;
        };
        let loaded = load_settings(&path);
        self.telemetry_runtime.with(|rt| {
            rt.settings = loaded.clone();
            rt.logs.set_disk_logging(loaded.disk_logging);
        });
        self.settings.set(loaded);
    }

    pub(crate) fn start_minimized_setting(self) -> bool {
        self.settings.with(|settings| settings.start_minimized)
    }

    pub(crate) fn auto_connect_setting(self) -> bool {
        self.settings.with(|settings| settings.auto_connect)
    }

    pub(crate) fn auto_reconnect_setting(self) -> bool {
        self.settings.with(|settings| settings.auto_reconnect)
    }

    pub(crate) fn close_behavior_setting(self) -> CloseBehavior {
        self.settings.with(|settings| settings.close_behavior)
    }

    pub(crate) fn ping_target_setting(self) -> String {
        self.settings.with(|settings| {
            settings
                .ping_target
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_PING_TARGET.to_owned())
        })
    }

    pub(crate) fn ip_endpoint_setting(self) -> String {
        self.settings.with(|settings| {
            settings
                .ip_endpoint
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_IP_ENDPOINT.to_owned())
        })
    }

    pub(crate) fn disk_logging_setting(self) -> bool {
        self.settings.with(|settings| settings.disk_logging)
    }
}
