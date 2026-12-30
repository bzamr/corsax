//! Plugin install/import and Linux helper installation.
//!
//! File-picker flows run on the async runtime; blocking disk work is offloaded
//! via `blocking`. Notices are surfaced through the store's notice signal.

use nsh_core::file_dialog::{FileFilter, OpenDialog};
use nsh_core::prelude::*;

#[cfg(target_os = "linux")]
use crate::connection::ConnectionStatus;
use corsax_storage::mode::RouteMode;

use super::AppStore;

impl AppStore {
    fn selected_managed_plugin_id(self) -> Option<String> {
        if self.plugin_override.get().is_some() {
            return None;
        }
        let selected = self.selected_plugin_id.get()?;
        self.plugins.with(|plugins| {
            plugins
                .iter()
                .find(|plugin| corsax_core::plugin_id_eq(&plugin.id, &selected))
                .map(|plugin| plugin.id.clone())
        })
    }

    pub(crate) fn install_plugin_disabled(self) -> bool {
        self.connection_controls_disabled()
            || self.management_busy.get()
            || self.discovery_root.get().is_none()
    }

    pub(crate) fn import_config_disabled(self) -> bool {
        self.connection_controls_disabled()
            || self.management_busy.get()
            || self.discovery_root.get().is_none()
            || self.selected_managed_plugin_id().is_none()
    }

    pub(crate) fn request_install_plugin(self) {
        if self.install_plugin_disabled() {
            return;
        }
        let Some(plugins_root) = self.discovery_root.get() else {
            return;
        };
        let previous_selection = self.selected_plugin_id.get_untracked();
        let has_override = self.plugin_override.get().is_some();
        self.clear_notice();
        self.management_busy.set(true);
        spawn(async move {
            let picked = pick_paths(
                OpenDialog::folders()
                    .title("Install plugin folder")
                    .button_label("Install"),
            )
            .await;
            let source = match picked {
                Ok(Some(paths)) => match paths.into_iter().next() {
                    Some(path) => path,
                    None => {
                        self.management_busy.set(false);
                        return;
                    }
                },
                Ok(None) => {
                    self.management_busy.set(false);
                    return;
                }
                Err(error) => {
                    self.management_busy.set(false);
                    self.show_notice(
                        format!("Could not open the plugin folder picker: {error}"),
                        true,
                    );
                    return;
                }
            };
            let root = plugins_root.clone();
            let outcome = blocking(move || {
                let was_installed = corsax_core::load_plugin_manifest(&source)
                    .ok()
                    .filter(|manifest| corsax_core::is_safe_plugin_id(&manifest.id))
                    .is_some_and(|manifest| root.join(&manifest.id).is_dir());
                let result = crate::plugins::install_plugin(&source, &root);
                let refreshed = if result.is_ok() {
                    crate::discovery::discover_platform_plugins(&root)
                } else {
                    Vec::new()
                };
                (result, was_installed, refreshed)
            })
            .await;
            self.management_busy.set(false);
            let (result, was_installed, refreshed) = match outcome {
                Ok(value) => value,
                Err(error) if error.is_panic() => {
                    self.show_notice("Plugin installation task panicked", true);
                    return;
                }
                Err(error) => {
                    self.show_notice(format!("Plugin installation task failed: {error}"), true);
                    return;
                }
            };
            match result {
                Ok(installed) => {
                    self.plugins.set(refreshed);
                    if !has_override && previous_selection.is_none() {
                        self.select_plugin(&installed.id);
                    }
                    let verb = if was_installed {
                        "Updated"
                    } else {
                        "Installed"
                    };
                    self.show_notice(format!("{verb} plugin {}", installed.id), false);
                }
                Err(error) => {
                    self.show_notice(format!("Plugin installation failed: {error}"), true);
                }
            }
        });
    }

    pub(crate) fn request_import_config(self) {
        if self.import_config_disabled() {
            return;
        }
        let Some(plugins_root) = self.discovery_root.get() else {
            return;
        };
        let Some(plugin_id) = self.selected_managed_plugin_id() else {
            return;
        };
        self.clear_notice();
        self.management_busy.set(true);
        spawn(async move {
            let picked = pick_paths(
                OpenDialog::files()
                    .filter(FileFilter::new("JSON", ["json"]))
                    .title("Import plugin config")
                    .button_label("Import"),
            )
            .await;
            let file = match picked {
                Ok(Some(paths)) => match paths.into_iter().next() {
                    Some(path) => path,
                    None => {
                        self.management_busy.set(false);
                        return;
                    }
                },
                Ok(None) => {
                    self.management_busy.set(false);
                    return;
                }
                Err(error) => {
                    self.management_busy.set(false);
                    self.show_notice(
                        format!("Could not open the config file picker: {error}"),
                        true,
                    );
                    return;
                }
            };
            let root = plugins_root.clone();
            let target_plugin = plugin_id.clone();
            let outcome = blocking(move || {
                crate::plugins::import_plugin_config(&file, &root, &target_plugin)
            })
            .await;
            self.management_busy.set(false);
            match outcome {
                Ok(Ok(_path)) => {
                    self.show_notice(format!("Config imported for {plugin_id}"), false);
                }
                Ok(Err(error)) => {
                    self.show_notice(format!("Config import failed: {error}"), true);
                }
                Err(error) if error.is_panic() => {
                    self.show_notice("Config import task panicked", true);
                }
                Err(error) => {
                    self.show_notice(format!("Config import task failed: {error}"), true);
                }
            }
        });
    }

    pub(crate) fn helper_visible(self) -> bool {
        cfg!(target_os = "linux") && self.mode.get() == RouteMode::Tun && !self.netd_available.get()
    }

    pub(crate) fn helper_in_error_row(self) -> bool {
        self.helper_visible() && self.show_proxy_fallback()
    }

    pub(crate) fn show_proactive_helper(self) -> bool {
        self.helper_visible() && !self.helper_in_error_row()
    }

    pub(crate) fn helper_disabled(self) -> bool {
        self.connection_controls_disabled() || self.helper_busy.get() || self.management_busy.get()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn request_install_helper(self) {
        if !self.helper_visible() || self.helper_disabled() {
            return;
        }
        self.clear_notice();
        self.helper_busy.set(true);
        let pkexec_program = self.pkexec_program.get();
        let helper_binary = self.helper_binary.get();
        let helper_user = self.helper_user.get();
        spawn(async move {
            let outcome = blocking(move || {
                crate::helper::install_helper(
                    pkexec_program.as_deref(),
                    helper_binary.as_deref(),
                    helper_user.as_deref(),
                )
            })
            .await;
            self.helper_busy.set(false);
            self.refresh_netd_availability();
            let result = match outcome {
                Ok(result) => result,
                Err(error) if error.is_panic() => {
                    self.show_notice("Helper installation task panicked", true);
                    return;
                }
                Err(error) => {
                    self.show_notice(format!("Helper installation task failed: {error}"), true);
                    return;
                }
            };
            match result {
                Ok(result) => {
                    self.clear_unavailable_netd_error();
                    if result.relogin_required {
                        self.show_notice(
                            "Helper installed. Log out and back in once for the corsax group to take effect.",
                            false,
                        );
                    } else {
                        self.show_notice("Helper installed.", false);
                    }
                }
                Err(error) => self.show_notice(error, true),
            }
        });
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn request_install_helper(self) {}

    #[cfg(target_os = "linux")]
    fn clear_unavailable_netd_error(self) {
        if self.status.get_untracked() == ConnectionStatus::Error
            && self.mode.get_untracked() == RouteMode::Tun
            && self
                .netd_connection_error
                .get_untracked()
                .is_some_and(|error| error.is_unavailable())
        {
            self.status.set(ConnectionStatus::Disconnected);
            self.error_detail.set(None);
            self.netd_connection_error.set(None);
            self.busy.set(false);
            self.disconnect_requested.set(false);
        }
    }
}
