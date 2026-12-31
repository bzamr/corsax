use nsh_core::file_dialog::FileFilter;
use nsh_core::prelude::*;

use super::AppStore;

impl AppStore {
    pub(crate) fn install_cxp_disabled(self) -> bool {
        self.install_plugin_disabled()
    }

    pub(crate) fn update_cxp_disabled(self) -> bool {
        self.import_config_disabled()
    }

    pub(crate) fn remove_plugin_disabled(self) -> bool {
        self.connection_controls_disabled()
            || self.management_busy.get()
            || self.discovery_root.get().is_none()
            || self.plugin_override.get().is_some()
            || self.selected_managed_plugin_id().is_none()
    }

    pub(crate) fn request_install_cxp(self) {
        self.request_package_flow(false);
    }

    pub(crate) fn request_update_cxp(self) {
        self.request_package_flow(true);
    }

    pub(crate) fn request_remove_plugin(self, delete_data: bool) {
        if self.remove_plugin_disabled() {
            return;
        }
        let Some(plugins_root) = self.discovery_root.get() else {
            return;
        };
        let Some(plugin_id) = self.selected_managed_plugin_id() else {
            return;
        };
        let plugin_id_for_remove = plugin_id.clone();
        self.clear_notice();
        self.management_busy.set(true);
        spawn(async move {
            let Some(root) = plugins_root.parent().map(ToOwned::to_owned) else {
                self.management_busy.set(false);
                self.show_notice("Could not derive the Corsax storage root", true);
                return;
            };
            let paths = corsax_storage::paths::CorsaxPaths::new(&root);
            let outcome = blocking(move || {
                crate::cxp::remove(
                    &paths,
                    &plugin_id_for_remove,
                    delete_data,
                    app_secret_store().as_ref(),
                )
            })
            .await;
            self.management_busy.set(false);
            match outcome {
                Ok(Ok(())) => {
                    self.plugins
                        .set(crate::discovery::discover_platform_plugins(&plugins_root));
                    let notice = if delete_data {
                        format!("Removed plugin {plugin_id} and its data")
                    } else {
                        format!("Removed plugin {plugin_id}")
                    };
                    if self.selected_plugin_id.get_untracked().as_deref()
                        == Some(plugin_id.as_str())
                    {
                        if let Some(next) = self.plugins().into_iter().next() {
                            self.select_plugin(&next.id);
                        } else {
                            self.selected_plugin_id.set(None);
                            let _ = self.send_command(crate::connection::Command::ClearPlugin);
                        }
                    }
                    self.show_notice(notice, false);
                }
                Ok(Err(error)) => {
                    self.show_notice(format!("Plugin removal failed: {error}"), true);
                }
                Err(error) if error.is_panic() => {
                    self.show_notice("Plugin removal task panicked", true);
                }
                Err(error) => {
                    self.show_notice(format!("Plugin removal task failed: {error}"), true);
                }
            }
        });
    }

    fn request_package_flow(self, update: bool) {
        if if update {
            self.update_cxp_disabled()
        } else {
            self.install_cxp_disabled()
        } {
            return;
        }
        let Some(plugins_root) = self.discovery_root.get() else {
            return;
        };
        self.clear_notice();
        self.management_busy.set(true);
        spawn(async move {
            let picked = file_dialog()
                .filter(FileFilter::new("Corsax plugin package", ["cxp"]))
                .title(if update {
                    "Update plugin package"
                } else {
                    "Install plugin package"
                })
                .button_label(if update { "Update" } else { "Install" })
                .open_file()
                .await;
            let archive = match picked {
                Ok(Some(path)) => path,
                Ok(None) => {
                    self.management_busy.set(false);
                    return;
                }
                Err(error) => {
                    self.management_busy.set(false);
                    self.show_notice(format!("Could not open the package picker: {error}"), true);
                    return;
                }
            };
            let Some(root) = plugins_root.parent().map(ToOwned::to_owned) else {
                self.management_busy.set(false);
                self.show_notice("Could not derive the Corsax storage root", true);
                return;
            };
            let paths = corsax_storage::paths::CorsaxPaths::new(&root);
            let outcome = blocking(move || {
                if update {
                    crate::cxp::update(&paths, &archive)
                } else {
                    crate::cxp::install(&paths, &archive)
                }
            })
            .await;
            self.management_busy.set(false);
            match outcome {
                Ok(Ok(installed)) => {
                    self.plugins
                        .set(crate::discovery::discover_platform_plugins(&plugins_root));
                    self.select_plugin(&installed.id);
                    let verb = if update { "Updated" } else { "Installed" };
                    self.show_notice(format!("{verb} plugin {}", installed.id), false);
                }
                Ok(Err(error)) => {
                    let verb = if update { "update" } else { "installation" };
                    self.show_notice(format!("Plugin {verb} failed: {error}"), true);
                }
                Err(error) if error.is_panic() => {
                    self.show_notice(
                        if update {
                            "Plugin update task panicked"
                        } else {
                            "Plugin installation task panicked"
                        },
                        true,
                    );
                }
                Err(error) => {
                    let verb = if update { "update" } else { "installation" };
                    self.show_notice(format!("Plugin {verb} task failed: {error}"), true);
                }
            }
        });
    }
}

#[cfg(target_os = "linux")]
fn app_secret_store() -> Box<dyn corsax_storage::secret_store::SecretStore> {
    Box::new(corsax_storage::secret_store::KeyringSecretStore::new())
}

#[cfg(not(target_os = "linux"))]
fn app_secret_store() -> Box<dyn corsax_storage::secret_store::SecretStore> {
    Box::new(corsax_storage::secret_store::MemorySecretStore::new())
}
