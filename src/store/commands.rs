//! Command sending: connect, disconnect, quit, select plugin, set mode.
//!
//! All methods validate state before sending commands to the worker and roll
//! back local state on send failure.

use nsh_core::prelude::*;

use crate::connection::{Command, ConnectionStatus};
use corsax_storage::logging::LogLevel;
use corsax_storage::mode::RouteMode;

use super::{AppStore, ConnectionAction};

impl AppStore {
    pub(crate) fn send_command(self, command: Command) -> Result<(), String> {
        self.worker.with(|worker| worker.send(command))
    }

    pub(crate) fn select_plugin(self, plugin_id: &str) {
        if !self.connection_settings_editable()
            || self.plugin_override.get().is_some()
            || self.plugins.with(|plugins| plugins.is_empty())
        {
            return;
        }
        let Some(plugin) = self.plugins.with(|plugins| {
            plugins
                .iter()
                .find(|plugin| corsax_core::plugin_id_eq(&plugin.id, plugin_id))
                .cloned()
        }) else {
            return;
        };
        let previous = self.selected_plugin_id.get_untracked();
        let previous_location = self.location_state.get_untracked().selected;
        let previous_filter = self.location_plugin_filter.get_untracked();
        self.clear_notice();
        self.selected_plugin_id.set(Some(plugin.id.clone()));
        self.location_state.update(|state| state.selected = None);
        self.location_plugin_filter.set(SharedString::from(""));
        let command = Command::SelectPlugin {
            plugin_id: plugin.id,
            plugin_path: plugin.path,
        };
        if let Err(error) = self.send_command(command) {
            self.selected_plugin_id.set(previous);
            self.location_state
                .update(|state| state.selected = previous_location);
            self.location_plugin_filter.set(previous_filter);
            self.report_send_error(error);
        }
    }

    pub(crate) fn set_mode(self, mode: RouteMode) {
        if self.quitting.get_untracked()
            || self.mode_override.get().is_some()
            || self.mode.get_untracked() == mode
        {
            return;
        }
        let status = self.status.get_untracked();
        let connected = matches!(
            status,
            ConnectionStatus::Connecting | ConnectionStatus::Connected
        );
        if connected {
            if status == ConnectionStatus::Connecting
                || self.busy.get_untracked()
                || self.disconnect_requested.get_untracked()
                || !self.allow_live_mode_switch()
            {
                return;
            }
        } else if self.busy.get_untracked() || self.disconnect_requested.get_untracked() {
            return;
        }
        let previous = self.mode.get_untracked();
        self.clear_notice();
        self.mode.set(mode);
        self.refresh_netd_availability();
        self.error_detail.set(None);
        self.netd_connection_error.set(None);
        if let Err(error) = self.send_command(Command::SetMode(mode)) {
            self.mode.set(previous);
            self.refresh_netd_availability();
            self.report_send_error(error);
        }
    }

    pub(crate) fn report_send_error(self, error: String) {
        tracing::error!(target: "corsax_ui", "{error}");
        self.logs().log_host(
            LogLevel::Error,
            format!("could not send worker command: {error}"),
        );
        self.error_detail.set(Some(SharedString::from(error)));
        self.netd_connection_error.set(None);
        self.status.set(ConnectionStatus::Error);
        self.busy.set(false);
        self.disconnect_requested.set(false);
    }

    pub(crate) fn request_connect(self) {
        if self.quitting.get_untracked()
            || self.busy.get_untracked()
            || !matches!(
                self.status.get_untracked(),
                ConnectionStatus::Disconnected | ConnectionStatus::Error
            )
        {
            return;
        }
        self.clear_notice();
        self.disconnect_requested.set(false);
        self.error_detail.set(None);
        self.netd_connection_error.set(None);
        self.busy.set(true);
        self.status.set(ConnectionStatus::Connecting);
        if let Err(error) = self.send_command(Command::Connect) {
            self.report_send_error(error);
        }
    }

    /// Explicitly leaves TUN mode and retries the connection in Proxy mode.
    /// The two commands are sent in order so the worker uses Proxy for Connect.
    pub(crate) fn request_use_proxy(self) {
        if !self.can_use_proxy() {
            return;
        }
        let previous_mode = self.mode.get_untracked();
        self.clear_notice();
        self.mode.set(RouteMode::ProxyOnly);
        self.refresh_netd_availability();
        self.error_detail.set(None);
        self.netd_connection_error.set(None);
        self.disconnect_requested.set(false);
        self.busy.set(true);
        self.status.set(ConnectionStatus::Connecting);
        if let Err(error) = self.send_command(Command::SetMode(RouteMode::ProxyOnly)) {
            self.mode.set(previous_mode);
            self.refresh_netd_availability();
            self.report_send_error(error);
            return;
        }
        if let Err(error) = self.send_command(Command::Connect) {
            self.report_send_error(error);
        }
    }

    pub(crate) fn request_disconnect(self) {
        let status = self.status.get_untracked();
        if self.quitting.get_untracked()
            || self.disconnect_requested.get_untracked()
            || !matches!(
                status,
                ConnectionStatus::Connecting | ConnectionStatus::Connected
            )
            || (status == ConnectionStatus::Connected && self.busy.get_untracked())
        {
            return;
        }
        self.clear_notice();
        self.disconnect_requested.set(true);
        self.busy.set(true);
        if let Err(error) = self.send_command(Command::Disconnect) {
            self.report_send_error(error);
        }
    }

    /// Explicitly reconnects after a settings save without racing the worker.
    pub(crate) fn request_reconnect(self) {
        if self.quitting.get_untracked()
            || !matches!(
                self.status.get_untracked(),
                ConnectionStatus::Connected | ConnectionStatus::Connecting
            )
        {
            return;
        }
        self.clear_notice();
        self.disconnect_requested.set(true);
        self.busy.set(true);
        if let Err(error) = self.send_command(Command::Disconnect) {
            self.report_send_error(error);
            return;
        }
        if let Err(error) = self.send_command(Command::Connect) {
            self.report_send_error(error);
        }
    }

    /// Requests quit and returns true when the worker is already gone and the
    /// UI can quit immediately.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn request_quit(self) -> bool {
        if self.quitting.get_untracked() {
            return false;
        }
        self.quitting.set(true);
        self.disconnect_requested.set(false);
        self.busy.set(true);
        if self.send_command(Command::Quit).is_err() {
            self.finish_quit();
            return true;
        }
        false
    }

    pub(crate) fn finish_quit(self) {
        self.quitting.set(true);
        self.busy.set(false);
        self.worker.with(|worker| worker.join());
    }

    pub(crate) fn action(self) -> ConnectionAction {
        match self.status.get() {
            ConnectionStatus::Connecting | ConnectionStatus::Connected => {
                ConnectionAction::Disconnect
            }
            ConnectionStatus::Disconnected | ConnectionStatus::Error => ConnectionAction::Connect,
        }
    }

    pub(crate) fn action_label(self) -> &'static str {
        match self.action() {
            ConnectionAction::Connect => "Connect",
            ConnectionAction::Disconnect => "Disconnect",
        }
    }

    pub(crate) fn action_disabled(self) -> bool {
        if self.quitting.get() {
            return true;
        }
        match self.action() {
            ConnectionAction::Connect => self.busy.get(),
            ConnectionAction::Disconnect => {
                self.disconnect_requested.get()
                    || (self.busy.get() && self.status.get() != ConnectionStatus::Connecting)
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn connect_disabled(self) -> bool {
        self.quitting.get()
            || self.busy.get()
            || matches!(
                self.status.get(),
                ConnectionStatus::Connecting | ConnectionStatus::Connected
            )
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn disconnect_disabled(self) -> bool {
        let status = self.status.get();
        self.quitting.get()
            || self.disconnect_requested.get()
            || !matches!(
                status,
                ConnectionStatus::Connecting | ConnectionStatus::Connected
            )
            || (self.busy.get() && status != ConnectionStatus::Connecting)
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn quit_disabled(self) -> bool {
        self.quitting.get()
    }
}
