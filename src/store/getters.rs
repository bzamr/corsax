//! Derived state getters: labels, disabled/visible predicates, window control.
//!
//! Pure read-side accessors used by the view and tray. No side effects.

use nsh_core::prelude::*;

use crate::connection::ConnectionStatus;
use corsax_storage::mode::RouteMode;

use super::AppStore;

impl AppStore {
    pub(crate) fn plugins(self) -> Vec<crate::discovery::DiscoveredPlugin> {
        self.plugins.get()
    }

    pub(crate) fn selected_plugin_id_signal(self) -> Signal<Option<String>> {
        self.selected_plugin_id
    }

    pub(crate) fn plugin_label(self) -> SharedString {
        if let Some(path) = self.plugin_override.get() {
            return SharedString::from(format!("{} (CLI)", path.display()));
        }
        if self.plugins.with(|plugins| plugins.is_empty()) {
            return SharedString::from("No plugins found");
        }
        self.selected_plugin_id
            .get()
            .map(SharedString::from)
            .unwrap_or_else(|| SharedString::from("No plugins found"))
    }

    pub(crate) fn mode(self) -> RouteMode {
        self.mode.get()
    }

    pub(crate) fn allow_live_mode_switch(self) -> bool {
        self.telemetry_runtime
            .with(|runtime| runtime.allow_live_mode_switch())
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn close_should_quit(self) -> bool {
        self.telemetry_runtime.with(|runtime| {
            runtime.reload_settings();
            crate::lifecycle::close_should_quit(&runtime.settings)
        })
    }

    pub(crate) fn mode_label(self) -> SharedString {
        let mode = match self.mode.get() {
            RouteMode::ProxyOnly => "Proxy",
            RouteMode::Tun => "TUN",
        };
        if self.mode_override.get().is_some() {
            SharedString::from(format!("{mode} (CLI)"))
        } else {
            SharedString::from(mode)
        }
    }

    pub(crate) fn error_detail(self) -> Option<SharedString> {
        self.error_detail.get()
    }

    pub(crate) fn notice(self) -> Option<SharedString> {
        self.notice.get()
    }

    pub(crate) fn notice_is_error(self) -> bool {
        self.notice_is_error.get()
    }

    pub(crate) fn show_notice(self, message: impl Into<SharedString>, is_error: bool) {
        self.notice_is_error.set(is_error);
        self.notice.set(Some(message.into()));
    }

    pub(crate) fn clear_notice(self) {
        self.notice.set(None);
        self.notice_is_error.set(false);
    }

    pub(crate) fn show_proxy_fallback(self) -> bool {
        self.status.get() == ConnectionStatus::Error
            && self.mode.get() == RouteMode::Tun
            && self
                .netd_connection_error
                .get()
                .is_some_and(|error| error.is_unavailable())
    }

    pub(crate) fn can_use_proxy(self) -> bool {
        self.show_proxy_fallback()
            && self.mode_override.get().is_none()
            && !self.quitting.get()
            && !self.busy.get()
    }

    pub(crate) fn plugin_picker_disabled(self) -> bool {
        self.connection_controls_disabled()
            || self.plugin_override.get().is_some()
            || self.plugins.with(|plugins| plugins.is_empty())
    }

    pub(crate) fn mode_switch_disabled(self) -> bool {
        if self.quitting.get() || self.mode_override.get().is_some() {
            return true;
        }
        let status = self.status.get();
        if matches!(
            status,
            ConnectionStatus::Connecting | ConnectionStatus::Connected
        ) {
            if status == ConnectionStatus::Connecting
                || self.busy.get()
                || self.disconnect_requested.get()
            {
                return true;
            }
            return !self.allow_live_mode_switch();
        }
        self.busy.get()
    }

    pub(crate) fn connection_controls_disabled(self) -> bool {
        self.quitting.get()
            || self.busy.get()
            || matches!(
                self.status.get(),
                ConnectionStatus::Connecting | ConnectionStatus::Connected
            )
    }

    pub(crate) fn connection_settings_editable(self) -> bool {
        !self.quitting.get_untracked()
            && !self.busy.get_untracked()
            && matches!(
                self.status.get_untracked(),
                ConnectionStatus::Disconnected | ConnectionStatus::Error
            )
    }

    pub(crate) fn status(self) -> ConnectionStatus {
        self.status.get()
    }

    pub(crate) fn window_open_signal(self) -> Signal<bool> {
        self.window_open
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn set_window_ref(self, window: nsh_core::element::desktop::WindowRef) {
        self.window_ref.replace(Some(window));
    }

    pub(crate) fn mark_window_closed(self) {
        self.window_open.set(false);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        self.window_ref.replace(None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn show_window(self) {
        self.window_open.set(true);
        let window = self.window_ref.with(|window| window.clone());
        if let Some(window) = window {
            window.show();
            window.focus();
        }
    }
}
