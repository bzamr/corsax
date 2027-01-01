//! Worker event polling and startup auto-connect lifecycle.
//!
//! Drains events from the plugin worker thread without ever waiting on it,
//! applies status transitions, and handles the startup auto-connect decision.

use std::time::Duration;

use nsh_core::notifications::Notification;
use nsh_core::prelude::*;

use crate::connection::{Command, ConnectionStatus, WorkerEvent};
use crate::lifecycle::{AutoConnectDecision, plan_auto_connect};
use crate::netd::NetdConnectionError;
use corsax_storage::logging::LogLevel;

use super::AppStore;

const EVENT_POLL_INTERVAL: Duration = Duration::from_millis(50);

impl AppStore {
    /// Drains worker events without ever waiting on the plugin thread.
    pub(crate) fn start_polling(self) {
        self.start_telemetry();
        self.initialize_startup_lifecycle();
        set_interval(EVENT_POLL_INTERVAL, move || {
            self.refresh_netd_availability();
            let quit_ready = self.poll_events();
            self.refresh_telemetry();
            self.refresh_logs();
            if quit_ready {
                crate::platform::quit();
            }
        });
    }

    fn initialize_startup_lifecycle(self) {
        let settings = self.telemetry_runtime.with(|runtime| {
            runtime.reload_settings();
            runtime.settings.clone()
        });
        let target_valid = self.auto_connect_target_valid();
        match plan_auto_connect(&settings, target_valid) {
            AutoConnectDecision::Disabled => {}
            AutoConnectDecision::NotifyMissing => {
                self.telemetry_runtime
                    .with(|runtime| runtime.arm_auto_connect_gate());
                self.logs().log_host(
                    LogLevel::Warn,
                    "auto_connect skipped: no valid last-active plugin or configuration",
                );
                self.notify_auto_connect_failure(
                    "Automatic connection was skipped because no valid last-active plugin or configuration is available.",
                );
            }
            AutoConnectDecision::Attempt => {
                self.telemetry_runtime
                    .with(|runtime| runtime.arm_auto_connect_gate());
                self.logs().log_host(
                    LogLevel::Info,
                    "auto_connect: attempting the last-active plugin",
                );
                self.start_auto_connect_attempt();
            }
        }
    }

    /// Validates that the last-active plugin exists and its runtime bundle is
    /// usable. Missing settings or explicitly configured overrides fall back
    /// to the normalized plugin selection, but a stale plugin id never falls
    /// back to some other installed plugin.
    fn auto_connect_target_valid(self) -> bool {
        if let Some(path) = self.plugin_override.get() {
            return corsax_core::validate_plugin_folder(&path).is_ok();
        }
        let selected = self.telemetry_runtime.with(|runtime| {
            runtime.reload_settings();
            runtime.settings.selected_plugin().map(str::to_owned)
        });
        let Some(selected) = selected else {
            return false;
        };
        self.plugins.with(|plugins| {
            plugins
                .iter()
                .find(|plugin| corsax_core::plugin_id_eq(&plugin.id, &selected))
                .is_some_and(|plugin| corsax_core::validate_plugin_folder(&plugin.path).is_ok())
        })
    }

    fn start_auto_connect_attempt(self) {
        self.clear_notice();
        self.disconnect_requested.set(false);
        self.error_detail.set(None);
        self.netd_connection_error.set(None);
        self.busy.set(true);
        self.status.set(ConnectionStatus::Connecting);
        if let Err(error) = self.send_command(Command::Connect) {
            self.report_send_error(error.clone());
            self.notify_auto_connect_failure(&format!(
                "Automatic connection could not start: {error}"
            ));
        }
    }

    fn notify_auto_connect_failure(self, body: &str) {
        let should_notify = self
            .telemetry_runtime
            .with(|runtime| runtime.claim_auto_connect_notification());
        if !should_notify {
            return;
        }
        self.logs()
            .log_host(LogLevel::Warn, format!("auto_connect notification: {body}"));
        // Fire-and-forget: desktop notification failures are non-fatal and
        // must never block or panic the connection lifecycle.
        drop(show_notification(
            Notification::new("corsax-auto-connect", "Corsax", body).silent(true),
        ));
    }

    pub(crate) fn refresh_netd_availability(self) {
        let socket = self.netd_socket.get();
        let available = super::selection::netd_socket_available(socket.as_deref());
        self.netd_available.set(available);
    }

    fn poll_events(self) -> bool {
        let events = self.worker.with(|worker| worker.drain_events());
        let mut quit_ready = false;
        for event in events {
            match event {
                WorkerEvent::Status {
                    status,
                    detail,
                    netd_connection,
                } => self.apply_status(status, detail, netd_connection),
                WorkerEvent::PluginSettings(event) => {
                    self.plugin_settings_events
                        .update(|events| events.push(event));
                }
                locations @ WorkerEvent::Locations { .. } => self.apply_locations(locations),
                WorkerEvent::QuitComplete => {
                    self.finish_quit();
                    quit_ready = true;
                }
            }
        }
        quit_ready
    }

    fn apply_status(
        self,
        status: ConnectionStatus,
        detail: Option<String>,
        netd_connection: Option<NetdConnectionError>,
    ) {
        self.netd_connection_error.set(netd_connection);
        let detail = detail.map(SharedString::from);
        match status {
            ConnectionStatus::Connecting => {
                self.clear_active_location();
                self.status.set(ConnectionStatus::Connecting);
                self.error_detail.set(None);
                self.busy.set(true);
            }
            ConnectionStatus::Connected => {
                self.status.set(ConnectionStatus::Connected);
                self.error_detail.set(None);
                self.busy.set(self.disconnect_requested.get_untracked());
                self.telemetry_runtime
                    .with(|runtime| runtime.disarm_auto_connect_gate());
                self.capture_active_location();
                self.on_telemetry_connected();
                self.discover_connected_locations();
            }
            ConnectionStatus::Disconnected => {
                self.status.set(ConnectionStatus::Disconnected);
                self.error_detail.set(None);
                self.busy.set(false);
                self.disconnect_requested.set(false);
                self.telemetry_runtime
                    .with(|runtime| runtime.disarm_auto_connect_gate());
                self.clear_active_location();
                self.on_telemetry_disconnected();
            }
            ConnectionStatus::Error => {
                let detail = detail.unwrap_or_else(|| SharedString::from("unknown plugin error"));
                tracing::error!(target: "corsax_ui", "{}", detail.as_str());
                self.error_detail.set(Some(detail));
                self.status.set(ConnectionStatus::Error);
                self.busy.set(false);
                self.disconnect_requested.set(false);
                self.clear_active_location();
                self.on_telemetry_disconnected();
                let body = format!(
                    "Automatic connection failed: {}",
                    self.error_detail
                        .get_untracked()
                        .map_or_else(String::new, |detail| detail.as_str().to_owned())
                );
                self.notify_auto_connect_failure(&body);
            }
        }
        self.reload_settings_snapshot();
    }
}
