//! Command handling and connection-status events for the worker.

use std::sync::mpsc::Sender;
use std::time::Instant;

use corsax_storage::logging::LogLevel;

use crate::lifecycle::{ModeSwitchDecision, plan_mode_switch};
use crate::netd::ConnectionError;

use super::platform::{connect, persist_last_used};
use super::session::stop_connection;
use super::{
    ActiveConnection, Command, ConnectionDetails, ConnectionStatus, WorkerEvent, WorkerSettings,
    WorkerState,
};

pub(super) fn handle_command(
    command: Command,
    settings: &mut WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
) -> bool {
    match command {
        Command::Connect => {
            state.reconnect.cancel();
            state.user_intent_connected = false;
            send_status(events, ConnectionStatus::Connecting, None);
            if let Err(error) = stop_connection(&mut state.active) {
                send_status(
                    events,
                    ConnectionStatus::Error,
                    Some(ConnectionError::message(format!(
                        "could not clear the previous connection: {error}"
                    ))),
                );
                return false;
            }
            match connect(settings) {
                Ok((connection, details)) => {
                    install_connected(
                        settings,
                        state,
                        events,
                        connection,
                        details,
                        "plugin connected",
                    );
                }
                Err(detail) => {
                    tracing::error!(target: "corsax", "{detail}");
                    settings.logs.log_host(
                        LogLevel::Error,
                        format!("plugin connection failed: {detail}"),
                    );
                    send_status(events, ConnectionStatus::Error, Some(detail));
                }
            }
        }
        Command::Disconnect => {
            state.user_intent_connected = false;
            state.reconnect.cancel();
            match stop_connection(&mut state.active) {
                Ok(()) => {
                    send_status(events, ConnectionStatus::Disconnected, None);
                    tracing::info!(target: "corsax", "plugin disconnected");
                    settings
                        .logs
                        .log_host(LogLevel::Info, "plugin disconnected");
                }
                Err(error) => {
                    tracing::error!(target: "corsax", "plugin disconnect failed: {error}");
                    settings.logs.log_host(
                        LogLevel::Error,
                        format!("plugin disconnect failed: {error}"),
                    );
                    send_status(
                        events,
                        ConnectionStatus::Error,
                        Some(ConnectionError::message(error)),
                    );
                }
            }
        }
        Command::SelectPlugin {
            plugin_id,
            plugin_path,
        } => {
            if settings.plugin_override.is_some() {
                tracing::warn!(target: "corsax", "ignoring plugin selection while a development override is active");
                return false;
            }
            settings.plugin_path = Some(plugin_path);
            settings.selected_plugin_id = Some(plugin_id);
            settings.selected_location = None;
            persist_last_used(settings);
        }
        Command::SelectLocation {
            plugin_path,
            selection,
        } => {
            if settings.plugin_override.is_some() {
                tracing::warn!(target: "corsax", "ignoring location selection while a development override is active");
                return false;
            }
            settings.plugin_path = Some(plugin_path);
            settings.selected_plugin_id = Some(selection.plugin_id.clone());
            settings.selected_location = Some(selection);
            persist_last_used(settings);
        }
        Command::Locations {
            request_id,
            plugin_path,
        } => {
            super::settings::handle_locations(request_id, plugin_path, settings, state, events);
        }
        Command::ClearPlugin => {
            if settings.plugin_override.is_some() {
                tracing::warn!(target: "corsax", "ignoring clear plugin while a development override is active");
                return false;
            }
            settings.plugin_path = None;
            settings.selected_plugin_id = None;
            settings.selected_location = None;
            persist_last_used(settings);
        }
        Command::PluginMetadata {
            request_id,
            plugin_path,
        } => {
            super::settings::handle_metadata(request_id, plugin_path, state, events);
        }
        Command::PluginAction {
            request_id,
            plugin_path,
            params,
        } => {
            super::settings::handle_action(request_id, plugin_path, params, state, events);
        }
        Command::SetMode(mode) => {
            if settings.mode_override.is_some() {
                tracing::warn!(target: "corsax", "ignoring mode selection while --mode is explicit");
                return false;
            }
            let current = settings.effective_mode();
            let connected = state.active.is_some();
            match plan_mode_switch(current, mode, connected, settings.allow_live_mode_switch()) {
                ModeSwitchDecision::NoChange => {}
                ModeSwitchDecision::Apply => {
                    settings.mode = mode;
                    persist_last_used(settings);
                    settings
                        .logs
                        .log_host(LogLevel::Info, format!("routing mode set to {mode}"));
                }
                ModeSwitchDecision::Rejected => {
                    tracing::warn!(
                        target: "corsax",
                        "live mode switch is disabled; disconnect before switching from {current} to {mode}"
                    );
                    settings.logs.log_host(
                        LogLevel::Warn,
                        format!(
                            "mode switch from {current} to {mode} blocked while connected; allow_live_mode_switch is false"
                        ),
                    );
                }
                ModeSwitchDecision::Restart => {
                    tracing::info!(
                        target: "corsax",
                        "restarting active connection for live mode switch from {current} to {mode}"
                    );
                    settings.logs.log_host(
                        LogLevel::Info,
                        format!(
                            "restarting active connection for mode switch from {current} to {mode}"
                        ),
                    );
                    if let Err(error) = stop_connection(&mut state.active) {
                        let detail =
                            format!("could not restart connection for mode switch: {error}");
                        tracing::error!(target: "corsax", "{detail}");
                        settings.logs.log_host(LogLevel::Error, &detail);
                        state.user_intent_connected = false;
                        state.reconnect.cancel();
                        send_status(
                            events,
                            ConnectionStatus::Error,
                            Some(ConnectionError::message(detail)),
                        );
                        return false;
                    }
                    settings.mode = mode;
                    persist_last_used(settings);
                    state.reconnect.cancel();
                    state.user_intent_connected = false;
                    send_status(events, ConnectionStatus::Connecting, None);
                    match connect(settings) {
                        Ok((connection, details)) => {
                            install_connected(
                                settings,
                                state,
                                events,
                                connection,
                                details,
                                "mode-switch connection restarted",
                            );
                        }
                        Err(detail) => {
                            tracing::error!(target: "corsax", "{detail}");
                            settings.logs.log_host(
                                LogLevel::Error,
                                format!("mode-switch restart failed: {detail}"),
                            );
                            send_status(events, ConnectionStatus::Error, Some(detail));
                        }
                    }
                }
            }
        }
        Command::Quit => {
            state.user_intent_connected = false;
            state.reconnect.cancel();
            return true;
        }
    }
    false
}

pub(super) fn install_connected(
    settings: &mut WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
    connection: ActiveConnection,
    details: ConnectionDetails,
    message: &str,
) {
    state.active = Some(connection);
    state.user_intent_connected = true;
    state.reconnect.reset();
    settings.telemetry.on_connected(&details, Instant::now());
    send_status(events, ConnectionStatus::Connected, None);
    tracing::info!(
        target: "corsax",
        socks5_addr = %details.socks5_addr,
        mode = %settings.effective_mode(),
        "{message}"
    );
    settings.logs.log_host(
        LogLevel::Info,
        format!(
            "{message}: plugin {} mode {} at {}",
            details.plugin_name.as_deref().unwrap_or("unknown"),
            settings.effective_mode(),
            details.socks5_addr
        ),
    );
}

pub(super) fn send_status(
    events: &Sender<WorkerEvent>,
    status: ConnectionStatus,
    error: Option<ConnectionError>,
) {
    let (detail, netd_connection) = match error {
        Some(ConnectionError {
            detail,
            netd_connection,
        }) => (Some(detail), netd_connection),
        None => (None, None),
    };
    let _ = events.send(WorkerEvent::Status {
        status,
        detail,
        netd_connection,
    });
}
