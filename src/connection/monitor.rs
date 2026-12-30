//! Connection monitoring and automatic reconnect decisions.

#[cfg(unix)]
use std::sync::mpsc::Sender;
#[cfg(target_os = "android")]
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

#[cfg(unix)]
use corsax_core::PluginState;
#[cfg(unix)]
use corsax_storage::logging::LogLevel;

use crate::netd::ConnectionError;

use super::commands::{install_connected, send_status};
use super::platform::connect;
use super::session::stop_connection;
use super::{ConnectionStatus, WorkerEvent, WorkerSettings, WorkerState};

#[cfg(target_os = "android")]
const ANDROID_STATUS_POLL_INTERVAL: Duration = Duration::from_secs(1);

#[cfg(all(unix, not(target_os = "android")))]
pub(super) fn monitor_connection(
    settings: &mut WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
) {
    let Some(current) = state.active.as_ref() else {
        return;
    };
    if current.host.state() != PluginState::Error {
        return;
    }
    let detail = current
        .host
        .last_error()
        .unwrap_or_else(|| "plugin entered error state".to_owned());
    handle_unexpected_disconnect(settings, state, events, detail);
}

#[cfg(target_os = "android")]
pub(super) fn monitor_connection(
    settings: &mut WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
) {
    let Some(current) = state.active.as_mut() else {
        return;
    };
    if current.host.state() != PluginState::Error
        && current.last_status_poll.elapsed() >= ANDROID_STATUS_POLL_INTERVAL
    {
        current.last_status_poll = Instant::now();
        if let Err(error) = current.host.poll_status() {
            tracing::warn!(
                target: "corsax",
                "Android plugin status poll failed: {error}"
            );
        }
    }
    if current.host.state() != PluginState::Error {
        return;
    }
    let detail = current
        .host
        .last_error()
        .unwrap_or_else(|| "plugin entered error state".to_owned());
    handle_unexpected_disconnect(settings, state, events, detail);
}

#[cfg(unix)]
fn handle_unexpected_disconnect(
    settings: &mut WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
    detail: String,
) {
    if let Err(error) = stop_connection(&mut state.active) {
        tracing::warn!(target: "corsax", "plugin error cleanup failed: {error}");
        settings.logs.log_host(
            LogLevel::Warn,
            format!("plugin error cleanup failed: {error}"),
        );
    }
    tracing::error!(target: "corsax", "{detail}");
    settings.logs.log_host(
        LogLevel::Error,
        format!("plugin disconnected unexpectedly: {detail}"),
    );

    if state.user_intent_connected
        && settings.auto_reconnect_enabled()
        && let Some(delay) = state.reconnect.schedule(Instant::now())
    {
        let attempt = state.reconnect.attempts();
        let max = state.reconnect.max_attempts();
        tracing::warn!(
            target: "corsax",
            "scheduling automatic reconnect attempt {attempt}/{max} in {} ms",
            delay.as_millis()
        );
        settings.logs.log_host(
            LogLevel::Warn,
            format!(
                "unexpected disconnect; reconnecting attempt {attempt}/{max} in {} ms",
                delay.as_millis()
            ),
        );
        send_status(events, ConnectionStatus::Connecting, None);
        return;
    }

    state.user_intent_connected = false;
    state.reconnect.cancel();
    send_status(
        events,
        ConnectionStatus::Error,
        Some(ConnectionError::message(detail)),
    );
}

#[cfg(unix)]
pub(super) fn tick_reconnect(
    settings: &mut WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
) {
    if state.active.is_some() || !state.reconnect.is_pending() {
        return;
    }
    if !state.reconnect.take_if_due(Instant::now()) {
        return;
    }
    if !state.user_intent_connected || !settings.auto_reconnect_enabled() {
        state.user_intent_connected = false;
        state.reconnect.cancel();
        return;
    }

    let attempt = state.reconnect.attempts();
    let max = state.reconnect.max_attempts();
    tracing::info!(target: "corsax", "automatic reconnect attempt {attempt}/{max}");
    settings.logs.log_host(
        LogLevel::Info,
        format!("automatic reconnect attempt {attempt}/{max}"),
    );
    send_status(events, ConnectionStatus::Connecting, None);
    match connect(settings) {
        Ok((connection, details)) => {
            install_connected(
                settings,
                state,
                events,
                connection,
                details,
                "automatic reconnect succeeded",
            );
        }
        Err(detail) => {
            tracing::error!(target: "corsax", "{detail}");
            settings.logs.log_host(
                LogLevel::Error,
                format!("automatic reconnect attempt {attempt}/{max} failed: {detail}"),
            );
            if settings.auto_reconnect_enabled()
                && let Some(delay) = state.reconnect.schedule(Instant::now())
            {
                let next = state.reconnect.attempts();
                tracing::warn!(
                    target: "corsax",
                    "next automatic reconnect attempt {next}/{max} in {} ms",
                    delay.as_millis()
                );
                settings.logs.log_host(
                    LogLevel::Warn,
                    format!(
                        "next automatic reconnect attempt {next}/{max} in {} ms",
                        delay.as_millis()
                    ),
                );
                send_status(events, ConnectionStatus::Connecting, None);
                return;
            }
            state.user_intent_connected = false;
            state.reconnect.cancel();
            send_status(events, ConnectionStatus::Error, Some(detail));
        }
    }
}

#[cfg(not(unix))]
pub(super) fn tick_reconnect(
    _settings: &mut WorkerSettings,
    _state: &mut WorkerState,
    _events: &Sender<WorkerEvent>,
) {
}

#[cfg(not(unix))]
pub(super) fn monitor_connection(
    _settings: &mut WorkerSettings,
    _state: &mut WorkerState,
    _events: &Sender<WorkerEvent>,
) {
}
