//! Forwarding of unsolicited plugin output to the event bus: the
//! stdout pump, notification decoding, and log publishing.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use corsax_domain::{LogEvent, LogLevel};
use corsax_plugin_sdk::{JsonRpcNotification, JsonRpcResponse, PluginNotification};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::ChildStdout;
use tokio::sync::mpsc;

use crate::events::{CorsaxEvent, EventBus};

use super::telemetry::TelemetryTotals;

/// Pumps one plugin's stdout: responses go to the `call` loop over
/// `responses`, notifications and uninterpretable lines become log and
/// telemetry events on the bus.
pub(super) async fn pump_plugin_stdout(
    stdout: ChildStdout,
    hop_id: String,
    event_bus: EventBus,
    responses: mpsc::UnboundedSender<JsonRpcResponse>,
    ready_addrs: mpsc::UnboundedSender<SocketAddr>,
    expected_exit: Arc<AtomicBool>,
) {
    let mut lines = BufReader::new(stdout).lines();
    let mut totals = TelemetryTotals::new();

    'pump: loop {
        let line = match lines.next_line().await {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(error) => {
                tracing::warn!(
                    hop_id = hop_id.as_str(),
                    error = %error,
                    "failed reading plugin stdout"
                );
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(response) = serde_json::from_str::<JsonRpcResponse>(&line) {
            if responses.send(response).is_err() {
                // The orchestrator side is gone; there is nobody to
                // deliver responses or events to.
                break 'pump;
            }
            continue;
        }

        if let Ok(frame) = serde_json::from_str::<JsonRpcNotification>(&line) {
            if let Some(ready_addr) = forward_notification(&frame, &hop_id, &event_bus, &mut totals)
            {
                // The receiving hop may already be gone (rolled back,
                // disconnected, or past its one startup drain); the
                // event-bus log above still records the address, so a
                // dead channel only drops the copy the startup path
                // would have consumed.
                let _delivered = ready_addrs.send(ready_addr);
            }
            continue;
        }

        tracing::warn!(
            hop_id = hop_id.as_str(),
            output = line.as_str(),
            "ignoring unparseable plugin output"
        );
        publish_log(
            &event_bus,
            &hop_id,
            LogLevel::Warn,
            format!("unparseable output from plugin: {line}"),
        );
    }

    if !expected_exit.load(Ordering::SeqCst) {
        publish_log(
            &event_bus,
            &hop_id,
            LogLevel::Error,
            "plugin process exited unexpectedly".to_owned(),
        );
    }
}

/// Forwards one plugin notification to the event bus, returning the
/// validated listen address when the notification is a usable
/// `Ready`: a loopback address with a nonzero port, or an unspecified
/// address rewritten to loopback (chain endpoints never leave this
/// host, matching the allocated-address invariant).
fn forward_notification(
    frame: &JsonRpcNotification,
    hop_id: &str,
    event_bus: &EventBus,
    totals: &mut TelemetryTotals,
) -> Option<SocketAddr> {
    match notification_from(frame) {
        Some(PluginNotification::Ready { listen_addr }) => {
            publish_log(
                event_bus,
                hop_id,
                LogLevel::Info,
                format!("plugin ready at {listen_addr}"),
            );
            match listen_addr.parse::<SocketAddr>() {
                Ok(addr) if addr.port() != 0 && addr.ip().is_loopback() => Some(addr),
                Ok(addr) if addr.port() != 0 && addr.ip().is_unspecified() => Some(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port()),
                ),
                Ok(addr) => {
                    tracing::warn!(
                        hop_id,
                        listen_addr = listen_addr.as_str(),
                        parsed = %addr,
                        "ignoring plugin ready address that is not a usable loopback endpoint"
                    );
                    None
                }
                Err(error) => {
                    tracing::warn!(
                        hop_id,
                        listen_addr = listen_addr.as_str(),
                        error = %error,
                        "ignoring unparseable plugin ready address"
                    );
                    None
                }
            }
        }
        Some(PluginNotification::Log { level, message }) => {
            publish_log(event_bus, hop_id, parse_log_level(&level), message);
            None
        }
        Some(PluginNotification::Telemetry {
            rx_bytes_per_sec,
            tx_bytes_per_sec,
        }) => {
            let snapshot = totals.record(rx_bytes_per_sec, tx_bytes_per_sec);
            let _delivered = event_bus.publish(CorsaxEvent::Telemetry(snapshot));
            None
        }
        Some(PluginNotification::Error { message }) => {
            publish_log(event_bus, hop_id, LogLevel::Error, message);
            None
        }
        Some(_) | None => {
            tracing::warn!(
                hop_id,
                method = frame.method.as_str(),
                "ignoring unrecognised plugin notification"
            );
            publish_log(
                event_bus,
                hop_id,
                LogLevel::Warn,
                format!(
                    "ignoring unrecognised plugin notification: {}",
                    frame.method
                ),
            );
            None
        }
    }
}

/// Accepts both notification shapes described in the module documentation.
fn notification_from(frame: &JsonRpcNotification) -> Option<PluginNotification> {
    if frame.method == "plugin_notification" {
        serde_json::from_value(frame.params.clone()).ok()
    } else {
        let mut wrapped = serde_json::Map::new();
        wrapped.insert(frame.method.clone(), frame.params.clone());
        serde_json::from_value(serde_json::Value::Object(wrapped)).ok()
    }
}

/// Publishes one log event targeted at `hop_id`.
fn publish_log(event_bus: &EventBus, hop_id: &str, level: LogLevel, message: String) {
    let mut event = LogEvent::default();
    event.timestamp_unix_ms = now_unix_ms();
    event.level = level;
    hop_id.clone_into(&mut event.target);
    event.message = message;
    let _delivered = event_bus.publish(CorsaxEvent::Log(event));
}

/// Maps a plugin-supplied level name onto [`LogLevel`], defaulting to
/// [`LogLevel::Info`].
fn parse_log_level(level: &str) -> LogLevel {
    match level.to_ascii_lowercase().as_str() {
        "trace" => LogLevel::Trace,
        "debug" => LogLevel::Debug,
        "warn" | "warning" => LogLevel::Warn,
        "error" => LogLevel::Error,
        _ => LogLevel::Info,
    }
}

/// Current Unix time in milliseconds, saturating at [`u64::MAX`].
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}
