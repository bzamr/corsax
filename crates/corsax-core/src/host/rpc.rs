//! Newline-delimited JSON-RPC reading, output forwarding, and log hooks.

use std::io::{self, BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use corsax_plugin_sdk::{LogLevel, LogParams, METHOD_LOG};
use jsonrpc_lite::JsonRpc;
use serde_json::Value;

use crate::error::HostError;

use super::runtime::RpcEvent;
use super::{LOG_TARGET, PluginLogHook};

const MAX_RPC_LINE_BYTES: usize = 1024 * 1024;
const MAX_OUTPUT_LINE_BYTES: usize = 64 * 1024;

fn emit_log(level: tracing::Level, message: std::fmt::Arguments<'_>) {
    match level {
        tracing::Level::ERROR => tracing::error!(target: LOG_TARGET, "{message}"),
        tracing::Level::WARN => tracing::warn!(target: LOG_TARGET, "{message}"),
        tracing::Level::INFO => tracing::info!(target: LOG_TARGET, "{message}"),
        tracing::Level::DEBUG => tracing::debug!(target: LOG_TARGET, "{message}"),
        tracing::Level::TRACE => tracing::trace!(target: LOG_TARGET, "{message}"),
    }
}

pub(super) fn recv_event(
    receiver: &Receiver<RpcEvent>,
    deadline: Instant,
    operation: &'static str,
) -> Result<RpcEvent, HostError> {
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return Err(HostError::Timeout { operation });
    };
    if remaining.is_zero() {
        return Err(HostError::Timeout { operation });
    }
    match receiver.recv_timeout(remaining) {
        Ok(event) => Ok(event),
        Err(RecvTimeoutError::Timeout) => Err(HostError::Timeout { operation }),
        Err(RecvTimeoutError::Disconnected) => Ok(RpcEvent::Disconnected),
    }
}

fn start_rpc_thread(name: String, f: impl FnOnce() + Send + 'static) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name(name).spawn(f)
}

pub(super) fn spawn_output_thread<R: io::Read + Send + 'static>(
    reader: R,
    plugin_id: String,
    stream_name: &'static str,
    level: tracing::Level,
    log_hook: Option<PluginLogHook>,
) -> Result<JoinHandle<()>, HostError> {
    let thread_name = format!("corsax-{stream_name}-{plugin_id}");
    start_rpc_thread(thread_name, move || {
        forward_output(reader, &plugin_id, stream_name, level, log_hook)
    })
    .map_err(|source| HostError::Io {
        context: "spawning plugin output thread",
        source,
    })
}

fn forward_output<R: io::Read>(
    reader: R,
    plugin_id: &str,
    stream_name: &str,
    level: tracing::Level,
    log_hook: Option<PluginLogHook>,
) {
    let mut reader = BufReader::new(reader);
    let mut buffer = Vec::new();
    let log_level = if level == tracing::Level::WARN {
        LogLevel::Warn
    } else {
        LogLevel::Info
    };
    loop {
        match read_line_limited(&mut reader, &mut buffer, MAX_OUTPUT_LINE_BYTES) {
            Ok(LineOutcome::Eof) => break,
            Ok(LineOutcome::Line) => {
                trim_line_end(&mut buffer);
                if buffer.is_empty() {
                    continue;
                }
                let line = String::from_utf8_lossy(&buffer);
                emit_log(
                    level,
                    format_args!("plugin {plugin_id} {stream_name}: {line}"),
                );
                if let Some(hook) = log_hook.as_ref() {
                    hook(plugin_id, log_level, &format!("{stream_name}: {line}"));
                }
            }
            Ok(LineOutcome::TooLong) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "plugin {plugin_id} {stream_name} line exceeded {MAX_OUTPUT_LINE_BYTES} bytes; discarded"
                );
            }
            Err(error) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "failed reading plugin {plugin_id} {stream_name}: {error}"
                );
                break;
            }
        }
    }
}

pub(super) fn read_rpc_messages(
    stream: UnixStream,
    sender: Sender<RpcEvent>,
    plugin_id: &str,
    log_hook: Option<PluginLogHook>,
) {
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    loop {
        match read_line_limited(&mut reader, &mut line, MAX_RPC_LINE_BYTES) {
            Ok(LineOutcome::Eof) => break,
            Ok(LineOutcome::Line) => {
                trim_line_end(&mut line);
                if line.is_empty() {
                    continue;
                }
                let line = match std::str::from_utf8(&line) {
                    Ok(line) => line,
                    Err(error) => {
                        tracing::warn!(
                            target: LOG_TARGET,
                            "plugin {plugin_id} sent a line that is not valid UTF-8: {error}"
                        );
                        continue;
                    }
                };
                handle_incoming_line(line, plugin_id, &sender, log_hook.as_ref());
            }
            Ok(LineOutcome::TooLong) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "plugin {plugin_id} control message exceeded {MAX_RPC_LINE_BYTES} bytes; closing control connection"
                );
                break;
            }
            Err(error) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "plugin {plugin_id} control socket read error: {error}"
                );
                break;
            }
        }
    }
    let _ = sender.send(RpcEvent::Disconnected);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineOutcome {
    Eof,
    Line,
    TooLong,
}

/// Reads one newline-terminated line without buffering more than `limit` bytes.
fn read_line_limited<R: BufRead>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
    limit: usize,
) -> io::Result<LineOutcome> {
    buffer.clear();
    let mut too_long = false;
    let mut saw_any = false;
    loop {
        let (consumed, has_newline) = {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                if too_long {
                    return Ok(LineOutcome::TooLong);
                }
                return Ok(if saw_any {
                    LineOutcome::Line
                } else {
                    LineOutcome::Eof
                });
            }
            let consumed = available
                .iter()
                .position(|&byte| byte == b'\n')
                .map_or(available.len(), |index| index + 1);
            let has_newline = available[consumed - 1] == b'\n';
            saw_any = true;
            if !too_long {
                if buffer.len().saturating_add(consumed) <= limit {
                    buffer.extend_from_slice(&available[..consumed]);
                } else {
                    too_long = true;
                    buffer.clear();
                }
            }
            (consumed, has_newline)
        };
        reader.consume(consumed);
        if has_newline {
            return Ok(if too_long {
                LineOutcome::TooLong
            } else {
                LineOutcome::Line
            });
        }
    }
}

fn trim_line_end(buffer: &mut Vec<u8>) {
    while matches!(buffer.last(), Some(b'\n' | b'\r')) {
        buffer.pop();
    }
}

fn handle_incoming_line(
    line: &str,
    plugin_id: &str,
    sender: &Sender<RpcEvent>,
    log_hook: Option<&PluginLogHook>,
) {
    let message = match JsonRpc::parse(line) {
        Ok(message) => message,
        Err(error) => {
            tracing::warn!(
                target: LOG_TARGET,
                "plugin {plugin_id} sent invalid JSON-RPC message: {error}"
            );
            return;
        }
    };
    if message.get_version() != Some("2.0") {
        tracing::warn!(
            target: LOG_TARGET,
            "plugin {plugin_id} sent a message with unsupported JSON-RPC version"
        );
        return;
    }

    match message {
        JsonRpc::Notification(notification) => {
            if notification.method == METHOD_LOG {
                let params_value = match notification.params {
                    Some(params) => Value::from(params),
                    None => Value::Null,
                };
                match serde_json::from_value::<LogParams>(params_value) {
                    Ok(params) => log_plugin_message(plugin_id, &params, log_hook),
                    Err(error) => tracing::warn!(
                        target: LOG_TARGET,
                        "plugin {plugin_id} sent invalid log notification: {error}"
                    ),
                }
            } else {
                tracing::warn!(
                    target: LOG_TARGET,
                    "plugin {plugin_id} sent unknown notification `{}`",
                    notification.method
                );
            }
        }
        JsonRpc::Request(request) => {
            tracing::warn!(
                target: LOG_TARGET,
                "plugin {plugin_id} sent unexpected request `{}`",
                request.method
            );
        }
        response @ (JsonRpc::Success(_) | JsonRpc::Error(_)) => {
            let _ = sender.send(RpcEvent::Message(response));
        }
    }
}

fn log_plugin_message(plugin_id: &str, params: &LogParams, log_hook: Option<&PluginLogHook>) {
    let level = match params.level {
        LogLevel::Debug => tracing::Level::DEBUG,
        LogLevel::Info => tracing::Level::INFO,
        LogLevel::Warn => tracing::Level::WARN,
        LogLevel::Error => tracing::Level::ERROR,
        _ => tracing::Level::INFO,
    };
    emit_log(
        level,
        format_args!("plugin {plugin_id}: {}", params.message),
    );
    if let Some(hook) = log_hook {
        hook(plugin_id, params.level, &params.message);
    }
}
