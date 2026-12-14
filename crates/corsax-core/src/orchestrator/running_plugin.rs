//! One running plugin child process: its request/response exchange,
//! startup spawn, and shutdown.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use corsax_domain::HopConfig;
use corsax_plugin_sdk::{
    JsonRpcRequest, JsonRpcResponse, JsonRpcResult, PluginRequest, PluginResponse,
};
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use crate::events::EventBus;

use super::notifications::pump_plugin_stdout;
use super::{HopCommand, OrchestratorError};

/// How long a single plugin request may take before it times out.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait for a plugin process to exit before killing it.
const EXIT_TIMEOUT: Duration = Duration::from_secs(2);

/// A plugin child process under orchestration.
pub(super) struct RunningPlugin {
    pub(super) hop_id: String,
    process: Child,
    stdin: ChildStdin,
    responses: mpsc::UnboundedReceiver<JsonRpcResponse>,
    ready_addrs: Option<mpsc::UnboundedReceiver<SocketAddr>>,
    reader_task: JoinHandle<()>,
    expected_exit: Arc<AtomicBool>,
    next_request_id: u64,
}

impl Drop for RunningPlugin {
    fn drop(&mut self) {
        // The process itself is killed by `kill_on_drop(true)` when the
        // `Child` field drops; stop the stdout pump alongside it.
        self.reader_task.abort();
    }
}

impl RunningPlugin {
    /// Sends one JSON-RPC request and awaits the response with a matching
    /// id. Notifications arriving meanwhile are pumped to the event bus by
    /// the reader task and never reach this loop.
    pub(super) async fn call(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<PluginResponse, OrchestratorError> {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);

        let request = JsonRpcRequest::new(request_id, method, params);
        let mut line =
            serde_json::to_string(&request).map_err(|source| OrchestratorError::Serialization {
                hop_id: self.hop_id.clone(),
                source,
            })?;
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|source| OrchestratorError::Io {
                hop_id: self.hop_id.clone(),
                source,
            })?;
        self.stdin
            .flush()
            .await
            .map_err(|source| OrchestratorError::Io {
                hop_id: self.hop_id.clone(),
                source,
            })?;

        let deadline = Instant::now() + REQUEST_TIMEOUT;
        loop {
            let response = match timeout_at(deadline, self.responses.recv()).await {
                Ok(Some(response)) => response,
                Ok(None) => {
                    return Err(OrchestratorError::PluginExited {
                        hop_id: self.hop_id.clone(),
                    });
                }
                Err(_elapsed) => {
                    return Err(OrchestratorError::RequestTimeout {
                        hop_id: self.hop_id.clone(),
                        method: method.to_owned(),
                    });
                }
            };
            if response.id != request_id {
                tracing::warn!(
                    hop_id = self.hop_id.as_str(),
                    expected = request_id,
                    received = response.id,
                    "ignoring plugin response with unexpected id"
                );
                continue;
            }
            return match response.payload {
                JsonRpcResult::Result { result } => {
                    let parsed = parse_plugin_response(result);
                    match parsed {
                        PluginResponse::Ok { .. } => Ok(parsed),
                        PluginResponse::Err { code, message } => {
                            Err(OrchestratorError::PluginError {
                                hop_id: self.hop_id.clone(),
                                code,
                                message,
                            })
                        }
                        _ => Err(OrchestratorError::PluginError {
                            hop_id: self.hop_id.clone(),
                            code: -32603,
                            message: "unknown plugin response".to_owned(),
                        }),
                    }
                }
                JsonRpcResult::Error { error } => Err(OrchestratorError::PluginError {
                    hop_id: self.hop_id.clone(),
                    code: error.code,
                    message: error.message,
                }),
                _ => Err(OrchestratorError::PluginError {
                    hop_id: self.hop_id.clone(),
                    code: -32603,
                    message: "unknown plugin response".to_owned(),
                }),
            };
        }
    }

    /// Asks the plugin whether it is alive and responsive.
    pub(super) async fn health_check(&mut self) -> Result<(), OrchestratorError> {
        let params = serde_json::to_value(PluginRequest::HealthCheck).map_err(|source| {
            OrchestratorError::Serialization {
                hop_id: self.hop_id.clone(),
                source,
            }
        })?;
        self.call("health_check", params).await?;
        Ok(())
    }

    /// Forwards a socket-protection request for raw descriptor `fd`,
    /// interpreted in this plugin process's descriptor table.
    pub(super) async fn protect_socket(&mut self, fd: i32) -> Result<(), OrchestratorError> {
        let params =
            serde_json::to_value(PluginRequest::ProtectSocket { fd }).map_err(|source| {
                OrchestratorError::Serialization {
                    hop_id: self.hop_id.clone(),
                    source,
                }
            })?;
        self.call("protect_socket", params).await?;
        Ok(())
    }

    /// Discards any `Ready` addresses queued so far (e.g. reported
    /// during `initialize`), keeping the receiver for the `start`
    /// exchange that follows.
    pub(super) fn discard_ready_addrs(&mut self) {
        if let Some(receiver) = &mut self.ready_addrs {
            while receiver.try_recv().is_ok() {}
        }
    }

    /// Takes the `Ready` receiver, drains it, and returns the most
    /// recent address reported during the `start` exchange. The
    /// receiver is dropped on return: the pump's later sends fail and
    /// are ignored (the notifications still reach the event bus as
    /// logs), so a plugin re-emitting `Ready` for the life of the
    /// connection cannot grow an undrained queue.
    pub(super) fn take_ready_addr(&mut self) -> Option<SocketAddr> {
        let mut receiver = self.ready_addrs.take()?;
        let mut latest = None;
        while let Ok(addr) = receiver.try_recv() {
            latest = Some(addr);
        }
        latest
    }

    /// Asks the plugin to stop, then terminates the process if it does not
    /// exit promptly.
    pub(super) async fn shutdown(mut self) -> Result<(), OrchestratorError> {
        self.expected_exit.store(true, Ordering::SeqCst);

        let stop_params = serde_json::to_value(PluginRequest::Stop).map_err(|source| {
            OrchestratorError::Serialization {
                hop_id: self.hop_id.clone(),
                source,
            }
        })?;
        if let Err(error) = self.call("stop", stop_params).await {
            tracing::warn!(
                hop_id = self.hop_id.as_str(),
                error = %error,
                "plugin stop request failed; terminating its process"
            );
        }

        match timeout_at(Instant::now() + EXIT_TIMEOUT, self.process.wait()).await {
            Ok(Ok(_status)) => Ok(()),
            Ok(Err(source)) => Err(OrchestratorError::Io {
                hop_id: self.hop_id.clone(),
                source,
            }),
            Err(_elapsed) => {
                tracing::warn!(
                    hop_id = self.hop_id.as_str(),
                    "plugin process did not exit after stop; killing it"
                );
                self.terminate().await
            }
        }
    }

    /// Kills the process and waits for it to be reaped.
    async fn terminate(&mut self) -> Result<(), OrchestratorError> {
        if let Err(error) = self.process.kill().await {
            tracing::warn!(
                hop_id = self.hop_id.as_str(),
                error = %error,
                "failed to kill plugin process"
            );
        }
        match timeout_at(Instant::now() + EXIT_TIMEOUT, self.process.wait()).await {
            Ok(Ok(_status)) => Ok(()),
            Ok(Err(source)) => Err(OrchestratorError::Io {
                hop_id: self.hop_id.clone(),
                source,
            }),
            Err(_elapsed) => Err(OrchestratorError::Io {
                hop_id: self.hop_id.clone(),
                source: io::Error::new(
                    io::ErrorKind::TimedOut,
                    "plugin process did not exit after being killed",
                ),
            }),
        }
    }
}

/// Decodes a response `result` value. Plugins following the SDK return a
/// [`PluginResponse`]; anything else is treated as an opaque success
/// payload so a permissive plugin does not fail the whole chain.
fn parse_plugin_response(result: Value) -> PluginResponse {
    if let Ok(parsed) = serde_json::from_value::<PluginResponse>(result.clone()) {
        return parsed;
    }
    let payload = if result.is_null() { None } else { Some(result) };
    PluginResponse::Ok { payload }
}

/// Creates the hop's data directory, spawns its plugin process with piped
/// stdio, and starts the stdout pump task for it.
pub(super) async fn spawn_plugin(
    hop: &HopConfig,
    command: &HopCommand,
    data_dir: &Path,
    event_bus: &EventBus,
) -> Result<(RunningPlugin, PathBuf), OrchestratorError> {
    let plugin_data_dir = data_dir.join(&hop.hop_id);
    tokio::fs::create_dir_all(&plugin_data_dir)
        .await
        .map_err(|source| OrchestratorError::Io {
            hop_id: hop.hop_id.clone(),
            source,
        })?;

    let mut process_command = Command::new(&command.program);
    process_command
        .args(&command.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    for (key, value) in &command.env {
        process_command.env(key, value);
    }
    let mut process = process_command
        .spawn()
        .map_err(|source| OrchestratorError::Spawn {
            hop_id: hop.hop_id.clone(),
            source,
        })?;
    let stdin = process
        .stdin
        .take()
        .ok_or_else(|| OrchestratorError::MissingStdio {
            hop_id: hop.hop_id.clone(),
        })?;
    let stdout = process
        .stdout
        .take()
        .ok_or_else(|| OrchestratorError::MissingStdio {
            hop_id: hop.hop_id.clone(),
        })?;

    let (response_tx, response_rx) = mpsc::unbounded_channel();
    let (ready_tx, ready_rx) = mpsc::unbounded_channel();
    let expected_exit = Arc::new(AtomicBool::new(false));
    let reader_task = tokio::spawn(pump_plugin_stdout(
        stdout,
        hop.hop_id.clone(),
        event_bus.clone(),
        response_tx,
        ready_tx,
        Arc::clone(&expected_exit),
    ));

    let plugin = RunningPlugin {
        hop_id: hop.hop_id.clone(),
        process,
        stdin,
        responses: response_rx,
        ready_addrs: Some(ready_rx),
        reader_task,
        expected_exit,
        next_request_id: 1,
    };
    Ok((plugin, plugin_data_dir))
}
