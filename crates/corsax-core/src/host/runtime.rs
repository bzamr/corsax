//! Owned plugin process runtime and its reader/monitor/output threads.

use std::io::Write;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::process::{Child, ChildStderr, ChildStdout};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use jsonrpc_lite::{Id, JsonRpc, Params};
use serde_json::Value;

use crate::error::HostError;

use super::process::{describe_exit, kill_child_if_running, monitor_child, reap_child_until};
use super::rpc::{read_rpc_messages, recv_event, spawn_output_thread};
use super::shared::Shared;
use super::socket::SocketFile;
use super::{
    FORCE_KILL_WAIT, LOG_TARGET, MONITOR_POLL_INTERVAL, OUTPUT_DRAIN_TIMEOUT, PluginLogHook,
};

pub(super) struct Runtime {
    pub(super) writer: Option<UnixStream>,
    pub(super) receiver: Option<Receiver<RpcEvent>>,
    pub(super) reader_thread: Option<JoinHandle<()>>,
    pub(super) monitor_thread: Option<JoinHandle<()>>,
    pub(super) output_threads: Vec<JoinHandle<()>>,
    pub(super) child: Arc<Mutex<Child>>,
    pub(super) socket: SocketFile,
    pub(super) shared: Arc<Shared>,
    pub(super) plugin_id: String,
    pub(super) next_id: i64,
    pub(super) log_hook: Option<PluginLogHook>,
}

#[derive(Debug)]
pub(super) enum RpcEvent {
    Message(JsonRpc),
    Disconnected,
}

impl Runtime {
    pub(super) fn call(
        &mut self,
        method: &'static str,
        params: Params,
        deadline: Instant,
    ) -> Result<Value, HostError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = JsonRpc::request_with_params(id, method, params);
        let mut line = serde_json::to_string(&request)
            .map_err(|source| HostError::Serialize { method, source })?;
        line.push('\n');

        {
            let Some(writer) = self.writer.as_mut() else {
                return Err(HostError::Disconnected {
                    reason: "control connection is not open".to_owned(),
                });
            };
            writer
                .write_all(line.as_bytes())
                .map_err(|source| HostError::Io {
                    context: "writing JSON-RPC request",
                    source,
                })?;
            writer.flush().map_err(|source| HostError::Io {
                context: "flushing JSON-RPC request",
                source,
            })?;
        }

        let Some(receiver) = self.receiver.as_ref() else {
            return Err(HostError::Disconnected {
                reason: "control connection reader is not open".to_owned(),
            });
        };
        loop {
            let event = recv_event(receiver, deadline, method)?;
            match event {
                RpcEvent::Disconnected => {
                    let reason = self
                        .shared
                        .exit_reason()
                        .unwrap_or_else(|| "connection closed by plugin".to_owned());
                    return Err(HostError::Disconnected { reason });
                }
                RpcEvent::Message(message) => {
                    if message.get_id() != Some(Id::Num(id)) {
                        tracing::warn!(
                            target: LOG_TARGET,
                            "plugin {} sent a response with an unexpected id",
                            self.plugin_id
                        );
                        continue;
                    }
                    if let Some(result) = message.get_result() {
                        return Ok(result.clone());
                    }
                    if let Some(error) = message.get_error() {
                        return Err(HostError::Rpc {
                            code: error.code,
                            message: error.message.clone(),
                        });
                    }
                    tracing::warn!(
                        target: LOG_TARGET,
                        "plugin {} sent a malformed response",
                        self.plugin_id
                    );
                }
            }
        }
    }

    pub(super) fn spawn_output_forwarders(
        &mut self,
        stdout: Option<ChildStdout>,
        stderr: Option<ChildStderr>,
    ) -> Result<(), HostError> {
        if let Some(stdout) = stdout {
            let handle = spawn_output_thread(
                stdout,
                self.plugin_id.clone(),
                "stdout",
                tracing::Level::INFO,
                self.log_hook.clone(),
            )?;
            self.output_threads.push(handle);
        }
        if let Some(stderr) = stderr {
            let handle = spawn_output_thread(
                stderr,
                self.plugin_id.clone(),
                "stderr",
                tracing::Level::WARN,
                self.log_hook.clone(),
            )?;
            self.output_threads.push(handle);
        }
        Ok(())
    }

    pub(super) fn spawn_monitor(&mut self) -> Result<(), HostError> {
        let shared = Arc::clone(&self.shared);
        let child = Arc::clone(&self.child);
        let socket_path = self.socket.path.clone();
        let plugin_id = self.plugin_id.clone();
        let thread_name = format!("corsax-monitor-{}", self.plugin_id);
        let handle = thread::Builder::new()
            .name(thread_name)
            .spawn(move || monitor_child(shared, child, socket_path, plugin_id))
            .map_err(|source| HostError::Io {
                context: "spawning plugin monitor thread",
                source,
            })?;
        self.monitor_thread = Some(handle);
        Ok(())
    }

    pub(super) fn spawn_reader(
        &mut self,
        stream: UnixStream,
        sender: Sender<RpcEvent>,
    ) -> Result<(), HostError> {
        let plugin_id = self.plugin_id.clone();
        let log_hook = self.log_hook.clone();
        let thread_name = format!("corsax-rpc-{}", self.plugin_id);
        let handle = thread::Builder::new()
            .name(thread_name)
            .spawn(move || read_rpc_messages(stream, sender, &plugin_id, log_hook))
            .map_err(|source| HostError::Io {
                context: "spawning plugin reader thread",
                source,
            })?;
        self.reader_thread = Some(handle);
        Ok(())
    }

    pub(super) fn close_writer(&mut self) {
        if let Some(writer) = self.writer.take() {
            let _ = writer.shutdown(Shutdown::Both);
        }
    }

    pub(super) fn join_threads(&mut self, child_exited: bool) {
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.monitor_thread.take() {
            let _ = handle.join();
        }
        if child_exited && !self.output_threads.is_empty() {
            let deadline = Instant::now() + OUTPUT_DRAIN_TIMEOUT;
            while self
                .output_threads
                .iter()
                .any(|handle| !handle.is_finished())
                && Instant::now() < deadline
            {
                thread::sleep(MONITOR_POLL_INTERVAL);
            }
        }
        for handle in self.output_threads.drain(..) {
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.shared.shutting_down.store(true, Ordering::SeqCst);
        // Do not leave the reader or monitor blocked on a misbehaving child.
        self.close_writer();
        let killed = match kill_child_if_running(&self.child) {
            Ok(killed) => killed,
            Err(error) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "plugin {}: failed to stop process during cleanup: {error}",
                    self.plugin_id
                );
                false
            }
        };
        let child_exited = if self.monitor_thread.is_some() {
            self.shared.wait_for_exit(Instant::now() + FORCE_KILL_WAIT)
        } else {
            match reap_child_until(&self.child, Instant::now() + FORCE_KILL_WAIT) {
                Some(status) => {
                    self.shared.record_exit(describe_exit(status));
                    true
                }
                None => false,
            }
        };
        if !child_exited {
            tracing::warn!(
                target: LOG_TARGET,
                "plugin {} did not exit during cleanup",
                self.plugin_id
            );
        }
        self.shared.monitor_stop.store(true, Ordering::SeqCst);
        self.join_threads(child_exited);
        if killed
            && !child_exited
            && let Some(status) = reap_child_until(&self.child, Instant::now() + FORCE_KILL_WAIT)
        {
            self.shared.record_exit(describe_exit(status));
        }
    }
}
