//! Plugin launch, handshake, start, and status lifecycle operations.

use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use corsax_plugin_sdk::{
    HelloResult, METHOD_HELLO, METHOD_START, METHOD_STATUS, Manifest, PluginState, SDK_VERSION,
    StartParams, StartResult, StatusResult,
};
use jsonrpc_lite::Params;
use serde_json::Map;

use crate::error::HostError;

use super::runtime::Runtime;
use super::socket::{SocketFile, accept_connection, bind_listener, next_socket_path};
use super::{HANDSHAKE_TIMEOUT, LOG_TARGET, PluginHost, START_TIMEOUT, STATUS_TIMEOUT};

impl PluginHost {
    /// Launches the plugin and completes the `hello` handshake.
    ///
    /// The plugin is started with `--socket <path>` and the plugin folder as
    /// its working directory. The Host waits up to ten seconds for the plugin
    /// to connect, answer `hello`, and match the manifest's identity and the
    /// Host's [`SDK_VERSION`]. On any failure the Host records `error`, kills
    /// the child if needed, and removes the socket file.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] when the plugin cannot be spawned, does not
    /// complete the handshake in time, reports an incompatible version, or
    /// sends an invalid handshake response.
    pub fn launch(&mut self) -> Result<HelloResult, HostError> {
        if self.runtime.is_some() {
            return Err(HostError::AlreadyLaunched);
        }
        if self.manifest.sdk_version != SDK_VERSION {
            let error = HostError::SdkVersionMismatch {
                expected: SDK_VERSION,
                actual: self.manifest.sdk_version,
            };
            self.record_error(&error);
            return Err(error);
        }

        self.shared.prepare_launch();
        match self.launch_session() {
            Ok((runtime, hello)) => {
                if !self.shared.set_state_unless_exited(PluginState::Stopped) {
                    let reason = self
                        .shared
                        .exit_reason()
                        .unwrap_or_else(|| "child exited during launch".to_owned());
                    drop(runtime);
                    let error = HostError::Disconnected {
                        reason: format!("plugin exited during launch: {reason}"),
                    };
                    self.record_error(&error);
                    return Err(error);
                }
                self.runtime = Some(runtime);
                self.hello = Some(hello.clone());
                tracing::info!(
                    target: LOG_TARGET,
                    "plugin {} launched (sdk_version {})",
                    self.manifest.id,
                    hello.sdk_version
                );
                Ok(hello)
            }
            Err(error) => {
                self.shared.shutting_down.store(true, Ordering::SeqCst);
                self.record_error(&error);
                Err(error)
            }
        }
    }

    /// Starts the tunnel with the given opaque configuration.
    ///
    /// `start` is rejected while the plugin is already starting or running.
    /// On a JSON-RPC error or transport failure the Host records `error`.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] when the host is not launched, the lifecycle
    /// state disallows `start`, the plugin returns an error, or the response
    /// is malformed.
    pub fn start(&mut self, params: StartParams) -> Result<StartResult, HostError> {
        if self.runtime.is_none() {
            return Err(HostError::NotLaunched);
        }
        let state = self.state();
        if matches!(state, PluginState::Starting | PluginState::Running) {
            return Err(HostError::InvalidState {
                operation: METHOD_START,
                state,
            });
        }

        let params_value =
            serde_json::to_value(&params).map_err(|source| HostError::Serialize {
                method: METHOD_START,
                source,
            })?;
        if !self.shared.set_state_unless_exited(PluginState::Starting) {
            let reason = self
                .shared
                .exit_reason()
                .unwrap_or_else(|| "plugin has already exited".to_owned());
            return Err(HostError::Disconnected {
                reason: format!("plugin exited before start: {reason}"),
            });
        }
        let value = {
            let Some(runtime) = self.runtime.as_mut() else {
                return Err(HostError::NotLaunched);
            };
            runtime.call(
                METHOD_START,
                Params::from(params_value),
                Instant::now() + START_TIMEOUT,
            )
        };
        let value = match value {
            Ok(value) => value,
            Err(error) => {
                self.record_error(&error);
                return Err(error);
            }
        };
        let result: StartResult = match serde_json::from_value(value) {
            Ok(result) => result,
            Err(source) => {
                let error = HostError::InvalidResponse {
                    method: METHOD_START,
                    source,
                };
                self.record_error(&error);
                return Err(error);
            }
        };
        if !self.shared.set_state_unless_exited(PluginState::Running) {
            let reason = self
                .shared
                .exit_reason()
                .unwrap_or_else(|| "child exited during start".to_owned());
            let error = HostError::Disconnected {
                reason: format!("plugin exited during start: {reason}"),
            };
            self.record_error(&error);
            return Err(error);
        }
        Ok(result)
    }

    /// Polls the plugin's lifecycle state and synchronizes the Host state.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] when the host is not launched or the request
    /// fails.
    pub fn status(&mut self) -> Result<StatusResult, HostError> {
        let value = {
            let Some(runtime) = self.runtime.as_mut() else {
                return Err(HostError::NotLaunched);
            };
            runtime.call(
                METHOD_STATUS,
                Params::Map(Map::new()),
                Instant::now() + STATUS_TIMEOUT,
            )
        };
        let value = match value {
            Ok(value) => value,
            Err(error) => {
                self.record_error(&error);
                return Err(error);
            }
        };
        let result: StatusResult = match serde_json::from_value(value) {
            Ok(result) => result,
            Err(source) => {
                let error = HostError::InvalidResponse {
                    method: METHOD_STATUS,
                    source,
                };
                self.record_error(&error);
                return Err(error);
            }
        };

        if result.state == PluginState::Error {
            if !self.shared.has_exited() {
                let message = result
                    .message
                    .clone()
                    .unwrap_or_else(|| "plugin reported error state".to_owned());
                self.shared.set_error(message);
            }
        } else if !self.shared.set_state_unless_exited(result.state) {
            let reason = self
                .shared
                .exit_reason()
                .unwrap_or_else(|| "child exited during status".to_owned());
            let error = HostError::Disconnected {
                reason: format!("plugin exited during status: {reason}"),
            };
            self.record_error(&error);
            return Err(error);
        }
        Ok(result)
    }

    fn launch_session(&self) -> Result<(Runtime, HelloResult), HostError> {
        let socket_path = next_socket_path();
        let listener = bind_listener(&socket_path)?;
        let socket_file = SocketFile {
            path: socket_path.clone(),
        };
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;

        let mut command = Command::new(&self.entrypoint);
        command
            .arg("--socket")
            .arg(&socket_path)
            .current_dir(&self.plugin_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|source| HostError::Spawn {
            path: self.entrypoint.clone(),
            source,
        })?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let child = Arc::new(Mutex::new(child));

        let mut runtime = Runtime {
            writer: None,
            receiver: None,
            reader_thread: None,
            monitor_thread: None,
            output_threads: Vec::new(),
            child: Arc::clone(&child),
            socket: socket_file,
            shared: Arc::clone(&self.shared),
            plugin_id: self.manifest.id.clone(),
            next_id: 1,
            log_hook: self.log_hook.clone(),
        };

        runtime.spawn_output_forwarders(stdout, stderr)?;
        runtime.spawn_monitor()?;

        listener
            .set_nonblocking(true)
            .map_err(|source| HostError::Io {
                context: "configuring control socket listener",
                source,
            })?;
        let stream = accept_connection(&listener, &self.shared, deadline)?;
        drop(listener);
        stream
            .set_nonblocking(false)
            .map_err(|source| HostError::Io {
                context: "configuring plugin control connection",
                source,
            })?;
        let reader_stream = stream.try_clone().map_err(|source| HostError::Io {
            context: "cloning plugin control connection",
            source,
        })?;
        let (sender, receiver) = mpsc::channel();
        runtime.receiver = Some(receiver);
        runtime.writer = Some(stream);
        runtime.spawn_reader(reader_stream, sender)?;

        let hello_value = runtime.call(METHOD_HELLO, Params::Map(Map::new()), deadline)?;
        let hello: HelloResult =
            serde_json::from_value(hello_value).map_err(|source| HostError::InvalidResponse {
                method: METHOD_HELLO,
                source,
            })?;
        validate_hello(&self.manifest, &hello)?;

        Ok((runtime, hello))
    }
}

fn validate_hello(manifest: &Manifest, hello: &HelloResult) -> Result<(), HostError> {
    if hello.sdk_version != SDK_VERSION {
        return Err(HostError::SdkVersionMismatch {
            expected: SDK_VERSION,
            actual: hello.sdk_version,
        });
    }
    if hello.id != manifest.id {
        return Err(HostError::HandshakeMismatch {
            detail: format!(
                "hello id {:?} does not match manifest id {:?}",
                hello.id, manifest.id
            ),
        });
    }
    if hello.version != manifest.version {
        return Err(HostError::HandshakeMismatch {
            detail: format!(
                "hello version {:?} does not match manifest version {:?}",
                hello.version, manifest.version
            ),
        });
    }
    Ok(())
}
