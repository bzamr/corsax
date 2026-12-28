//! Host implementation for the out-of-process plugin protocol.

use std::env;
use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use corsax_plugin_sdk::{
    HelloResult, LogLevel, LogParams, METHOD_HELLO, METHOD_LOG, METHOD_START, METHOD_STATUS,
    METHOD_STOP, Manifest, PluginState, SDK_VERSION, StartParams, StartResult, StatusResult,
    StopResult,
};
use jsonrpc_lite::{Id, JsonRpc, Params};
use serde_json::{Map, Value};

use crate::error::HostError;
use crate::manifest::load_plugin;

const LOG_TARGET: &str = "corsax_core";

/// Maximum time to wait for the plugin to connect and complete `hello`.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum time to wait for the plugin to answer `status`.
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum time to wait for the plugin to establish the tunnel in `start`.
const START_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum time to wait for a plugin to exit after `stop` before force-killing.
const STOP_TIMEOUT: Duration = Duration::from_secs(3);
/// Extra wait after sending SIGKILL so the monitor can reap the process.
const FORCE_KILL_WAIT: Duration = Duration::from_secs(1);
/// Grace wait for stdout/stderr forwarders to drain after the child exits.
const OUTPUT_DRAIN_TIMEOUT: Duration = Duration::from_millis(100);
/// How often the child monitor checks `try_wait`.
const MONITOR_POLL_INTERVAL: Duration = Duration::from_millis(20);
/// How often the launch handshake checks for an accepted connection.
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Upper bound for one JSON-RPC line read from the plugin.
const MAX_RPC_LINE_BYTES: usize = 1024 * 1024;
/// Upper bound for one line forwarded from plugin stdout or stderr.
const MAX_OUTPUT_LINE_BYTES: usize = 64 * 1024;
/// Directory and filename remain well below the Unix socket path limit.
static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Emits a host log event at a level chosen at runtime.
fn emit_log(level: tracing::Level, message: std::fmt::Arguments<'_>) {
    match level {
        tracing::Level::ERROR => tracing::error!(target: LOG_TARGET, "{message}"),
        tracing::Level::WARN => tracing::warn!(target: LOG_TARGET, "{message}"),
        tracing::Level::INFO => tracing::info!(target: LOG_TARGET, "{message}"),
        tracing::Level::DEBUG => tracing::debug!(target: LOG_TARGET, "{message}"),
        tracing::Level::TRACE => tracing::trace!(target: LOG_TARGET, "{message}"),
    }
}

/// Observer invoked for plugin `log` notifications and forwarded output.
///
/// The callback receives `(plugin_id, level, message)` on the plugin reader or
/// output-forwarder thread. It must not block and must never persist secrets.
pub type PluginLogHook = Arc<dyn Fn(&str, LogLevel, &str) + Send + Sync>;

/// Host-side owner of one plugin process and its JSON-RPC control connection.
///
/// A host is created with [`PluginHost::load`], launched with
/// [`PluginHost::launch`], and controlled with [`PluginHost::start`],
/// [`PluginHost::status`], and [`PluginHost::stop`]. Dropping a launched host
/// stops the plugin with the same three-second grace period as
/// [`PluginHost::stop`].
pub struct PluginHost {
    plugin_dir: PathBuf,
    manifest: Manifest,
    entrypoint: PathBuf,
    shared: Arc<Shared>,
    runtime: Option<Runtime>,
    log_hook: Option<PluginLogHook>,
}

impl fmt::Debug for PluginHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PluginHost")
            .field("plugin_dir", &self.plugin_dir)
            .field("manifest", &self.manifest)
            .field("entrypoint", &self.entrypoint)
            .field("log_hook", &self.log_hook.is_some())
            .finish_non_exhaustive()
    }
}

impl PluginHost {
    /// Loads and validates one plugin folder without launching it.
    ///
    /// This reads `manifest.json`, validates its fields, and resolves the
    /// entrypoint relative to the plugin folder. The entrypoint must stay
    /// inside the folder and, on Unix, be executable.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] when the folder is missing, the manifest is
    /// invalid, or the entrypoint is unsafe or unusable.
    pub fn load(plugin_dir: impl AsRef<Path>) -> Result<Self, HostError> {
        let loaded = load_plugin(plugin_dir.as_ref())?;
        Ok(Self {
            plugin_dir: loaded.plugin_dir,
            manifest: loaded.manifest,
            entrypoint: loaded.entrypoint,
            shared: Arc::new(Shared::new()),
            runtime: None,
            log_hook: None,
        })
    }

    /// Sets the optional observer for plugin log events and forwarded output.
    ///
    /// Must be called before [`PluginHost::launch`] for notifications to reach
    /// the observer. Without a hook, logs continue through `tracing` only.
    pub fn set_log_hook(&mut self, hook: impl Fn(&str, LogLevel, &str) + Send + Sync + 'static) {
        self.log_hook = Some(Arc::new(hook));
    }

    /// Returns the validated plugin manifest.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Returns the canonical plugin folder path.
    pub fn plugin_dir(&self) -> &Path {
        &self.plugin_dir
    }

    /// Returns the resolved absolute entrypoint path.
    pub fn entrypoint(&self) -> &Path {
        &self.entrypoint
    }

    /// Returns the OS process id of the launched plugin, if any.
    ///
    /// Returns `None` before [`PluginHost::launch`] succeeds and after
    /// [`PluginHost::stop`] removes the launched runtime.
    ///
    /// # Panics
    /// Panics if the plugin child process lock was poisoned by another thread.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        self.runtime.as_ref().map(|runtime| {
            runtime
                .child
                .lock()
                .expect("plugin child lock poisoned")
                .id()
        })
    }

    /// Returns the current Host-side lifecycle state.
    pub fn state(&self) -> PluginState {
        self.shared.state()
    }

    /// Returns the last recorded error message when the state is `error`.
    pub fn last_error(&self) -> Option<String> {
        self.shared.last_error()
    }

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

    /// Stops the plugin, force-killing it if it does not exit within three seconds.
    ///
    /// The Host sends a JSON-RPC `stop` request, waits up to three seconds for
    /// the child to exit, sends SIGKILL if needed, and always removes the
    /// socket file. Calling `stop` on an already stopped host is harmless.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if the child could not be force-killed or did not
    /// exit after SIGKILL. The socket file is still removed and the plugin
    /// state becomes `error`.
    pub fn stop(&mut self) -> Result<StopResult, HostError> {
        let Some(mut runtime) = self.runtime.take() else {
            if self.state() != PluginState::Error {
                self.shared.set_state(PluginState::Stopped);
            }
            return Ok(StopResult { ok: true });
        };

        self.shared.shutting_down.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + STOP_TIMEOUT;

        let stop_response = runtime.call(METHOD_STOP, Params::Map(Map::new()), deadline);
        let stop_result = match stop_response {
            Ok(value) => match serde_json::from_value::<StopResult>(value) {
                Ok(result) => Some(result),
                Err(error) => {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "plugin {} returned an invalid stop response: {error}",
                        runtime.plugin_id
                    );
                    None
                }
            },
            Err(error) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "plugin {} did not complete stop cleanly: {error}",
                    runtime.plugin_id
                );
                None
            }
        };
        runtime.close_writer();

        if !self.shared.wait_for_exit(deadline) {
            let mut kill_error = None;
            match kill_child_if_running(&runtime.child) {
                Ok(true) => tracing::warn!(
                    target: LOG_TARGET,
                    "plugin {} did not exit within {STOP_TIMEOUT:?}; sent SIGKILL",
                    runtime.plugin_id
                ),
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "plugin {}: failed to force-kill process: {error}",
                        runtime.plugin_id
                    );
                    kill_error = Some(error);
                }
            }
            if !self.shared.wait_for_exit(Instant::now() + FORCE_KILL_WAIT) {
                tracing::warn!(
                    target: LOG_TARGET,
                    "plugin {} did not exit after forced kill",
                    runtime.plugin_id
                );
                let error = match kill_error {
                    Some(source) => HostError::Io {
                        context: "force-killing plugin process",
                        source,
                    },
                    None => HostError::Timeout {
                        operation: "plugin shutdown",
                    },
                };
                drop(runtime);
                self.record_error(&error);
                return Err(error);
            }
        }

        drop(runtime);
        self.shared.set_state(PluginState::Stopped);
        Ok(stop_result.unwrap_or(StopResult { ok: true }))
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

    fn record_error(&self, error: &HostError) {
        self.shared.set_error(error.to_string());
        tracing::error!(target: LOG_TARGET, "plugin {}: {error}", self.manifest.id);
    }
}

impl Drop for PluginHost {
    fn drop(&mut self) {
        if self.runtime.is_some()
            && let Err(error) = self.stop()
        {
            tracing::warn!(
                target: LOG_TARGET,
                "plugin {} cleanup failed: {error}",
                self.manifest.id
            );
        }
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

#[derive(Debug)]
struct Shared {
    inner: Mutex<SharedInner>,
    exit_cv: Condvar,
    shutting_down: AtomicBool,
    monitor_stop: AtomicBool,
}

#[derive(Debug)]
struct SharedInner {
    state: PluginState,
    last_error: Option<String>,
    exit: Option<String>,
}

impl Shared {
    fn new() -> Self {
        Self {
            inner: Mutex::new(SharedInner {
                state: PluginState::Stopped,
                last_error: None,
                exit: None,
            }),
            exit_cv: Condvar::new(),
            shutting_down: AtomicBool::new(false),
            monitor_stop: AtomicBool::new(false),
        }
    }

    fn prepare_launch(&self) {
        {
            let mut inner = self.inner.lock().expect("shared state lock poisoned");
            inner.state = PluginState::Starting;
            inner.last_error = None;
            inner.exit = None;
        }
        self.shutting_down.store(false, Ordering::SeqCst);
        self.monitor_stop.store(false, Ordering::SeqCst);
    }

    fn state(&self) -> PluginState {
        self.inner.lock().expect("shared state lock poisoned").state
    }

    fn last_error(&self) -> Option<String> {
        self.inner
            .lock()
            .expect("shared state lock poisoned")
            .last_error
            .clone()
    }

    fn set_state(&self, state: PluginState) {
        let mut inner = self.inner.lock().expect("shared state lock poisoned");
        inner.state = state;
        if !matches!(state, PluginState::Error) {
            inner.last_error = None;
        }
    }

    /// Applies a non-error state unless the child has already exited.
    ///
    /// Returns `false` when an exit recorded by the monitor was preserved.
    fn set_state_unless_exited(&self, state: PluginState) -> bool {
        let mut inner = self.inner.lock().expect("shared state lock poisoned");
        if inner.exit.is_some() {
            return false;
        }
        inner.state = state;
        if !matches!(state, PluginState::Error) {
            inner.last_error = None;
        }
        true
    }

    fn set_error(&self, message: String) {
        let mut inner = self.inner.lock().expect("shared state lock poisoned");
        inner.state = PluginState::Error;
        inner.last_error = Some(message);
    }

    /// Records child exit and returns whether it was unexpected.
    fn record_exit(&self, description: String) -> bool {
        let mut inner = self.inner.lock().expect("shared state lock poisoned");
        if inner.exit.is_some() {
            return false;
        }
        inner.exit = Some(description.clone());
        let unexpected = !self.shutting_down.load(Ordering::SeqCst);
        if unexpected {
            inner.state = PluginState::Error;
            inner.last_error = Some(format!("plugin exited unexpectedly: {description}"));
        }
        drop(inner);
        self.exit_cv.notify_all();
        unexpected
    }

    fn exit_reason(&self) -> Option<String> {
        self.inner
            .lock()
            .expect("shared state lock poisoned")
            .exit
            .clone()
    }

    fn has_exited(&self) -> bool {
        self.inner
            .lock()
            .expect("shared state lock poisoned")
            .exit
            .is_some()
    }

    fn wait_for_exit(&self, deadline: Instant) -> bool {
        let mut inner = self.inner.lock().expect("shared state lock poisoned");
        loop {
            if inner.exit.is_some() {
                return true;
            }
            let now = Instant::now();
            let Some(remaining) = deadline.checked_duration_since(now) else {
                return false;
            };
            if remaining.is_zero() {
                return false;
            }
            let (guard, timeout) = self
                .exit_cv
                .wait_timeout(inner, remaining)
                .expect("shared state lock poisoned");
            inner = guard;
            if timeout.timed_out() && inner.exit.is_none() {
                return false;
            }
        }
    }
}

#[derive(Debug)]
struct SocketFile {
    path: PathBuf,
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        remove_socket_file(&self.path);
    }
}

struct Runtime {
    writer: Option<UnixStream>,
    receiver: Option<Receiver<RpcEvent>>,
    reader_thread: Option<JoinHandle<()>>,
    monitor_thread: Option<JoinHandle<()>>,
    output_threads: Vec<JoinHandle<()>>,
    child: Arc<Mutex<Child>>,
    socket: SocketFile,
    shared: Arc<Shared>,
    plugin_id: String,
    next_id: i64,
    log_hook: Option<PluginLogHook>,
}

#[derive(Debug)]
enum RpcEvent {
    Message(JsonRpc),
    Disconnected,
}

impl Runtime {
    fn call(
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

    fn spawn_output_forwarders(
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

    fn spawn_monitor(&mut self) -> Result<(), HostError> {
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

    fn spawn_reader(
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

    fn close_writer(&mut self) {
        if let Some(writer) = self.writer.take() {
            let _ = writer.shutdown(Shutdown::Both);
        }
    }

    fn join_threads(&mut self, child_exited: bool) {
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

fn recv_event(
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

fn spawn_output_thread<R: io::Read + Send + 'static>(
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

fn read_rpc_messages(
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

fn accept_connection(
    listener: &UnixListener,
    shared: &Shared,
    deadline: Instant,
) -> Result<UnixStream, HostError> {
    loop {
        match listener.accept() {
            Ok((stream, _address)) => return Ok(stream),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if let Some(reason) = shared.exit_reason() {
                    return Err(HostError::Disconnected {
                        reason: format!("plugin exited before connecting: {reason}"),
                    });
                }
                if Instant::now() >= deadline {
                    return Err(HostError::Timeout {
                        operation: "socket connection",
                    });
                }
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(HostError::Io {
                    context: "accepting plugin control connection",
                    source,
                });
            }
        }
    }
}

fn monitor_child(
    shared: Arc<Shared>,
    child: Arc<Mutex<Child>>,
    socket_path: PathBuf,
    plugin_id: String,
) {
    loop {
        if shared.has_exited() || shared.monitor_stop.load(Ordering::SeqCst) {
            break;
        }
        let result = {
            let mut child = child.lock().expect("child process lock poisoned");
            child.try_wait()
        };
        match result {
            Ok(Some(status)) => {
                remove_socket_file(&socket_path);
                let description = describe_exit(status);
                if shared.record_exit(description.clone()) {
                    tracing::error!(
                        target: LOG_TARGET,
                        "plugin {plugin_id} exited unexpectedly: {description}"
                    );
                } else {
                    tracing::debug!(
                        target: LOG_TARGET,
                        "plugin {plugin_id} stopped: {description}"
                    );
                }
                break;
            }
            Ok(None) => thread::sleep(MONITOR_POLL_INTERVAL),
            Err(error) => {
                remove_socket_file(&socket_path);
                let description = format!("failed to observe exit: {error}");
                if shared.record_exit(description.clone()) {
                    tracing::error!(
                        target: LOG_TARGET,
                        "plugin {plugin_id} exited unexpectedly: {description}"
                    );
                }
                break;
            }
        }
    }
}

fn describe_exit(status: ExitStatus) -> String {
    if let Some(code) = status.code() {
        return format!("exited with code {code}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;

        if let Some(signal) = status.signal() {
            return format!("terminated by signal {signal}");
        }
    }
    format!("exited with status {status}")
}

fn kill_child_if_running(child: &Arc<Mutex<Child>>) -> io::Result<bool> {
    let mut child = child.lock().expect("child process lock poisoned");
    match child.try_wait()? {
        Some(_) => Ok(false),
        None => {
            child.kill()?;
            Ok(true)
        }
    }
}

fn reap_child_until(child: &Arc<Mutex<Child>>, deadline: Instant) -> Option<ExitStatus> {
    loop {
        let result = {
            let mut child = child.lock().expect("child process lock poisoned");
            child.try_wait()
        };
        match result {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(MONITOR_POLL_INTERVAL);
            }
            Err(_) => return None,
        }
    }
}

fn bind_listener(path: &Path) -> Result<UnixListener, HostError> {
    let listener = UnixListener::bind(path).map_err(|source| HostError::Socket {
        path: path.to_owned(),
        source,
    })?;
    if let Err(source) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(path);
        return Err(HostError::Socket {
            path: path.to_owned(),
            source,
        });
    }
    Ok(listener)
}

fn remove_socket_file(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => tracing::debug!(target: LOG_TARGET, "removed control socket {}", path.display()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => tracing::warn!(
            target: LOG_TARGET,
            "failed to remove control socket {}: {error}",
            path.display()
        ),
    }
}

fn next_socket_path() -> PathBuf {
    let directory = runtime_directory();
    loop {
        let index = SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = directory.join(format!("corsax-{}-{index}.sock", std::process::id()));
        if !path.exists() {
            return path;
        }
    }
}

fn runtime_directory() -> PathBuf {
    if let Some(directory) = env::var_os("XDG_RUNTIME_DIR") {
        let path = PathBuf::from(directory);
        if path.is_absolute() && path.is_dir() {
            return path;
        }
    }
    let temp = env::temp_dir();
    if temp.is_absolute() && temp.is_dir() {
        return temp;
    }
    match fs::canonicalize(&temp) {
        Ok(resolved) if resolved.is_dir() => resolved,
        _ => PathBuf::from("/tmp"),
    }
}
