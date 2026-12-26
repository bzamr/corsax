//! Blocking plugin operations isolated on one background worker thread.
//!
//! Connections use the active plugin's local SOCKS5 endpoint in `proxy_only`
//! mode; in `tun` mode the same worker also owns the `corsax-netd` TUN session
//! and the unprivileged TUN → SOCKS5 forwarder for the connection lifetime.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[cfg(unix)]
use corsax_core::{PluginHost, PluginState, StartParams};
use serde_json::{Map, Value};

use crate::mode::RouteMode;
#[cfg(all(test, target_os = "linux"))]
use crate::tunnel::ForwarderStart;
#[cfg(all(unix, target_os = "linux"))]
use crate::tunnel::{DEFAULT_NETD_SOCKET, TunnelSession};

const POLL_INTERVAL: Duration = Duration::from_millis(50);
const WORKER_NAME: &str = "corsax-plugin-worker";

/// The four states exposed by the minimal window and tray.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionStatus {
    Disconnected,
    Connecting,
    Connected,
    Error,
}

impl ConnectionStatus {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Disconnected => "Disconnected",
            Self::Connecting => "Connecting",
            Self::Connected => "Connected",
            Self::Error => "Error",
        }
    }
}

/// A command sent from the UI thread to the plugin worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Command {
    Connect,
    Disconnect,
    Quit,
}

/// A state or lifecycle event sent from the plugin worker to the UI thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorkerEvent {
    Status {
        status: ConnectionStatus,
        detail: Option<String>,
    },
    QuitComplete,
}

/// The UI-side handles for the worker and its two std channels.
pub(crate) struct WorkerHandle {
    commands: Sender<Command>,
    events: Receiver<WorkerEvent>,
    thread: Option<JoinHandle<()>>,
}

/// Fixed per-worker settings shared by production and test constructors.
struct WorkerSettings {
    plugin_path: Option<PathBuf>,
    config: Map<String, Value>,
    mode: RouteMode,
    #[cfg(all(test, target_os = "linux"))]
    test_net: Option<TestNetwork>,
}

#[cfg(all(test, target_os = "linux"))]
struct TestNetwork {
    netd_socket: PathBuf,
    forwarder_start: Option<ForwarderStart>,
}

impl WorkerHandle {
    pub(crate) fn spawn(plugin_path: Option<PathBuf>) -> Self {
        Self::spawn_with_config_and_mode(plugin_path, Map::new(), RouteMode::ProxyOnly)
    }

    pub(crate) fn spawn_with_config(
        plugin_path: Option<PathBuf>,
        config: Map<String, Value>,
    ) -> Self {
        Self::spawn_with_config_and_mode(plugin_path, config, RouteMode::ProxyOnly)
    }

    pub(crate) fn spawn_with_config_and_mode(
        plugin_path: Option<PathBuf>,
        config: Map<String, Value>,
        mode: RouteMode,
    ) -> Self {
        Self::spawn_settings(WorkerSettings {
            plugin_path,
            config,
            mode,
            #[cfg(all(test, target_os = "linux"))]
            test_net: None,
        })
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn spawn_with_test_network(
        plugin_path: Option<PathBuf>,
        config: Map<String, Value>,
        mode: RouteMode,
        netd_socket: PathBuf,
        forwarder_start: Option<ForwarderStart>,
    ) -> Self {
        Self::spawn_settings(WorkerSettings {
            plugin_path,
            config,
            mode,
            test_net: Some(TestNetwork {
                netd_socket,
                forwarder_start,
            }),
        })
    }

    fn spawn_settings(settings: WorkerSettings) -> Self {
        let (command_sender, command_receiver) = mpsc::channel();
        let (event_sender, event_receiver) = mpsc::channel();
        let worker_events = event_sender.clone();
        let thread = thread::Builder::new()
            .name(WORKER_NAME.to_owned())
            .spawn(move || run_worker(settings, command_receiver, worker_events));
        let thread = match thread {
            Ok(handle) => Some(handle),
            Err(error) => {
                let _ = event_sender.send(WorkerEvent::Status {
                    status: ConnectionStatus::Error,
                    detail: Some(format!("failed to spawn connection worker: {error}")),
                });
                None
            }
        };
        Self {
            commands: command_sender,
            events: event_receiver,
            thread,
        }
    }

    pub(crate) fn send(&self, command: Command) -> Result<(), String> {
        self.commands
            .send(command)
            .map_err(|_| "connection worker is not running".to_owned())
    }

    pub(crate) fn drain_events(&self) -> Vec<WorkerEvent> {
        let mut events = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            events.push(event);
        }
        events
    }

    pub(crate) fn join(&mut self) {
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::warn!(target: "corsax", "connection worker panicked during shutdown");
        }
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        // Also covers owner disposal outside the explicit tray Quit path.
        let _ = self.commands.send(Command::Quit);
    }
}

#[cfg(unix)]
type Host = PluginHost;
#[cfg(not(unix))]
type Host = ();

/// A live connection owns the plugin host and an optional tun-mode session.
#[cfg(all(unix, target_os = "linux"))]
struct ActiveConnection {
    host: Host,
    tunnel: Option<TunnelSession>,
}

/// A live connection on Unix platforms without `corsax-netd`.
#[cfg(all(unix, not(target_os = "linux")))]
struct ActiveConnection {
    host: Host,
}

/// A live connection on platforms where the plugin host is unavailable.
#[cfg(not(unix))]
type ActiveConnection = ();

fn run_worker(
    mut settings: WorkerSettings,
    commands: Receiver<Command>,
    events: Sender<WorkerEvent>,
) {
    let mut active = None;
    let mut quit = false;
    while !quit {
        match commands.recv_timeout(POLL_INTERVAL) {
            Ok(command) => quit = handle_command(command, &mut settings, &mut active, &events),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if !quit {
            monitor_connection(&mut active, &events);
        }
    }
    if let Err(error) = stop_connection(&mut active) {
        tracing::warn!(target: "corsax", "connection cleanup during quit failed: {error}");
    }
    if quit {
        let _ = events.send(WorkerEvent::QuitComplete);
    }
}

fn handle_command(
    command: Command,
    settings: &mut WorkerSettings,
    active: &mut Option<ActiveConnection>,
    events: &Sender<WorkerEvent>,
) -> bool {
    match command {
        Command::Connect => {
            send_status(events, ConnectionStatus::Connecting, None);
            if let Err(error) = stop_connection(active) {
                send_status(
                    events,
                    ConnectionStatus::Error,
                    Some(format!("could not clear the previous connection: {error}")),
                );
                return false;
            }
            match connect(settings) {
                Ok((connection, socks5_addr)) => {
                    *active = Some(connection);
                    send_status(events, ConnectionStatus::Connected, None);
                    tracing::info!(
                        target: "corsax",
                        socks5_addr = %socks5_addr,
                        mode = %settings.mode,
                        "plugin connected"
                    );
                }
                Err(detail) => {
                    tracing::error!(target: "corsax", "{detail}");
                    send_status(events, ConnectionStatus::Error, Some(detail));
                }
            }
        }
        Command::Disconnect => match stop_connection(active) {
            Ok(()) => {
                send_status(events, ConnectionStatus::Disconnected, None);
                tracing::info!(target: "corsax", "plugin disconnected");
            }
            Err(error) => {
                tracing::error!(target: "corsax", "plugin disconnect failed: {error}");
                send_status(events, ConnectionStatus::Error, Some(error));
            }
        },
        Command::Quit => return true,
    }
    false
}

fn send_status(events: &Sender<WorkerEvent>, status: ConnectionStatus, detail: Option<String>) {
    let _ = events.send(WorkerEvent::Status { status, detail });
}

#[cfg(unix)]
fn connect(settings: &mut WorkerSettings) -> Result<(ActiveConnection, String), String> {
    let path = settings
        .plugin_path
        .as_ref()
        .ok_or_else(|| "no plugin configured; pass --plugin <path>".to_owned())?;
    let mut host = PluginHost::load(path).map_err(|error| error.to_string())?;
    if let Err(error) = host.launch() {
        let detail = error.to_string();
        if let Err(cleanup_error) = stop_host_value(host) {
            tracing::warn!(
                target: "corsax",
                "plugin cleanup after launch failure failed: {cleanup_error}"
            );
        }
        return Err(detail);
    }
    let start_params = StartParams {
        config: settings.config.clone(),
    };
    match settings.mode {
        RouteMode::ProxyOnly => {
            let result = match host.start(start_params) {
                Ok(result) => result,
                Err(error) => {
                    let detail = error.to_string();
                    if let Err(cleanup_error) = stop_host_value(host) {
                        tracing::warn!(
                            target: "corsax",
                            "plugin cleanup after start failure failed: {cleanup_error}"
                        );
                    }
                    return Err(detail);
                }
            };
            #[cfg(target_os = "linux")]
            let connection = ActiveConnection { host, tunnel: None };
            #[cfg(not(target_os = "linux"))]
            let connection = ActiveConnection { host };
            Ok((connection, result.socks5_addr))
        }
        RouteMode::Tun => start_tun_connection(host, start_params, settings),
    }
}

#[cfg(not(unix))]
fn connect(settings: &mut WorkerSettings) -> Result<(ActiveConnection, String), String> {
    if settings.mode == RouteMode::Tun {
        return Err("TUN mode is only supported on Linux with corsax-netd".to_owned());
    }
    Err("the out-of-process plugin host requires a Unix platform".to_owned())
}

#[cfg(all(target_os = "linux", test))]
fn connect_tun(
    host: &mut Host,
    start_params: StartParams,
    settings: &mut WorkerSettings,
) -> Result<(TunnelSession, String), String> {
    let socket_path = settings.test_net.as_ref().map_or_else(
        || PathBuf::from(DEFAULT_NETD_SOCKET),
        |test_net| test_net.netd_socket.clone(),
    );
    let forwarder_start = settings
        .test_net
        .as_mut()
        .and_then(|test_net| test_net.forwarder_start.take());
    match forwarder_start {
        Some(starter) => TunnelSession::connect_with(host, start_params, &socket_path, starter),
        None => TunnelSession::connect_at(host, start_params, &socket_path),
    }
}

#[cfg(all(target_os = "linux", not(test)))]
fn connect_tun(
    host: &mut Host,
    start_params: StartParams,
    _settings: &mut WorkerSettings,
) -> Result<(TunnelSession, String), String> {
    TunnelSession::connect_at(
        host,
        start_params,
        std::path::Path::new(DEFAULT_NETD_SOCKET),
    )
}

#[cfg(target_os = "linux")]
fn start_tun_connection(
    mut host: Host,
    start_params: StartParams,
    settings: &mut WorkerSettings,
) -> Result<(ActiveConnection, String), String> {
    match connect_tun(&mut host, start_params, settings) {
        Ok((tunnel, socks5_addr)) => Ok((
            ActiveConnection {
                host,
                tunnel: Some(tunnel),
            },
            socks5_addr,
        )),
        Err(detail) => {
            if let Err(cleanup_error) = stop_host_value(host) {
                tracing::warn!(
                    target: "corsax",
                    "plugin cleanup after TUN failure failed: {cleanup_error}"
                );
            }
            Err(detail)
        }
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn start_tun_connection(
    host: Host,
    _start_params: StartParams,
    _settings: &mut WorkerSettings,
) -> Result<(ActiveConnection, String), String> {
    let detail = "TUN mode is only supported on Linux with corsax-netd".to_owned();
    if let Err(cleanup_error) = stop_host_value(host) {
        tracing::warn!(
            target: "corsax",
            "plugin cleanup after TUN failure failed: {cleanup_error}"
        );
    }
    Err(detail)
}

#[cfg(unix)]
fn stop_host_value(mut host: Host) -> Result<(), String> {
    let result = host.stop().map(|_| ()).map_err(|error| error.to_string());
    drop(host);
    result
}

/// Tears down a connection in order: data plane forwarder, netd stream (which
/// triggers netd cleanup), then the plugin host.
#[cfg(unix)]
fn stop_connection(active: &mut Option<ActiveConnection>) -> Result<(), String> {
    let Some(connection) = active.take() else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    let ActiveConnection { mut host, tunnel } = connection;
    #[cfg(not(target_os = "linux"))]
    let ActiveConnection { mut host } = connection;
    #[cfg(target_os = "linux")]
    if let Some(tunnel) = tunnel {
        tunnel.shutdown();
    }
    let result = host.stop().map(|_| ()).map_err(|error| error.to_string());
    drop(host);
    result
}

#[cfg(not(unix))]
fn stop_connection(active: &mut Option<ActiveConnection>) -> Result<(), String> {
    active.take();
    Ok(())
}

#[cfg(unix)]
fn monitor_connection(active: &mut Option<ActiveConnection>, events: &Sender<WorkerEvent>) {
    let Some(current) = active.as_ref() else {
        return;
    };
    if current.host.state() != PluginState::Error {
        return;
    }
    let detail = current
        .host
        .last_error()
        .unwrap_or_else(|| "plugin entered error state".to_owned());
    if let Err(error) = stop_connection(active) {
        tracing::warn!(target: "corsax", "plugin error cleanup failed: {error}");
    }
    tracing::error!(target: "corsax", "{detail}");
    send_status(events, ConnectionStatus::Error, Some(detail));
}

#[cfg(not(unix))]
fn monitor_connection(_active: &mut Option<ActiveConnection>, _events: &Sender<WorkerEvent>) {}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn test_network_constructor_quits_cleanly_without_a_plugin() {
        let mut worker = WorkerHandle::spawn_with_test_network(
            None,
            Map::new(),
            RouteMode::ProxyOnly,
            PathBuf::from("/tmp/corsax-unused-test-netd.sock"),
            None,
        );
        worker.send(Command::Quit).expect("send quit");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut quit_complete = false;
        while !quit_complete && Instant::now() < deadline {
            quit_complete = worker
                .drain_events()
                .iter()
                .any(|event| matches!(event, WorkerEvent::QuitComplete));
            if !quit_complete {
                thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(quit_complete, "worker did not report quit completion");
        worker.join();
    }
}
