//! Blocking plugin operations isolated on one background worker thread.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[cfg(unix)]
use corsax_core::{PluginHost, PluginState, StartParams};
use serde_json::{Map, Value};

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

impl WorkerHandle {
    pub(crate) fn spawn(plugin_path: Option<PathBuf>) -> Self {
        Self::spawn_with_config(plugin_path, Map::new())
    }

    pub(crate) fn spawn_with_config(
        plugin_path: Option<PathBuf>,
        config: Map<String, Value>,
    ) -> Self {
        let (command_sender, command_receiver) = mpsc::channel();
        let (event_sender, event_receiver) = mpsc::channel();
        let worker_events = event_sender.clone();
        let thread = thread::Builder::new()
            .name(WORKER_NAME.to_owned())
            .spawn(move || run_worker(plugin_path, config, command_receiver, worker_events));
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

fn run_worker(
    plugin_path: Option<PathBuf>,
    config: Map<String, Value>,
    commands: Receiver<Command>,
    events: Sender<WorkerEvent>,
) {
    let mut host = None;
    let mut quit = false;
    while !quit {
        match commands.recv_timeout(POLL_INTERVAL) {
            Ok(command) => {
                quit = handle_command(command, &plugin_path, &config, &mut host, &events)
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if !quit {
            monitor_host(&mut host, &events);
        }
    }
    if let Err(error) = stop_host(&mut host) {
        tracing::warn!(target: "corsax", "plugin cleanup during quit failed: {error}");
    }
    if quit {
        let _ = events.send(WorkerEvent::QuitComplete);
    }
}

fn handle_command(
    command: Command,
    plugin_path: &Option<PathBuf>,
    config: &Map<String, Value>,
    host: &mut Option<Host>,
    events: &Sender<WorkerEvent>,
) -> bool {
    match command {
        Command::Connect => {
            send_status(events, ConnectionStatus::Connecting, None);
            if let Err(error) = stop_host(host) {
                send_status(
                    events,
                    ConnectionStatus::Error,
                    Some(format!("could not clear the previous plugin: {error}")),
                );
                return false;
            }
            match connect(plugin_path, config) {
                Ok((new_host, socks5_addr)) => {
                    *host = Some(new_host);
                    send_status(events, ConnectionStatus::Connected, None);
                    tracing::info!(
                        target: "corsax",
                        socks5_addr = %socks5_addr,
                        "plugin connected"
                    );
                }
                Err(detail) => {
                    tracing::error!(target: "corsax", "{detail}");
                    send_status(events, ConnectionStatus::Error, Some(detail));
                }
            }
        }
        Command::Disconnect => match stop_host(host) {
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
fn connect(
    plugin_path: &Option<PathBuf>,
    config: &Map<String, Value>,
) -> Result<(Host, String), String> {
    let path = plugin_path
        .as_ref()
        .ok_or_else(|| "no plugin configured; pass --plugin <path>".to_owned())?;
    let mut host = PluginHost::load(path).map_err(|error| error.to_string())?;
    if let Err(error) = host.launch() {
        let detail = error.to_string();
        drop(host);
        return Err(detail);
    }
    let start_params = StartParams {
        config: config.clone(),
    };
    let result = match host.start(start_params) {
        Ok(result) => result,
        Err(error) => {
            let detail = error.to_string();
            drop(host);
            return Err(detail);
        }
    };
    Ok((host, result.socks5_addr))
}

#[cfg(not(unix))]
fn connect(
    _plugin_path: &Option<PathBuf>,
    _config: &Map<String, Value>,
) -> Result<(Host, String), String> {
    Err("the out-of-process plugin host requires a Unix platform".to_owned())
}

#[cfg(unix)]
fn stop_host(host: &mut Option<Host>) -> Result<(), String> {
    let Some(mut current) = host.take() else {
        return Ok(());
    };
    let result = current
        .stop()
        .map(|_| ())
        .map_err(|error| error.to_string());
    drop(current);
    result
}

#[cfg(not(unix))]
fn stop_host(_host: &mut Option<Host>) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn monitor_host(host: &mut Option<Host>, events: &Sender<WorkerEvent>) {
    let Some(current) = host.as_ref() else {
        return;
    };
    if current.state() != PluginState::Error {
        return;
    }
    let detail = current
        .last_error()
        .unwrap_or_else(|| "plugin entered error state".to_owned());
    if let Err(error) = stop_host(host) {
        tracing::warn!(target: "corsax", "plugin error cleanup failed: {error}");
    }
    tracing::error!(target: "corsax", "{detail}");
    send_status(events, ConnectionStatus::Error, Some(detail));
}

#[cfg(not(unix))]
fn monitor_host(_host: &mut Option<Host>, _events: &Sender<WorkerEvent>) {}
