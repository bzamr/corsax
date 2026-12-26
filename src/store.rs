//! Root-owned UI state and the non-blocking connection command channel.

use std::path::PathBuf;
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use nsh_core::element::desktop::WindowRef;
use nsh_core::prelude::*;
use serde_json::{Map, Value};

use crate::connection::{Command, ConnectionStatus, WorkerEvent, WorkerHandle};
use crate::mode::RouteMode;

const EVENT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The action represented by the single window button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionAction {
    Connect,
    Disconnect,
}

/// Copyable handles to all state shared by the window and tray.
#[derive(Clone, Copy)]
pub(crate) struct AppStore {
    status: Signal<ConnectionStatus>,
    busy: Signal<bool>,
    disconnect_requested: Signal<bool>,
    quitting: Signal<bool>,
    window_open: Signal<bool>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    window_ref: Stored<Option<WindowRef>>,
    worker: Stored<WorkerHandle>,
}

impl AppStore {
    pub(crate) fn new(plugin_path: Option<PathBuf>) -> Self {
        Self::from_worker(WorkerHandle::spawn(plugin_path))
    }

    pub(crate) fn new_with_config(
        plugin_path: Option<PathBuf>,
        config: Map<String, Value>,
    ) -> Self {
        Self::from_worker(WorkerHandle::spawn_with_config(plugin_path, config))
    }

    pub(crate) fn new_with_mode(plugin_path: Option<PathBuf>, mode: RouteMode) -> Self {
        Self::from_worker(WorkerHandle::spawn_with_config_and_mode(
            plugin_path,
            Map::new(),
            mode,
        ))
    }

    pub(crate) fn new_with_config_and_mode(
        plugin_path: Option<PathBuf>,
        config: Map<String, Value>,
        mode: RouteMode,
    ) -> Self {
        Self::from_worker(WorkerHandle::spawn_with_config_and_mode(
            plugin_path,
            config,
            mode,
        ))
    }

    fn from_worker(worker: WorkerHandle) -> Self {
        Self {
            status: signal(ConnectionStatus::Disconnected),
            busy: signal(false),
            disconnect_requested: signal(false),
            quitting: signal(false),
            window_open: signal(true),
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            window_ref: stored(None),
            worker: stored(worker),
        }
    }

    /// Drains worker events without ever waiting on the plugin thread.
    pub(crate) fn start_polling(self) {
        set_interval(EVENT_POLL_INTERVAL, move || {
            if self.poll_events() {
                crate::platform::quit();
            }
        });
    }

    fn poll_events(self) -> bool {
        let events = self.worker.with(|worker| worker.drain_events());
        let mut quit_ready = false;
        for event in events {
            match event {
                WorkerEvent::Status { status, detail } => self.apply_status(status, detail),
                WorkerEvent::QuitComplete => {
                    self.finish_quit();
                    quit_ready = true;
                }
            }
        }
        quit_ready
    }

    fn apply_status(self, status: ConnectionStatus, detail: Option<String>) {
        match status {
            ConnectionStatus::Connecting => {
                self.status.set(ConnectionStatus::Connecting);
                self.busy.set(true);
            }
            ConnectionStatus::Connected => {
                self.status.set(ConnectionStatus::Connected);
                self.busy.set(self.disconnect_requested.get_untracked());
            }
            ConnectionStatus::Disconnected => {
                self.status.set(ConnectionStatus::Disconnected);
                self.busy.set(false);
                self.disconnect_requested.set(false);
            }
            ConnectionStatus::Error => {
                let detail = detail.unwrap_or_else(|| "unknown plugin error".to_owned());
                tracing::error!(target: "corsax_ui", "{detail}");
                self.status.set(ConnectionStatus::Error);
                self.busy.set(false);
                self.disconnect_requested.set(false);
            }
        }
    }

    fn send_command(self, command: Command) -> Result<(), String> {
        self.worker.with(|worker| worker.send(command))
    }

    fn report_send_error(self, error: String) {
        tracing::error!(target: "corsax_ui", "{error}");
        self.status.set(ConnectionStatus::Error);
        self.busy.set(false);
        self.disconnect_requested.set(false);
    }

    pub(crate) fn request_connect(self) {
        if self.quitting.get_untracked()
            || self.busy.get_untracked()
            || !matches!(
                self.status.get_untracked(),
                ConnectionStatus::Disconnected | ConnectionStatus::Error
            )
        {
            return;
        }
        self.disconnect_requested.set(false);
        self.busy.set(true);
        self.status.set(ConnectionStatus::Connecting);
        if let Err(error) = self.send_command(Command::Connect) {
            self.report_send_error(error);
        }
    }

    pub(crate) fn request_disconnect(self) {
        let status = self.status.get_untracked();
        if self.quitting.get_untracked()
            || self.disconnect_requested.get_untracked()
            || !matches!(
                status,
                ConnectionStatus::Connecting | ConnectionStatus::Connected
            )
            || (status == ConnectionStatus::Connected && self.busy.get_untracked())
        {
            return;
        }
        self.disconnect_requested.set(true);
        self.busy.set(true);
        if let Err(error) = self.send_command(Command::Disconnect) {
            self.report_send_error(error);
        }
    }

    /// Requests quit and returns true when the worker is already gone and the
    /// UI can quit immediately.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn request_quit(self) -> bool {
        if self.quitting.get_untracked() {
            return false;
        }
        self.quitting.set(true);
        self.disconnect_requested.set(false);
        self.busy.set(true);
        if self.send_command(Command::Quit).is_err() {
            self.finish_quit();
            return true;
        }
        false
    }

    fn finish_quit(self) {
        self.quitting.set(true);
        self.busy.set(false);
        self.worker.with(|worker| worker.join());
    }

    pub(crate) fn action(self) -> ConnectionAction {
        match self.status.get() {
            ConnectionStatus::Connecting | ConnectionStatus::Connected => {
                ConnectionAction::Disconnect
            }
            ConnectionStatus::Disconnected | ConnectionStatus::Error => ConnectionAction::Connect,
        }
    }

    pub(crate) fn action_label(self) -> &'static str {
        match self.action() {
            ConnectionAction::Connect => "Connect",
            ConnectionAction::Disconnect => "Disconnect",
        }
    }

    pub(crate) fn action_disabled(self) -> bool {
        if self.quitting.get() {
            return true;
        }
        match self.action() {
            ConnectionAction::Connect => self.busy.get(),
            ConnectionAction::Disconnect => {
                self.disconnect_requested.get()
                    || (self.busy.get() && self.status.get() != ConnectionStatus::Connecting)
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn connect_disabled(self) -> bool {
        self.quitting.get()
            || self.busy.get()
            || matches!(
                self.status.get(),
                ConnectionStatus::Connecting | ConnectionStatus::Connected
            )
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn disconnect_disabled(self) -> bool {
        let status = self.status.get();
        self.quitting.get()
            || self.disconnect_requested.get()
            || !matches!(
                status,
                ConnectionStatus::Connecting | ConnectionStatus::Connected
            )
            || (self.busy.get() && status != ConnectionStatus::Connecting)
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn quit_disabled(self) -> bool {
        self.quitting.get()
    }

    pub(crate) fn status(self) -> ConnectionStatus {
        self.status.get()
    }

    pub(crate) fn window_open_signal(self) -> Signal<bool> {
        self.window_open
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn set_window_ref(self, window: WindowRef) {
        self.window_ref.replace(Some(window));
    }

    pub(crate) fn mark_window_closed(self) {
        self.window_open.set(false);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        self.window_ref.replace(None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn show_window(self) {
        self.window_open.set(true);
        let window = self.window_ref.with(|window| window.clone());
        if let Some(window) = window {
            window.show();
            window.focus();
        }
    }
}
