//! UI-side worker handle and thread construction.

#[cfg(test)]
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;

#[cfg(test)]
use serde_json::{Map, Value};

#[cfg(test)]
use corsax_storage::logging::LogService;
#[cfg(test)]
use corsax_storage::mode::RouteMode;
use corsax_telemetry::TelemetryHandle;

#[cfg(test)]
use crate::lifecycle::ReconnectPolicy;

#[cfg(all(test, target_os = "linux"))]
use super::TestNetwork;
use super::worker::run_worker;
use super::{
    Command, ConnectionStatus, WORKER_NAME, WorkerEvent, WorkerHandle, WorkerOptions,
    WorkerSettings, WorkerTelemetry,
};
#[cfg(all(test, target_os = "linux"))]
use crate::tunnel::ForwarderStart;

impl WorkerHandle {
    pub(crate) fn spawn_with_options(options: WorkerOptions) -> Self {
        Self::spawn_settings(WorkerSettings::from_options(options))
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn spawn_with_test_network(
        plugin_path: Option<PathBuf>,
        config: Map<String, Value>,
        mode: RouteMode,
        netd_socket: PathBuf,
        forwarder_start: Option<ForwarderStart>,
    ) -> Self {
        let mut settings = WorkerSettings::from_options(WorkerOptions {
            plugin_path,
            config: Some(config),
            mode,
            netd_socket: None,
            state_path: None,
            settings_path: None,
            discovery_root: None,
            selected_plugin_id: None,
            selected_location: None,
            secret_store: std::sync::Arc::new(
                corsax_storage::secret_store::MemorySecretStore::new(),
            ),
            plugin_override: None,
            mode_override: None,
            logs: LogService::disabled(),
        });
        settings.test_net = Some(TestNetwork {
            netd_socket,
            forwarder_start,
        });
        Self::spawn_settings(settings)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn spawn_with_options_and_policy(
        options: WorkerOptions,
        reconnect_policy: ReconnectPolicy,
    ) -> Self {
        let mut settings = WorkerSettings::from_options(options);
        settings.reconnect_policy = reconnect_policy;
        Self::spawn_settings(settings)
    }

    #[cfg(all(test, target_os = "linux"))]
    #[allow(dead_code)]
    pub(crate) fn spawn_with_test_network_options(
        options: WorkerOptions,
        netd_socket: PathBuf,
        forwarder_start: Option<ForwarderStart>,
        reconnect_policy: ReconnectPolicy,
    ) -> Self {
        let mut settings = WorkerSettings::from_options(options);
        settings.reconnect_policy = reconnect_policy;
        settings.test_net = Some(TestNetwork {
            netd_socket,
            forwarder_start,
        });
        Self::spawn_settings(settings)
    }

    fn spawn_settings(mut settings: WorkerSettings) -> Self {
        let telemetry = TelemetryHandle::new();
        settings.telemetry = WorkerTelemetry::new(telemetry.clone());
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
                    netd_connection: None,
                });
                None
            }
        };
        Self {
            commands: command_sender,
            events: event_receiver,
            telemetry,
            thread,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn telemetry(&self) -> TelemetryHandle {
        self.telemetry.clone()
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
