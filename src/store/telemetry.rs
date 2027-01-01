//! Engine-thread telemetry orchestration: one-shot exit IP lookups, the 5s
//! ping gate, interface detection, and stats refresh.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Instant;

use nsh_core::prelude::*;

use crate::connection::ConnectionStatus;
use corsax_storage::locations::LocationSelection;
use corsax_storage::logging::LogService;
use corsax_storage::settings::{Settings, load_settings};
use corsax_telemetry::{
    DEFAULT_IP_ENDPOINT, DEFAULT_PING_TARGET, DEFAULT_PROBE_TIMEOUT, ExitIp, ExitIpError,
    ExitIpState, PingError, PingScheduler, SessionStats, TelemetrySnapshot,
};

use super::AppStore;

/// Completion posted by a detached exit-IP lookup worker thread.
pub(crate) struct ExitIpCompletion {
    pub(crate) generation: u64,
    pub(crate) result: Result<ExitIp, ExitIpError>,
    /// Selection captured only for a lookup through a real connected proxy.
    pub(crate) location: Option<LocationSelection>,
}

/// Completion posted by a detached ping probe worker thread.
pub(crate) struct PingCompletion {
    pub(crate) generation: u64,
    pub(crate) result: Result<u64, PingError>,
}

/// Engine-thread telemetry orchestration: one-shot exit IP lookups, the 5s
/// ping gate, and the last loaded `settings.json` preferences.
pub(crate) struct TelemetryRuntime {
    pub(crate) settings_path: Option<PathBuf>,
    pub(crate) settings: Settings,
    pub(crate) logs: LogService,
    pub(crate) auto_connect_gate: crate::lifecycle::NotificationGate,
    pub(crate) exit_ip_generation: u64,
    pub(crate) exit_ip_tx: Sender<ExitIpCompletion>,
    pub(crate) exit_ip_rx: Receiver<ExitIpCompletion>,
    pub(crate) ping_generation: u64,
    pub(crate) ping_in_flight: bool,
    pub(crate) ping_tx: Sender<PingCompletion>,
    pub(crate) ping_rx: Receiver<PingCompletion>,
    pub(crate) ping_scheduler: PingScheduler,
}

impl TelemetryRuntime {
    pub(crate) fn new(settings_path: Option<PathBuf>, logs: LogService) -> Self {
        let settings = settings_path
            .as_deref()
            .map_or_else(Settings::default, load_settings);
        logs.set_disk_logging(settings.disk_logging);
        let (exit_ip_tx, exit_ip_rx) = mpsc::channel();
        let (ping_tx, ping_rx) = mpsc::channel();
        Self {
            settings_path,
            settings,
            logs,
            auto_connect_gate: crate::lifecycle::NotificationGate::new(),
            exit_ip_generation: 0,
            exit_ip_tx,
            exit_ip_rx,
            ping_generation: 0,
            ping_in_flight: false,
            ping_tx,
            ping_rx,
            ping_scheduler: PingScheduler::new(),
        }
    }

    pub(crate) fn reload_settings(&mut self) {
        if let Some(path) = self.settings_path.as_deref() {
            self.settings = load_settings(path);
            self.logs.set_disk_logging(self.settings.disk_logging);
        }
    }

    pub(crate) fn allow_live_mode_switch(&mut self) -> bool {
        self.reload_settings();
        self.settings.allow_live_mode_switch
    }

    pub(crate) fn arm_auto_connect_gate(&mut self) {
        self.auto_connect_gate.arm();
    }

    pub(crate) fn disarm_auto_connect_gate(&mut self) {
        self.auto_connect_gate.disarm();
    }

    pub(crate) fn claim_auto_connect_notification(&mut self) -> bool {
        self.auto_connect_gate.claim()
    }

    pub(crate) fn ip_endpoint(&mut self) -> String {
        self.reload_settings();
        self.settings
            .ip_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|endpoint| !endpoint.is_empty())
            .unwrap_or(DEFAULT_IP_ENDPOINT)
            .to_owned()
    }

    pub(crate) fn ping_target(&mut self) -> String {
        self.reload_settings();
        self.settings
            .ping_target
            .as_deref()
            .map(str::trim)
            .filter(|target| !target.is_empty())
            .unwrap_or(DEFAULT_PING_TARGET)
            .to_owned()
    }

    /// Automatic background network probes are enabled when the Host has a
    /// configured settings source; explicit manual refresh still works without
    /// one and uses the sensible defaults.
    pub(crate) fn automatic_network_probes_enabled(&self) -> bool {
        self.settings_path.is_some()
    }
}

impl AppStore {
    pub(crate) fn logs(self) -> LogService {
        self.telemetry_runtime.with(|runtime| runtime.logs.clone())
    }

    fn start_interface_detection(self) {
        nsh_core::prelude::spawn(async move {
            match nsh_core::prelude::blocking(corsax_telemetry::detect_active_interface).await {
                Ok(Some(interface)) => {
                    self.telemetry_interface
                        .set(Some(SharedString::from(interface.label())));
                }
                Ok(None) => {
                    self.telemetry_interface.set(None);
                }
                Err(error) if error.is_panic() => {
                    tracing::warn!(target: "corsax", "interface detection task panicked");
                }
                Err(_) => {}
            }
        });
    }

    pub(crate) fn start_telemetry(self) {
        self.start_interface_detection();
        if self.automatic_network_probes_enabled() {
            self.trigger_exit_ip_lookup(false);
        }
    }

    pub(crate) fn automatic_network_probes_enabled(self) -> bool {
        self.telemetry_runtime
            .with(|runtime| runtime.automatic_network_probes_enabled())
    }

    pub(crate) fn refresh_telemetry(self) {
        let snapshot = self.worker.with(|worker| worker.telemetry().snapshot());
        self.telemetry_stats.set(snapshot.stats);
        self.apply_exit_ip_completions();
        self.apply_ping_completions();
        self.tick_ping_probe(snapshot);
        self.apply_diagnostic_completions();
    }

    fn apply_exit_ip_completions(self) {
        let results = self.telemetry_runtime.with(|runtime| {
            let mut accepted = Vec::new();
            while let Ok(completion) = runtime.exit_ip_rx.try_recv() {
                if completion.generation == runtime.exit_ip_generation {
                    accepted.push((completion.result, completion.location));
                }
            }
            accepted
        });
        for (result, location) in results {
            if let (Ok(exit), Some(selection)) = (&result, location.as_ref())
                && let Some(country_code) = exit.country_code.as_deref()
                && self.status.get_untracked() == ConnectionStatus::Connected
                && self
                    .worker
                    .with(|worker| worker.telemetry().snapshot().connected)
                && self.active_location_selection().as_ref() == Some(selection)
            {
                self.record_detected_country(selection, country_code);
            }
            let state = match result {
                Ok(exit) => ExitIpState::Available(exit),
                Err(error) => ExitIpState::Offline(error),
            };
            self.telemetry_exit_ip.set(state);
        }
    }

    fn apply_ping_completions(self) {
        let results = self.telemetry_runtime.with(|runtime| {
            let mut accepted = Vec::new();
            while let Ok(completion) = runtime.ping_rx.try_recv() {
                runtime.ping_in_flight = false;
                if completion.generation == runtime.ping_generation {
                    accepted.push(completion.result);
                }
            }
            accepted
        });
        let active = self.status.get_untracked() == ConnectionStatus::Connected
            && self.window_visible.get_untracked();
        if !active {
            self.telemetry_ping_ms.set(None);
            return;
        }
        if let Some(result) = results.into_iter().last() {
            self.telemetry_ping_ms.set(result.ok());
        }
    }

    fn tick_ping_probe(self, snapshot: TelemetrySnapshot) {
        let now = Instant::now();
        let connected = self.status.get_untracked() == ConnectionStatus::Connected;
        let visible = self.window_visible.get_untracked();
        let due = self.telemetry_runtime.with(|runtime| {
            if !runtime.automatic_network_probes_enabled() {
                runtime.ping_scheduler.set_connected(false);
                runtime.ping_scheduler.reset();
                return None;
            }
            runtime.ping_scheduler.set_gating(connected, visible);
            if !runtime.ping_scheduler.is_active() {
                runtime.ping_scheduler.reset();
                return None;
            }
            if runtime.ping_in_flight || !runtime.ping_scheduler.should_probe(now) {
                return None;
            }
            let proxy = snapshot.socks5_addr?;
            let target_text = runtime.ping_target();
            let target = corsax_telemetry::parse_ping_target(&target_text).ok()?;
            runtime.ping_generation += 1;
            runtime.ping_in_flight = true;
            runtime.ping_scheduler.record_probe(now);
            Some((
                runtime.ping_generation,
                runtime.ping_tx.clone(),
                proxy,
                target,
            ))
        });
        let Some((generation, tx, proxy, target)) = due else {
            return;
        };
        let spawned = thread::Builder::new()
            .name("corsax-telemetry-ping".to_owned())
            .spawn(move || {
                let result =
                    corsax_telemetry::measure_socks5_rtt(proxy, &target, DEFAULT_PROBE_TIMEOUT);
                let _ = tx.send(PingCompletion { generation, result });
            });
        if spawned.is_err() {
            self.telemetry_runtime
                .with(|runtime| runtime.ping_in_flight = false);
        }
    }

    pub(crate) fn trigger_exit_ip_lookup(self, through_proxy: bool) {
        let snapshot = self.worker.with(|worker| worker.telemetry().snapshot());
        let proxy = if through_proxy && snapshot.connected {
            snapshot.socks5_addr
        } else {
            None
        };
        let location = if proxy.is_some() {
            self.active_location_selection()
        } else {
            None
        };
        let (generation, tx, endpoint) = self.telemetry_runtime.with(|runtime| {
            runtime.exit_ip_generation += 1;
            (
                runtime.exit_ip_generation,
                runtime.exit_ip_tx.clone(),
                runtime.ip_endpoint(),
            )
        });
        self.telemetry_exit_ip.set(ExitIpState::Loading);
        let spawned = thread::Builder::new()
            .name("corsax-telemetry-exit-ip".to_owned())
            .spawn(move || {
                let result = corsax_telemetry::lookup_exit_ip(&endpoint, proxy);
                let _ = tx.send(ExitIpCompletion {
                    generation,
                    result,
                    location,
                });
            });
        if spawned.is_err() {
            self.telemetry_exit_ip
                .set(ExitIpState::Offline(ExitIpError::RequestFailed(
                    "could not start lookup thread".to_owned(),
                )));
        }
    }

    /// Explicitly refreshes the exit IP through the active tunnel when
    /// connected, or directly when offline.
    pub(crate) fn refresh_exit_ip(self) {
        let through_proxy = self.status.get_untracked() == ConnectionStatus::Connected;
        self.trigger_exit_ip_lookup(through_proxy);
    }

    pub(crate) fn copy_exit_ip(self) -> bool {
        match self.telemetry_exit_ip.get_untracked() {
            ExitIpState::Available(exit) => {
                drop(set_clipboard_text(exit.ip.to_string()));
                self.show_notice("Exit IP copied", false);
                true
            }
            _ => {
                self.show_notice("Exit IP is not available yet", true);
                false
            }
        }
    }

    pub(crate) fn telemetry_stats(self) -> SessionStats {
        self.telemetry_stats.get()
    }

    pub(crate) fn telemetry_interface_label(self) -> Option<SharedString> {
        self.telemetry_interface.get()
    }

    pub(crate) fn telemetry_exit_ip(self) -> ExitIpState {
        self.telemetry_exit_ip.get()
    }

    pub(crate) fn telemetry_ping_ms(self) -> Option<u64> {
        self.telemetry_ping_ms.get()
    }

    pub(crate) fn on_telemetry_connected(self) {
        self.telemetry_runtime
            .with(|runtime| runtime.ping_scheduler.set_connected(true));
        if self.automatic_network_probes_enabled() {
            self.trigger_exit_ip_lookup(true);
        }
    }

    pub(crate) fn on_telemetry_disconnected(self) {
        self.telemetry_ping_ms.set(None);
        self.telemetry_runtime.with(|runtime| {
            runtime.ping_scheduler.set_connected(false);
            runtime.ping_scheduler.reset();
        });
        if self.automatic_network_probes_enabled() {
            self.trigger_exit_ip_lookup(false);
        }
    }
}
