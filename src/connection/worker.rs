//! Blocking worker loop and shutdown orchestration.

use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::Instant;

use super::commands::handle_command;
use super::monitor::{monitor_connection, tick_reconnect};
use super::session::stop_connection;
use super::{Command, POLL_INTERVAL, WorkerEvent, WorkerSettings, WorkerState};

pub(super) fn run_worker(
    mut settings: WorkerSettings,
    commands: Receiver<Command>,
    events: Sender<WorkerEvent>,
) {
    let mut state = WorkerState::new(settings.reconnect_policy);
    let mut quit = false;
    while !quit {
        let wait = state
            .reconnect
            .deadline()
            .map(|deadline| {
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(POLL_INTERVAL)
            })
            .unwrap_or(POLL_INTERVAL);
        match commands.recv_timeout(wait) {
            Ok(command) => quit = handle_command(command, &mut settings, &mut state, &events),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if !quit {
            monitor_connection(&mut settings, &mut state, &events);
            tick_reconnect(&mut settings, &mut state, &events);
            if state.active.is_none() {
                settings.telemetry.on_disconnected();
            } else {
                settings.telemetry.sample_if_due(Instant::now());
            }
        }
    }
    state.reconnect.cancel();
    state.user_intent_connected = false;
    if let Err(error) = stop_connection(&mut state.active) {
        tracing::warn!(target: "corsax", "connection cleanup during quit failed: {error}");
    }
    settings.telemetry.on_disconnected();
    if quit {
        let _ = events.send(WorkerEvent::QuitComplete);
    }
}
