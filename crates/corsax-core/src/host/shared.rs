//! Shared plugin lifecycle state and exit synchronization.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Instant;

use corsax_plugin_sdk::PluginState;

#[derive(Debug)]
pub(super) struct Shared {
    inner: Mutex<SharedInner>,
    exit_cv: Condvar,
    pub(super) shutting_down: AtomicBool,
    pub(super) monitor_stop: AtomicBool,
}

#[derive(Debug)]
struct SharedInner {
    state: PluginState,
    last_error: Option<String>,
    exit: Option<String>,
}

impl Shared {
    pub(super) fn new() -> Self {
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

    pub(super) fn prepare_launch(&self) {
        {
            let mut inner = self.inner.lock().expect("shared state lock poisoned");
            inner.state = PluginState::Starting;
            inner.last_error = None;
            inner.exit = None;
        }
        self.shutting_down.store(false, Ordering::SeqCst);
        self.monitor_stop.store(false, Ordering::SeqCst);
    }

    pub(super) fn state(&self) -> PluginState {
        self.inner.lock().expect("shared state lock poisoned").state
    }

    pub(super) fn last_error(&self) -> Option<String> {
        self.inner
            .lock()
            .expect("shared state lock poisoned")
            .last_error
            .clone()
    }

    pub(super) fn set_state(&self, state: PluginState) {
        let mut inner = self.inner.lock().expect("shared state lock poisoned");
        inner.state = state;
        if !matches!(state, PluginState::Error) {
            inner.last_error = None;
        }
    }

    /// Applies a non-error state unless the child has already exited.
    ///
    /// Returns `false` when an exit recorded by the monitor was preserved.
    pub(super) fn set_state_unless_exited(&self, state: PluginState) -> bool {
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

    pub(super) fn set_error(&self, message: String) {
        let mut inner = self.inner.lock().expect("shared state lock poisoned");
        inner.state = PluginState::Error;
        inner.last_error = Some(message);
    }

    /// Records child exit and returns whether it was unexpected.
    pub(super) fn record_exit(&self, description: String) -> bool {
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

    pub(super) fn exit_reason(&self) -> Option<String> {
        self.inner
            .lock()
            .expect("shared state lock poisoned")
            .exit
            .clone()
    }

    pub(super) fn has_exited(&self) -> bool {
        self.inner
            .lock()
            .expect("shared state lock poisoned")
            .exit
            .is_some()
    }

    pub(super) fn wait_for_exit(&self, deadline: Instant) -> bool {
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
