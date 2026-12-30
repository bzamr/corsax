//! Startup, close, mode-switch, and reconnect lifecycle rules driven by
//! `settings.json`.
//!
//! These helpers are pure so the Host UI and connection worker can share the
//! same decisions and unit-test them without touching a live VPN or TUN.

use std::time::{Duration, Instant};

use corsax_storage::mode::RouteMode;
use corsax_storage::settings::{CloseBehavior, Settings};

/// Default maximum number of automatic reconnect attempts after a crash.
pub const DEFAULT_RECONNECT_MAX_ATTEMPTS: usize = 5;
/// Default first reconnect delay; later attempts back off exponentially.
pub const DEFAULT_RECONNECT_BASE_DELAY: Duration = Duration::from_millis(500);
/// Default upper bound for one reconnect delay.
pub const DEFAULT_RECONNECT_MAX_DELAY: Duration = Duration::from_secs(8);

/// Returns true when launch must start with the main window hidden in the tray.
#[must_use]
pub const fn starts_minimized(settings: &Settings) -> bool {
    settings.start_minimized
}

/// Returns the initial main-window visibility from preferences.
#[must_use]
pub const fn initial_window_open(settings: &Settings) -> bool {
    !settings.start_minimized
}

/// Returns whether closing the window should quit and stop the plugin.
#[must_use]
pub const fn close_behavior(settings: &Settings) -> CloseBehavior {
    settings.close_behavior
}

/// Returns true when the window close button must quit instead of hiding.
#[must_use]
pub const fn close_should_quit(settings: &Settings) -> bool {
    matches!(settings.close_behavior, CloseBehavior::Quit)
}

/// What startup should do for `auto_connect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoConnectDecision {
    /// `auto_connect` is disabled.
    Disabled,
    /// No valid last-active plugin/configuration is available: stay
    /// disconnected and emit one notification.
    NotifyMissing,
    /// Attempt the last-active plugin/configuration and notify once if it
    /// fails.
    Attempt,
}

/// Decides the startup auto-connect action from preferences and target state.
#[must_use]
pub const fn plan_auto_connect(settings: &Settings, target_valid: bool) -> AutoConnectDecision {
    if !settings.auto_connect {
        AutoConnectDecision::Disabled
    } else if target_valid {
        AutoConnectDecision::Attempt
    } else {
        AutoConnectDecision::NotifyMissing
    }
}

/// One-shot gate that guarantees at most one notification per armed failure.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NotificationGate {
    armed: bool,
}

impl NotificationGate {
    /// Creates a disarmed gate.
    #[must_use]
    pub const fn new() -> Self {
        Self { armed: false }
    }

    /// Arms the gate for one possible notification.
    pub fn arm(&mut self) {
        self.armed = true;
    }

    /// Disarms the gate without notifying.
    pub fn disarm(&mut self) {
        self.armed = false;
    }

    /// Returns whether the gate is still armed.
    #[must_use]
    pub const fn is_armed(&self) -> bool {
        self.armed
    }

    /// Claims the one notification. Returns true only on the first claim
    /// after arming.
    pub fn claim(&mut self) -> bool {
        let armed = self.armed;
        self.armed = false;
        armed
    }
}

/// Action selected for a `Proxy`/`TUN` mode switch request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeSwitchDecision {
    /// The requested mode is already active.
    NoChange,
    /// Apply the mode change without reconnecting.
    Apply,
    /// Apply the mode change and cleanly restart the active connection.
    Restart,
    /// Reject the change because live switching is disabled while connected.
    Rejected,
}

/// Plans a mode switch from the current mode, target mode, connection state,
/// and `allow_live_mode_switch` preference.
#[must_use]
pub const fn plan_mode_switch(
    current: RouteMode,
    target: RouteMode,
    connected: bool,
    allow_live_mode_switch: bool,
) -> ModeSwitchDecision {
    if current as u8 == target as u8 {
        ModeSwitchDecision::NoChange
    } else if !connected {
        ModeSwitchDecision::Apply
    } else if allow_live_mode_switch {
        ModeSwitchDecision::Restart
    } else {
        ModeSwitchDecision::Rejected
    }
}

/// Bounded exponential-backoff policy for unexpected-disconnect reconnects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    pub max_attempts: usize,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self::standard()
    }
}

impl ReconnectPolicy {
    /// Returns the default production policy.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_attempts: DEFAULT_RECONNECT_MAX_ATTEMPTS,
            base_delay: DEFAULT_RECONNECT_BASE_DELAY,
            max_delay: DEFAULT_RECONNECT_MAX_DELAY,
        }
    }

    /// Creates a custom policy, primarily for deterministic tests.
    #[must_use]
    pub const fn new(max_attempts: usize, base_delay: Duration, max_delay: Duration) -> Self {
        Self {
            max_attempts,
            base_delay,
            max_delay,
        }
    }

    /// Returns the bounded delay for 1-based `attempt`, or `None` when the
    /// attempt budget is exhausted.
    #[must_use]
    pub fn delay_for_attempt(&self, attempt: usize) -> Option<Duration> {
        if attempt == 0 || attempt > self.max_attempts {
            return None;
        }
        let mut delay = self.base_delay.min(self.max_delay);
        for _ in 1..attempt {
            delay = delay.saturating_mul(2).min(self.max_delay);
        }
        Some(delay.min(self.max_delay))
    }
}

/// Per-worker reconnect scheduler.
#[derive(Debug, Clone)]
pub struct ReconnectState {
    policy: ReconnectPolicy,
    attempts: usize,
    deadline: Option<Instant>,
}

impl ReconnectState {
    /// Creates a scheduler with the given policy and no pending attempt.
    #[must_use]
    pub const fn new(policy: ReconnectPolicy) -> Self {
        Self {
            policy,
            attempts: 0,
            deadline: None,
        }
    }

    /// Schedules the next bounded reconnect attempt from `now`.
    ///
    /// Returns `None` when no attempts remain; the scheduler stays idle.
    pub fn schedule(&mut self, now: Instant) -> Option<Duration> {
        let next_attempt = self.attempts + 1;
        let delay = self.policy.delay_for_attempt(next_attempt)?;
        self.attempts = next_attempt;
        self.deadline = Some(now + delay);
        Some(delay)
    }

    /// Returns whether an attempt is waiting for its deadline.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        self.deadline.is_some()
    }

    /// Returns the pending attempt's deadline, if any.
    #[must_use]
    pub const fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Returns how many reconnect attempts have been scheduled.
    #[must_use]
    pub const fn attempts(&self) -> usize {
        self.attempts
    }

    /// Returns the policy's maximum attempt count.
    #[must_use]
    pub const fn max_attempts(&self) -> usize {
        self.policy.max_attempts
    }

    /// Returns how many attempts remain under the policy.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.policy.max_attempts.saturating_sub(self.attempts)
    }

    /// Consumes the pending attempt when `now` reaches its deadline.
    pub fn take_if_due(&mut self, now: Instant) -> bool {
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            self.deadline = None;
            true
        } else {
            false
        }
    }

    /// Cancels any pending attempt and resets the attempt budget.
    ///
    /// Used immediately on explicit Disconnect or Quit.
    pub fn cancel(&mut self) {
        self.deadline = None;
        self.attempts = 0;
    }

    /// Resets the scheduler after a successful connection.
    pub fn reset(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_minimized_and_close_behavior_follow_settings() {
        let mut settings = Settings::default();
        assert!(!starts_minimized(&settings));
        assert!(initial_window_open(&settings));
        assert_eq!(close_behavior(&settings), CloseBehavior::HideToTray);
        assert!(!close_should_quit(&settings));

        settings.start_minimized = true;
        settings.close_behavior = CloseBehavior::Quit;
        assert!(starts_minimized(&settings));
        assert!(!initial_window_open(&settings));
        assert_eq!(close_behavior(&settings), CloseBehavior::Quit);
        assert!(close_should_quit(&settings));
    }

    #[test]
    fn live_mode_switch_is_rejected_while_connected_unless_enabled() {
        assert_eq!(
            plan_mode_switch(RouteMode::ProxyOnly, RouteMode::Tun, true, false),
            ModeSwitchDecision::Rejected
        );
        assert_eq!(
            plan_mode_switch(RouteMode::ProxyOnly, RouteMode::Tun, true, true),
            ModeSwitchDecision::Restart
        );
        assert_eq!(
            plan_mode_switch(RouteMode::ProxyOnly, RouteMode::Tun, false, false),
            ModeSwitchDecision::Apply
        );
        assert_eq!(
            plan_mode_switch(RouteMode::Tun, RouteMode::Tun, true, false),
            ModeSwitchDecision::NoChange
        );
    }

    #[test]
    fn auto_connect_guard_notifies_once_when_target_is_missing_or_fails() {
        let mut settings = Settings {
            auto_connect: true,
            ..Settings::default()
        };
        assert_eq!(
            plan_auto_connect(&settings, false),
            AutoConnectDecision::NotifyMissing
        );
        assert_eq!(
            plan_auto_connect(&settings, true),
            AutoConnectDecision::Attempt
        );

        let mut gate = NotificationGate::new();
        gate.arm();
        assert!(gate.claim(), "first missing/failure must notify once");
        assert!(
            !gate.claim(),
            "subsequent reports must not spam notifications"
        );

        let mut failure_gate = NotificationGate::new();
        failure_gate.arm();
        let first = failure_gate.claim();
        let second = failure_gate.claim();
        let notifications = usize::from(first) + usize::from(second);
        assert_eq!(notifications, 1);

        failure_gate.arm();
        failure_gate.disarm();
        assert!(!failure_gate.claim(), "disarm must suppress notification");

        settings.auto_connect = false;
        assert_eq!(
            plan_auto_connect(&settings, false),
            AutoConnectDecision::Disabled
        );
        assert_eq!(
            plan_auto_connect(&settings, true),
            AutoConnectDecision::Disabled
        );
    }

    #[test]
    fn reconnect_policy_backs_off_and_is_strictly_bounded() {
        let policy = ReconnectPolicy::new(3, Duration::from_millis(10), Duration::from_millis(25));
        assert_eq!(policy.delay_for_attempt(0), None);
        assert_eq!(policy.delay_for_attempt(1), Some(Duration::from_millis(10)));
        assert_eq!(policy.delay_for_attempt(2), Some(Duration::from_millis(20)));
        assert_eq!(policy.delay_for_attempt(3), Some(Duration::from_millis(25)));
        assert_eq!(policy.delay_for_attempt(4), None);

        let start = Instant::now();
        let mut state = ReconnectState::new(policy);
        assert_eq!(state.schedule(start), Some(Duration::from_millis(10)));
        assert!(state.is_pending());
        assert_eq!(state.attempts(), 1);
        assert!(!state.take_if_due(start + Duration::from_millis(9)));
        assert!(state.take_if_due(start + Duration::from_millis(10)));
        assert!(!state.is_pending());

        assert_eq!(
            state.schedule(start + Duration::from_millis(10)),
            Some(Duration::from_millis(20))
        );
        assert_eq!(
            state.schedule(start + Duration::from_millis(30)),
            Some(Duration::from_millis(25)),
            "scheduling again replaces the pending attempt but counts it"
        );
        assert_eq!(
            state.schedule(start + Duration::from_millis(60)),
            None,
            "attempt budget is exhausted after three attempts"
        );
        assert_eq!(state.attempts(), 3);
        assert_eq!(state.remaining(), 0);
    }

    #[test]
    fn reconnect_cancels_immediately_and_resets_budget() {
        let policy = ReconnectPolicy::new(3, Duration::from_millis(10), Duration::from_millis(25));
        let start = Instant::now();
        let mut state = ReconnectState::new(policy);
        state.schedule(start).expect("first attempt");
        state
            .schedule(start + Duration::from_millis(1))
            .expect("second attempt");
        assert!(state.is_pending());
        assert_eq!(state.attempts(), 2);

        state.cancel();
        assert!(!state.is_pending());
        assert_eq!(state.deadline(), None);
        assert_eq!(state.attempts(), 0);
        assert!(!state.take_if_due(start + Duration::from_secs(10)));
        assert_eq!(
            state.schedule(start + Duration::from_secs(11)),
            Some(Duration::from_millis(10)),
            "a new explicit connection starts with a fresh budget"
        );
    }
}
