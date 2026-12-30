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
