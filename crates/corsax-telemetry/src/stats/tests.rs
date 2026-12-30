use super::*;

fn snapshot(rx: u64, tx: u64) -> TrafficCountersSnapshot {
    TrafficCountersSnapshot {
        rx_bytes: rx,
        tx_bytes: tx,
    }
}

#[test]
fn formats_byte_totals_and_rates_with_the_expected_units() {
    assert_eq!(format_bytes(0), "0 B");
    assert_eq!(format_bytes(1023), "1023 B");
    assert_eq!(format_bytes(1024), "1.0 KB");
    assert_eq!(format_bytes(1536), "1.5 KB");
    assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
    assert_eq!(format_bytes(3 * 1024 * 1024 / 2), "1.5 MB");
    assert_eq!(format_bytes(1024 * 1024 * 1024), "1.0 GB");

    assert_eq!(format_rate(0), "0 B/s");
    assert_eq!(format_rate(900), "900 B/s");
    assert_eq!(format_rate(2048), "2.0 KB/s");
    assert_eq!(format_rate(5 * 1024 * 1024), "5.0 MB/s");
    assert_eq!(format_rate(2 * 1024 * 1024 * 1024), "2.0 GB/s");
}

#[test]
fn session_stats_labels_use_total_and_rate_formatters() {
    let stats = SessionStats {
        rx_bytes: 1536,
        tx_bytes: 2 * 1024 * 1024,
        rx_bps: 4096,
        tx_bps: 1024 * 1024,
    };
    assert_eq!(stats.rx_total_label(), "1.5 KB");
    assert_eq!(stats.tx_total_label(), "2.0 MB");
    assert_eq!(stats.rx_rate_label(), "4.0 KB/s");
    assert_eq!(stats.tx_rate_label(), "1.0 MB/s");
}

#[test]
fn rate_smoothing_eases_toward_new_samples() {
    let mut tracker = TrafficTracker::new();
    tracker.reset_with_baseline(snapshot(0, 0));

    let first = tracker.update(snapshot(1000, 2000), Duration::from_secs(1));
    assert_eq!(first.rx_bps, 1000);
    assert_eq!(first.tx_bps, 2000);

    // Instantaneous: 3000 B/s rx and 0 B/s tx; 50% EWMA -> 2000 and 1000.
    let second = tracker.update(snapshot(4000, 2000), Duration::from_secs(1));
    assert_eq!(second.rx_bytes, 4000);
    assert_eq!(second.tx_bytes, 2000);
    assert_eq!(second.rx_bps, 2000);
    assert_eq!(second.tx_bps, 1000);

    // Decays toward zero rather than jumping straight to zero.
    let third = tracker.update(snapshot(4000, 2000), Duration::from_secs(1));
    assert_eq!(third.rx_bps, 1000);
    assert_eq!(third.tx_bps, 500);
}

#[test]
fn reset_clears_rates_and_ignores_previous_totals() {
    let mut tracker = TrafficTracker::new();
    tracker.reset_with_baseline(snapshot(0, 0));
    let _ = tracker.update(snapshot(2048, 1024), Duration::from_secs(1));
    assert_eq!(tracker.rx_bps, 2048.0);

    tracker.reset();
    let after_reset = tracker.update(snapshot(0, 0), Duration::from_secs(1));
    assert_eq!(after_reset, SessionStats::default());
}

#[test]
fn session_tracker_samples_on_windows_and_resets_on_detach() {
    let counters = TrafficCounters::new();
    let started = Instant::now();
    let mut tracker = SessionTracker::new();
    tracker.attach(counters.clone(), started);
    assert!(tracker.is_attached());

    counters.add_rx(2048);
    counters.add_tx(1024);
    assert!(
        tracker
            .sample_if_due(started + Duration::from_millis(500))
            .is_none()
    );

    let stats = tracker
        .sample_if_due(started + Duration::from_secs(1))
        .expect("one-second sample");
    assert_eq!(stats.rx_bytes, 2048);
    assert_eq!(stats.tx_bytes, 1024);
    assert_eq!(stats.rx_bps, 2048);
    assert_eq!(stats.tx_bps, 1024);

    tracker.detach();
    assert!(!tracker.is_attached());
    assert!(
        tracker
            .sample_if_due(started + Duration::from_secs(2))
            .is_none()
    );

    // A fresh session starts at zero even though the old counters persist.
    tracker.attach(counters, started + Duration::from_secs(2));
    let fresh = tracker
        .sample_if_due(started + Duration::from_secs(3))
        .expect("fresh sample");
    assert_eq!(fresh.rx_bps, 0);
    assert_eq!(fresh.tx_bps, 0);
}

#[test]
fn traffic_counters_share_updates_and_reset_cleanly() {
    let counters = TrafficCounters::new();
    let handle = counters.clone();
    handle.add_rx(100);
    handle.add_tx(250);
    assert_eq!(counters.snapshot(), snapshot(100, 250));
    counters.reset();
    assert_eq!(handle.snapshot(), snapshot(0, 0));
}
