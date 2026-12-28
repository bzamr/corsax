//! Session byte totals, smoothed live rates, and human-readable formatting.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Sampling window used by [`SessionTracker`].
pub const DEFAULT_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

/// Smoothing factor for live rates (50% old sample, 50% new sample).
const DEFAULT_SMOOTHING: f64 = 0.5;

/// Shared, lock-free byte counters for one active Host data path.
#[derive(Debug, Clone, Default)]
pub struct TrafficCounters {
    rx: Arc<AtomicU64>,
    tx: Arc<AtomicU64>,
}

/// Point-in-time cumulative byte totals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrafficCountersSnapshot {
    /// Bytes received from the tunnel (written back to local clients).
    pub rx_bytes: u64,
    /// Bytes transmitted into the tunnel (read from local clients).
    pub tx_bytes: u64,
}

impl TrafficCounters {
    /// Creates independent zeroed counters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records bytes received from the remote side of the tunnel.
    pub fn add_rx(&self, bytes: usize) {
        self.rx.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Records bytes transmitted toward the remote side of the tunnel.
    pub fn add_tx(&self, bytes: usize) {
        self.tx.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Returns the current cumulative counters.
    #[must_use]
    pub fn snapshot(&self) -> TrafficCountersSnapshot {
        TrafficCountersSnapshot {
            rx_bytes: self.rx.load(Ordering::Relaxed),
            tx_bytes: self.tx.load(Ordering::Relaxed),
        }
    }

    /// Resets both cumulative counters to zero.
    pub fn reset(&self) {
        self.rx.store(0, Ordering::Relaxed);
        self.tx.store(0, Ordering::Relaxed);
    }
}

/// Session totals and live speeds shown by the Host telemetry backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    /// Cumulative bytes received in this session.
    pub rx_bytes: u64,
    /// Cumulative bytes transmitted in this session.
    pub tx_bytes: u64,
    /// Smoothed receive speed in bytes per second.
    pub rx_bps: u64,
    /// Smoothed transmit speed in bytes per second.
    pub tx_bps: u64,
}

impl SessionStats {
    /// Formats the cumulative received bytes with `B`/`KB`/`MB`/`GB`.
    #[must_use]
    pub fn rx_total_label(&self) -> String {
        format_bytes(self.rx_bytes)
    }

    /// Formats the cumulative transmitted bytes with `B`/`KB`/`MB`/`GB`.
    #[must_use]
    pub fn tx_total_label(&self) -> String {
        format_bytes(self.tx_bytes)
    }

    /// Formats the live receive speed with `B/s`/`KB/s`/`MB/s`/`GB/s`.
    #[must_use]
    pub fn rx_rate_label(&self) -> String {
        format_rate(self.rx_bps)
    }

    /// Formats the live transmit speed with `B/s`/`KB/s`/`MB/s`/`GB/s`.
    #[must_use]
    pub fn tx_rate_label(&self) -> String {
        format_rate(self.tx_bps)
    }
}

/// Computes smoothed byte durations from cumulative counter snapshots.
#[derive(Debug, Clone)]
pub struct TrafficTracker {
    last_total: TrafficCountersSnapshot,
    rx_bps: f64,
    tx_bps: f64,
    smoothing: f64,
    initialized: bool,
}

impl Default for TrafficTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficTracker {
    /// Creates a tracker with the default smoothing factor.
    #[must_use]
    pub fn new() -> Self {
        Self::with_smoothing(DEFAULT_SMOOTHING)
    }

    /// Creates a tracker with an explicit exponential smoothing factor in
    /// `0.0..=1.0`, where `1.0` reports the instantaneous rate unchanged.
    #[must_use]
    pub fn with_smoothing(smoothing: f64) -> Self {
        Self {
            last_total: TrafficCountersSnapshot::default(),
            rx_bps: 0.0,
            tx_bps: 0.0,
            smoothing: if smoothing.is_finite() {
                smoothing.clamp(0.0, 1.0)
            } else {
                DEFAULT_SMOOTHING
            },
            initialized: false,
        }
    }

    /// Resets totals, rates, and smoothing history to zero.
    pub fn reset(&mut self) {
        self.last_total = TrafficCountersSnapshot::default();
        self.rx_bps = 0.0;
        self.tx_bps = 0.0;
        self.initialized = false;
    }

    /// Resets rates and uses `snapshot` as the baseline for the next update.
    pub fn reset_with_baseline(&mut self, snapshot: TrafficCountersSnapshot) {
        self.last_total = snapshot;
        self.rx_bps = 0.0;
        self.tx_bps = 0.0;
        self.initialized = false;
    }

    /// Updates the tracker with a new counter snapshot and elapsed window.
    ///
    /// A zero `elapsed` keeps the previous rates and returns the current totals.
    #[must_use]
    pub fn update(&mut self, snapshot: TrafficCountersSnapshot, elapsed: Duration) -> SessionStats {
        if elapsed.is_zero() {
            return SessionStats {
                rx_bytes: snapshot.rx_bytes,
                tx_bytes: snapshot.tx_bytes,
                rx_bps: rounded_rate(self.rx_bps),
                tx_bps: rounded_rate(self.tx_bps),
            };
        }
        let seconds = elapsed.as_secs_f64();
        let rx_delta = snapshot.rx_bytes.saturating_sub(self.last_total.rx_bytes);
        let tx_delta = snapshot.tx_bytes.saturating_sub(self.last_total.tx_bytes);
        let instant_rx = rx_delta as f64 / seconds;
        let instant_tx = tx_delta as f64 / seconds;
        if self.initialized {
            self.rx_bps += self.smoothing * (instant_rx - self.rx_bps);
            self.tx_bps += self.smoothing * (instant_tx - self.tx_bps);
        } else {
            self.rx_bps = instant_rx;
            self.tx_bps = instant_tx;
            self.initialized = true;
        }
        self.last_total = snapshot;
        SessionStats {
            rx_bytes: snapshot.rx_bytes,
            tx_bytes: snapshot.tx_bytes,
            rx_bps: rounded_rate(self.rx_bps),
            tx_bps: rounded_rate(self.tx_bps),
        }
    }
}

/// Attaches a [`TrafficCounters`] handle to a tracker and samples ~1s windows.
#[derive(Debug, Clone)]
pub struct SessionTracker {
    counters: Option<TrafficCounters>,
    tracker: TrafficTracker,
    sample_interval: Duration,
    last_sample: Option<Instant>,
}

impl Default for SessionTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionTracker {
    /// Creates a tracker with the default one-second sampling interval.
    #[must_use]
    pub fn new() -> Self {
        Self::with_interval(DEFAULT_SAMPLE_INTERVAL)
    }

    /// Creates a tracker with an explicit sampling interval.
    #[must_use]
    pub fn with_interval(sample_interval: Duration) -> Self {
        Self {
            counters: None,
            tracker: TrafficTracker::new(),
            sample_interval,
            last_sample: None,
        }
    }

    /// Starts a new session using `counters` as its cumulative source.
    pub fn attach(&mut self, counters: TrafficCounters, now: Instant) {
        self.tracker.reset_with_baseline(counters.snapshot());
        self.counters = Some(counters);
        self.last_sample = Some(now);
    }

    /// Stops the session and resets totals and rates to zero.
    pub fn detach(&mut self) {
        self.counters = None;
        self.tracker.reset();
        self.last_sample = None;
    }

    /// Returns whether a session is currently attached.
    #[must_use]
    pub fn is_attached(&self) -> bool {
        self.counters.is_some()
    }

    /// Samples the attached counters when at least one sampling window elapsed.
    #[must_use]
    pub fn sample_if_due(&mut self, now: Instant) -> Option<SessionStats> {
        let counters = self.counters.as_ref()?;
        let last_sample = self.last_sample?;
        let elapsed = now.saturating_duration_since(last_sample);
        if elapsed < self.sample_interval {
            return None;
        }
        let stats = self.tracker.update(counters.snapshot(), elapsed);
        self.last_sample = Some(now);
        Some(stats)
    }
}

/// Formats a byte total using `B`, `KB`, `MB`, or `GB`.
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    format_scaled(bytes, ["B", "KB", "MB", "GB"])
}

/// Formats a byte-per-second rate using `B/s`, `KB/s`, `MB/s`, or `GB/s`.
#[must_use]
pub fn format_rate(bytes_per_second: u64) -> String {
    format_scaled(bytes_per_second, ["B/s", "KB/s", "MB/s", "GB/s"])
}

fn format_scaled(value: u64, units: [&str; 4]) -> String {
    if value < 1024 {
        return format!("{value} {}", units[0]);
    }
    let mut scaled = value as f64;
    let mut unit = 0;
    while scaled >= 1024.0 && unit < units.len() - 1 {
        scaled /= 1024.0;
        unit += 1;
    }
    format!("{scaled:.1} {}", units[unit])
}

fn rounded_rate(rate: f64) -> u64 {
    if !rate.is_finite() || rate <= 0.0 {
        return 0;
    }
    let rounded = rate.round();
    if rounded >= u64::MAX as f64 {
        u64::MAX
    } else {
        rounded as u64
    }
}

#[cfg(test)]
mod tests {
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
}
