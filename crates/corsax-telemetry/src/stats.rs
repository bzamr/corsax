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
mod tests;
