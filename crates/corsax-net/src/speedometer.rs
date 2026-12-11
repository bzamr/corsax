//! Thread-safe byte counters and throughput sampling.
//!
//! A [`Speedometer`] counts traffic in two directions, matching
//! [`corsax_domain::TelemetrySnapshot`]: `rx` is bytes received from the
//! upstream (download) and `tx` is bytes sent toward the upstream
//! (upload). Cloning a `Speedometer` shares the same counters, so the
//! proxy's connection tasks and a UI sampler can hold separate handles to
//! one meter.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use corsax_domain::TelemetrySnapshot;

/// Counts relayed bytes and samples throughput between snapshots.
///
/// # Examples
///
/// ```
/// use corsax_net::Speedometer;
///
/// let meter = Speedometer::new();
/// meter.record_rx(1024);
/// meter.record_tx(512);
///
/// let snapshot = meter.snapshot();
/// assert_eq!(snapshot.total_rx_bytes, 1024);
/// assert_eq!(snapshot.total_tx_bytes, 512);
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Speedometer {
    inner: Arc<SpeedometerInner>,
}

impl Default for Speedometer {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
struct SpeedometerInner {
    total_rx_bytes: AtomicU64,
    total_tx_bytes: AtomicU64,
    started_at: Instant,
    sampler: Mutex<SamplerState>,
}

#[derive(Debug)]
struct SamplerState {
    previous_rx_bytes: u64,
    previous_tx_bytes: u64,
    sampled_at: Instant,
}

const _: () = {
    const fn assert_send<T: Send>() {}
    const fn assert_sync<T: Sync>() {}
    assert_send::<Speedometer>();
    assert_sync::<Speedometer>();
};

impl Speedometer {
    /// Creates a meter with zeroed counters starting now.
    #[must_use]
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            inner: Arc::new(SpeedometerInner {
                total_rx_bytes: AtomicU64::new(0),
                total_tx_bytes: AtomicU64::new(0),
                started_at: now,
                sampler: Mutex::new(SamplerState {
                    previous_rx_bytes: 0,
                    previous_tx_bytes: 0,
                    sampled_at: now,
                }),
            }),
        }
    }

    /// Adds `bytes` to the received (download) counter.
    pub fn record_rx(&self, bytes: u64) {
        // Each counter is independent, so relaxed ordering is enough;
        // the sampler only needs a consistent-enough reading per counter.
        self.inner
            .total_rx_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }

    /// Adds `bytes` to the sent (upload) counter.
    pub fn record_tx(&self, bytes: u64) {
        // Each counter is independent, so relaxed ordering is enough;
        // the sampler only needs a consistent-enough reading per counter.
        self.inner
            .total_tx_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }

    /// Returns the total bytes received since this meter was created.
    #[must_use]
    pub fn total_rx_bytes(&self) -> u64 {
        self.inner.total_rx_bytes.load(Ordering::Relaxed)
    }

    /// Returns the total bytes sent since this meter was created.
    #[must_use]
    pub fn total_tx_bytes(&self) -> u64 {
        self.inner.total_tx_bytes.load(Ordering::Relaxed)
    }

    /// Returns seconds elapsed since this meter was created.
    #[must_use]
    pub fn uptime_secs(&self) -> u64 {
        self.inner.started_at.elapsed().as_secs()
    }

    /// Samples throughput since the previous snapshot.
    ///
    /// Rates are the bytes recorded since the last call (or creation)
    /// divided by the elapsed wall-clock time, so callers should sample
    /// on a regular cadence (for example once per second) for stable
    /// readings. Totals and uptime always reflect the full lifetime of
    /// the meter. A snapshot taken with no elapsed time reports zero
    /// rates rather than dividing by zero, and the sampling baseline
    /// is left unchanged so those bytes count toward the next sample.
    ///
    /// # Panics
    ///
    /// Panics if the sampler lock has been poisoned by a panicked
    /// snapshot on another thread.
    #[must_use]
    pub fn snapshot(&self) -> TelemetrySnapshot {
        // Load the counters and the sample instant under the sampler
        // lock so concurrent snapshots cannot regress the baseline:
        // every snapshot observes totals at or after the previous
        // snapshot's baseline was stored.
        let mut sampler = self
            .inner
            .sampler
            .lock()
            .expect("speedometer sampler lock poisoned");
        let sampled_at = Instant::now();
        let downloaded = self.total_rx_bytes();
        let uploaded = self.total_tx_bytes();
        let elapsed = sampled_at.duration_since(sampler.sampled_at);
        let rx_bytes_per_sec = rate_bytes_per_sec(
            downloaded.saturating_sub(sampler.previous_rx_bytes),
            elapsed,
        );
        let tx_bytes_per_sec =
            rate_bytes_per_sec(uploaded.saturating_sub(sampler.previous_tx_bytes), elapsed);
        if elapsed.as_micros() > 0 {
            // With no measurable elapsed time the rates are zero and
            // the baseline stays put, so the delta is attributed to
            // the next interval instead of being discarded.
            sampler.previous_rx_bytes = downloaded;
            sampler.previous_tx_bytes = uploaded;
            sampler.sampled_at = sampled_at;
        }
        drop(sampler);

        let mut snapshot = TelemetrySnapshot::default();
        snapshot.rx_bytes_per_sec = rx_bytes_per_sec;
        snapshot.tx_bytes_per_sec = tx_bytes_per_sec;
        snapshot.total_rx_bytes = downloaded;
        snapshot.total_tx_bytes = uploaded;
        snapshot.uptime_secs = self.uptime_secs();
        snapshot
    }
}

/// Computes bytes per second over `elapsed`, saturating at [`u64::MAX`]
/// and reporting `0` when no time has elapsed.
fn rate_bytes_per_sec(delta_bytes: u64, elapsed: Duration) -> u64 {
    let elapsed_us = elapsed.as_micros();
    if elapsed_us == 0 {
        return 0;
    }
    let rate = u128::from(delta_bytes).saturating_mul(1_000_000) / elapsed_us;
    u64::try_from(rate).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate_and_clone_shares_state() {
        let meter = Speedometer::new();
        let cloned = meter.clone();

        meter.record_rx(100);
        cloned.record_rx(23);
        meter.record_tx(10);
        cloned.record_tx(1);

        assert_eq!(meter.total_rx_bytes(), 123);
        assert_eq!(meter.total_tx_bytes(), 11);
        assert_eq!(cloned.total_rx_bytes(), 123);
    }

    #[test]
    fn snapshot_reports_totals_and_zero_rates_before_any_bytes() {
        let meter = Speedometer::new();
        let snapshot = meter.snapshot();

        assert_eq!(snapshot.total_rx_bytes, 0);
        assert_eq!(snapshot.total_tx_bytes, 0);
        assert_eq!(snapshot.rx_bytes_per_sec, 0);
        assert_eq!(snapshot.tx_bytes_per_sec, 0);
        assert_eq!(snapshot.uptime_secs, 0);
    }

    #[test]
    fn rate_is_zero_for_zero_elapsed() {
        assert_eq!(rate_bytes_per_sec(1000, Duration::ZERO), 0);
        assert_eq!(rate_bytes_per_sec(1000, Duration::from_secs(1)), 1000);
        assert_eq!(rate_bytes_per_sec(0, Duration::from_secs(1)), 0);
    }
}
