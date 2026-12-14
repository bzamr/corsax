//! Byte totals estimated by integrating plugin throughput samples.

use corsax_domain::TelemetrySnapshot;
use tokio::time::Instant;

/// Running byte totals estimated by integrating plugin throughput samples.
pub(super) struct TelemetryTotals {
    started_at: Instant,
    last_sample_at: Instant,
    downloaded_bytes: u64,
    uploaded_bytes: u64,
}

impl TelemetryTotals {
    /// Creates totals starting now, with zero accumulated bytes.
    pub(super) fn new() -> Self {
        let now = Instant::now();
        Self {
            started_at: now,
            last_sample_at: now,
            downloaded_bytes: 0,
            uploaded_bytes: 0,
        }
    }

    /// Folds one throughput sample into the totals and returns the
    /// snapshot to publish.
    pub(super) fn record(
        &mut self,
        rx_bytes_per_sec: u64,
        tx_bytes_per_sec: u64,
    ) -> TelemetrySnapshot {
        let elapsed_ms =
            u64::try_from(self.last_sample_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.downloaded_bytes = self
            .downloaded_bytes
            .saturating_add(rx_bytes_per_sec.saturating_mul(elapsed_ms) / 1000);
        self.uploaded_bytes = self
            .uploaded_bytes
            .saturating_add(tx_bytes_per_sec.saturating_mul(elapsed_ms) / 1000);
        self.last_sample_at = Instant::now();

        let mut snapshot = TelemetrySnapshot::default();
        snapshot.rx_bytes_per_sec = rx_bytes_per_sec;
        snapshot.tx_bytes_per_sec = tx_bytes_per_sec;
        snapshot.total_rx_bytes = self.downloaded_bytes;
        snapshot.total_tx_bytes = self.uploaded_bytes;
        snapshot.uptime_secs = self.started_at.elapsed().as_secs();
        snapshot
    }
}
