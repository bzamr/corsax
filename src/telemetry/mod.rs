//! Host-owned telemetry shared by every plugin.
//!
//! The backend is deliberately independent of plugin code: byte counters come
//! from the Host data plane, the active interface is detected from read-only OS
//! metadata, and exit-IP/ping probes use the active local SOCKS5 endpoint. All
//! response parsers and scheduling gates are pure so they can be unit-tested
//! without live network or TUN access.

pub mod exit_ip;
pub mod interface;
pub mod ping;
pub mod protocol;
pub mod stats;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

pub use exit_ip::{
    DEFAULT_IP_ENDPOINT, ExitIpError, ExitIpState, lookup_exit_ip, lookup_exit_ip_with_timeout,
    parse_exit_ip,
};
pub use interface::{
    ActiveInterface, InterfaceKind, detect_active_interface, detect_interface_from,
    parse_default_route,
};
pub use ping::{
    DEFAULT_PING_TARGET, DEFAULT_PROBE_TIMEOUT, PING_INTERVAL, PingError, PingHost, PingScheduler,
    PingTarget, is_valid_ping_target, measure_socks5_rtt, measure_socks5_rtt_with_default_timeout,
    parse_ping_target,
};
pub use protocol::{UNKNOWN_PROTOCOL_LABEL, protocol_label};
pub use stats::{
    DEFAULT_SAMPLE_INTERVAL, SessionStats, SessionTracker, TrafficCounters,
    TrafficCountersSnapshot, TrafficTracker, format_bytes, format_rate,
};

/// Point-in-time telemetry snapshot shared between the connection worker and
/// any Host UI consumer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    /// Whether a connection session is currently active.
    pub connected: bool,
    /// Session totals and smoothed live speeds.
    pub stats: SessionStats,
    /// Active plugin protocol label (or a clean fallback).
    pub protocol_label: String,
    /// Active local plugin SOCKS5 endpoint, when connected.
    pub socks5_addr: Option<SocketAddr>,
}

/// Thread-safe Host telemetry state updated by the connection worker.
#[derive(Debug, Clone, Default)]
pub struct TelemetryHandle {
    inner: Arc<Mutex<SharedTelemetry>>,
}

#[derive(Debug, Default)]
struct SharedTelemetry {
    connected: bool,
    stats: SessionStats,
    plugin_name: Option<String>,
    protocol_name: Option<String>,
    socks5_addr: Option<SocketAddr>,
}

impl TelemetryHandle {
    /// Creates a zeroed, disconnected telemetry handle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts a connection session and publishes plugin metadata.
    pub fn set_connected(
        &self,
        protocol_name: Option<String>,
        plugin_name: Option<String>,
        socks5_addr: Option<SocketAddr>,
    ) {
        let mut state = self.lock();
        state.connected = true;
        state.stats = SessionStats::default();
        state.protocol_name = protocol_name;
        state.plugin_name = plugin_name;
        state.socks5_addr = socks5_addr;
    }

    /// Publishes the latest session totals and smoothed speeds.
    pub fn publish_stats(&self, stats: SessionStats) {
        self.lock().stats = stats;
    }

    /// Clears session totals, speeds, and the active SOCKS5 endpoint.
    ///
    /// Plugin metadata is retained for display until the next connection.
    pub(crate) fn set_disconnected(&self) {
        let mut state = self.lock();
        state.connected = false;
        state.stats = SessionStats::default();
        state.socks5_addr = None;
    }

    /// Returns a consistent snapshot of the current telemetry state.
    #[must_use]
    pub fn snapshot(&self) -> TelemetrySnapshot {
        let state = self.lock();
        TelemetrySnapshot {
            connected: state.connected,
            stats: state.stats,
            protocol_label: protocol_label(
                state.protocol_name.as_deref(),
                state.plugin_name.as_deref(),
            ),
            socks5_addr: state.socks5_addr,
        }
    }

    /// Returns whether a connection session is active.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.lock().connected
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SharedTelemetry> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_handle_resets_session_and_retains_protocol_label() {
        let handle = TelemetryHandle::new();
        let addr = "127.0.0.1:1080"
            .parse::<SocketAddr>()
            .expect("valid address");
        handle.set_connected(
            Some("WireGuard".to_owned()),
            Some("Plugin".to_owned()),
            Some(addr),
        );
        handle.publish_stats(SessionStats {
            rx_bytes: 1024,
            tx_bytes: 2048,
            rx_bps: 512,
            tx_bps: 1024,
        });
        let connected = handle.snapshot();
        assert!(connected.connected);
        assert_eq!(connected.protocol_label, "WireGuard");
        assert_eq!(connected.socks5_addr, Some(addr));
        assert_eq!(connected.stats.rx_bytes, 1024);

        handle.set_disconnected();
        let disconnected = handle.snapshot();
        assert!(!disconnected.connected);
        assert_eq!(disconnected.stats, SessionStats::default());
        assert_eq!(disconnected.socks5_addr, None);
        assert_eq!(disconnected.protocol_label, "WireGuard");
    }
}
