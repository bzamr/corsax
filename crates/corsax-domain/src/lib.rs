//! Pure domain models for Corsax.
//!
//! This crate contains only data types and validation rules: no I/O, no
//! async, no platform code. Everything downstream (plugin host, chain
//! orchestrator, UI) depends on these types, never the other way around.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// How traffic is routed into the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    /// Traffic is captured at the TUN device level.
    Tun,
    /// Traffic is proxied via the operating system proxy settings.
    SystemProxy,
}

/// How DNS queries are resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    /// Defer to the operating system's configured resolvers.
    System,
    /// DNS over HTTPS.
    #[serde(rename = "doh")]
    DoH,
    /// DNS over TLS.
    #[serde(rename = "dot")]
    DoT,
    /// DNS over QUIC.
    #[serde(rename = "doq")]
    DoQ,
}

/// One hop in a connection chain: a single plugin backend to traverse.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HopConfig {
    /// Unique identifier of this hop within its chain.
    pub hop_id: String,
    /// Identifier of the plugin bundle (`.cxp`) providing this hop.
    pub plugin_id: String,
    /// Optional endpoint override, e.g. `host:port`; `None` uses the plugin default.
    pub endpoint: Option<String>,
    /// Plugin-specific parameters, as defined by the plugin's `config_schema`.
    pub params: serde_json::Value,
}

/// Why a [`ConnectionChain`] was rejected by [`ConnectionChain::validate`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConnectionChainError {
    /// The chain contains no hops.
    #[error("connection chain is empty")]
    EmptyChain,
    /// Two hops share the same `hop_id`.
    #[error("duplicate hop_id in connection chain: {0}")]
    DuplicateHopId(String),
}

/// An ordered chain of hops that traffic traverses in sequence.
///
/// A chain is only usable once [`ConnectionChain::validate`] passes: it must
/// contain at least one hop, and every `hop_id` must be unique.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ConnectionChain {
    /// Hops in traversal order: traffic enters `hops[0]` first.
    pub hops: Vec<HopConfig>,
}

impl ConnectionChain {
    /// Checks that the chain is non-empty and every `hop_id` is unique.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectionChainError::EmptyChain`] for an empty chain, or
    /// [`ConnectionChainError::DuplicateHopId`] with the offending id when two
    /// hops share a `hop_id`.
    pub fn validate(&self) -> Result<(), ConnectionChainError> {
        if self.hops.is_empty() {
            return Err(ConnectionChainError::EmptyChain);
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for hop in &self.hops {
            if !seen.insert(hop.hop_id.as_str()) {
                return Err(ConnectionChainError::DuplicateHopId(hop.hop_id.clone()));
            }
        }
        Ok(())
    }
}

/// Lifecycle state of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    /// No connection is active.
    Disconnected,
    /// A connection is being established.
    Connecting,
    /// Traffic is flowing through the chain.
    Connected {
        /// Public IP address observed at the exit hop.
        exit_ip: String,
        /// Country code of the exit hop, e.g. `NL`.
        country: String,
        /// Unix timestamp (seconds) at which the connection was established.
        started_at_unix: u64,
    },
    /// An active connection is being torn down.
    Disconnecting,
    /// The connection failed; the payload describes why.
    Error(String),
}

/// A point-in-time snapshot of traffic counters for the speedometer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TelemetrySnapshot {
    /// Download throughput in bytes per second.
    pub rx_bytes_per_sec: u64,
    /// Upload throughput in bytes per second.
    pub tx_bytes_per_sec: u64,
    /// Total bytes received since the connection started.
    pub total_rx_bytes: u64,
    /// Total bytes sent since the connection started.
    pub total_tx_bytes: u64,
    /// Seconds since the connection was established.
    pub uptime_secs: u64,
}

/// Severity of a [`LogEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Fine-grained tracing diagnostics.
    Trace,
    /// Developer-level diagnostics.
    Debug,
    /// Normal operational messages.
    #[default]
    Info,
    /// Recoverable problems worth attention.
    Warn,
    /// Failures that need attention.
    Error,
}

/// A single structured log record.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LogEvent {
    /// Unix timestamp in milliseconds at which the event occurred.
    pub timestamp_unix_ms: u64,
    /// Severity of the event.
    pub level: LogLevel,
    /// Originating subsystem, e.g. `plugin_host` or `chain`.
    pub target: String,
    /// Human-readable event message.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use serde::Serialize;
    use serde::de::DeserializeOwned;

    use super::{
        ConnectionChain, ConnectionChainError, ConnectionState, DnsMode, HopConfig, LogEvent,
        LogLevel, TelemetrySnapshot, TunnelMode,
    };

    fn hop(hop_id: &str) -> HopConfig {
        HopConfig {
            hop_id: hop_id.to_owned(),
            plugin_id: "geph5".to_owned(),
            endpoint: None,
            params: serde_json::Value::Null,
        }
    }

    fn roundtrip<T>(value: &T)
    where
        T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let json = serde_json::to_string(value).expect("value should serialize");
        let back: T = serde_json::from_str(&json).expect("serialized value should deserialize");
        assert_eq!(&back, value, "round-trip mismatch for {json}");
    }

    #[test]
    fn valid_multi_hop_chain_validates() {
        let chain = ConnectionChain {
            hops: vec![hop("hop-1"), hop("hop-2"), hop("hop-3")],
        };
        chain
            .validate()
            .expect("distinct non-empty hops should validate");
    }

    #[test]
    fn empty_chain_is_rejected() {
        let chain = ConnectionChain { hops: Vec::new() };
        assert_eq!(
            chain.validate(),
            Err(ConnectionChainError::EmptyChain),
            "empty chain should be rejected"
        );
    }

    #[test]
    fn duplicate_hop_ids_are_rejected() {
        let chain = ConnectionChain {
            hops: vec![hop("hop-1"), hop("hop-2"), hop("hop-1")],
        };
        assert_eq!(
            chain.validate(),
            Err(ConnectionChainError::DuplicateHopId("hop-1".to_owned())),
            "duplicate hop_id should be rejected"
        );
    }

    #[test]
    fn hop_config_roundtrips() {
        let mut with_params = hop("hop-1");
        with_params.plugin_id = "wireguard".to_owned();
        with_params.endpoint = Some("203.0.113.7:51820".to_owned());
        with_params.params = serde_json::json!({
            "region": "eu-west",
            "port": 51820,
            "udp": true,
            "tags": ["fast", "ipv6"]
        });
        roundtrip(&with_params);
        roundtrip(&hop("hop-2")); // endpoint: None, params: null
    }

    #[test]
    fn connection_chain_roundtrips() {
        let chain = ConnectionChain {
            hops: vec![hop("hop-1"), hop("hop-2")],
        };
        roundtrip(&chain);
    }

    #[test]
    fn tunnel_and_dns_modes_roundtrip() {
        for mode in [TunnelMode::Tun, TunnelMode::SystemProxy] {
            roundtrip(&mode);
        }
        for mode in [DnsMode::System, DnsMode::DoH, DnsMode::DoT, DnsMode::DoQ] {
            roundtrip(&mode);
        }
        let doh = serde_json::to_string(&DnsMode::DoH).expect("DoH should serialize");
        assert_eq!(doh, "\"doh\"", "DoH wire name should be lowercase doh");
    }

    #[test]
    fn connection_states_roundtrip() {
        let states = [
            ConnectionState::Disconnected,
            ConnectionState::Connecting,
            ConnectionState::Connected {
                exit_ip: "203.0.113.7".to_owned(),
                country: "NL".to_owned(),
                started_at_unix: 1_765_000_000,
            },
            ConnectionState::Disconnecting,
            ConnectionState::Error("handshake timed out".to_owned()),
        ];
        for state in &states {
            roundtrip(state);
        }
    }

    #[test]
    fn telemetry_snapshot_roundtrips() {
        let snapshot = TelemetrySnapshot {
            rx_bytes_per_sec: 1_250_000,
            tx_bytes_per_sec: 40_000,
            total_rx_bytes: 9_876_543_210,
            total_tx_bytes: 123_456_789,
            uptime_secs: 3_600,
        };
        roundtrip(&snapshot);
    }

    #[test]
    fn log_events_roundtrip() {
        let event = LogEvent {
            timestamp_unix_ms: 1_765_000_000_123,
            level: LogLevel::Warn,
            target: "chain".to_owned(),
            message: "hop latency above threshold".to_owned(),
        };
        roundtrip(&event);
        for level in [
            LogLevel::Trace,
            LogLevel::Debug,
            LogLevel::Info,
            LogLevel::Warn,
            LogLevel::Error,
        ] {
            roundtrip(&level);
        }
    }
}
