//! Pure domain models for Corsax.
//!
//! This crate contains only data types and validation rules: no I/O, no
//! async, no platform code. Everything downstream (plugin host, chain
//! orchestrator, UI) depends on these types, never the other way around.

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// How traffic is routed into the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    /// Traffic is captured at the TUN device level.
    #[default]
    Tun,
    /// Traffic is proxied via the operating system proxy settings.
    SystemProxy,
    /// Traffic is exposed via a localhost-only SOCKS5/HTTP listener.
    ///
    /// This mode neither creates a TUN device nor changes OS proxy settings.
    LocalProxy,
}

/// Configuration for sharing the local SOCKS5/HTTP proxy on the LAN.
///
/// This is independent of [`TunnelMode`]: LAN sharing can be enabled without
/// changing how the host itself routes traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LanShareConfig {
    /// Whether LAN sharing is enabled.
    pub enabled: bool,
    /// TCP port on which the SOCKS5/HTTP listener accepts LAN connections.
    ///
    /// A value of `0` asks the OS to assign an ephemeral port.
    pub listen_port: u16,
}

/// How DNS queries are resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    /// Defer to the operating system's configured resolvers.
    #[default]
    System,
    /// Classic DNS over UDP/TCP on port 53.
    Plain,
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

/// Resolver settings for outbound DNS queries.
///
/// `servers` may contain both IPv4 and IPv6 addresses; `enable_ipv6` controls
/// whether IPv6 resolvers are used. `endpoint` is only meaningful for
/// [`DnsMode::DoH`], [`DnsMode::DoT`], and [`DnsMode::DoQ`]. Defaults to
/// [`DnsMode::System`] with IPv6 enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DnsConfig {
    /// Resolution mode to use.
    pub mode: DnsMode,
    /// Resolver addresses; IPv4 and IPv6 entries are both accepted.
    pub servers: Vec<IpAddr>,
    /// `DoH` URL, or `DoT`/`DoQ` hostname, when required by `mode`.
    pub endpoint: Option<String>,
    /// Whether IPv6 resolver addresses should be queried.
    pub enable_ipv6: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::System,
            servers: Vec::new(),
            endpoint: None,
            enable_ipv6: true,
        }
    }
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
#[non_exhaustive]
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
#[non_exhaustive]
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
#[non_exhaustive]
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
