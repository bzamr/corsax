//! User-space data plane and traffic metering for Corsax.
//!
//! This crate currently provides the rootless, testable core of the data
//! plane: a [`LocalProxyServer`] that accepts TCP connections locally
//! and relays them to the active chain's upstream address, plus a
//! [`Speedometer`] counting relayed bytes and sampling throughput as
//! [`corsax_domain::TelemetrySnapshot`]s.
//!
//! Deferred to later steps: the SOCKS5 client handshake toward the
//! upstream, the TUN data plane (`tun-rs` / `smoltcp`), and the
//! privileged `corsax-netd` helper. Nothing in this crate requires
//! root or a TUN device.

/// Local TCP proxy listener forwarding streams to the chain upstream.
pub mod proxy;
/// Thread-safe byte counters and throughput sampling.
pub mod speedometer;

pub use proxy::{LocalProxyConfig, LocalProxyServer, ProxyError};
pub use speedometer::Speedometer;
