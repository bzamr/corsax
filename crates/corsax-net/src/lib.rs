//! User-space data plane and traffic metering for Corsax.
//!
//! This crate provides the data plane core used by every tunnel mode:
//! a [`LocalProxyServer`] that accepts TCP connections locally and
//! relays them to the active chain's upstream address, a
//! [`TunForwarder`] that terminates TCP flows from a TUN device inside
//! a `smoltcp` stack and tunnels each one through SOCKS5 `CONNECT`, and
//! a [`Speedometer`] counting relayed bytes and sampling throughput as
//! [`corsax_domain::TelemetrySnapshot`]s.
//!
//! Deferred to the privileged helper step (`corsax-netd`, reached over a
//! Unix socket so the UI never runs as root): creating the TUN device
//! in the helper (the in-process `bind` path needs privilege today),
//! installing system routes, and `fwmark` loop prevention for upstream
//! connections. See the [`tun`] module documentation for the full list.

/// Local TCP proxy listener forwarding streams to the chain upstream.
pub mod proxy;
/// Thread-safe byte counters and throughput sampling.
pub mod speedometer;
/// Userspace TUN data plane terminating TCP into SOCKS5 tunnels.
pub mod tun;

pub use proxy::{LocalProxyConfig, LocalProxyServer, ProxyError};
pub use speedometer::Speedometer;
pub use tun::{TunConfig, TunError, TunForwarder, VirtualTunHandle};

/// Async TUN device type appearing in [`TunForwarder`] constructors,
/// re-exported so callers can name the version this crate compiled
/// against instead of pinning their own `tun-rs` dependency.
pub use tun_rs::AsyncDevice;
