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
//! The privileged helper (`corsax-netd`, reached over a Unix socket
//! so the UI never runs as root) creates the TUN device, installs
//! system routes, and provides `fwmark` loop prevention for upstream
//! connections. The shared client for that helper lives in the
//! [`netd`] module (Unix only): it hands the configured descriptor
//! straight to [`TunForwarder::from_owned_fd`]. See the [`tun`]
//! module documentation for the full list.

/// Unix-socket IPC client for the privileged `corsax-netd` helper.
#[cfg(unix)]
pub mod netd;
/// Local TCP proxy listener forwarding streams to the chain upstream.
pub mod proxy;
/// Thread-safe byte counters and throughput sampling.
pub mod speedometer;
/// Userspace TUN data plane terminating TCP into SOCKS5 tunnels.
pub mod tun;

#[cfg(unix)]
pub use netd::{
    DEFAULT_FWMARK, DEFAULT_FWMARK_TABLE, DEFAULT_SOCKET_PATH, DnsUpstreamPath,
    ERROR_CODE_ALREADY_ACTIVE, ERROR_CODE_BACKEND_ERROR, ERROR_CODE_DNS_IN_USE,
    ERROR_CODE_DNS_NOT_ENABLED, ERROR_CODE_INVALID_CONFIG, ERROR_CODE_INVALID_REQUEST,
    ERROR_CODE_NOT_ACTIVE, ERROR_CODE_SHUTTING_DOWN, ERROR_CODE_UNAUTHORIZED, MAX_BYPASS_ROUTES,
    MAX_IPC_MESSAGE_BYTES, NetdClient, NetdDnsStatus, NetdError, NetdRequest, NetdResponse,
    NetdStatus, TunSetupConfig, decode_frame, encode_frame, recv_message, send_message,
};
pub use proxy::{LocalProxyConfig, LocalProxyServer, ProxyError};
pub use speedometer::Speedometer;
pub use tun::{TunConfig, TunError, TunForwarder, VirtualTunHandle};

/// Async TUN device type appearing in [`TunForwarder`] constructors,
/// re-exported so callers can name the version this crate compiled
/// against instead of pinning their own `tun-rs` dependency.
pub use tun_rs::AsyncDevice;
