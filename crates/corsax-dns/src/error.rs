//! Error type for the local DNS server.

use std::io;
use std::net::SocketAddr;

use corsax_domain::DnsMode;
use thiserror::Error;

use crate::config::DnsUpstreamPath;

/// Why binding, validating, or running a [`DnsServer`](crate::DnsServer) failed.
///
/// Per-query upstream failures are not reported through this type: they are
/// logged and answered to the client with a `SERVFAIL` response instead, so
/// one broken upstream never takes the local listener down.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DnsError {
    /// A listen socket could not be bound.
    #[error("failed to bind DNS listener on {addr}: {source}")]
    Bind {
        /// Address the listener was asked to bind.
        addr: SocketAddr,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The listener failed while accepting a TCP connection or receiving
    /// a UDP datagram.
    #[error("DNS listener failed: {source}")]
    Listener {
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// [`DnsMode::System`] was requested.
    ///
    /// `corsax-dns` never reads `/etc/resolv.conf`, `resolv.conf`, or any
    /// other operating-system resolver configuration implicitly: an
    /// always-on host that wants system resolvers must resolve them itself
    /// and pass the resulting addresses in [`DnsConfig::servers`](corsax_domain::DnsConfig).
    #[error("system DNS mode is unsupported by corsax-dns; configure explicit server addresses")]
    SystemModeUnsupported,
    /// No usable resolver addresses remain after IPv6 filtering.
    #[error("no usable DNS server addresses (enable_ipv6={enable_ipv6})")]
    NoUsableServers {
        /// Whether IPv6 addresses were eligible when filtering failed.
        enable_ipv6: bool,
    },
    /// The mode/endpoint combination cannot be parsed or is not supported.
    #[error("invalid DNS endpoint {endpoint:?}: {reason}")]
    InvalidEndpoint {
        /// Endpoint string that was rejected.
        endpoint: String,
        /// Why the endpoint was rejected.
        reason: String,
    },
    /// Server options are inconsistent (for example a zero timeout or port).
    #[error("invalid DNS server options: {reason}")]
    InvalidOptions {
        /// Why the options were rejected.
        reason: String,
    },
    /// The upstream path cannot carry the configured mode.
    #[error("upstream path {path:?} cannot carry DNS mode {mode:?}")]
    UnsupportedUpstreamPath {
        /// Configured DNS mode.
        mode: DnsMode,
        /// Requested upstream path.
        path: DnsUpstreamPath,
    },
    /// A single upstream attempt failed (connect, TLS, `HTTP`, `QUIC`, `SOCKS5`,
    /// timeout, or an unparsable/mismatched response).
    ///
    /// This is used internally for per-query attempts and is turned into a
    /// `SERVFAIL` response for the client; it may also surface from
    /// validation helpers that probe endpoint syntax.
    #[error("upstream DNS query to {server} failed: {reason}")]
    Upstream {
        /// Upstream address that was attempted.
        server: SocketAddr,
        /// Human-readable failure detail.
        reason: String,
    },
    /// The hot-reload routing channel has no receivers left, meaning the
    /// [`DnsServer`](crate::DnsServer) that owned it is gone.
    #[error("DNS routing state channel is closed")]
    RoutingChannelClosed,
}
