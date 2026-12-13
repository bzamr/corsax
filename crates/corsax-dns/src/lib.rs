//! Cross-platform local DNS server for Corsax.
//!
//! [`DnsServer`] binds UDP and TCP on one or more socket addresses and
//! forwards each query to the upstream resolvers in the live
//! [`DnsRoutingState`]: plain DNS, DNS over HTTPS (`DoH`), DNS over TLS
//! (`DoT`), or DNS over `QUIC` (`DoQ`), over direct sockets or tunnelled through
//! the exit plugin's `SOCKS5` proxy. The routing state is hot-reloadable
//! through a [`DnsServerHandle`] — listeners are never rebound — so an
//! always-on host such as `corsax-netd` can boot with DNS alive on
//! `127.0.0.1:53` (and `[::1]:53`) and switch between
//! [`DnsUpstreamPath::Direct`] (VPN off) and [`DnsUpstreamPath::Socks5`]
//! (VPN up, no DNS leaks) at will.
//!
//! Every listener shares one bounded in-memory TTL cache ([`DnsCacheConfig`]):
//! repeat questions are answered from cache with decayed TTLs and a rewritten
//! transaction ID, and any accepted routing update invalidates the cache
//! generation so a VPN path switch never serves a pre-switch answer.
//!
//! Everything is unprivileged-friendly and cross-platform: there are no
//! Linux-only syscalls in this crate. Hosts that need socket protection
//! (Linux `SO_MARK`, Android socket protect) plug in through
//! [`SocketHook`]. The [`diagnostics`] module adds exit-IP and DNS-leak
//! probes (direct or through `SOCKS5`) for verifying that DNS really
//! takes the tunnelled path while the VPN is up.
//!
//! The default TLS/`QUIC` configurations use the `ring` provider, which
//! avoids the `aws-lc-sys` C build (CMake/NDK) in constrained CI and
//! packaging, at the cost of post-quantum (ML-KEM) key exchange. Callers
//! who need PQ or FIPS supply their own `rustls` configurations via
//! [`DnsServerOptions`]. See the [`DnsServer`] documentation for the
//! per-mode endpoint semantics and the `System` mode behaviour.

/// Routing configuration: upstream path, server options, socket hook.
pub mod config;
/// Exit-IP and DNS-leak diagnostics over direct or `SOCKS5` paths.
pub mod diagnostics;
/// Errors returned by binding, validation, and running the server.
pub mod error;
/// Local UDP/TCP DNS server with hot-reloadable routing.
pub mod server;

mod cache;
mod forwarder;
mod socks5;
mod wire;

pub use config::{
    DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_CACHE_MAX_TTL, DEFAULT_CACHE_MIN_TTL, DEFAULT_DOH_PORT,
    DEFAULT_DOQ_PORT, DEFAULT_DOT_PORT, DEFAULT_PLAIN_PORT, DEFAULT_QUERY_TIMEOUT,
    DEFAULT_TCP_IDLE_TIMEOUT, DnsCacheConfig, DnsRoutingState, DnsServerOptions, DnsUpstreamPath,
    SocketHook,
};
pub use diagnostics::{
    DEFAULT_DNS_PROBE_TIMEOUT, DEFAULT_EXIT_IP_TIMEOUT, DEFAULT_EXIT_IP_URL, DEFAULT_PROBE_DOMAIN,
    DiagnosticsError, DnsLeakReport, DnsLeakStatus, DnsProbeOptions, DnsProbeResult, DnsRecordType,
    ExitIpOptions, ExitIpProbe, ProbePath, check_dns_leak, probe_dns, probe_exit_ip,
};
pub use error::DnsError;
pub use server::{DnsServer, DnsServerHandle};

/// Resolver configuration type used in [`DnsRoutingState`], re-exported so
/// callers can name the `corsax-domain` version this crate compiled against.
pub use corsax_domain::{DnsConfig, DnsMode};

/// `rustls` re-exported so callers can build [`DnsServerOptions`] TLS
/// configurations matching the version this crate compiled against.
pub use rustls;

/// `quinn` re-exported so callers can build [`DnsServerOptions`] `QUIC`
/// configurations matching the version this crate compiled against.
pub use quinn;
