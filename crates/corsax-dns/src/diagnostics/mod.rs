//! Exit-IP and DNS-leak diagnostics over direct or `SOCKS5` paths.
//!
//! [`probe_exit_ip`] fetches an IP-echo endpoint (plain `HTTP` or `HTTPS`)
//! either directly or through a `SOCKS5` proxy and reports the public IP
//! it observes together with the round-trip latency. [`probe_dns`] sends
//! one `A` or `AAAA` query to a chosen DNS server — directly over UDP or
//! tunnelled through `SOCKS5` over TCP — and reports the resolved
//! addresses. [`check_dns_leak`] builds on it: it probes a target
//! resolver (for example the always-on local listener while the tunnel
//! is up) and optionally compares the answer against a baseline resolver
//! queried directly, classifying the outcome as pass, mismatch, or
//! error.
//!
//! Everything here is strictly cross-platform and bounded: each probe
//! runs under a caller-chosen timeout (see [`ExitIpOptions`] and
//! [`DnsProbeOptions`]), responses are size-capped, and no probe ever
//! follows redirects or retries silently.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::time::timeout;

use crate::error::DnsError;

mod dns_probe;
mod exit_ip;
mod http;
mod leak;
mod types;

pub use dns_probe::probe_dns;
pub use exit_ip::probe_exit_ip;
pub use leak::check_dns_leak;
pub use types::{
    DEFAULT_DNS_PROBE_TIMEOUT, DEFAULT_EXIT_IP_TIMEOUT, DEFAULT_EXIT_IP_URL, DEFAULT_PROBE_DOMAIN,
    DiagnosticsError, DnsLeakReport, DnsLeakStatus, DnsProbeOptions, DnsProbeResult, DnsRecordType,
    ExitIpOptions, ExitIpProbe, ProbePath,
};

/// Runs `future` under `budget`, mapping an elapsed budget to
/// [`DiagnosticsError::Timeout`].
async fn with_timeout<T>(
    budget: Duration,
    operation: &'static str,
    future: impl std::future::Future<Output = Result<T, DiagnosticsError>>,
) -> Result<T, DiagnosticsError> {
    timeout(budget, future)
        .await
        .map_err(|_| DiagnosticsError::Timeout {
            operation,
            timeout: budget,
        })?
}

/// Converts an elapsed duration to whole milliseconds, saturating.
fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Wraps a `SOCKS5` forwarding failure as a diagnostics error,
/// keeping the original [`DnsError`] reachable through `source()`.
fn socks_error(proxy: SocketAddr, error: DnsError) -> DiagnosticsError {
    DiagnosticsError::Socks5 {
        proxy,
        source: Box::new(error),
    }
}
