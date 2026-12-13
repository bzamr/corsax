//! Shared data types for the exit-IP and DNS-leak diagnostics probes.
//!
//! Callers pass these options in and read these results back; the probe
//! implementations in the sibling modules work only with these types.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;

use crate::config::DnsUpstreamPath;
use crate::error::DnsError;

/// Default IP-echo endpoint for [`probe_exit_ip`](super::probe_exit_ip):
/// `ipify` answers a plain-text public IP over `HTTPS`.
pub const DEFAULT_EXIT_IP_URL: &str = "https://api.ipify.org";
/// Default probe domain for [`probe_dns`](super::probe_dns) and
/// [`check_dns_leak`](super::check_dns_leak).
pub const DEFAULT_PROBE_DOMAIN: &str = "example.com";
/// Default timeout for one [`probe_exit_ip`](super::probe_exit_ip) attempt.
pub const DEFAULT_EXIT_IP_TIMEOUT: Duration = Duration::from_secs(5);
/// Default timeout for one [`probe_dns`](super::probe_dns) attempt.
pub const DEFAULT_DNS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Network path a diagnostic probe takes to its endpoint.
///
/// `Direct` connects with ordinary sockets (correct while the VPN is
/// off, and what a leak check compares against). `Socks5` tunnels the
/// probe through the exit plugin's local `SOCKS5` proxy: for `HTTP` the
/// proxy sees a `CONNECT` to the echo host (as a domain name when the
/// `URL` host is not an IP literal, so no local lookup can leak), and
/// for DNS the query rides the established TCP stream length-prefixed,
/// exactly like forwarded plain DNS over `SOCKS5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProbePath {
    /// Connect to the endpoint directly.
    Direct,
    /// Tunnel through the `SOCKS5` proxy listening at this address.
    Socks5(SocketAddr),
}

impl Default for ProbePath {
    /// Defaults to [`ProbePath::Direct`].
    fn default() -> Self {
        Self::Direct
    }
}

impl fmt::Display for ProbePath {
    /// Formats the path as `direct` or `socks5 <address>`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => formatter.write_str("direct"),
            Self::Socks5(proxy) => write!(formatter, "socks5 {proxy}"),
        }
    }
}

impl From<DnsUpstreamPath> for ProbePath {
    /// Converts a DNS forwarding path into the same probe path.
    ///
    /// The match is exhaustive on purpose: silently downgrading an
    /// unknown tunnelled path to `Direct` would turn a leak check's
    /// "tunnelled" probe into a direct one without any signal.
    fn from(path: DnsUpstreamPath) -> Self {
        match path {
            DnsUpstreamPath::Direct => Self::Direct,
            DnsUpstreamPath::Socks5(proxy) => Self::Socks5(proxy),
        }
    }
}

/// DNS record type a [`probe_dns`](super::probe_dns) query asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum DnsRecordType {
    /// IPv4 addresses (`A`).
    #[default]
    A,
    /// IPv6 addresses (`AAAA`).
    Aaaa,
}

impl DnsRecordType {
    /// Returns the wire name of this record type (`A` or `AAAA`).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
        }
    }
}

impl fmt::Display for DnsRecordType {
    /// Formats the record type as its wire name.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Result of one successful [`probe_exit_ip`](super::probe_exit_ip) call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ExitIpProbe {
    /// Public IP address the echo endpoint reported.
    pub ip: IpAddr,
    /// Round-trip time of the whole probe, in milliseconds.
    pub latency_ms: u64,
}

/// Static settings for [`probe_exit_ip`](super::probe_exit_ip).
#[derive(Clone)]
#[non_exhaustive]
pub struct ExitIpOptions {
    /// Timeout for the whole probe (connect, handshake, request, and
    /// response). Must be non-zero.
    pub timeout: Duration,
    /// TLS client configuration for `HTTPS` endpoints; `None` builds a
    /// `WebPKI`-roots configuration with the `ring` provider (the same
    /// default the DNS forwarder uses). Tests inject a config trusting
    /// a local mock's CA here.
    pub tls_client_config: Option<Arc<rustls::ClientConfig>>,
}

impl ExitIpOptions {
    /// Creates default options (5s timeout, `WebPKI` roots).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Default for ExitIpOptions {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_EXIT_IP_TIMEOUT,
            tls_client_config: None,
        }
    }
}

impl fmt::Debug for ExitIpOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExitIpOptions")
            .field("timeout", &self.timeout)
            .field(
                "tls_client_config",
                &self.tls_client_config.as_ref().map(|_| "<config>"),
            )
            .finish()
    }
}

/// Static settings for [`probe_dns`](super::probe_dns) and
/// [`check_dns_leak`](super::check_dns_leak).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DnsProbeOptions {
    /// Timeout for one query attempt. Must be non-zero.
    pub timeout: Duration,
    /// Record type to ask for.
    pub record_type: DnsRecordType,
}

impl DnsProbeOptions {
    /// Creates default options (5s timeout, `A` queries).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Default for DnsProbeOptions {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_DNS_PROBE_TIMEOUT,
            record_type: DnsRecordType::A,
        }
    }
}

/// Result of one successful [`probe_dns`](super::probe_dns) call. A
/// successful result always carries at least one resolved address; an
/// empty or error answer is reported as a [`DiagnosticsError`] instead.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DnsProbeResult {
    /// DNS server that was queried.
    pub server: SocketAddr,
    /// Queried domain, normalized without a trailing dot.
    pub domain: String,
    /// Record type that was asked for.
    pub record_type: DnsRecordType,
    /// Resolved addresses, in answer order with duplicates removed.
    pub ips: Vec<IpAddr>,
    /// Round-trip time of the query, in milliseconds.
    pub latency_ms: u64,
}

/// Outcome classification of a [`check_dns_leak`](super::check_dns_leak)
/// report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum DnsLeakStatus {
    /// The target answered, and (when a baseline was probed) its
    /// address set equals the baseline's.
    #[default]
    Pass,
    /// Both sides answered but their address sets differ.
    Mismatch,
    /// The target (or the baseline) probe failed; see the report's
    /// `error` field.
    Error,
}

impl DnsLeakStatus {
    /// Returns the lowercase machine name (`pass`, `mismatch`, or
    /// `error`).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Mismatch => "mismatch",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for DnsLeakStatus {
    /// Formats the status as its lowercase machine name.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Full result of [`check_dns_leak`](super::check_dns_leak): the
/// classification plus whichever side produced a result. On
/// [`DnsLeakStatus::Error`] the failing side is `None` and `error`
/// carries its message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnsLeakReport {
    /// DNS server the target probe queried.
    pub server: SocketAddr,
    /// Probed domain, normalized without a trailing dot (failures of
    /// domain validation echo the trimmed input instead).
    pub domain: String,
    /// Record type that was asked for.
    pub record_type: DnsRecordType,
    /// Classification of the check.
    pub status: DnsLeakStatus,
    /// Target probe result, when it succeeded.
    pub target: Option<DnsProbeResult>,
    /// Baseline probe result, when a baseline was given and answered.
    pub baseline: Option<DnsProbeResult>,
    /// Failure detail, set exactly when `status` is
    /// [`DnsLeakStatus::Error`].
    pub error: Option<String>,
}

impl DnsLeakReport {
    /// Returns `true` when the check passed.
    #[must_use]
    pub fn is_pass(&self) -> bool {
        self.status == DnsLeakStatus::Pass
    }
}

/// Why an exit-IP or DNS probe failed.
///
/// Per-check failures inside [`check_dns_leak`](super::check_dns_leak)
/// are captured in the report's `error` field instead of being returned
/// through this type; the standalone probes return it directly.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DiagnosticsError {
    /// The exit-IP `URL` cannot be used.
    #[error("invalid exit IP URL {url:?}: {reason}")]
    InvalidUrl {
        /// `URL` that was rejected.
        url: String,
        /// Why the `URL` was rejected.
        reason: String,
    },
    /// The probe domain cannot be used.
    #[error("invalid probe domain {domain:?}: {reason}")]
    InvalidDomain {
        /// Domain that was rejected.
        domain: String,
        /// Why the domain was rejected.
        reason: String,
    },
    /// Probe options are inconsistent (for example a zero timeout).
    #[error("invalid diagnostics options: {reason}")]
    InvalidOptions {
        /// Why the options were rejected.
        reason: String,
    },
    /// A probe exceeded its timeout.
    #[error("{operation} timed out after {timeout:?}")]
    Timeout {
        /// Probe that timed out (`exit IP probe` or `DNS probe`).
        operation: &'static str,
        /// Timeout that was exceeded.
        timeout: Duration,
    },
    /// Socket or stream I/O failed.
    #[error("{operation} failed: {source}")]
    Io {
        /// Operation that was attempted.
        operation: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The `SOCKS5` proxy refused or failed the tunnel.
    #[error("SOCKS5 proxy {proxy} failed: {source}")]
    Socks5 {
        /// Proxy that was contacted.
        proxy: SocketAddr,
        /// Underlying forwarding failure, kept for `source()`.
        #[source]
        source: Box<DnsError>,
    },
    /// The TLS handshake for an `HTTPS` endpoint failed.
    #[error("TLS handshake with {server_name} failed: {source}")]
    Tls {
        /// TLS server name (the `URL` host).
        server_name: String,
        /// Underlying handshake failure, kept for `source()`.
        #[source]
        source: io::Error,
    },
    /// The echo endpoint answered with a non-`200` status. Redirects
    /// are not followed, so a redirecting endpoint lands here too.
    #[error("exit IP endpoint {url} returned HTTP {status}")]
    HttpStatus {
        /// Endpoint that was queried.
        url: String,
        /// `HTTP` status code it returned.
        status: u16,
    },
    /// The echo response was larger than the accepted cap.
    #[error("exit IP response exceeds {limit} bytes")]
    ResponseTooLarge {
        /// Byte cap that was exceeded.
        limit: usize,
    },
    /// The echo response body does not carry a usable IP address.
    #[error("could not parse exit IP from endpoint response: {reason}")]
    ParseExitIp {
        /// Why parsing failed; includes a truncated body preview.
        reason: String,
    },
    /// The DNS server answered with an error, a mismatched or
    /// unparsable response, or no addresses of the requested type.
    #[error("DNS probe to {server} failed: {reason}")]
    DnsResponse {
        /// DNS server that was queried.
        server: SocketAddr,
        /// Human-readable failure detail.
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_path_display_and_from_dns_path() {
        assert_eq!(ProbePath::Direct.to_string(), "direct");
        let proxy: SocketAddr = "127.0.0.1:1080".parse().expect("proxy parses");
        assert_eq!(
            ProbePath::Socks5(proxy).to_string(),
            "socks5 127.0.0.1:1080"
        );
        assert_eq!(
            ProbePath::from(DnsUpstreamPath::Socks5(proxy)),
            ProbePath::Socks5(proxy)
        );
        assert_eq!(ProbePath::from(DnsUpstreamPath::Direct), ProbePath::Direct);
    }
}
