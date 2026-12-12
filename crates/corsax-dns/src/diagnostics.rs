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

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::domain::Name;
use hickory_proto::rr::{RData, RecordType as HickoryRecordType};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::config::DnsUpstreamPath;
use crate::error::DnsError;
use crate::forwarder::{default_tls_config, unspecified_addr};
use crate::socks5::{connect_via_socks5, connect_via_socks5_host};
use crate::wire;

/// Default IP-echo endpoint for [`probe_exit_ip`]: `ipify` answers a
/// plain-text public IP over `HTTPS`.
pub const DEFAULT_EXIT_IP_URL: &str = "https://api.ipify.org";
/// Default probe domain for [`probe_dns`] and [`check_dns_leak`].
pub const DEFAULT_PROBE_DOMAIN: &str = "example.com";
/// Default timeout for one [`probe_exit_ip`] attempt.
pub const DEFAULT_EXIT_IP_TIMEOUT: Duration = Duration::from_secs(5);
/// Default timeout for one [`probe_dns`] attempt.
pub const DEFAULT_DNS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Largest `HTTP` response (headers plus body) accepted from an
/// IP-echo endpoint. Echo answers are a few dozen bytes; the cap only
/// bounds a misbehaving or hostile endpoint.
const MAX_HTTP_RESPONSE_BYTES: usize = 64 * 1024;
/// Largest `HTTP` header block accepted from an IP-echo endpoint.
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
/// Read chunk size when draining an IP-echo `HTTP` response.
const HTTP_READ_CHUNK: usize = 8 * 1024;
/// Largest UDP DNS response buffer a probe reads.
const MAX_DNS_UDP_BYTES: usize = 4096;
/// Bytes of a response body quoted in parse-error messages.
const ERROR_PREVIEW_BYTES: usize = 64;
/// Longest accepted probe domain (without a trailing dot).
const MAX_DOMAIN_BYTES: usize = 253;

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

/// DNS record type a [`probe_dns`] query asks for.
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

/// Result of one successful [`probe_exit_ip`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ExitIpProbe {
    /// Public IP address the echo endpoint reported.
    pub ip: IpAddr,
    /// Round-trip time of the whole probe, in milliseconds.
    pub latency_ms: u64,
}

/// Static settings for [`probe_exit_ip`].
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

/// Static settings for [`probe_dns`] and [`check_dns_leak`].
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

/// Result of one successful [`probe_dns`] call. A successful result
/// always carries at least one resolved address; an empty or error
/// answer is reported as a [`DiagnosticsError`] instead.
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

/// Outcome classification of a [`check_dns_leak`] report.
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

/// Full result of [`check_dns_leak`]: the classification plus whichever
/// side produced a result. On [`DnsLeakStatus::Error`] the failing
/// side is `None` and `error` carries its message.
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
/// Per-check failures inside [`check_dns_leak`] are captured in the
/// report's `error` field instead of being returned through this type;
/// the standalone probes return it directly.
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

/// Probes an IP-echo endpoint and returns the public IP it observes.
///
/// `url` must be an `http://` or `https://` `URL` with a host and no
/// userinfo or fragment; a missing path defaults to `/`. The response
/// body may be a plain-text IP (the common shape, e.g. `ipify`), a
/// JSON object with a string `ip` field, or `key=value` lines carrying
/// an `ip=` entry (the Cloudflare trace shape). Surrounding whitespace
/// is trimmed in all cases. Redirects are not followed.
///
/// The probe runs under `options.timeout` as a whole: connect, `SOCKS5`
/// handshake, TLS handshake, request, and response share the one
/// budget.
///
/// # Errors
///
/// Returns [`DiagnosticsError::InvalidUrl`] / [`DiagnosticsError::InvalidOptions`]
/// for unusable inputs, [`DiagnosticsError::Timeout`] when the budget
/// runs out, [`DiagnosticsError::HttpStatus`] for a non-`200` answer,
/// and the matching transport or parse error otherwise.
pub async fn probe_exit_ip(
    url: &str,
    path: ProbePath,
    options: &ExitIpOptions,
) -> Result<ExitIpProbe, DiagnosticsError> {
    validate_exit_ip_options(options)?;
    Box::pin(with_timeout(options.timeout, "exit IP probe", async {
        probe_exit_ip_inner(url, path, options).await
    }))
    .await
}

/// Sends one DNS query to `server` and returns the resolved addresses.
///
/// With [`ProbePath::Direct`] the query goes over UDP; with
/// [`ProbePath::Socks5`] it rides a `SOCKS5` `CONNECT` TCP stream to
/// `server`, length-prefixed — the same framing forwarded plain DNS
/// uses, so the check exercises exactly the tunnelled path. `domain`
/// may carry trailing dots. Only `A`/`AAAA` answers owned by the
/// queried name (or by a name reached from it through `CNAME`
/// records in the answer) count: a response with no such record, a
/// truncated response, or any non-`NoError` response code is an
/// error.
///
/// # Errors
///
/// Returns [`DiagnosticsError::InvalidDomain`] /
/// [`DiagnosticsError::InvalidOptions`] for unusable inputs,
/// [`DiagnosticsError::Timeout`] when the query budget runs out, and
/// [`DiagnosticsError::DnsResponse`] or the transport error otherwise.
pub async fn probe_dns(
    server: SocketAddr,
    domain: &str,
    path: ProbePath,
    options: &DnsProbeOptions,
) -> Result<DnsProbeResult, DiagnosticsError> {
    validate_dns_options(options)?;
    Box::pin(with_timeout(options.timeout, "DNS probe", async {
        probe_dns_inner(server, domain, path, options).await
    }))
    .await
}

/// Probes `server` and optionally compares it against a baseline.
///
/// The target is queried over `path` (direct UDP, or `SOCKS5`-tunnelled
/// TCP). When `baseline` is given, that resolver is additionally
/// queried directly over UDP with the same domain, record type, and
/// timeout, and the two address *sets* are compared (answer order does
/// not matter; equality is strict, so CDN answers that legitimately
/// rotate between the two queries report as a mismatch rather than
/// silently passing). Without a baseline, any successful target answer
/// passes. This function never fails: a failed probe is reported as
/// [`DnsLeakStatus::Error`] with the failing side's message in
/// `error`, and a failed target skips the baseline probe entirely.
pub async fn check_dns_leak(
    server: SocketAddr,
    domain: &str,
    path: ProbePath,
    baseline: Option<SocketAddr>,
    options: &DnsProbeOptions,
) -> DnsLeakReport {
    let report_domain = domain.trim().trim_end_matches('.').to_owned();
    let failed = |error: String, target: Option<DnsProbeResult>| DnsLeakReport {
        server,
        domain: report_domain.clone(),
        record_type: options.record_type,
        status: DnsLeakStatus::Error,
        target,
        baseline: None,
        error: Some(error),
    };
    let target = match probe_dns(server, domain, path, options).await {
        Ok(result) => result,
        Err(error) => return failed(error.to_string(), None),
    };
    let Some(baseline_addr) = baseline else {
        return DnsLeakReport {
            server,
            domain: target.domain.clone(),
            record_type: target.record_type,
            status: DnsLeakStatus::Pass,
            target: Some(target),
            baseline: None,
            error: None,
        };
    };
    match probe_dns(baseline_addr, domain, ProbePath::Direct, options).await {
        Ok(baseline_result) => {
            let target_set: BTreeSet<IpAddr> = target.ips.iter().copied().collect();
            let baseline_set: BTreeSet<IpAddr> = baseline_result.ips.iter().copied().collect();
            let status = if target_set == baseline_set {
                DnsLeakStatus::Pass
            } else {
                DnsLeakStatus::Mismatch
            };
            DnsLeakReport {
                server,
                domain: target.domain.clone(),
                record_type: target.record_type,
                status,
                target: Some(target),
                baseline: Some(baseline_result),
                error: None,
            }
        }
        Err(error) => failed(format!("baseline DNS probe failed: {error}"), Some(target)),
    }
}

/// Validates exit-IP options on their own.
///
/// # Errors
///
/// Returns [`DiagnosticsError::InvalidOptions`] for a zero timeout.
fn validate_exit_ip_options(options: &ExitIpOptions) -> Result<(), DiagnosticsError> {
    if options.timeout.is_zero() {
        return Err(DiagnosticsError::InvalidOptions {
            reason: "timeout must be non-zero".to_owned(),
        });
    }
    Ok(())
}

/// Validates DNS probe options on their own.
///
/// # Errors
///
/// Returns [`DiagnosticsError::InvalidOptions`] for a zero timeout.
fn validate_dns_options(options: &DnsProbeOptions) -> Result<(), DiagnosticsError> {
    if options.timeout.is_zero() {
        return Err(DiagnosticsError::InvalidOptions {
            reason: "timeout must be non-zero".to_owned(),
        });
    }
    Ok(())
}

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

/// One parsed IP-echo `URL`. `host` keeps the bare host (IPv6 literals
/// without brackets); `path` always starts with `/` and carries any
/// query string.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    /// Whether the scheme is `https`.
    secure: bool,
    /// Host name or IP literal, without brackets or port.
    host: String,
    /// Port, already defaulted from the scheme when absent.
    port: u16,
    /// Path (default `/`) including any query string.
    path: String,
}

/// Parses and validates one IP-echo `URL`.
///
/// # Errors
///
/// Returns [`DiagnosticsError::InvalidUrl`] for anything that is not a
/// whitespace-free `http://`/`https://` `URL` with a non-empty host, a
/// usable port, and no userinfo or fragment.
fn parse_url(url: &str) -> Result<ParsedUrl, DiagnosticsError> {
    let invalid = |reason: &str| DiagnosticsError::InvalidUrl {
        url: url.to_owned(),
        reason: reason.to_owned(),
    };
    if url.is_empty()
        || url.trim() != url
        || url.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(invalid(
            "URL is empty or contains whitespace or control characters",
        ));
    }
    if url.contains('#') {
        return Err(invalid("URL fragment is not allowed"));
    }
    if url.contains('\\') {
        return Err(invalid("URL must not contain a backslash"));
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(invalid("URL must start with http:// or https://"));
    };
    let secure = if scheme.eq_ignore_ascii_case("http") {
        false
    } else if scheme.eq_ignore_ascii_case("https") {
        true
    } else {
        return Err(invalid("URL scheme must be http or https"));
    };
    if rest.is_empty() {
        return Err(invalid("URL has no host"));
    }
    let (authority, path) = match rest.find(['/', '?']) {
        Some(index) if rest[index..].starts_with('/') => (&rest[..index], rest[index..].to_owned()),
        Some(index) => (&rest[..index], format!("/{}", &rest[index..])),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() {
        return Err(invalid("URL has no host"));
    }
    if authority.contains('@') {
        return Err(invalid("URL userinfo is not allowed"));
    }
    let (host, port) = crate::config::parse_host_port(authority, url).map_err(|error| {
        DiagnosticsError::InvalidUrl {
            url: url.to_owned(),
            reason: error.to_string(),
        }
    })?;
    if host.contains('%') {
        return Err(invalid(
            "URL host must not contain percent-encoding or a zone identifier",
        ));
    }
    let port = port.unwrap_or(if secure { 443 } else { 80 });
    Ok(ParsedUrl {
        secure,
        host,
        port,
        path,
    })
}

/// Body of [`probe_exit_ip`], run under the caller's timeout budget.
async fn probe_exit_ip_inner(
    url: &str,
    path: ProbePath,
    options: &ExitIpOptions,
) -> Result<ExitIpProbe, DiagnosticsError> {
    let parsed = parse_url(url)?;
    let started = Instant::now();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: corsax-diagnostics\r\nAccept: text/plain, application/json\r\nConnection: close\r\n\r\n",
        parsed.path,
        wire::host_header(&parsed.host, parsed.port),
    );
    let mut stream = match path {
        ProbePath::Direct => connect_direct(&parsed).await?,
        ProbePath::Socks5(proxy) => {
            connect_via_socks5_host(proxy, &parsed.host, parsed.port, None, options.timeout)
                .await
                .map_err(|error| socks_error(proxy, error))?
        }
    };
    let body = if parsed.secure {
        let mut tls = tls_connect(stream, &parsed, options).await?;
        http_exchange(&mut tls, request.as_bytes(), url).await?
    } else {
        http_exchange(&mut stream, request.as_bytes(), url).await?
    };
    let ip = parse_exit_ip_body(&body)?;
    Ok(ExitIpProbe {
        ip,
        latency_ms: elapsed_ms(started),
    })
}

/// Connects directly to the parsed endpoint, resolving a non-literal
/// host through the system resolver.
///
/// # Errors
///
/// Returns [`DiagnosticsError::Io`] when resolution yields no address
/// or every resolved address refuses the connection.
async fn connect_direct(parsed: &ParsedUrl) -> Result<TcpStream, DiagnosticsError> {
    let operation = format!(
        "connecting to exit IP endpoint {}:{}",
        parsed.host, parsed.port
    );
    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        return TcpStream::connect((ip, parsed.port))
            .await
            .map_err(|source| DiagnosticsError::Io { operation, source });
    }
    let resolved = tokio::net::lookup_host((parsed.host.as_str(), parsed.port))
        .await
        .map_err(|source| DiagnosticsError::Io {
            operation: format!("resolving exit IP endpoint host {}", parsed.host),
            source,
        })?;
    let mut last_error: Option<io::Error> = None;
    for addr in resolved {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(DiagnosticsError::Io {
        operation,
        source: last_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "host resolved to no addresses",
            )
        }),
    })
}

/// Wraps `stream` in TLS with `http/1.1` ALPN for `parsed`.
///
/// # Errors
///
/// Returns [`DiagnosticsError::Tls`] when the server name is invalid
/// or the handshake fails.
async fn tls_connect(
    stream: TcpStream,
    parsed: &ParsedUrl,
    options: &ExitIpOptions,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, DiagnosticsError> {
    let tls_error = |source: io::Error| DiagnosticsError::Tls {
        server_name: parsed.host.clone(),
        source,
    };
    let base = options
        .tls_client_config
        .clone()
        .unwrap_or_else(default_tls_config);
    let mut config = (*base).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_name =
        rustls::pki_types::ServerName::try_from(parsed.host.clone()).map_err(|error| {
            tls_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid TLS server name: {error}"),
            ))
        })?;
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(server_name, stream)
        .await
        .map_err(tls_error)
}

/// Wraps a `SOCKS5` forwarding failure as a diagnostics error,
/// keeping the original [`DnsError`] reachable through `source()`.
fn socks_error(proxy: SocketAddr, error: DnsError) -> DiagnosticsError {
    DiagnosticsError::Socks5 {
        proxy,
        source: Box::new(error),
    }
}

/// Writes one `HTTP` request and reads its whole response body.
///
/// # Errors
///
/// Returns [`DiagnosticsError::Io`] for write/read failures and the
/// response error from [`read_http_response`] otherwise.
async fn http_exchange<S>(
    stream: &mut S,
    request: &[u8],
    url: &str,
) -> Result<Vec<u8>, DiagnosticsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(request)
        .await
        .map_err(|source| DiagnosticsError::Io {
            operation: "writing exit IP request".to_owned(),
            source,
        })?;
    stream
        .flush()
        .await
        .map_err(|source| DiagnosticsError::Io {
            operation: "writing exit IP request".to_owned(),
            source,
        })?;
    read_http_response(stream, url).await
}

/// Reads one `HTTP`/1.1 response and returns its decoded body.
///
/// Handles `Content-Length`, `chunked`, and close-delimited bodies,
/// returning as soon as a framed complete body has arrived (the
/// request asks for `Connection: close`, but a complete framed body
/// is enough). Non-`200` statuses are errors; redirects are not
/// followed.
///
/// # Errors
///
/// Returns [`DiagnosticsError::HttpStatus`] for a non-`200` status,
/// [`DiagnosticsError::ResponseTooLarge`] past the size caps,
/// [`DiagnosticsError::ParseExitIp`] for a malformed or truncated
/// response, and [`DiagnosticsError::Io`] for read failures.
async fn read_http_response<S>(stream: &mut S, url: &str) -> Result<Vec<u8>, DiagnosticsError>
where
    S: AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    let mut chunk = [0u8; HTTP_READ_CHUNK];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|source| DiagnosticsError::Io {
                operation: "reading exit IP response".to_owned(),
                source,
            })?;
        if read == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..read]);
        if raw.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(DiagnosticsError::ResponseTooLarge {
                limit: MAX_HTTP_RESPONSE_BYTES,
            });
        }
        if let Some(parsed) = parse_http_response(&raw, url, false) {
            return parsed;
        }
    }
    parse_http_response(&raw, url, true).unwrap_or_else(|| {
        Err(DiagnosticsError::ParseExitIp {
            reason: "response ended before a complete HTTP response arrived".to_owned(),
        })
    })
}

/// Parses buffered `HTTP` response bytes.
///
/// Returns `None` when more bytes may complete the response (unless
/// `eof` is set, in which case incompleteness is an error), `Some(Ok)`
/// for a complete `200` body, and `Some(Err)` for definitive failures.
fn parse_http_response(
    raw: &[u8],
    url: &str,
    eof: bool,
) -> Option<Result<Vec<u8>, DiagnosticsError>> {
    let parse_error = |reason: String| Some(Err(DiagnosticsError::ParseExitIp { reason }));
    let incomplete = |reason: &str| {
        if eof {
            parse_error(reason.to_owned())
        } else {
            None
        }
    };
    let Some(header_end) = wire::find_header_end(raw) else {
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Some(Err(DiagnosticsError::ResponseTooLarge {
                limit: MAX_HTTP_HEADER_BYTES,
            }));
        }
        return incomplete("response has no complete HTTP header");
    };
    if header_end > MAX_HTTP_HEADER_BYTES {
        return Some(Err(DiagnosticsError::ResponseTooLarge {
            limit: MAX_HTTP_HEADER_BYTES,
        }));
    }
    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_text.lines();
    let status_line = lines.next().unwrap_or_default();
    let Some(status) = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|token| token.parse::<u16>().ok())
    else {
        return parse_error(format!(
            "malformed HTTP status line {:?}",
            preview(status_line, ERROR_PREVIEW_BYTES)
        ));
    };
    if status != 200 {
        return Some(Err(DiagnosticsError::HttpStatus {
            url: url.to_owned(),
            status,
        }));
    }
    let (content_length, chunked) = match parse_http_head(lines) {
        Ok(head) => head,
        Err(error) => return Some(Err(error)),
    };

    let body = &raw[header_end + 4..];
    if chunked {
        return match wire::decode_chunked(body) {
            Ok(decoded) if decoded.len() > MAX_HTTP_RESPONSE_BYTES => {
                Some(Err(DiagnosticsError::ResponseTooLarge {
                    limit: MAX_HTTP_RESPONSE_BYTES,
                }))
            }
            Ok(decoded) => Some(Ok(decoded)),
            // Truncation may just mean "not all bytes arrived yet";
            // every other decode failure is definitive.
            Err(wire::ChunkDecodeError::Truncated(_)) if !eof => None,
            Err(error) => parse_error(error.to_string()),
        };
    }
    match content_length {
        Some(len) if len > MAX_HTTP_RESPONSE_BYTES => {
            Some(Err(DiagnosticsError::ResponseTooLarge {
                limit: MAX_HTTP_RESPONSE_BYTES,
            }))
        }
        Some(len) if body.len() >= len => Some(Ok(body[..len].to_vec())),
        Some(len) => {
            if eof {
                parse_error(format!(
                    "response body truncated: have {} bytes, want {len}",
                    body.len()
                ))
            } else {
                None
            }
        }
        None => {
            if eof {
                Some(Ok(body.to_vec()))
            } else {
                None
            }
        }
    }
}

/// Parses the header lines after the status line into the framing
/// the body reader needs: an optional `Content-Length` and whether
/// the body is `chunked`.
///
/// # Errors
///
/// Returns [`DiagnosticsError::ParseExitIp`] for a malformed line or
/// a duplicate/invalid framing header.
fn parse_http_head<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Result<(Option<usize>, bool), DiagnosticsError> {
    let parse_error = |reason: String| DiagnosticsError::ParseExitIp { reason };
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut seen_transfer_encoding = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(parse_error(format!(
                "malformed HTTP header line {:?}",
                preview(line, ERROR_PREVIEW_BYTES)
            )));
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err(parse_error("duplicate Content-Length header".to_owned()));
                }
                let Some(parsed) = value.parse::<usize>().ok() else {
                    return Err(parse_error(format!(
                        "invalid Content-Length header {:?}",
                        preview(value, ERROR_PREVIEW_BYTES)
                    )));
                };
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                if seen_transfer_encoding {
                    return Err(parse_error("duplicate Transfer-Encoding header".to_owned()));
                }
                seen_transfer_encoding = true;
                chunked = value.to_ascii_lowercase().contains("chunked");
            }
            _ => {}
        }
    }
    Ok((content_length, chunked))
}

/// Truncates `text` to at most `max_chars` characters for error
/// previews, without ever splitting a UTF-8 boundary.
fn preview(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

/// Extracts the reported IP from an echo endpoint's response body.
///
/// Accepts a plain-text IP, a JSON object with a string `ip` field,
/// or `key=value` lines carrying an `ip=` entry; surrounding
/// whitespace is trimmed in every case.
///
/// # Errors
///
/// Returns [`DiagnosticsError::ParseExitIp`] when the body is not
/// UTF-8 or carries no usable IP in any of those shapes.
fn parse_exit_ip_body(body: &[u8]) -> Result<IpAddr, DiagnosticsError> {
    let parse_error = |reason: String| DiagnosticsError::ParseExitIp { reason };
    let text = String::from_utf8(body.to_vec())
        .map_err(|_| parse_error("response body is not valid UTF-8".to_owned()))?;
    let trimmed = text.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip);
    }
    if trimmed.starts_with('{') {
        return parse_exit_ip_json(trimmed).map_err(parse_error);
    }
    for line in trimmed.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("ip") {
            let value = value.trim();
            if let Ok(ip) = value.parse::<IpAddr>() {
                return Ok(ip);
            }
            return Err(parse_error(format!(
                "ip= entry {:?} is not an IP address",
                preview(value, ERROR_PREVIEW_BYTES)
            )));
        }
    }
    Err(parse_error(format!(
        "response body is not an IP address: {:?}",
        preview(trimmed, ERROR_PREVIEW_BYTES)
    )))
}

/// Extracts the `ip` field from a JSON echo response.
///
/// # Errors
///
/// Returns a reason string when the body is invalid JSON, is not an
/// object, has no string `ip` field, or the field is not an IP.
fn parse_exit_ip_json(text: &str) -> Result<IpAddr, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|error| format!("invalid JSON response: {error}"))?;
    let Some(object) = value.as_object() else {
        return Err("JSON response is not an object".to_owned());
    };
    match object.get("ip") {
        Some(serde_json::Value::String(field)) => field.trim().parse::<IpAddr>().map_err(|_| {
            format!(
                "JSON ip field {:?} is not an IP address",
                preview(field, ERROR_PREVIEW_BYTES)
            )
        }),
        Some(_) => Err("JSON ip field is not a string".to_owned()),
        None => Err("JSON response has no ip field".to_owned()),
    }
}

/// Normalizes a probe domain: trims surrounding whitespace and any
/// trailing dots, then checks the DNS wire constraints locally so a
/// malformed name fails before any packet is sent.
///
/// # Errors
///
/// Returns [`DiagnosticsError::InvalidDomain`] for an empty,
/// whitespace-bearing, over-long, or label-invalid domain.
fn normalize_domain(domain: &str) -> Result<String, DiagnosticsError> {
    let invalid = |reason: &str| DiagnosticsError::InvalidDomain {
        domain: domain.to_owned(),
        reason: reason.to_owned(),
    };
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return Err(invalid("domain must not be empty"));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(invalid(
            "domain must not contain whitespace or control characters",
        ));
    }
    let normalized = trimmed.trim_end_matches('.');
    if normalized.is_empty() {
        return Err(invalid("domain must not be only a trailing dot"));
    }
    if normalized.len() > MAX_DOMAIN_BYTES {
        return Err(invalid("domain exceeds 253 bytes"));
    }
    // One parse here proves the labels are wire-valid; the query
    // builder parses again for the wire form.
    Name::from_ascii(normalized).map_err(|error| DiagnosticsError::InvalidDomain {
        domain: domain.to_owned(),
        reason: format!("invalid domain name: {error}"),
    })?;
    Ok(normalized.to_owned())
}

/// Body of [`probe_dns`], run under the caller's timeout budget.
async fn probe_dns_inner(
    server: SocketAddr,
    domain: &str,
    path: ProbePath,
    options: &DnsProbeOptions,
) -> Result<DnsProbeResult, DiagnosticsError> {
    let normalized = normalize_domain(domain)?;
    let (query, query_bytes, qname) = build_dns_query(server, &normalized, options.record_type)?;
    let started = Instant::now();
    let response_bytes = match path {
        ProbePath::Direct => exchange_dns_udp(server, &query_bytes).await?,
        ProbePath::Socks5(proxy) => {
            exchange_dns_socks5(server, proxy, &query_bytes, options.timeout).await?
        }
    };
    wire::validate_response(&response_bytes, &query)
        .map_err(|reason| DiagnosticsError::DnsResponse { server, reason })?;
    let message =
        Message::from_vec(&response_bytes).map_err(|error| DiagnosticsError::DnsResponse {
            server,
            reason: format!("invalid DNS response: {error}"),
        })?;
    if message.metadata.message_type != MessageType::Response {
        return Err(DiagnosticsError::DnsResponse {
            server,
            reason: "payload is not a DNS response".to_owned(),
        });
    }
    // Without `EDNS` a UDP answer that did not fit is truncated:
    // its answer section is partial by definition, so reporting the
    // addresses that did arrive as a complete answer would corrupt
    // any comparison against a full (e.g. TCP) answer.
    if message.metadata.truncation {
        return Err(DiagnosticsError::DnsResponse {
            server,
            reason: "response truncated; retry over TCP".to_owned(),
        });
    }
    if message.metadata.response_code != ResponseCode::NoError {
        return Err(DiagnosticsError::DnsResponse {
            server,
            reason: format!("resolver returned {}", message.metadata.response_code),
        });
    }
    let ips = extract_ips(&message, options.record_type, &qname);
    if ips.is_empty() {
        return Err(DiagnosticsError::DnsResponse {
            server,
            reason: format!("no {} records in response", options.record_type.as_str()),
        });
    }
    Ok(DnsProbeResult {
        server,
        domain: normalized,
        record_type: options.record_type,
        ips,
        latency_ms: elapsed_ms(started),
    })
}

/// Builds one recursive `A`/`AAAA` query message and its wire bytes.
///
/// # Errors
///
/// Returns [`DiagnosticsError::InvalidDomain`] for a name
/// `hickory-proto` rejects and [`DiagnosticsError::DnsResponse`] when
/// serialization fails.
fn build_dns_query(
    server: SocketAddr,
    domain: &str,
    record_type: DnsRecordType,
) -> Result<(Message, Vec<u8>, Name), DiagnosticsError> {
    let mut name = Name::from_ascii(domain).map_err(|error| DiagnosticsError::InvalidDomain {
        domain: domain.to_owned(),
        reason: format!("invalid domain name: {error}"),
    })?;
    // Responses echo the question as a fully-qualified name; without
    // this the wire validator's question comparison sees a different
    // `Name` value than the one that was sent.
    name.set_fqdn(true);
    let query_type = match record_type {
        DnsRecordType::A => HickoryRecordType::A,
        DnsRecordType::Aaaa => HickoryRecordType::AAAA,
    };
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(name.clone(), query_type));
    let bytes = query
        .to_vec()
        .map_err(|error| DiagnosticsError::DnsResponse {
            server,
            reason: format!("failed to encode DNS query: {error}"),
        })?;
    Ok((query, bytes, name))
}

/// Sends `query_bytes` to `server` over connected UDP and reads one
/// response datagram.
///
/// # Errors
///
/// Returns [`DiagnosticsError::DnsResponse`] wrapping the socket
/// failure detail.
async fn exchange_dns_udp(
    server: SocketAddr,
    query_bytes: &[u8],
) -> Result<Vec<u8>, DiagnosticsError> {
    let failure = |reason: String| DiagnosticsError::DnsResponse { server, reason };
    let socket = UdpSocket::bind(unspecified_addr(server.is_ipv6()))
        .await
        .map_err(|error| failure(format!("binding UDP socket: {error}")))?;
    socket
        .connect(server)
        .await
        .map_err(|error| failure(format!("connecting UDP socket: {error}")))?;
    socket
        .send(query_bytes)
        .await
        .map_err(|error| failure(format!("sending UDP query: {error}")))?;
    let mut buffer = vec![0u8; MAX_DNS_UDP_BYTES];
    let received = socket
        .recv(&mut buffer)
        .await
        .map_err(|error| failure(format!("receiving UDP response: {error}")))?;
    buffer.truncate(received);
    Ok(buffer)
}

/// Sends `query_bytes` to `server` through the `SOCKS5` proxy at
/// `proxy` over one length-prefixed TCP exchange.
///
/// # Errors
///
/// Returns [`DiagnosticsError::Socks5`] when the tunnel cannot be
/// established and [`DiagnosticsError::DnsResponse`] when the framed
/// exchange itself fails.
async fn exchange_dns_socks5(
    server: SocketAddr,
    proxy: SocketAddr,
    query_bytes: &[u8],
    connect_timeout: Duration,
) -> Result<Vec<u8>, DiagnosticsError> {
    let failure = |reason: String| DiagnosticsError::DnsResponse { server, reason };
    let mut stream = connect_via_socks5(proxy, server, None, connect_timeout)
        .await
        .map_err(|error| socks_error(proxy, error))?;
    wire::write_length_prefixed(&mut stream, query_bytes)
        .await
        .map_err(|error| failure(format!("writing framed DNS query: {error}")))?;
    wire::read_length_prefixed(&mut stream)
        .await
        .map_err(|error| failure(format!("reading framed DNS response: {error}")))?
        .ok_or_else(|| failure("stream closed without a response".to_owned()))
}

/// Collects the `A`/`AAAA` addresses answering `qname`, in answer
/// order with duplicates removed.
///
/// Only records whose owner name is the queried name — or a name
/// reached from it by following `CNAME` records in the answer
/// section — count. A resolver answering the right question with
/// another name's records (wildcard/captive-portal style mixes)
/// therefore contributes nothing instead of being reported as the
/// queried domain's addresses.
fn extract_ips(message: &Message, record_type: DnsRecordType, qname: &Name) -> Vec<IpAddr> {
    // Grow the accepted owner set along CNAME hops until it stops
    // changing; answer sections here are tiny.
    let mut chain: Vec<Name> = vec![qname.clone()];
    loop {
        let mut grew = false;
        for record in &message.answers {
            if chain.contains(&record.name)
                && let RData::CNAME(target) = &record.data
                && !chain.contains(&target.0)
            {
                chain.push(target.0.clone());
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }

    let mut ips: Vec<IpAddr> = Vec::new();
    for record in &message.answers {
        if !chain.contains(&record.name) {
            continue;
        }
        let ip = match (record_type, &record.data) {
            (DnsRecordType::A, RData::A(record_a)) => Some(IpAddr::V4(record_a.0)),
            (DnsRecordType::Aaaa, RData::AAAA(record_aaaa)) => Some(IpAddr::V6(record_aaaa.0)),
            _ => None,
        };
        if let Some(ip) = ip
            && !ips.contains(&ip)
        {
            ips.push(ip);
        }
    }
    ips
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_url_defaults_ports_and_paths() {
        let parsed = parse_url("http://127.0.0.1:8080").expect("bare host parses");
        assert_eq!(
            parsed,
            ParsedUrl {
                secure: false,
                host: "127.0.0.1".to_owned(),
                port: 8080,
                path: "/".to_owned(),
            }
        );
        let parsed = parse_url("https://api.ipify.org?format=json").expect("query parses");
        assert!(parsed.secure);
        assert_eq!(parsed.host, "api.ipify.org");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.path, "/?format=json");
        let parsed = parse_url("HTTP://127.0.0.1/ip").expect("scheme case is insignificant");
        assert!(!parsed.secure);
        assert_eq!(parsed.port, 80);
        let parsed = parse_url("http://[2001:db8::1]/ip?x=1").expect("IPv6 host parses");
        assert_eq!(parsed.host, "2001:db8::1");
        assert_eq!(parsed.port, 80);
        assert_eq!(parsed.path, "/ip?x=1");
    }

    #[test]
    fn parse_url_rejects_unsafe_or_unsupported_shapes() {
        for url in [
            "",
            " api.ipify.org",
            "api.ipify.org",
            "ftp://127.0.0.1/ip",
            "http://",
            "http://user@127.0.0.1/ip",
            "http://127.0.0.1/ip#frag",
            "http://127.0.0.1:0/ip",
            "http://127.0.0.1:99999/ip",
            "http://127.0.0.1/ip with space",
            "http://exa mple.test/ip",
            "http://127.0.0.1\\ip",
            "http://%31%32%37.0.0.1/ip",
        ] {
            let error = parse_url(url).expect_err("URL should be rejected");
            assert!(
                matches!(error, DiagnosticsError::InvalidUrl { .. }),
                "URL {url:?} should give InvalidUrl, got {error:?}"
            );
        }
    }

    #[test]
    fn parse_exit_ip_body_accepts_plain_json_and_trace_shapes() {
        let plain: IpAddr = "203.0.113.7".parse().expect("fixture IP parses");
        assert_eq!(
            parse_exit_ip_body(b" 203.0.113.7\n").expect("plain IP parses"),
            plain
        );
        assert_eq!(
            parse_exit_ip_body(br#"{"ip":"198.51.100.9"}"#).expect("JSON IP parses"),
            "198.51.100.9".parse::<IpAddr>().expect("fixture IP parses")
        );
        assert_eq!(
            parse_exit_ip_body(b"fl=1f1\nip=2001:db8::5\nloc=NL\n").expect("trace IP parses"),
            "2001:db8::5".parse::<IpAddr>().expect("fixture IP parses")
        );
    }

    #[test]
    fn parse_exit_ip_body_rejects_unusable_bodies() {
        for body in [
            &b"<html>203.0.113.7</html>"[..],
            br#"{"address":"203.0.113.7"}"#,
            br#"{"ip":42}"#,
            br#"{"ip":"not-an-ip"}"#,
            b"ip=not-an-ip\n",
            b"",
        ] {
            let error = parse_exit_ip_body(body).expect_err("body should be rejected");
            assert!(
                matches!(error, DiagnosticsError::ParseExitIp { .. }),
                "body {:?} should give ParseExitIp, got {error:?}",
                String::from_utf8_lossy(body)
            );
        }
        let binary: &[u8] = b"\xff\xfe not utf8";
        assert!(matches!(
            parse_exit_ip_body(binary),
            Err(DiagnosticsError::ParseExitIp { .. })
        ));
    }

    #[test]
    fn normalize_domain_trims_one_trailing_dot_and_rejects_bad_names() {
        assert_eq!(
            normalize_domain("Example.Test.").expect("FQDN parses"),
            "Example.Test"
        );
        assert_eq!(
            normalize_domain("example.test").expect("name parses"),
            "example.test"
        );
        // Underscore labels stay accepted: `Name::from_ascii` allows
        // them for SRV-style names, which are legitimate probe targets.
        for domain in ["", " ", ".", "exa mple.test"] {
            let error = normalize_domain(domain).expect_err("domain should be rejected");
            assert!(
                matches!(error, DiagnosticsError::InvalidDomain { .. }),
                "domain {domain:?} should give InvalidDomain, got {error:?}"
            );
        }
    }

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
