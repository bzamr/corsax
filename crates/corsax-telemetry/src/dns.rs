//! Hostname resolution probe through the active local SOCKS5 endpoint.
//!
//! Sends a DNS-over-HTTPS JSON query through the plugin proxy so the probe
//! exercises the same path as tunneled traffic. Hostname validation and
//! response parsing are pure and unit-tested without live network access.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use serde_json::Value;

/// Hostname resolved by the Logs-page DNS diagnostic.
pub const DEFAULT_DNS_TARGET: &str = "example.com";
/// Default timeout for one DNS-over-HTTPS probe.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum accepted DoH JSON response body.
const MAX_RESPONSE_BYTES: u64 = 16 * 1024;
/// Cloudflare DNS-over-HTTPS JSON endpoint.
const DOH_ENDPOINT: &str = "https://cloudflare-dns.com/dns-query";

/// Clean failure for a DNS probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    /// The endpoint did not respond before the timeout.
    Timeout,
    /// The hostname or proxy address is invalid.
    InvalidTarget,
    /// The DNS service returned a non-zero status code.
    QueryStatus(u16),
    /// The endpoint returned an HTTP error status.
    HttpStatus(u16),
    /// The response contained no usable address record.
    InvalidResponse,
    /// The request failed for another transport or protocol reason.
    RequestFailed(String),
}

impl fmt::Display for DnsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => formatter.write_str("DNS lookup timed out"),
            Self::InvalidTarget => formatter.write_str("invalid DNS target"),
            Self::QueryStatus(code) => write!(formatter, "DNS lookup returned status {code}"),
            Self::HttpStatus(status) => write!(formatter, "DNS endpoint returned HTTP {status}"),
            Self::InvalidResponse => formatter.write_str("DNS response contained no address"),
            Self::RequestFailed(message) => write!(formatter, "DNS lookup failed: {message}"),
        }
    }
}

impl std::error::Error for DnsError {}

/// Resolved addresses and elapsed time for one DNS probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    /// Resolved IPv4/IPv6 addresses in answer order.
    pub addresses: Vec<IpAddr>,
    /// Round-trip time of the DNS query in milliseconds.
    pub elapsed_ms: u64,
}

/// Resolves `host` through the DNS-over-HTTPS endpoint via `proxy`.
///
/// # Errors
///
/// Returns a clean [`DnsError`] for invalid hostnames, timeouts, transport or
/// HTTP failures, and unusable DNS responses.
pub fn resolve_host(host: &str, proxy: SocketAddr) -> Result<DnsAnswer, DnsError> {
    resolve_host_with_timeout(host, proxy, DEFAULT_DNS_TIMEOUT)
}

/// Resolves `host` through the proxy with an explicit timeout.
///
/// # Errors
///
/// Returns the same clean errors as [`resolve_host`].
pub fn resolve_host_with_timeout(
    host: &str,
    proxy: SocketAddr,
    timeout: Duration,
) -> Result<DnsAnswer, DnsError> {
    let host = validate_hostname(host)?;
    if proxy.port() == 0 {
        return Err(DnsError::InvalidTarget);
    }
    let endpoint = format!("{DOH_ENDPOINT}?name={host}&type=A");
    let mut builder = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .timeout_connect(Some(timeout))
        .max_redirects(3)
        .http_status_as_error(true);
    builder = builder.proxy(Some(
        ureq::Proxy::builder(ureq::ProxyProtocol::Socks5h)
            .host(&proxy.ip().to_string())
            .port(proxy.port())
            .build()
            .map_err(|_| DnsError::InvalidTarget)?,
    ));
    let agent = ureq::Agent::new_with_config(builder.build());
    let started = Instant::now();
    let mut response = agent
        .get(&endpoint)
        .header("accept", "application/dns-json")
        .call()
        .map_err(map_ureq_error)?;
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE_BYTES)
        .lossy_utf8(true)
        .read_to_string()
        .map_err(map_ureq_error)?;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(DnsAnswer {
        addresses: parse_dns_answer(&body)?,
        elapsed_ms,
    })
}

/// Parses a DNS-over-HTTPS JSON response into its IPv4/IPv6 answers.
///
/// # Errors
///
/// Returns [`DnsError::QueryStatus`] for a non-zero DNS status and
/// [`DnsError::InvalidResponse`] for malformed JSON or no address records.
pub fn parse_dns_answer(body: &str) -> Result<Vec<IpAddr>, DnsError> {
    let value: Value = serde_json::from_str(body).map_err(|_| DnsError::InvalidResponse)?;
    let status = value.get("Status").and_then(Value::as_u64).unwrap_or(0);
    if status != 0 {
        return Err(DnsError::QueryStatus(
            u16::try_from(status).unwrap_or(u16::MAX),
        ));
    }
    let answers = value
        .get("Answer")
        .and_then(Value::as_array)
        .ok_or(DnsError::InvalidResponse)?;
    let mut addresses = Vec::new();
    for answer in answers {
        let record_type = answer.get("type").and_then(Value::as_u64);
        if !matches!(record_type, Some(1) | Some(28)) {
            continue;
        }
        let Some(data) = answer.get("data").and_then(Value::as_str) else {
            continue;
        };
        if let Ok(address) = data.trim().parse::<IpAddr>() {
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        return Err(DnsError::InvalidResponse);
    }
    Ok(addresses)
}

fn validate_hostname(input: &str) -> Result<&str, DnsError> {
    let host = input.trim().trim_end_matches('.');
    if host.is_empty() || host.len() > 253 || host.parse::<IpAddr>().is_ok() {
        return Err(DnsError::InvalidTarget);
    }
    let valid = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    if valid {
        Ok(host)
    } else {
        Err(DnsError::InvalidTarget)
    }
}

fn map_ureq_error(error: ureq::Error) -> DnsError {
    match error {
        ureq::Error::Timeout(_) => DnsError::Timeout,
        ureq::Error::StatusCode(status) => DnsError::HttpStatus(status),
        ureq::Error::Io(io) if is_timeout(&io) => DnsError::Timeout,
        other => DnsError::RequestFailed(other.to_string()),
    }
}

fn is_timeout(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

#[cfg(test)]
mod tests;
