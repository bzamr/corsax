//! One-shot exit IP lookup and response parsing.
//!
//! Lookups are explicitly triggered; this module never polls. Requests run
//! through the active local SOCKS5 endpoint when one is supplied, and every
//! failure maps to a clean offline/error state instead of blocking or panicking.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde_json::Value;

/// Default endpoint returning the Cloudflare `trace` (`ip=` / `loc=`) text.
pub const DEFAULT_IP_ENDPOINT: &str = "https://www.cloudflare.com/cdn-cgi/trace";
/// Default per-request timeout; keeps the UI responsive on network failures.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound on an exit-IP response body.
const MAX_RESPONSE_BYTES: u64 = 4096;

/// Clean error state for an exit IP lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitIpError {
    /// The endpoint did not respond before the timeout.
    Timeout,
    /// The configured endpoint or proxy address is invalid.
    InvalidEndpoint,
    /// The endpoint returned an HTTP error status.
    HttpStatus(u16),
    /// The response was not a valid plain-text or simple-JSON IP address.
    InvalidResponse,
    /// The request failed for another transport or protocol reason.
    RequestFailed(String),
}

impl fmt::Display for ExitIpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => formatter.write_str("exit IP lookup timed out"),
            Self::InvalidEndpoint => formatter.write_str("invalid exit IP endpoint"),
            Self::HttpStatus(status) => {
                write!(formatter, "exit IP endpoint returned HTTP {status}")
            }
            Self::InvalidResponse => {
                formatter.write_str("exit IP response was not a valid IP address")
            }
            Self::RequestFailed(message) => write!(formatter, "exit IP lookup failed: {message}"),
        }
    }
}

impl std::error::Error for ExitIpError {}

/// Resolved exit IP and optional country code reported by the endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitIp {
    /// The public exit address.
    pub ip: IpAddr,
    /// Two-letter country code when the endpoint reports one.
    pub country_code: Option<String>,
}

/// Display state for the last exit IP lookup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ExitIpState {
    /// No lookup has run yet.
    #[default]
    Unknown,
    /// A lookup is currently in flight.
    Loading,
    /// The last lookup succeeded.
    Available(ExitIp),
    /// The last lookup failed or the backend is offline.
    Offline(ExitIpError),
}

impl ExitIpState {
    /// Returns the resolved IP address when available.
    #[must_use]
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Available(exit) => Some(exit.ip),
            _ => None,
        }
    }

    /// Returns a compact display label for telemetry consumers.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Unknown => "Unknown".to_owned(),
            Self::Loading => "Checking…".to_owned(),
            Self::Available(exit) => match &exit.country_code {
                Some(code) => format!("{} {code}", exit.ip),
                None => exit.ip.to_string(),
            },
            Self::Offline(ExitIpError::Timeout) => "Timeout".to_owned(),
            Self::Offline(_) => "Offline".to_owned(),
        }
    }
}

/// Parses a plain-text, Cloudflare trace, or simple JSON exit IP response.
///
/// Plain text is trimmed and parsed directly. Cloudflare `trace` bodies are
/// key/value lines (`ip=…`, `loc=US`). Simple JSON objects may carry the
/// address under `ip`, `origin`, `query`, or `address`; a comma-separated
/// `origin` uses its first address. HTML errors and malformed bodies are
/// rejected as [`ExitIpError::InvalidResponse`].
///
/// # Errors
///
/// Returns [`ExitIpError::InvalidResponse`] when the response does not contain
/// a valid IPv4 or IPv6 address.
pub fn parse_exit_ip(body: &str) -> Result<ExitIp, ExitIpError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(ExitIpError::InvalidResponse);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ExitIp {
            ip,
            country_code: None,
        });
    }
    if let Some(result) = parse_trace_exit_ip(trimmed) {
        return result;
    }
    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return Err(ExitIpError::InvalidResponse);
    };
    let candidate = match &value {
        Value::String(text) => Some(text.as_str()),
        Value::Object(map) => ["ip", "origin", "query", "address"]
            .into_iter()
            .find_map(|key| map.get(key).and_then(Value::as_str)),
        _ => None,
    };
    let candidate = candidate.ok_or(ExitIpError::InvalidResponse)?.trim();
    let first = candidate.split(',').next().unwrap_or(candidate).trim();
    let ip = first
        .parse::<IpAddr>()
        .map_err(|_| ExitIpError::InvalidResponse)?;
    Ok(ExitIp {
        ip,
        country_code: None,
    })
}

fn parse_trace_exit_ip(body: &str) -> Option<Result<ExitIp, ExitIpError>> {
    let mut ip = None;
    let mut country = None;
    for line in body.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "ip" => ip = Some(value.trim()),
            "loc" => country = Some(value.trim()),
            _ => {}
        }
    }
    let ip = ip?;
    let Ok(ip) = ip.parse::<IpAddr>() else {
        return Some(Err(ExitIpError::InvalidResponse));
    };
    Some(Ok(ExitIp {
        ip,
        country_code: normalize_country_code(country),
    }))
}

fn normalize_country_code(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    let valid = value.len() == 2
        && value.bytes().all(|byte| byte.is_ascii_alphabetic())
        && !value.eq_ignore_ascii_case("XX");
    valid.then(|| value.to_ascii_uppercase())
}

/// Performs a one-shot exit IP lookup with the default timeout.
///
/// `proxy` is the active local SOCKS5 endpoint; when `None`, the request goes
/// directly to the configured endpoint.
///
/// # Errors
///
/// Returns a clean [`ExitIpError`] on timeout, transport failure, HTTP error,
/// invalid endpoint, or an unparseable response.
pub fn lookup_exit_ip(endpoint: &str, proxy: Option<SocketAddr>) -> Result<ExitIp, ExitIpError> {
    lookup_exit_ip_with_timeout(endpoint, proxy, DEFAULT_TIMEOUT)
}

/// Performs a one-shot exit IP lookup with an explicit timeout.
///
/// # Errors
///
/// Returns the same clean errors as [`lookup_exit_ip`].
pub fn lookup_exit_ip_with_timeout(
    endpoint: &str,
    proxy: Option<SocketAddr>,
    timeout: Duration,
) -> Result<ExitIp, ExitIpError> {
    let endpoint = endpoint.trim();
    let valid_scheme = endpoint.split_once("://").is_some_and(|(scheme, _)| {
        matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
    });
    if endpoint.is_empty() || !valid_scheme {
        return Err(ExitIpError::InvalidEndpoint);
    }
    let mut builder = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .timeout_connect(Some(timeout))
        .max_redirects(3)
        .http_status_as_error(true);
    builder = builder.proxy(match proxy {
        Some(proxy) => Some(
            ureq::Proxy::builder(ureq::ProxyProtocol::Socks5h)
                .host(&proxy.ip().to_string())
                .port(proxy.port())
                .build()
                .map_err(|_| ExitIpError::InvalidEndpoint)?,
        ),
        None => None,
    });
    let agent = ureq::Agent::new_with_config(builder.build());
    let mut response = agent.get(endpoint).call().map_err(map_ureq_error)?;
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE_BYTES)
        .lossy_utf8(true)
        .read_to_string()
        .map_err(map_ureq_error)?;
    parse_exit_ip(&body)
}

fn map_ureq_error(error: ureq::Error) -> ExitIpError {
    match error {
        ureq::Error::Timeout(_) => ExitIpError::Timeout,
        ureq::Error::StatusCode(status) => ExitIpError::HttpStatus(status),
        ureq::Error::BadUri(_) | ureq::Error::InvalidProxyUrl => ExitIpError::InvalidEndpoint,
        ureq::Error::Io(io) if is_timeout(&io) => ExitIpError::Timeout,
        other => ExitIpError::RequestFailed(other.to_string()),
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
