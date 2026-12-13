//! Public-IP exit probes over direct or `SOCKS5` connections.
//!
//! The probe validates its endpoint, opens one stream, optionally
//! wraps it in TLS, and runs one bounded `HTTP` exchange.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use tokio::net::TcpStream;

use crate::forwarder::default_tls_config;
use crate::socks5::connect_via_socks5_host;
use crate::wire;

use super::http::{ParsedUrl, http_exchange, parse_exit_ip_body, parse_url};
use super::types::{DiagnosticsError, ExitIpOptions, ExitIpProbe, ProbePath};
use super::{elapsed_ms, socks_error, with_timeout};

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
