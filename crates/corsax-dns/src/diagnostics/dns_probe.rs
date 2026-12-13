//! Single-query DNS probes over direct UDP or `SOCKS5`-tunnelled TCP.
//!
//! The query is built locally, validated against the wire format, and
//! the response is checked before any address is reported.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::domain::Name;
use hickory_proto::rr::{RData, RecordType as HickoryRecordType};
use tokio::net::UdpSocket;

use crate::forwarder::unspecified_addr;
use crate::socks5::connect_via_socks5;
use crate::wire;

use super::types::{DiagnosticsError, DnsProbeOptions, DnsProbeResult, DnsRecordType, ProbePath};
use super::{elapsed_ms, socks_error, with_timeout};

/// Largest UDP DNS response buffer a probe reads.
const MAX_DNS_UDP_BYTES: usize = 4096;
/// Longest accepted probe domain (without a trailing dot).
const MAX_DOMAIN_BYTES: usize = 253;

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
}
