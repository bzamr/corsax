//! Minimal `SOCKS5` client (no-auth `CONNECT`) used to tunnel DNS queries
//! through the exit plugin's local proxy.
//!
//! Only the subset DNS needs is implemented: greeting with the `no
//! authentication` method, then a `CONNECT` to an IP-literal target (DNS
//! upstreams are always configured as IPs here, never as names needing a
//! local lookup), or — for diagnostics — to a host name sent as a
//! domain target so the proxy resolves it. The established TCP stream
//! is handed back.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;

use crate::config::SocketHook;
use crate::error::DnsError;

const SOCKS_VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_NO_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_IPV6: u8 = 0x04;
const ATYP_DOMAIN: u8 = 0x03;

/// One `CONNECT` destination: an IP-literal socket address, or a host
/// name with a port to be resolved by the proxy itself.
enum ConnectTarget<'a> {
    /// Connect to this IP-literal address.
    SocketAddr(SocketAddr),
    /// Connect to this host (IP literal or domain name) and port.
    Host(&'a str, u16),
}

impl ConnectTarget<'_> {
    /// Address named in upstream errors (`proxy` for host targets,
    /// whose address is only known to the proxy).
    fn error_server(&self, proxy: SocketAddr) -> SocketAddr {
        match self {
            Self::SocketAddr(target) => *target,
            Self::Host(_, _) => proxy,
        }
    }
}

/// Connects to `target` through the `SOCKS5` proxy at `proxy`.
///
/// The `hook` runs on the unconnected proxy socket, before connecting
/// to the proxy, so route protection covers the `SOCKS5` connection
/// itself. The caller applies its own attempt timeout around the
/// returned stream's use.
pub(crate) async fn connect_via_socks5(
    proxy: SocketAddr,
    target: SocketAddr,
    hook: Option<&dyn SocketHook>,
    connect_timeout: Duration,
) -> Result<TcpStream, DnsError> {
    connect_via_socks5_target(
        proxy,
        ConnectTarget::SocketAddr(target),
        hook,
        connect_timeout,
    )
    .await
}

/// Connects to `host`:`port` through the `SOCKS5` proxy at `proxy`.
///
/// A non-literal host is sent as a `SOCKS5` domain-name `CONNECT`, so
/// the proxy resolves it and no local lookup can leak the name; a host
/// that parses as an IP literal rides the IP address types instead.
/// This is the seam diagnostics need: the existing
/// [`connect_via_socks5`] only targets DNS upstreams, which this crate
/// always configures as IP literals.
pub(crate) async fn connect_via_socks5_host(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    hook: Option<&dyn SocketHook>,
    connect_timeout: Duration,
) -> Result<TcpStream, DnsError> {
    connect_via_socks5_target(
        proxy,
        ConnectTarget::Host(host, port),
        hook,
        connect_timeout,
    )
    .await
}

/// Shared `SOCKS5` `CONNECT` handshake for both target forms.
///
/// `connect_timeout` bounds the whole handshake — TCP connect,
/// greeting, request, and reply — not only the connect, so callers
/// get the budget their parameter name promises even without their
/// own outer timeout.
async fn connect_via_socks5_target(
    proxy: SocketAddr,
    target: ConnectTarget<'_>,
    hook: Option<&dyn SocketHook>,
    connect_timeout: Duration,
) -> Result<TcpStream, DnsError> {
    let server = target.error_server(proxy);
    timeout(
        connect_timeout,
        connect_via_socks5_handshake(proxy, target, hook),
    )
    .await
    .map_err(|_| DnsError::Upstream {
        server,
        reason: format!("via SOCKS5 proxy {proxy}: SOCKS5 handshake timed out"),
    })?
}

/// The handshake itself, run under [`connect_via_socks5_target`]'s
/// timeout.
async fn connect_via_socks5_handshake(
    proxy: SocketAddr,
    target: ConnectTarget<'_>,
    hook: Option<&dyn SocketHook>,
) -> Result<TcpStream, DnsError> {
    let server = target.error_server(proxy);
    let upstream = |reason: String| DnsError::Upstream {
        server,
        reason: format!("via SOCKS5 proxy {proxy}: {reason}"),
    };
    let socket = if proxy.is_ipv6() {
        TcpSocket::new_v6()
    } else {
        TcpSocket::new_v4()
    }
    .map_err(|error| upstream(format!("creating TCP socket: {error}")))?;
    if let Some(hook) = hook {
        hook.on_tcp_socket(&socket)
            .map_err(|error| upstream(format!("socket hook on TCP socket: {error}")))?;
    }
    let mut stream = socket
        .connect(proxy)
        .await
        .map_err(|error| upstream(format!("connecting to SOCKS5 proxy: {error}")))?;

    // Greeting: version, one method (no-auth).
    stream
        .write_all(&[SOCKS_VERSION, 1, METHOD_NO_AUTH])
        .await
        .map_err(|error| upstream(format!("writing SOCKS5 greeting: {error}")))?;
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .await
        .map_err(|error| upstream(format!("reading SOCKS5 greeting: {error}")))?;
    if greeting[0] != SOCKS_VERSION || greeting[1] == METHOD_NO_ACCEPTABLE {
        return Err(upstream(
            "SOCKS5 proxy rejected no-auth greeting".to_owned(),
        ));
    }
    if greeting[1] != METHOD_NO_AUTH {
        return Err(upstream(format!(
            "SOCKS5 proxy selected unsupported auth method {:#04x}",
            greeting[1]
        )));
    }

    let request = build_connect_request(&target, server, proxy)?;
    stream
        .write_all(&request)
        .await
        .map_err(|error| upstream(format!("writing SOCKS5 CONNECT: {error}")))?;

    // Reply: version, status, reserved, bound address, bound port.
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|error| upstream(format!("reading SOCKS5 reply: {error}")))?;
    if head[0] != SOCKS_VERSION {
        return Err(upstream("SOCKS5 reply has wrong version".to_owned()));
    }
    if head[1] != 0 {
        return Err(upstream(format!(
            "SOCKS5 CONNECT failed with reply {:#04x}",
            head[1]
        )));
    }
    let bound_len: usize = match head[3] {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN => usize::from(
            stream
                .read_u8()
                .await
                .map_err(|error| upstream(format!("reading SOCKS5 bound domain: {error}")))?,
        ),
        other => {
            return Err(upstream(format!(
                "SOCKS5 reply has unknown address type {other:#04x}"
            )));
        }
    };
    let mut bound = vec![0u8; bound_len + 2];
    stream
        .read_exact(&mut bound)
        .await
        .map_err(|error| upstream(format!("reading SOCKS5 bound address: {error}")))?;
    Ok(stream)
}

/// Builds the `CONNECT` request bytes for `target`.
///
/// IP-literal targets ride the address types; a domain host rides
/// `ATYP_DOMAIN` so the proxy resolves it.
///
/// # Errors
///
/// Returns [`DnsError::Upstream`] attached to `server` when a domain
/// host is empty, unframeable, or carries whitespace/control bytes.
fn build_connect_request(
    target: &ConnectTarget<'_>,
    server: SocketAddr,
    proxy: SocketAddr,
) -> Result<Vec<u8>, DnsError> {
    let upstream = |reason: String| DnsError::Upstream {
        server,
        reason: format!("via SOCKS5 proxy {proxy}: {reason}"),
    };
    let mut request = vec![SOCKS_VERSION, CMD_CONNECT, 0];
    let (host_ip, target_port) = match target {
        ConnectTarget::SocketAddr(addr) => (Some(addr.ip()), addr.port()),
        ConnectTarget::Host(host, port) => (host.parse::<IpAddr>().ok(), *port),
    };
    match host_ip {
        Some(IpAddr::V4(ip)) => {
            request.push(ATYP_IPV4);
            request.extend_from_slice(&ip.octets());
        }
        Some(IpAddr::V6(ip)) => {
            request.push(ATYP_IPV6);
            request.extend_from_slice(&ip.octets());
        }
        None => {
            let host = match target {
                ConnectTarget::Host(host, _) => *host,
                // `host_ip` is only `None` on the host arm above.
                ConnectTarget::SocketAddr(_) => {
                    return Err(upstream("missing CONNECT host".to_owned()));
                }
            };
            if host.is_empty()
                || host
                    .bytes()
                    .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
            {
                return Err(upstream(format!(
                    "SOCKS5 CONNECT host {host:?} is empty or contains whitespace or control characters"
                )));
            }
            let host_len = u8::try_from(host.len()).map_err(|_| {
                upstream(format!(
                    "SOCKS5 CONNECT host of {} bytes exceeds the 255-byte domain limit",
                    host.len()
                ))
            })?;
            request.push(ATYP_DOMAIN);
            request.push(host_len);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&target_port.to_be_bytes());
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy() -> SocketAddr {
        "127.0.0.1:1080".parse().expect("proxy fixture parses")
    }

    #[test]
    fn connect_request_frames_ipv4_ipv6_and_domain_targets() {
        let v4: SocketAddr = "192.0.2.1:53".parse().expect("v4 fixture parses");
        let request = build_connect_request(&ConnectTarget::SocketAddr(v4), v4, proxy())
            .expect("IPv4 request builds");
        assert_eq!(
            request,
            vec![
                SOCKS_VERSION,
                CMD_CONNECT,
                0,
                ATYP_IPV4,
                192,
                0,
                2,
                1,
                0,
                53
            ]
        );

        let v6: SocketAddr = "[2001:db8::1]:853".parse().expect("v6 fixture parses");
        let request = build_connect_request(&ConnectTarget::SocketAddr(v6), v6, proxy())
            .expect("IPv6 request builds");
        let mut expected = vec![SOCKS_VERSION, CMD_CONNECT, 0, ATYP_IPV6];
        expected.extend_from_slice(
            &std::net::Ipv6Addr::from([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
                .octets(),
        );
        expected.extend_from_slice(&853u16.to_be_bytes());
        assert_eq!(request, expected);

        // A literal host on the host arm rides the address types too.
        let request =
            build_connect_request(&ConnectTarget::Host("2001:db8::2", 80), proxy(), proxy())
                .expect("literal IPv6 host request builds");
        assert_eq!(request[3], ATYP_IPV6);

        // A domain host rides ATYP_DOMAIN with a length byte, so the
        // proxy — not this host — resolves it.
        let request =
            build_connect_request(&ConnectTarget::Host("example.test", 8080), proxy(), proxy())
                .expect("domain request builds");
        let mut expected = vec![SOCKS_VERSION, CMD_CONNECT, 0, ATYP_DOMAIN, 12];
        expected.extend_from_slice(b"example.test");
        expected.extend_from_slice(&8080u16.to_be_bytes());
        assert_eq!(request, expected);
    }

    #[test]
    fn connect_request_rejects_unframeable_domain_hosts() {
        for host in ["", "exa mple.test"] {
            assert!(
                build_connect_request(&ConnectTarget::Host(host, 443), proxy(), proxy()).is_err(),
                "host {host:?} should be rejected"
            );
        }
        let long_host = "a".repeat(256);
        assert!(
            build_connect_request(&ConnectTarget::Host(&long_host, 443), proxy(), proxy()).is_err(),
            "an over-long domain host should be rejected"
        );
    }
}
