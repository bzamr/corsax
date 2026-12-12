//! Minimal `SOCKS5` client (no-auth `CONNECT`) used to tunnel DNS queries
//! through the exit plugin's local proxy.
//!
//! Only the subset DNS needs is implemented: greeting with the `no
//! authentication` method, then a `CONNECT` to an IP-literal target (DNS
//! upstreams are always configured as IPs here, never as names needing a
//! local lookup), then the established TCP stream is handed back.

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
    let upstream = |reason: String| DnsError::Upstream {
        server: target,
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
    let mut stream = timeout(connect_timeout, socket.connect(proxy))
        .await
        .map_err(|_| upstream("connecting to SOCKS5 proxy timed out".to_owned()))?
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

    // CONNECT request to an IP-literal target.
    let mut request = vec![SOCKS_VERSION, CMD_CONNECT, 0];
    match target.ip() {
        IpAddr::V4(ip) => {
            request.push(ATYP_IPV4);
            request.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            request.push(ATYP_IPV6);
            request.extend_from_slice(&ip.octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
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
