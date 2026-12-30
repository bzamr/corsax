//! SOCKS5 TCP and UDP relays for packets accepted from the IP stack.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ipstack_geph::stream::{IpStackTcpStream, IpStackUdpStream};
use tokio::io::{AsyncReadExt, copy_bidirectional};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use super::super::socks5::{self, Address, Command, ReplyCode, Socks5Error};

/// Maximum UDP datagram buffer accepted from a SOCKS5 relay.
const UDP_DATAGRAM_BUFFER_LEN: usize = 65_535;
/// Upper bound for dialing the plugin and completing the SOCKS5 handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub(super) enum ConnectError {
    Dial(io::Error),
    Socks5(Socks5Error),
}

pub(super) async fn connect_through_socks5(
    socks5_addr: SocketAddr,
    peer: SocketAddr,
) -> Result<TcpStream, ConnectError> {
    let mut upstream = TcpStream::connect(socks5_addr)
        .await
        .map_err(ConnectError::Dial)?;
    let reply = socks5::perform_request(&mut upstream, Command::Connect, &Address::Ip(peer))
        .await
        .map_err(ConnectError::Socks5)?;
    if reply.code != ReplyCode::Succeeded {
        return Err(ConnectError::Socks5(Socks5Error::Rejected(reply.code)));
    }
    Ok(upstream)
}

pub(super) async fn relay_tcp(mut stream: IpStackTcpStream, socks5_addr: SocketAddr) {
    let peer = stream.peer_addr();
    let outcome = timeout(HANDSHAKE_TIMEOUT, connect_through_socks5(socks5_addr, peer)).await;
    let mut upstream = match outcome {
        Ok(Ok(upstream)) => upstream,
        Ok(Err(ConnectError::Dial(err))) => {
            if err.kind() == io::ErrorKind::ConnectionRefused {
                stream.reset();
                tracing::debug!(target: "corsax", %peer, "SOCKS5 proxy refused TCP connection");
            } else {
                tracing::debug!(target: "corsax", %peer, "SOCKS5 proxy dial failed: {err}");
            }
            return;
        }
        Ok(Err(ConnectError::Socks5(Socks5Error::Rejected(code)))) => {
            if code.is_refusal() {
                stream.reset();
            }
            tracing::debug!(target: "corsax", %peer, "SOCKS5 CONNECT rejected: {code}");
            return;
        }
        Ok(Err(ConnectError::Socks5(err))) => {
            tracing::debug!(target: "corsax", %peer, "SOCKS5 CONNECT failed: {err}");
            return;
        }
        Err(_elapsed) => {
            tracing::debug!(target: "corsax", %peer, "SOCKS5 CONNECT timed out");
            return;
        }
    };
    match copy_bidirectional(&mut stream, &mut upstream).await {
        Ok((to_proxy, from_proxy)) => {
            tracing::debug!(
                target: "corsax",
                %peer,
                to_proxy,
                from_proxy,
                "TCP relay finished"
            );
        }
        Err(err) => {
            tracing::debug!(target: "corsax", %peer, "TCP relay failed: {err}");
        }
    }
}

pub(super) struct UdpAssociation {
    pub(super) control: TcpStream,
    pub(super) socket: UdpSocket,
    pub(super) relay: SocketAddr,
    pub(super) peer: SocketAddr,
}

pub(super) async fn establish_udp_association(
    peer: SocketAddr,
    socks5_addr: SocketAddr,
) -> Result<UdpAssociation, Socks5Error> {
    let bind_addr = match socks5_addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    let local = socket.local_addr()?;
    let mut control = TcpStream::connect(socks5_addr).await?;
    let reply =
        socks5::perform_request(&mut control, Command::UdpAssociate, &Address::Ip(local)).await?;
    if reply.code != ReplyCode::Succeeded {
        return Err(Socks5Error::Rejected(reply.code));
    }
    let relay = socks5::relay_socket_addr(&reply.bound, socks5_addr)?;
    tracing::debug!(target: "corsax", %peer, %relay, "UDP association established");
    Ok(UdpAssociation {
        control,
        socket,
        relay,
        peer,
    })
}

pub(super) async fn relay_udp(stream: IpStackUdpStream, socks5_addr: SocketAddr) {
    let peer = stream.peer_addr();
    let association = match timeout(
        HANDSHAKE_TIMEOUT,
        establish_udp_association(peer, socks5_addr),
    )
    .await
    {
        Ok(Ok(association)) => association,
        Ok(Err(err)) => {
            tracing::debug!(target: "corsax", %peer, "UDP ASSOCIATE failed: {err}");
            return;
        }
        Err(_elapsed) => {
            tracing::debug!(target: "corsax", %peer, "UDP ASSOCIATE timed out");
            return;
        }
    };
    run_udp_relay(&stream, association).await;
}

async fn run_udp_relay(stream: &IpStackUdpStream, association: UdpAssociation) {
    let UdpAssociation {
        mut control,
        socket,
        relay,
        peer,
    } = association;
    let mut control_buf = [0_u8; 16];
    let mut datagram_buf = vec![0_u8; UDP_DATAGRAM_BUFFER_LEN];
    loop {
        tokio::select! {
            biased;
            read_result = control.read(&mut control_buf) => match read_result {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) => {
                    tracing::debug!(target: "corsax", %peer, "SOCKS5 UDP control closed: {err}");
                    break;
                }
            },
            payload = stream.recv() => {
                let payload = match payload {
                    Ok(payload) => payload,
                    Err(err) => {
                        tracing::debug!(target: "corsax", %peer, "UDP stream closed: {err}");
                        break;
                    }
                };
                let datagram = match socks5::encode_udp_datagram(&Address::Ip(peer), &payload) {
                    Ok(datagram) => datagram,
                    Err(err) => {
                        tracing::debug!(target: "corsax", %peer, "could not encode UDP datagram: {err}");
                        continue;
                    }
                };
                if let Err(err) = socket.send_to(&datagram, relay).await {
                    tracing::debug!(target: "corsax", %peer, %relay, "UDP send failed: {err}");
                    break;
                }
            },
            received = socket.recv_from(&mut datagram_buf) => match received {
                Ok((len, _from)) => match socks5::decode_udp_datagram(&datagram_buf[..len]) {
                    Ok((_source, payload)) => {
                        let payload = payload.to_vec();
                        if let Err(err) = stream.send(&payload).await {
                            tracing::debug!(target: "corsax", %peer, "UDP delivery failed: {err}");
                            break;
                        }
                    }
                    Err(err) => {
                        tracing::debug!(target: "corsax", %peer, "dropping malformed UDP datagram: {err}");
                    }
                },
                Err(err) => {
                    tracing::debug!(target: "corsax", %peer, "UDP receive failed: {err}");
                    break;
                }
            },
        }
    }
}
