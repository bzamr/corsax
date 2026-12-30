//! SOCKS5 UDP datagram and relay-address helpers.

use std::net::SocketAddr;

use super::address::Address;
use super::error::Socks5Error;
use super::{FRAG_NONE, RESERVED};

/// Encodes one SOCKS5 UDP request datagram.
pub(crate) fn encode_udp_datagram(
    destination: &Address,
    payload: &[u8],
) -> Result<Vec<u8>, Socks5Error> {
    let mut out = Vec::with_capacity(4 + 19 + payload.len());
    out.extend_from_slice(&[RESERVED, RESERVED, FRAG_NONE]);
    destination.write_to(&mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes one SOCKS5 UDP datagram, returning its origin address and payload.
pub(crate) fn decode_udp_datagram(datagram: &[u8]) -> Result<(Address, &[u8]), Socks5Error> {
    if datagram.len() < 4 {
        return Err(Socks5Error::Truncated);
    }
    if datagram[0] != RESERVED {
        return Err(Socks5Error::NonZeroReserved(datagram[0]));
    }
    if datagram[1] != RESERVED {
        return Err(Socks5Error::NonZeroReserved(datagram[1]));
    }
    if datagram[2] != FRAG_NONE {
        return Err(Socks5Error::FragmentedUdp(datagram[2]));
    }
    let (address, used) = Address::decode(datagram[3], &datagram[4..])?;
    Ok((address, &datagram[4 + used..]))
}

/// Converts the server's bound relay address into the socket address to send
/// UDP datagrams to, substituting the proxy host when the server returns a
/// wildcard address.
pub(crate) fn relay_socket_addr(
    bound: &Address,
    socks5_addr: SocketAddr,
) -> Result<SocketAddr, Socks5Error> {
    match bound {
        Address::Ip(relay) => {
            if relay.port() == 0 {
                return Err(Socks5Error::MissingRelayPort);
            }
            let ip = if relay.ip().is_unspecified() {
                socks5_addr.ip()
            } else {
                relay.ip()
            };
            Ok(SocketAddr::new(ip, relay.port()))
        }
        Address::Domain { port, .. } => {
            if *port == 0 {
                Err(Socks5Error::MissingRelayPort)
            } else {
                Err(Socks5Error::DomainRelayUnsupported)
            }
        }
    }
}
