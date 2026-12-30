//! SOCKS5 address encoding and decoding.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use super::error::Socks5Error;
use super::{ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, MAX_DOMAIN_LEN};

/// Destination or bound address carried by a SOCKS5 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Address {
    /// IPv4 or IPv6 socket address.
    Ip(SocketAddr),
    /// Domain name plus port.
    Domain {
        /// UTF-8 domain name.
        host: String,
        /// Destination port.
        port: u16,
    },
}

impl Address {
    pub(super) fn write_to(&self, out: &mut Vec<u8>) -> Result<(), Socks5Error> {
        match self {
            Self::Ip(SocketAddr::V4(addr)) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&addr.ip().octets());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
            Self::Ip(SocketAddr::V6(addr)) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&addr.ip().octets());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
            Self::Domain { host, port } => {
                let bytes = host.as_bytes();
                if bytes.is_empty() || bytes.len() > MAX_DOMAIN_LEN {
                    return Err(Socks5Error::InvalidDomain);
                }
                out.push(ATYP_DOMAIN);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    pub(super) fn decode(atyp: u8, body: &[u8]) -> Result<(Self, usize), Socks5Error> {
        match atyp {
            ATYP_IPV4 => {
                let ip_bytes = body.get(..4).ok_or(Socks5Error::Truncated)?;
                let port_bytes = body.get(4..6).ok_or(Socks5Error::Truncated)?;
                let ip = Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
                let port = decode_port(port_bytes);
                Ok((Self::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port))), 6))
            }
            ATYP_IPV6 => {
                let ip_bytes: [u8; 16] = body
                    .get(..16)
                    .ok_or(Socks5Error::Truncated)?
                    .try_into()
                    .map_err(|_| Socks5Error::Truncated)?;
                let port_bytes = body.get(16..18).ok_or(Socks5Error::Truncated)?;
                let ip = Ipv6Addr::from(ip_bytes);
                let port = decode_port(port_bytes);
                Ok((
                    Self::Ip(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))),
                    18,
                ))
            }
            ATYP_DOMAIN => {
                let length = usize::from(*body.first().ok_or(Socks5Error::Truncated)?);
                if length == 0 {
                    return Err(Socks5Error::InvalidDomain);
                }
                let host_bytes = body.get(1..1 + length).ok_or(Socks5Error::Truncated)?;
                let port_bytes = body
                    .get(1 + length..3 + length)
                    .ok_or(Socks5Error::Truncated)?;
                let host = std::str::from_utf8(host_bytes)
                    .map_err(|_| Socks5Error::InvalidDomain)?
                    .to_owned();
                let port = decode_port(port_bytes);
                Ok((Self::Domain { host, port }, 3 + length))
            }
            other => Err(Socks5Error::UnsupportedAddressType(other)),
        }
    }
}

impl From<SocketAddr> for Address {
    fn from(addr: SocketAddr) -> Self {
        Self::Ip(addr)
    }
}
fn decode_port(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}
