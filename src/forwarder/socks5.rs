//! Minimal SOCKS5 (RFC 1928) framing for TCP CONNECT and UDP ASSOCIATE.
//!
//! Only the no-authentication method and IPv4/IPv6/domain address encodings
//! are needed by the local plugin relay. The module keeps encoding and parsing
//! independent from the TUN loop so framing can be unit-tested without
//! privileges.

use std::fmt;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// SOCKS protocol version byte.
const VERSION: u8 = 0x05;
/// No-authentication method id.
const METHOD_NO_AUTH: u8 = 0x00;
/// Reserved byte value required in requests, replies, and UDP headers.
const RESERVED: u8 = 0x00;
/// IPv4 address type tag.
const ATYP_IPV4: u8 = 0x01;
/// Domain-name address type tag.
const ATYP_DOMAIN: u8 = 0x03;
/// IPv6 address type tag.
const ATYP_IPV6: u8 = 0x04;
/// CONNECT command id.
const CMD_CONNECT: u8 = 0x01;
/// UDP ASSOCIATE command id.
const CMD_UDP_ASSOCIATE: u8 = 0x03;
/// UDP header fragment value meaning no fragmentation.
const FRAG_NONE: u8 = 0x00;
/// Maximum domain-name length representable by the one-byte length field.
const MAX_DOMAIN_LEN: usize = 255;

/// SOCKS5 command sent to the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Command {
    /// Establish a TCP stream to the destination.
    Connect,
    /// Establish a UDP association through the proxy.
    UdpAssociate,
}

impl Command {
    fn code(self) -> u8 {
        match self {
            Self::Connect => CMD_CONNECT,
            Self::UdpAssociate => CMD_UDP_ASSOCIATE,
        }
    }
}

/// SOCKS5 reply status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyCode {
    /// Request succeeded.
    Succeeded,
    /// General SOCKS server failure.
    GeneralFailure,
    /// Connection not allowed by ruleset.
    ConnectionNotAllowed,
    /// Network unreachable.
    NetworkUnreachable,
    /// Host unreachable.
    HostUnreachable,
    /// Connection refused by destination host.
    ConnectionRefused,
    /// TTL expired.
    TtlExpired,
    /// Command not supported.
    CommandNotSupported,
    /// Address type not supported.
    AddressTypeNotSupported,
    /// Unrecognized reply code.
    Unknown(u8),
}

impl ReplyCode {
    fn from_byte(code: u8) -> Self {
        match code {
            0x00 => Self::Succeeded,
            0x01 => Self::GeneralFailure,
            0x02 => Self::ConnectionNotAllowed,
            0x03 => Self::NetworkUnreachable,
            0x04 => Self::HostUnreachable,
            0x05 => Self::ConnectionRefused,
            0x06 => Self::TtlExpired,
            0x07 => Self::CommandNotSupported,
            0x08 => Self::AddressTypeNotSupported,
            other => Self::Unknown(other),
        }
    }

    /// Whether the proxy explicitly refused the request immediately.
    pub(crate) fn is_refusal(self) -> bool {
        matches!(self, Self::ConnectionNotAllowed | Self::ConnectionRefused)
    }
}

impl fmt::Display for ReplyCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Succeeded => formatter.write_str("succeeded"),
            Self::GeneralFailure => formatter.write_str("general SOCKS server failure"),
            Self::ConnectionNotAllowed => formatter.write_str("connection not allowed by ruleset"),
            Self::NetworkUnreachable => formatter.write_str("network unreachable"),
            Self::HostUnreachable => formatter.write_str("host unreachable"),
            Self::ConnectionRefused => formatter.write_str("connection refused"),
            Self::TtlExpired => formatter.write_str("TTL expired"),
            Self::CommandNotSupported => formatter.write_str("command not supported"),
            Self::AddressTypeNotSupported => formatter.write_str("address type not supported"),
            Self::Unknown(code) => write!(formatter, "unknown reply code {code:#04x}"),
        }
    }
}

/// Parsed SOCKS5 reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reply {
    /// Server reply status.
    pub(crate) code: ReplyCode,
    /// Address bound by the server.
    pub(crate) bound: Address,
}
/// Encodes the client no-authentication greeting.
pub(crate) fn encode_greeting() -> [u8; 3] {
    [VERSION, 1, METHOD_NO_AUTH]
}

/// Sends the no-authentication greeting.
pub(crate) async fn write_greeting<S>(stream: &mut S) -> Result<(), Socks5Error>
where
    S: AsyncWrite + Unpin,
{
    stream.write_all(&encode_greeting()).await?;
    stream.flush().await?;
    Ok(())
}

/// Reads and validates the server method selection.
pub(crate) async fn read_method_selection<S>(stream: &mut S) -> Result<(), Socks5Error>
where
    S: AsyncRead + Unpin,
{
    let mut buf = [0_u8; 2];
    stream.read_exact(&mut buf).await?;
    if buf[0] != VERSION {
        return Err(Socks5Error::UnsupportedVersion(buf[0]));
    }
    if buf[1] != METHOD_NO_AUTH {
        return Err(Socks5Error::MethodRejected(buf[1]));
    }
    Ok(())
}

/// Encodes a SOCKS5 request for `command` and `destination`.
pub(crate) fn encode_request(
    command: Command,
    destination: &Address,
) -> Result<Vec<u8>, Socks5Error> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&[VERSION, command.code(), RESERVED]);
    destination.write_to(&mut out)?;
    Ok(out)
}

/// Sends a SOCKS5 request.
pub(crate) async fn write_request<S>(
    stream: &mut S,
    command: Command,
    destination: &Address,
) -> Result<(), Socks5Error>
where
    S: AsyncWrite + Unpin,
{
    let request = encode_request(command, destination)?;
    stream.write_all(&request).await?;
    stream.flush().await?;
    Ok(())
}

/// Reads and validates a SOCKS5 reply, returning its status and bound address.
pub(crate) async fn read_reply<S>(stream: &mut S) -> Result<Reply, Socks5Error>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != VERSION {
        return Err(Socks5Error::UnsupportedVersion(header[0]));
    }
    if header[2] != RESERVED {
        return Err(Socks5Error::NonZeroReserved(header[2]));
    }
    let bound = read_address(stream, header[3]).await?;
    Ok(Reply {
        code: ReplyCode::from_byte(header[1]),
        bound,
    })
}

async fn read_address<S>(stream: &mut S, atyp: u8) -> Result<Address, Socks5Error>
where
    S: AsyncRead + Unpin,
{
    match atyp {
        ATYP_IPV4 => {
            let mut body = [0_u8; 6];
            stream.read_exact(&mut body).await?;
            let (address, _) = Address::decode(ATYP_IPV4, &body)?;
            Ok(address)
        }
        ATYP_IPV6 => {
            let mut body = [0_u8; 18];
            stream.read_exact(&mut body).await?;
            let (address, _) = Address::decode(ATYP_IPV6, &body)?;
            Ok(address)
        }
        ATYP_DOMAIN => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).await?;
            let length = usize::from(length[0]);
            if length == 0 {
                return Err(Socks5Error::InvalidDomain);
            }
            let mut body = vec![0_u8; 3 + length];
            body[0] = length as u8;
            stream.read_exact(&mut body[1..]).await?;
            let (address, _) = Address::decode(ATYP_DOMAIN, &body)?;
            Ok(address)
        }
        other => Err(Socks5Error::UnsupportedAddressType(other)),
    }
}

/// Runs the greeting and a request against an already connected control stream.
pub(crate) async fn perform_request<S>(
    stream: &mut S,
    command: Command,
    destination: &Address,
) -> Result<Reply, Socks5Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_greeting(stream).await?;
    read_method_selection(stream).await?;
    write_request(stream, command, destination).await?;
    read_reply(stream).await
}

#[path = "socks5/address.rs"]
mod address;
#[path = "socks5/error.rs"]
mod error;
#[path = "socks5/udp.rs"]
mod udp;

pub(crate) use address::Address;
pub(crate) use error::Socks5Error;
pub(crate) use udp::{decode_udp_datagram, encode_udp_datagram, relay_socket_addr};

#[cfg(test)]
#[path = "socks5/tests.rs"]
mod tests;
