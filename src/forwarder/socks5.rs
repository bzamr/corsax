//! Minimal SOCKS5 (RFC 1928) framing for TCP CONNECT and UDP ASSOCIATE.
//!
//! Only the no-authentication method and IPv4/IPv6/domain address encodings
//! are needed by the local plugin relay. The module keeps encoding and parsing
//! independent from the TUN loop so framing can be unit-tested without
//! privileges.

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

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
    fn write_to(&self, out: &mut Vec<u8>) -> Result<(), Socks5Error> {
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

    fn decode(atyp: u8, body: &[u8]) -> Result<(Self, usize), Socks5Error> {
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

/// Parsed SOCKS5 reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reply {
    /// Server reply status.
    pub(crate) code: ReplyCode,
    /// Address bound by the server.
    pub(crate) bound: Address,
}

/// SOCKS5 framing or connection failure.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Socks5Error {
    /// Transport I/O failed.
    #[error("socks5 i/o failed: {0}")]
    Io(#[from] io::Error),
    /// Protocol version byte was not 5.
    #[error("socks5 version {0:#04x} is not supported")]
    UnsupportedVersion(u8),
    /// A reserved byte was nonzero.
    #[error("socks5 reserved byte {0:#04x} must be zero")]
    NonZeroReserved(u8),
    /// Server selected a method other than no-authentication.
    #[error("socks5 server rejected no-auth method (selected {0:#04x})")]
    MethodRejected(u8),
    /// Server returned a non-success reply code.
    #[error("socks5 request rejected: {0}")]
    Rejected(ReplyCode),
    /// Address type tag is unknown.
    #[error("socks5 address type {0:#04x} is not supported")]
    UnsupportedAddressType(u8),
    /// Domain name is empty, too long, or not valid UTF-8.
    #[error("socks5 domain name is invalid")]
    InvalidDomain,
    /// A message ended before all required bytes were present.
    #[error("socks5 message is truncated")]
    Truncated,
    /// UDP fragmentation is not supported.
    #[error("socks5 UDP fragmentation is not supported (frag {0:#04x})")]
    FragmentedUdp(u8),
    /// Relay address had no usable port.
    #[error("socks5 relay address has no usable port")]
    MissingRelayPort,
    /// Relay address was a domain name, which this client does not resolve.
    #[error("socks5 domain relay addresses are not supported")]
    DomainRelayUnsupported,
}

fn decode_port(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(port: u16) -> Address {
        Address::Ip(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(192, 0, 2, 10),
            port,
        )))
    }

    fn v6(port: u16) -> Address {
        Address::Ip(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            port,
            0,
            0,
        )))
    }

    #[test]
    fn greeting_requests_no_auth_only() {
        assert_eq!(encode_greeting(), [0x05, 0x01, 0x00]);
    }

    #[test]
    fn connect_request_ipv4_layout() {
        let request = encode_request(Command::Connect, &v4(443)).expect("encode request");
        assert_eq!(
            request,
            [0x05, 0x01, 0x00, 0x01, 192, 0, 2, 10, 0x01, 0xbb,]
        );
    }

    #[test]
    fn connect_request_ipv6_layout() {
        let request = encode_request(Command::Connect, &v6(53)).expect("encode request");
        let mut expected = vec![0x05, 0x01, 0x00, 0x04];
        expected.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        expected.extend_from_slice(&[0x00, 0x35]);
        assert_eq!(request, expected);
    }

    #[test]
    fn udp_associate_request_domain_layout() {
        let destination = Address::Domain {
            host: "example.com".to_owned(),
            port: 5353,
        };
        let request = encode_request(Command::UdpAssociate, &destination).expect("encode request");
        let mut expected = vec![0x05, 0x03, 0x00, 0x03, 11];
        expected.extend_from_slice(b"example.com");
        expected.extend_from_slice(&[0x14, 0xe9]);
        assert_eq!(request, expected);
    }

    #[test]
    fn rejects_empty_and_overlong_domain() {
        let empty = Address::Domain {
            host: String::new(),
            port: 80,
        };
        assert!(matches!(
            encode_request(Command::Connect, &empty),
            Err(Socks5Error::InvalidDomain)
        ));
        let too_long = Address::Domain {
            host: "a".repeat(MAX_DOMAIN_LEN + 1),
            port: 80,
        };
        assert!(matches!(
            encode_request(Command::Connect, &too_long),
            Err(Socks5Error::InvalidDomain)
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reads_ipv4_reply_and_leaves_trailing_bytes() {
        let bytes = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90, 0xaa, 0xbb];
        let mut reader: &[u8] = &bytes;
        let reply = read_reply(&mut reader).await.expect("parse reply");
        assert_eq!(reply.code, ReplyCode::Succeeded);
        assert_eq!(
            reply.bound,
            Address::Ip(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080)))
        );
        assert_eq!(reader, &[0xaa, 0xbb]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reads_ipv6_reply() {
        let mut bytes = vec![0x05, 0x05, 0x00, 0x04];
        bytes.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        bytes.extend_from_slice(&[0x00, 0x50]);
        let mut reader: &[u8] = &bytes;
        let reply = read_reply(&mut reader).await.expect("parse reply");
        assert_eq!(reply.code, ReplyCode::ConnectionRefused);
        assert!(reply.code.is_refusal());
        assert_eq!(
            reply.bound,
            Address::Ip(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::LOCALHOST,
                80,
                0,
                0
            )))
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reads_domain_reply() {
        let mut bytes = vec![0x05, 0x00, 0x00, 0x03, 9];
        bytes.extend_from_slice(b"localhost");
        bytes.extend_from_slice(&[0x00, 0x35]);
        let mut reader: &[u8] = &bytes;
        let reply = read_reply(&mut reader).await.expect("parse reply");
        assert_eq!(
            reply.bound,
            Address::Domain {
                host: "localhost".to_owned(),
                port: 53,
            }
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_bad_method_and_version() {
        let mut rejected: &[u8] = &[0x05, 0xff];
        assert!(matches!(
            read_method_selection(&mut rejected).await,
            Err(Socks5Error::MethodRejected(0xff))
        ));
        let mut wrong_version: &[u8] = &[0x04, 0x00];
        assert!(matches!(
            read_method_selection(&mut wrong_version).await,
            Err(Socks5Error::UnsupportedVersion(0x04))
        ));
        let mut truncated: &[u8] = &[0x05];
        assert!(read_method_selection(&mut truncated).await.is_err());
    }

    #[test]
    fn udp_datagram_round_trip_ipv4_and_ipv6() {
        for destination in [v4(5353), v6(53)] {
            let payload = b"dns-query";
            let encoded = encode_udp_datagram(&destination, payload).expect("encode datagram");
            let (decoded_addr, decoded_payload) =
                decode_udp_datagram(&encoded).expect("decode datagram");
            assert_eq!(decoded_addr, destination);
            assert_eq!(decoded_payload, payload);
        }
    }

    #[test]
    fn udp_datagram_round_trip_domain() {
        let destination = Address::Domain {
            host: "example.org".to_owned(),
            port: 443,
        };
        let encoded = encode_udp_datagram(&destination, b"abc").expect("encode datagram");
        assert_eq!(&encoded[..4], &[0x00, 0x00, 0x00, 0x03]);
        let (decoded, payload) = decode_udp_datagram(&encoded).expect("decode datagram");
        assert_eq!(decoded, destination);
        assert_eq!(payload, b"abc");
    }

    #[test]
    fn udp_datagram_rejects_fragments_and_malformed_headers() {
        let fragmented = [0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0x00, 0x35];
        assert!(matches!(
            decode_udp_datagram(&fragmented),
            Err(Socks5Error::FragmentedUdp(0x01))
        ));
        let nonzero_rsv = [0x01, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x35];
        assert!(matches!(
            decode_udp_datagram(&nonzero_rsv),
            Err(Socks5Error::NonZeroReserved(0x01))
        ));
        assert!(matches!(
            decode_udp_datagram(&[0x00, 0x00, 0x00]),
            Err(Socks5Error::Truncated)
        ));
        let truncated_address = [0x00, 0x00, 0x00, 0x01, 127, 0];
        assert!(matches!(
            decode_udp_datagram(&truncated_address),
            Err(Socks5Error::Truncated)
        ));
    }

    #[test]
    fn relay_addr_replaces_wildcard_host_and_requires_port() {
        let proxy = "127.0.0.1:1080".parse().expect("proxy addr");
        let wildcard = Address::Ip("0.0.0.0:4000".parse().expect("wildcard addr"));
        assert_eq!(
            relay_socket_addr(&wildcard, proxy).expect("relay addr"),
            "127.0.0.1:4000".parse().expect("expected addr")
        );
        let explicit = Address::Ip("198.51.100.7:4001".parse().expect("relay addr"));
        assert_eq!(
            relay_socket_addr(&explicit, proxy).expect("relay addr"),
            "198.51.100.7:4001".parse().expect("expected addr")
        );
        let no_port = Address::Ip("0.0.0.0:0".parse().expect("wildcard addr"));
        assert!(matches!(
            relay_socket_addr(&no_port, proxy),
            Err(Socks5Error::MissingRelayPort)
        ));
        let domain = Address::Domain {
            host: "relay.example".to_owned(),
            port: 4002,
        };
        assert!(matches!(
            relay_socket_addr(&domain, proxy),
            Err(Socks5Error::DomainRelayUnsupported)
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn perform_request_writes_greeting_request_and_reads_reply() {
        let mut written = Vec::new();
        // Method selection (no-auth) followed by a successful IPv4 reply.
        let response: &[u8] = &[0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00];
        let mut reader = response;
        // Drive the client half manually: write into `written`, read from response.
        let mut stream = Duplex {
            written: &mut written,
            response: &mut reader,
        };
        let reply = perform_request(&mut stream, Command::Connect, &v4(80))
            .await
            .expect("request succeeds");
        assert_eq!(reply.code, ReplyCode::Succeeded);
        assert_eq!(
            written,
            [
                0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 192, 0, 2, 10, 0, 80
            ]
        );
    }

    struct Duplex<'a> {
        written: &'a mut Vec<u8>,
        response: &'a mut &'a [u8],
    }

    impl AsyncWrite for Duplex<'_> {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.get_mut().written.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for Duplex<'_> {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let this = self.get_mut();
            let available: &[u8] = this.response;
            if available.is_empty() {
                return std::task::Poll::Ready(Ok(()));
            }
            let take = available.len().min(buf.remaining());
            buf.put_slice(&available[..take]);
            *this.response = &available[take..];
            std::task::Poll::Ready(Ok(()))
        }
    }
}
