use super::*;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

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
