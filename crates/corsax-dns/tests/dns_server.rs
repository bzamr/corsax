//! Offline, unprivileged integration tests for `corsax-dns`.
//!
//! Every server binds `127.0.0.1:0`; every upstream is a local mock
//! (plain UDP/TCP DNS, TLS, HTTPS, QUIC, or SOCKS5). No test touches
//! port 53, `/etc/resolv.conf`, or the public internet.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use corsax_dns::{
    DnsConfig, DnsError, DnsMode, DnsRoutingState, DnsServer, DnsServerOptions, DnsUpstreamPath,
    SocketHook,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;

const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// Raw DNS wire helpers (mocks answer every well-formed query with one A
// record pointing at 192.0.2.1, RFC 5737 TEST-NET-1).
// ---------------------------------------------------------------------------

fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut query = Vec::new();
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in name.split('.') {
        query.push(u8::try_from(label.len()).expect("test label fits in a byte"));
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes()); // IN
    query
}

fn mock_response(query: &[u8]) -> Vec<u8> {
    assert!(
        query.len() >= 12,
        "mock received a truncated query: {query:?}"
    );
    let mut offset = 12;
    while offset < query.len() && query[offset] != 0 {
        offset += usize::from(query[offset]) + 1;
    }
    let question_end = offset + 5; // terminating zero + QTYPE + QCLASS
    assert!(
        question_end <= query.len(),
        "mock received a malformed question"
    );
    let mut response = query[..12].to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes()); // QR|RD|RA, no error
    response[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    response.extend_from_slice(&query[12..question_end]);
    response.extend_from_slice(&0xC00Cu16.to_be_bytes()); // name pointer to question
    response.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    response.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    response.extend_from_slice(&60u32.to_be_bytes()); // TTL
    response.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
    response.extend_from_slice(&[192, 0, 2, 1]);
    response
}

fn response_id(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn response_rcode(bytes: &[u8]) -> u8 {
    bytes[3] & 0x0F
}

fn assert_good_response(bytes: &[u8], expected_id: u16) {
    assert!(
        bytes.len() >= 12,
        "response shorter than a header: {bytes:?}"
    );
    assert_eq!(
        response_id(bytes),
        expected_id,
        "response id must echo query id"
    );
    assert_eq!(response_rcode(bytes), 0, "response rcode must be NoError");
    assert_eq!(
        &bytes[6..8],
        &1u16.to_be_bytes(),
        "mock adds exactly one answer"
    );
}

// ---------------------------------------------------------------------------
// Client helpers
// ---------------------------------------------------------------------------

async fn query_udp(server: SocketAddr, query: &[u8]) -> Vec<u8> {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral UDP client");
    socket.connect(server).await.expect("connect UDP client");
    socket.send(query).await.expect("send UDP query");
    let mut buffer = vec![0u8; 4096];
    let received = timeout(RESPONSE_TIMEOUT, socket.recv(&mut buffer))
        .await
        .expect("UDP response timed out")
        .expect("UDP recv failed");
    buffer.truncate(received);
    buffer
}

async fn write_framed(stream: &mut TcpStream, message: &[u8]) {
    stream
        .write_all(
            &u16::try_from(message.len())
                .expect("test message fits framing")
                .to_be_bytes(),
        )
        .await
        .expect("write frame length");
    stream.write_all(message).await.expect("write frame body");
    stream.flush().await.expect("flush frame");
}

async fn read_framed<S>(stream: &mut S) -> Vec<u8>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 2];
    timeout(RESPONSE_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .expect("TCP response timed out")
        .expect("read frame length");
    let len = usize::from(u16::from_be_bytes(len_buf));
    let mut message = vec![0u8; len];
    timeout(RESPONSE_TIMEOUT, stream.read_exact(&mut message))
        .await
        .expect("TCP response body timed out")
        .expect("read frame body");
    message
}

async fn query_tcp(server: SocketAddr, query: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(server)
        .await
        .expect("connect TCP client");
    write_framed(&mut stream, query).await;
    read_framed(&mut stream).await
}

// ---------------------------------------------------------------------------
// Mock upstreams
// ---------------------------------------------------------------------------

async fn spawn_plain_udp_mock() -> SocketAddr {
    spawn_plain_udp_mock_on("127.0.0.1:0").await
}

async fn spawn_plain_udp_mock_on(bind: &str) -> SocketAddr {
    let socket = Arc::new(UdpSocket::bind(bind).await.expect("bind UDP mock"));
    let addr = socket.local_addr().expect("UDP mock addr");
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            let response = mock_response(&buffer[..len]);
            let _ = socket.send_to(&response, peer).await;
        }
    });
    addr
}

/// UDP mock that answers with a *different* question section (same ID):
/// a spoofed/mismatched response the server must not relay.
async fn spawn_spoofing_udp_mock_on(bind: &str) -> SocketAddr {
    let socket = Arc::new(UdpSocket::bind(bind).await.expect("bind spoofing mock"));
    let addr = socket.local_addr().expect("spoofing mock addr");
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            let mut response = mock_response(&buffer[..len]);
            // Heavier question: first qname byte is flipped, ID untouched.
            if response.len() > 13 {
                response[13] = b'z';
            }
            let _ = socket.send_to(&response, peer).await;
        }
    });
    addr
}

async fn spawn_blackhole_udp_mock_on(port: u16) -> SocketAddr {
    spawn_blackhole_udp_mock_on_signaling(port).await.0
}

/// Blackhole mock that also signals when a datagram has arrived, so tests
/// can synchronize on "the query reached the upstream" instead of sleeps.
async fn spawn_blackhole_udp_mock_on_signaling(
    port: u16,
) -> (SocketAddr, Arc<std::sync::atomic::AtomicBool>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("bind blackhole mock");
    let addr = socket.local_addr().expect("blackhole mock addr");
    let received = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let received_writer = Arc::clone(&received);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while socket.recv_from(&mut buffer).await.is_ok() {
            // Swallow every datagram; never reply.
            received_writer.store(true, Ordering::SeqCst);
        }
    });
    (addr, received)
}

async fn spawn_plain_tcp_mock() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TCP mock");
    let addr = listener.local_addr().expect("TCP mock addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                loop {
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = usize::from(u16::from_be_bytes(len_buf));
                    let mut message = vec![0u8; len];
                    if stream.read_exact(&mut message).await.is_err() {
                        break;
                    }
                    let response = mock_response(&message);
                    let framed = {
                        let mut out = u16::try_from(response.len())
                            .expect("mock response fits framing")
                            .to_be_bytes()
                            .to_vec();
                        out.extend_from_slice(&response);
                        out
                    };
                    if stream.write_all(&framed).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// TLS material (self-signed for 127.0.0.1 + localhost) and secure mocks
// ---------------------------------------------------------------------------

fn self_signed_material() -> (Vec<u8>, Vec<u8>) {
    let params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("build cert params");
    let key = rcgen::KeyPair::generate().expect("generate key");
    let cert = params.self_signed(&key).expect("self-sign cert");
    (cert.der().to_vec(), key.serialize_der())
}

#[expect(
    deprecated,
    reason = "tests pin the ring provider to avoid the aws-lc-sys C build, matching the library"
)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

type TlsMaterial = (
    Arc<rustls::ServerConfig>,
    Arc<rustls::ClientConfig>,
    Arc<quinn::ClientConfig>,
);

fn tls_material(cert_der: &[u8], key_der: &[u8], server_alpn: &[&[u8]]) -> TlsMaterial {
    let cert: rustls::pki_types::CertificateDer<'static> = cert_der.to_vec().into();
    let key: rustls::pki_types::PrivateKeyDer<'static> =
        rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.to_vec().into());
    let mut server_config = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .expect("static TLS versions supported by ring")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("build server config");
    server_config.alpn_protocols = server_alpn.iter().map(|alpn| alpn.to_vec()).collect();
    let server_config = Arc::new(server_config);

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).expect("trust self-signed mock cert");
    let client_config = Arc::new(
        rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .expect("static TLS versions supported by ring")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let quic_client_config = {
        let mut crypto = (*client_config).clone();
        crypto.alpn_protocols = vec![b"doq".to_vec()];
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
            .expect("build QUIC client crypto");
        Arc::new(quinn::ClientConfig::new(Arc::new(quic)))
    };
    (server_config, client_config, quic_client_config)
}

async fn spawn_dot_mock(
    server_config: Arc<rustls::ServerConfig>,
) -> (SocketAddr, Arc<Mutex<Option<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind DoT mock");
    let addr = listener.local_addr().expect("DoT mock addr");
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
    let captured_alpn = Arc::new(Mutex::new(None));
    let captured_writer = Arc::clone(&captured_alpn);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let captured_alpn = Arc::clone(&captured_writer);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                *captured_alpn.lock().expect("ALPN capture lock") =
                    tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                loop {
                    let mut len_buf = [0u8; 2];
                    if tls.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = usize::from(u16::from_be_bytes(len_buf));
                    let mut message = vec![0u8; len];
                    if tls.read_exact(&mut message).await.is_err() {
                        break;
                    }
                    let response = mock_response(&message);
                    let mut framed = u16::try_from(response.len())
                        .expect("mock response fits framing")
                        .to_be_bytes()
                        .to_vec();
                    framed.extend_from_slice(&response);
                    if tls.write_all(&framed).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (addr, captured_alpn)
}

async fn spawn_doh_mock_mode(
    server_config: Arc<rustls::ServerConfig>,
    chunked: bool,
) -> (SocketAddr, Arc<Mutex<String>>, Arc<Mutex<Option<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind DoH mock");
    let addr = listener.local_addr().expect("DoH mock addr");
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
    let captured = Arc::new(Mutex::new(String::new()));
    let captured_writer = Arc::clone(&captured);
    let captured_alpn = Arc::new(Mutex::new(None));
    let captured_alpn_writer = Arc::clone(&captured_alpn);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let captured = Arc::clone(&captured_writer);
            let captured_alpn = Arc::clone(&captured_alpn_writer);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                *captured_alpn.lock().expect("ALPN capture lock") =
                    tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                // Read one HTTP request: headers up to CRLFCRLF plus a
                // Content-Length body.
                let mut raw: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 4096];
                let (headers, body) = loop {
                    match tls.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    }
                    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let header_text = String::from_utf8_lossy(&raw[..pos]).into_owned();
                    let content_length: usize = header_text
                        .lines()
                        .find_map(|line| {
                            line.split_once(':')
                                .filter(|(name, _)| {
                                    name.trim().eq_ignore_ascii_case("content-length")
                                })
                                .and_then(|(_, value)| value.trim().parse().ok())
                        })
                        .unwrap_or(0);
                    if raw.len() >= pos + 4 + content_length {
                        break (header_text, raw[pos + 4..pos + 4 + content_length].to_vec());
                    }
                };
                let request_line = headers.lines().next().unwrap_or_default().to_owned();
                *captured.lock().expect("captured path lock") = request_line;
                let dns_response = mock_response(&body);
                if chunked {
                    let header = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    let _ = tls.write_all(header.as_bytes()).await;
                    let split = dns_response.len() / 2;
                    for part in [&dns_response[..split], &dns_response[split..]] {
                        let frame = format!("{:x}\r\n", part.len());
                        let _ = tls.write_all(frame.as_bytes()).await;
                        let _ = tls.write_all(part).await;
                        let _ = tls.write_all(b"\r\n").await;
                    }
                    let _ = tls.write_all(b"0\r\n\r\n").await;
                } else {
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        dns_response.len()
                    );
                    let _ = tls.write_all(response.as_bytes()).await;
                    let _ = tls.write_all(&dns_response).await;
                }
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });

    (addr, captured, captured_alpn)
}

fn spawn_doq_mock(server_config: &rustls::ServerConfig) -> SocketAddr {
    let mut crypto = (*server_config).clone();
    crypto.alpn_protocols = vec![b"doq".to_vec()];
    let quic_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(crypto).expect("QUIC server crypto");
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(5)
            .try_into()
            .expect("idle timeout fits"),
    ));
    config.transport_config(Arc::new(transport));
    let endpoint =
        quinn::Endpoint::server(config, "127.0.0.1:0".parse().expect("mock addr parses"))
            .expect("bind QUIC mock endpoint");
    let addr = endpoint.local_addr().expect("QUIC mock addr");
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let mut len_buf = [0u8; 2];
                    if recv.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = usize::from(u16::from_be_bytes(len_buf));
                    let mut message = vec![0u8; len];
                    if recv.read_exact(&mut message).await.is_err() {
                        break;
                    }
                    let response = mock_response(&message);
                    let mut framed = u16::try_from(response.len())
                        .expect("mock response fits framing")
                        .to_be_bytes()
                        .to_vec();
                    framed.extend_from_slice(&response);
                    if send.write_all(&framed).await.is_err() {
                        break;
                    }
                    let _ = send.finish();
                }
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// SOCKS5 mock (no-auth CONNECT, recording every target)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct SocksMock {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    targets: Arc<Mutex<Vec<SocketAddr>>>,
}

async fn spawn_socks5_mock() -> SocksMock {
    spawn_socks5_mock_mode(false).await
}

async fn spawn_socks5_mock_failing() -> SocksMock {
    spawn_socks5_mock_mode(true).await
}

async fn spawn_socks5_mock_mode(fail_connect: bool) -> SocksMock {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind SOCKS5 mock");
    let addr = listener.local_addr().expect("SOCKS5 mock addr");
    let connections = Arc::new(AtomicUsize::new(0));
    let targets = Arc::new(Mutex::new(Vec::new()));
    let (conn_counter, target_log) = (Arc::clone(&connections), Arc::clone(&targets));
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _peer)) = listener.accept().await else {
                break;
            };
            let (conn_counter, target_log) = (Arc::clone(&conn_counter), Arc::clone(&target_log));
            tokio::spawn(async move {
                // Greeting.
                let mut head = [0u8; 2];
                if client.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; usize::from(head[1])];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[5, 0]).await.is_err() {
                    return;
                }
                // Request head: VER CMD RSV ATYP.
                let mut request = [0u8; 4];
                if client.read_exact(&mut request).await.is_err() {
                    return;
                }
                let ip: IpAddr = match request[3] {
                    1 => {
                        let mut octets = [0u8; 4];
                        if client.read_exact(&mut octets).await.is_err() {
                            return;
                        }
                        IpAddr::V4(Ipv4Addr::from(octets))
                    }
                    4 => {
                        let mut octets = [0u8; 16];
                        if client.read_exact(&mut octets).await.is_err() {
                            return;
                        }
                        IpAddr::V6(std::net::Ipv6Addr::from(octets))
                    }
                    _ => return,
                };
                let mut port_buf = [0u8; 2];
                if client.read_exact(&mut port_buf).await.is_err() {
                    return;
                }
                let target = SocketAddr::new(ip, u16::from_be_bytes(port_buf));
                conn_counter.fetch_add(1, Ordering::SeqCst);
                target_log.lock().expect("target log lock").push(target);
                if fail_connect {
                    let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    return;
                };
                let bound: SocketAddr = upstream.local_addr().unwrap_or(target);
                let mut reply = vec![5, 0, 0, 1];
                match bound.ip() {
                    IpAddr::V4(bound_ip) => reply.extend_from_slice(&bound_ip.octets()),
                    IpAddr::V6(bound_ip) => {
                        reply[3] = 4;
                        reply.extend_from_slice(&bound_ip.octets());
                    }
                }
                reply.extend_from_slice(&bound.port().to_be_bytes());
                if client.write_all(&reply).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    SocksMock {
        addr,
        connections,
        targets,
    }
}

// ---------------------------------------------------------------------------
// Socket hook recorder
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct CountingHook {
    udp_calls: AtomicUsize,
    tcp_calls: AtomicUsize,
}

/// Hook that refuses every socket: attempts must fail closed with no
/// connection (and no packet) ever reaching the upstream.
#[derive(Debug)]
struct FailingHook;

impl SocketHook for FailingHook {
    fn on_udp_socket(&self, _socket: &UdpSocket) -> std::io::Result<()> {
        Err(std::io::Error::other("test hook refused UDP socket"))
    }

    fn on_tcp_socket(&self, _socket: &tokio::net::TcpSocket) -> std::io::Result<()> {
        Err(std::io::Error::other("test hook refused TCP socket"))
    }
}

impl SocketHook for CountingHook {
    fn on_udp_socket(&self, _socket: &UdpSocket) -> std::io::Result<()> {
        self.udp_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn on_tcp_socket(&self, _socket: &tokio::net::TcpSocket) -> std::io::Result<()> {
        self.tcp_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct TestServer {
    addr: SocketAddr,
    handle: corsax_dns::DnsServerHandle,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), DnsError>>,
}

impl TestServer {
    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        timeout(RESPONSE_TIMEOUT, self.task)
            .await
            .expect("server shutdown timed out")
            .expect("server task panicked")
            .expect("server run failed");
    }
}

async fn start_server(state: DnsRoutingState, options: DnsServerOptions) -> TestServer {
    let server = DnsServer::bind(
        "127.0.0.1:0".parse().expect("loopback addr parses"),
        state,
        options,
    )
    .await
    .expect("bind test DNS server");
    let addr = server.local_addr();
    let handle = server.handle();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(server.run(shutdown_rx));
    TestServer {
        addr,
        handle,
        shutdown_tx,
        task,
    }
}

fn plain_state(server_ip: IpAddr) -> DnsRoutingState {
    let mut config = DnsConfig::default();
    config.mode = DnsMode::Plain;
    config.servers = vec![server_ip];
    DnsRoutingState::new(config, DnsUpstreamPath::Direct)
}

async fn start_dot_server(path: DnsUpstreamPath) -> (TestServer, Arc<Mutex<Option<Vec<u8>>>>) {
    let (cert_der, key_der) = self_signed_material();
    let (server_config, client_config, _quic) = tls_material(&cert_der, &key_der, &[b"dot"]);
    let (upstream, captured_alpn) = spawn_dot_mock(server_config).await;
    let mut config = loopback_config(DnsMode::DoT);
    // Explicit endpoint port wins over the default DoT port option.
    config.endpoint = Some(format!("localhost:{}", upstream.port()));
    let mut options = DnsServerOptions::default();
    options.tls_client_config = Some(client_config);
    let server = start_server(DnsRoutingState::new(config, path), options).await;
    (server, captured_alpn)
}

async fn start_doh_server(
    path: DnsUpstreamPath,
    chunked: bool,
) -> (TestServer, Arc<Mutex<String>>, Arc<Mutex<Option<Vec<u8>>>>) {
    let (cert_der, key_der) = self_signed_material();
    let (server_config, client_config, _quic) = tls_material(&cert_der, &key_der, &[b"http/1.1"]);
    let (upstream, captured, captured_alpn) = spawn_doh_mock_mode(server_config, chunked).await;
    let mut config = loopback_config(DnsMode::DoH);
    config.endpoint = Some("https://localhost/dns-query".to_owned());
    let mut options = DnsServerOptions::default();
    options.doh_port = upstream.port();
    options.tls_client_config = Some(client_config);
    let server = start_server(DnsRoutingState::new(config, path), options).await;
    (server, captured, captured_alpn)
}

fn loopback_config(mode: DnsMode) -> DnsConfig {
    let mut config = DnsConfig::default();
    config.mode = mode;
    config.servers = vec![IpAddr::from(Ipv4Addr::LOCALHOST)];
    config
}

#[tokio::test]
async fn plain_dns_forwards_over_local_udp_and_tcp() {
    let upstream = spawn_plain_udp_mock().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = upstream.port();
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;

    let udp_query = build_query(0x1001, "example.test", 1);
    let response = query_udp(server.addr, &udp_query).await;
    assert_good_response(&response, 0x1001);

    let tcp_query = build_query(0x1002, "example.test", 1);
    let response = query_tcp(server.addr, &tcp_query).await;
    assert_good_response(&response, 0x1002);

    server.stop().await;
}

#[tokio::test]
async fn dot_forwards_against_local_tls_mock() {
    let (server, captured_alpn) = start_dot_server(DnsUpstreamPath::Direct).await;
    let query = build_query(0x2001, "example.test", 1);
    let response = query_udp(server.addr, &query).await;
    assert_good_response(&response, 0x2001);
    assert_eq!(
        *captured_alpn.lock().expect("ALPN capture lock"),
        Some(b"dot".to_vec()),
        "client must offer the dot ALPN"
    );
    server.stop().await;
}

#[tokio::test]
async fn doh_forwards_against_local_https_mock() {
    let (server, captured, captured_alpn) = start_doh_server(DnsUpstreamPath::Direct, false).await;
    let query = build_query(0x3001, "example.test", 1);
    let response = query_tcp(server.addr, &query).await;
    assert_good_response(&response, 0x3001);
    let request_line = captured.lock().expect("captured request lock").clone();
    assert!(
        request_line.starts_with("POST /dns-query "),
        "DoH mock must see a wire-format POST to /dns-query, got {request_line:?}"
    );
    assert_eq!(
        *captured_alpn.lock().expect("ALPN capture lock"),
        Some(b"http/1.1".to_vec()),
        "client must offer the http/1.1 ALPN"
    );
    server.stop().await;
}

#[tokio::test]
async fn doq_forwards_against_local_quic_mock() {
    let (cert_der, key_der) = self_signed_material();
    let (server_config, _client, quic_client) = tls_material(&cert_der, &key_der, &[]);
    let upstream = spawn_doq_mock(&server_config);

    let mut config = loopback_config(DnsMode::DoQ);
    config.endpoint = Some("localhost".to_owned());
    let mut options = DnsServerOptions::default();
    options.doq_port = upstream.port();
    options.quic_client_config = Some(quic_client);
    let state = DnsRoutingState::new(config, DnsUpstreamPath::Direct);
    let server = start_server(state, options).await;

    let query = build_query(0x4001, "example.test", 1);
    let response = query_udp(server.addr, &query).await;
    assert_good_response(&response, 0x4001);

    server.stop().await;
}

#[tokio::test]
async fn hot_swap_direct_udp_to_socks5_and_back_both_answer() {
    // UDP and TCP mocks share a port number: the same plain_port works
    // for the Direct UDP path and for the SOCKS5 CONNECT TCP path.
    let tcp_upstream = spawn_plain_tcp_mock().await;
    let socks = spawn_socks5_mock().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = tcp_upstream.port();
    options.query_timeout = Duration::from_millis(500);
    // Bind a real UDP mock on the TCP mock's port number.
    spawn_plain_udp_mock_on(&format!("127.0.0.1:{}", tcp_upstream.port())).await;
    let hook = Arc::new(CountingHook::default());
    options.socket_hook = Some(hook.clone());
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;
    let bound_addr = server.addr;

    let response = query_udp(server.addr, &build_query(0x6001, "example.test", 1)).await;
    assert_good_response(&response, 0x6001);
    assert_eq!(
        socks.connections.load(Ordering::SeqCst),
        0,
        "Direct must not use SOCKS5"
    );
    assert!(
        hook.udp_calls.load(Ordering::SeqCst) >= 1,
        "hook ran on the direct UDP socket"
    );

    server
        .handle
        .set_upstream_path(DnsUpstreamPath::Socks5(socks.addr))
        .expect("hot-swap to SOCKS5");
    assert_eq!(
        server.handle.local_addr(),
        bound_addr,
        "same bound port after hot-swap"
    );
    let response = query_udp(server.addr, &build_query(0x6002, "example.test", 1)).await;
    assert_good_response(&response, 0x6002);
    assert_eq!(socks.connections.load(Ordering::SeqCst), 1);
    assert!(
        hook.tcp_calls.load(Ordering::SeqCst) >= 1,
        "hook ran on the SOCKS5 TCP socket, pre-connect"
    );
    assert_eq!(
        socks.targets.lock().expect("target log lock").as_slice(),
        [SocketAddr::from((Ipv4Addr::LOCALHOST, tcp_upstream.port()))],
        "SOCKS5 CONNECT must target the configured upstream"
    );

    server
        .handle
        .set_upstream_path(DnsUpstreamPath::Direct)
        .expect("hot-swap back to Direct");
    assert_eq!(server.handle.local_addr(), bound_addr);
    let response = query_udp(server.addr, &build_query(0x6003, "example.test", 1)).await;
    assert_good_response(&response, 0x6003);
    assert_eq!(
        socks.connections.load(Ordering::SeqCst),
        1,
        "Direct again must bypass SOCKS5"
    );

    server.stop().await;
}

#[tokio::test]
async fn system_and_invalid_states_are_rejected_without_disturbing_running_server() {
    let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback parses");
    let system_err = DnsServer::bind(
        bind_addr,
        DnsRoutingState::default(),
        DnsServerOptions::default(),
    )
    .await
    .expect_err("System mode must be rejected at bind");
    assert!(
        matches!(system_err, DnsError::SystemModeUnsupported),
        "got {system_err:?}"
    );

    let mut empty = loopback_config(DnsMode::Plain);
    empty.servers.clear();
    let empty_err = DnsServer::bind(
        bind_addr,
        DnsRoutingState::new(empty, DnsUpstreamPath::Direct),
        DnsServerOptions::default(),
    )
    .await
    .expect_err("empty server list must be rejected at bind");
    assert!(
        matches!(empty_err, DnsError::NoUsableServers { .. }),
        "got {empty_err:?}"
    );

    let upstream = spawn_plain_udp_mock().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = upstream.port();
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;
    let before = server.handle.state();

    assert!(
        server.handle.set_config(DnsConfig::default()).is_err(),
        "hot-swap to System must be rejected"
    );
    assert_eq!(
        server.handle.state(),
        before,
        "rejected update must not change state"
    );

    let socks_addr: SocketAddr = "127.0.0.1:1080".parse().expect("proxy addr parses");
    let doq_state = DnsRoutingState::new(
        loopback_config(DnsMode::DoQ),
        DnsUpstreamPath::Socks5(socks_addr),
    );
    assert!(
        server.handle.update_state(doq_state).is_err(),
        "DoQ over SOCKS5 must be rejected"
    );
    assert_eq!(server.handle.state(), before);

    let response = query_udp(server.addr, &build_query(0x7001, "example.test", 1)).await;
    assert_good_response(&response, 0x7001);

    server.stop().await;
}

#[tokio::test]
async fn malformed_query_gets_formerr_and_server_survives() {
    let upstream = spawn_plain_udp_mock().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = upstream.port();
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;

    let mut garbage = build_query(0xBEEF, "example.test", 1);
    garbage[12] = 0xFF; // invalid oversized label length
    let response = query_udp(server.addr, &garbage).await;
    assert_eq!(response_id(&response), 0xBEEF);
    assert_eq!(
        response_rcode(&response),
        1,
        "malformed query must get FORMERR"
    );

    let response = query_udp(server.addr, &build_query(0x7002, "example.test", 1)).await;
    assert_good_response(&response, 0x7002);

    server.stop().await;
}

#[tokio::test]
async fn upstream_timeout_gets_servfail_then_hot_swap_recovers() {
    // TCP mock answers on port P; a UDP blackhole on the same port number
    // makes the Direct (UDP) first attempt time out.
    let tcp_upstream = spawn_plain_tcp_mock().await;
    let _blackhole = spawn_blackhole_udp_mock_on(tcp_upstream.port()).await;
    let socks = spawn_socks5_mock().await;

    let mut options = DnsServerOptions::default();
    options.plain_port = tcp_upstream.port();
    options.query_timeout = Duration::from_millis(300);
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;

    let started = Instant::now();
    let response = query_udp(server.addr, &build_query(0x8001, "example.test", 1)).await;
    assert_eq!(response_id(&response), 0x8001);
    assert_eq!(
        response_rcode(&response),
        2,
        "timed-out upstream must yield SERVFAIL"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "SERVFAIL must be prompt, took {:?}",
        started.elapsed()
    );

    server
        .handle
        .set_upstream_path(DnsUpstreamPath::Socks5(socks.addr))
        .expect("hot-swap to the working TCP path via SOCKS5");
    let response = query_udp(server.addr, &build_query(0x8002, "example.test", 1)).await;
    assert_good_response(&response, 0x8002);

    server.stop().await;
}

#[tokio::test]
async fn ipv6_servers_are_filtered_when_ipv6_disabled() {
    let upstream = spawn_plain_udp_mock().await;
    let mut config = loopback_config(DnsMode::Plain);
    config.servers = vec![
        IpAddr::from([0x26, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        IpAddr::from(Ipv4Addr::LOCALHOST),
    ];
    config.enable_ipv6 = false;
    let mut options = DnsServerOptions::default();
    options.plain_port = upstream.port();
    let server = start_server(
        DnsRoutingState::new(config, DnsUpstreamPath::Direct),
        options,
    )
    .await;

    let response = query_udp(server.addr, &build_query(0x9001, "example.test", 1)).await;
    assert_good_response(&response, 0x9001);

    server.stop().await;
}

#[tokio::test]
async fn watch_true_shuts_down_cleanly() {
    let upstream = spawn_plain_udp_mock().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = upstream.port();
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;
    let response = query_udp(server.addr, &build_query(0xA001, "example.test", 1)).await;
    assert_good_response(&response, 0xA001);

    let TestServer {
        shutdown_tx, task, ..
    } = server;
    shutdown_tx.send(true).expect("send shutdown");
    timeout(RESPONSE_TIMEOUT, task)
        .await
        .expect("run() must finish after shutdown")
        .expect("server task panicked")
        .expect("clean shutdown returns Ok");
}

#[tokio::test]
async fn watch_sender_drop_shuts_down_cleanly() {
    let upstream = spawn_plain_udp_mock().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = upstream.port();
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;
    let response = query_udp(server.addr, &build_query(0xA002, "example.test", 1)).await;
    assert_good_response(&response, 0xA002);

    let TestServer {
        shutdown_tx, task, ..
    } = server;
    drop(shutdown_tx);
    timeout(RESPONSE_TIMEOUT, task)
        .await
        .expect("run() must finish when the shutdown sender drops")
        .expect("server task panicked")
        .expect("clean shutdown returns Ok");
}

#[tokio::test]
async fn upstream_failover_after_first_server_times_out() {
    let blackhole = spawn_blackhole_udp_mock_on(0).await;
    let good = spawn_plain_udp_mock_on(&format!("127.0.0.2:{}", blackhole.port())).await;
    assert_eq!(good.port(), blackhole.port());

    let mut config = loopback_config(DnsMode::Plain);
    config.servers = vec![IpAddr::from([127, 0, 0, 1]), IpAddr::from([127, 0, 0, 2])];
    let mut options = DnsServerOptions::default();
    options.plain_port = blackhole.port();
    options.query_timeout = Duration::from_millis(300);
    let server = start_server(
        DnsRoutingState::new(config, DnsUpstreamPath::Direct),
        options,
    )
    .await;

    let started = Instant::now();
    let response = query_udp(server.addr, &build_query(0xB001, "example.test", 1)).await;
    assert_good_response(&response, 0xB001);
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "the timed-out first server must actually be attempted first, took {:?}",
        started.elapsed()
    );
    server.stop().await;
}

#[tokio::test]
async fn spoofed_response_question_is_rejected_and_next_server_used() {
    let spoof = spawn_spoofing_udp_mock_on("127.0.0.1:0").await;
    let good = spawn_plain_udp_mock_on(&format!("127.0.0.2:{}", spoof.port())).await;
    assert_eq!(good.port(), spoof.port());

    let mut config = loopback_config(DnsMode::Plain);
    config.servers = vec![IpAddr::from([127, 0, 0, 1]), IpAddr::from([127, 0, 0, 2])];
    let mut options = DnsServerOptions::default();
    options.plain_port = spoof.port();
    options.query_timeout = Duration::from_secs(1);
    let server = start_server(
        DnsRoutingState::new(config, DnsUpstreamPath::Direct),
        options,
    )
    .await;

    let response = query_udp(server.addr, &build_query(0xB002, "example.test", 1)).await;
    assert_good_response(&response, 0xB002);
    assert_eq!(
        &response[13..20],
        b"example",
        "the relayed answer must carry the real question, not the spoofed one"
    );
    server.stop().await;
}

#[tokio::test]
async fn doh_chunked_response_is_decoded() {
    let (server, captured, _alpn) = start_doh_server(DnsUpstreamPath::Direct, true).await;
    let response = query_udp(server.addr, &build_query(0xB003, "example.test", 1)).await;
    assert_good_response(&response, 0xB003);
    assert!(
        captured
            .lock()
            .expect("captured lock")
            .starts_with("POST /dns-query ")
    );
    server.stop().await;
}

#[tokio::test]
async fn dot_and_doh_forward_through_socks5() {
    let socks = spawn_socks5_mock().await;

    let (server, captured_alpn) = start_dot_server(DnsUpstreamPath::Socks5(socks.addr)).await;
    let response = query_udp(server.addr, &build_query(0xB004, "example.test", 1)).await;
    assert_good_response(&response, 0xB004);
    assert_eq!(
        *captured_alpn.lock().expect("ALPN capture lock"),
        Some(b"dot".to_vec())
    );
    server.stop().await;

    let (server, captured, _alpn) =
        start_doh_server(DnsUpstreamPath::Socks5(socks.addr), false).await;
    let response = query_tcp(server.addr, &build_query(0xB005, "example.test", 1)).await;
    assert_good_response(&response, 0xB005);
    assert!(
        captured
            .lock()
            .expect("captured lock")
            .starts_with("POST /dns-query ")
    );
    server.stop().await;

    assert_eq!(
        socks.connections.load(Ordering::SeqCst),
        2,
        "exactly one SOCKS5 tunnel per secure query"
    );
}

#[tokio::test]
async fn plain_over_failing_socks5_gets_servfail() {
    let tcp_upstream = spawn_plain_tcp_mock().await;
    let socks = spawn_socks5_mock_failing().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = tcp_upstream.port();
    options.query_timeout = Duration::from_secs(1);
    let mut state = plain_state(IpAddr::from(Ipv4Addr::LOCALHOST));
    state.upstream_path = DnsUpstreamPath::Socks5(socks.addr);
    let server = start_server(state, options).await;

    let response = query_udp(server.addr, &build_query(0xB006, "example.test", 1)).await;
    assert_eq!(response_id(&response), 0xB006);
    assert_eq!(
        response_rcode(&response),
        2,
        "rejected CONNECT must yield SERVFAIL, never a Direct retry"
    );
    assert!(socks.connections.load(Ordering::SeqCst) >= 1);
    server.stop().await;
}

#[tokio::test]
async fn concurrent_partial_updates_do_not_lose_each_other() {
    let tcp_upstream = spawn_plain_tcp_mock().await;
    spawn_plain_udp_mock_on(&format!("127.0.0.1:{}", tcp_upstream.port())).await;
    let socks = spawn_socks5_mock().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = tcp_upstream.port();
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;

    // Real threads released on a barrier: the pre-fix read-modify-write
    // had no await points, so only true parallelism can expose a lost
    // update (a stale Direct overwriting the published Socks5 path).
    // Exactly the 100 worker threads participate; the test task only joins.
    let barrier = Arc::new(std::sync::Barrier::new(100));
    let mut threads = Vec::new();
    for _ in 0..50 {
        let handle = server.handle.clone();
        let barrier = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            handle.set_config(loopback_config(DnsMode::Plain))
        }));
    }
    for _ in 0..50 {
        let handle = server.handle.clone();
        let barrier = Arc::clone(&barrier);
        let proxy = socks.addr;
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            handle.set_upstream_path(DnsUpstreamPath::Socks5(proxy))
        }));
    }
    for thread in threads {
        thread
            .join()
            .expect("updater thread panicked")
            .expect("update must succeed");
    }

    assert_eq!(
        server.handle.upstream_path(),
        DnsUpstreamPath::Socks5(socks.addr),
        "a stale Direct candidate must never overwrite the published SOCKS5 path"
    );
    let response = query_udp(server.addr, &build_query(0xB007, "example.test", 1)).await;
    assert_good_response(&response, 0xB007);
    server.stop().await;
}

#[tokio::test]
async fn inflight_query_keeps_arrival_snapshot_when_path_swaps() {
    let tcp_upstream = spawn_plain_tcp_mock().await;
    let (_blackhole, upstream_received) =
        spawn_blackhole_udp_mock_on_signaling(tcp_upstream.port()).await;
    let socks = spawn_socks5_mock().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = tcp_upstream.port();
    options.query_timeout = Duration::from_millis(600);
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;

    let server_addr = server.addr;
    let inflight = tokio::spawn(async move {
        query_udp(server_addr, &build_query(0xB008, "example.test", 1)).await
    });
    // Synchronize on the query reaching the blackhole upstream (i.e. the
    // server forwarded it under the Direct snapshot) before swapping.
    let deadline = Instant::now() + Duration::from_secs(2);
    while !upstream_received.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < deadline,
            "blackhole upstream never received the in-flight query"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    server
        .handle
        .set_upstream_path(DnsUpstreamPath::Socks5(socks.addr))
        .expect("hot-swap while query in flight");

    let first = timeout(Duration::from_secs(3), inflight)
        .await
        .expect("in-flight query must settle")
        .expect("in-flight query task panicked");
    assert_eq!(
        response_rcode(&first),
        2,
        "in-flight query keeps its Direct snapshot and times out"
    );

    let response = query_udp(server.addr, &build_query(0xB009, "example.test", 1)).await;
    assert_good_response(&response, 0xB009);
    server.stop().await;
}

#[tokio::test]
async fn tcp_connection_can_be_reused_after_gap_longer_than_query_timeout() {
    let upstream = spawn_plain_udp_mock().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = upstream.port();
    options.query_timeout = Duration::from_millis(200);
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;

    let mut stream = TcpStream::connect(server.addr)
        .await
        .expect("connect TCP client");
    write_framed(&mut stream, &build_query(0xB00A, "example.test", 1)).await;
    assert_good_response(&read_framed(&mut stream).await, 0xB00A);
    tokio::time::sleep(Duration::from_millis(400)).await;
    write_framed(&mut stream, &build_query(0xB00B, "example.test", 1)).await;
    assert_good_response(&read_framed(&mut stream).await, 0xB00B);

    drop(stream);
    server.stop().await;
}

#[tokio::test]
async fn shutdown_aborts_hanging_tcp_and_inflight_query() {
    let blackhole = spawn_blackhole_udp_mock_on(0).await;
    let mut options = DnsServerOptions::default();
    options.plain_port = blackhole.port();
    options.query_timeout = Duration::from_secs(30);
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;

    let _idle_tcp = TcpStream::connect(server.addr)
        .await
        .expect("connect idle TCP client");
    let server_addr = server.addr;
    let inflight = tokio::spawn(async move {
        query_udp(server_addr, &build_query(0xB00C, "example.test", 1)).await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let TestServer {
        shutdown_tx, task, ..
    } = server;
    shutdown_tx.send(true).expect("send shutdown");
    timeout(Duration::from_secs(2), task)
        .await
        .expect("run() must finish promptly despite hanging clients")
        .expect("server task panicked")
        .expect("clean shutdown returns Ok");
    inflight.abort();
}

#[tokio::test]
async fn tcp_connection_bound_closes_excess_but_other_transports_answer() {
    let upstream = spawn_plain_udp_mock().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = upstream.port();
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;

    let mut held = Vec::new();
    for _ in 0..130 {
        held.push(
            TcpStream::connect(server.addr)
                .await
                .expect("connect held TCP client"),
        );
    }
    // No fixed settle sleep: the read itself waits (generously) for the
    // server to accept and close the excess connection.
    let mut excess = held.pop().expect("held streams present");
    let mut byte = [0u8; 1];
    match timeout(Duration::from_secs(3), excess.read(&mut byte)).await {
        Ok(Ok(0) | Err(_)) => {}
        other => panic!("excess connection must be closed by the bound, got {other:?}"),
    }

    let response = query_udp(server.addr, &build_query(0xB00D, "example.test", 1)).await;
    assert_good_response(&response, 0xB00D);
    server.stop().await;
}

#[tokio::test]
async fn failing_socket_hook_fails_closed_without_sending() {
    // UDP/Direct: the hook error must yield SERVFAIL and no packet may
    // reach the upstream.
    let (blackhole, received) = spawn_blackhole_udp_mock_on_signaling(0).await;
    let mut options = DnsServerOptions::default();
    options.plain_port = blackhole.port();
    options.query_timeout = Duration::from_secs(1);
    options.socket_hook = Some(Arc::new(FailingHook));
    let server = start_server(plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)), options).await;
    let response = query_udp(server.addr, &build_query(0xB00E, "example.test", 1)).await;
    assert_eq!(
        response_rcode(&response),
        2,
        "refused UDP socket must fail closed"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !received.load(Ordering::SeqCst),
        "no query packet may be sent over an unprotected socket"
    );
    server.stop().await;

    // TCP/SOCKS5: the hook error must abort before connecting to the proxy.
    let tcp_upstream = spawn_plain_tcp_mock().await;
    let socks = spawn_socks5_mock().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = tcp_upstream.port();
    options.query_timeout = Duration::from_secs(1);
    options.socket_hook = Some(Arc::new(FailingHook));
    let mut state = plain_state(IpAddr::from(Ipv4Addr::LOCALHOST));
    state.upstream_path = DnsUpstreamPath::Socks5(socks.addr);
    let server = start_server(state, options).await;
    let response = query_udp(server.addr, &build_query(0xB00F, "example.test", 1)).await;
    assert_eq!(
        response_rcode(&response),
        2,
        "refused TCP socket must fail closed"
    );
    assert_eq!(
        socks.connections.load(Ordering::SeqCst),
        0,
        "the SOCKS5 proxy must never be contacted when the hook fails"
    );
    server.stop().await;
}

#[tokio::test]
async fn shutdown_true_published_before_run_still_stops_clone_receiver() {
    let upstream = spawn_plain_udp_mock().await;
    let mut options = DnsServerOptions::default();
    options.plain_port = upstream.port();
    let server = DnsServer::bind(
        "127.0.0.1:0".parse().expect("loopback parses"),
        plain_state(IpAddr::from(Ipv4Addr::LOCALHOST)),
        options,
    )
    .await
    .expect("bind test DNS server");

    // Publish `true` BEFORE run() starts, then hand run() a clone of the
    // receiver (clones are marked as having seen the current value, so a
    // bare `changed()` wait would hang here). The sender stays alive for
    // the whole await, so the drop path cannot rescue a hang either.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    shutdown_tx.send(true).expect("pre-publish shutdown");
    let cloned_rx = shutdown_rx.clone();
    let task = tokio::spawn(server.run(cloned_rx));
    timeout(Duration::from_secs(2), task)
        .await
        .expect("run() must observe a pre-published shutdown immediately")
        .expect("server task panicked")
        .expect("clean shutdown returns Ok");
    drop(shutdown_tx);
    drop(shutdown_rx);
}
