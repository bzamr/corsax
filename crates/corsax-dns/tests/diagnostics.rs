//! Offline, unprivileged integration tests for the diagnostics probes.
//!
//! Every mock binds `127.0.0.1:0`: a plain `HTTP` echo server, a TLS
//! `HTTPS` echo server trusting a local self-signed CA injected through
//! [`ExitIpOptions`], a `SOCKS5` proxy forwarding to whatever it is
//! asked for, and a DNS mock answering over both UDP and TCP on one
//! port. No test touches the public internet.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use corsax_dns::{
    DiagnosticsError, DnsLeakStatus, DnsProbeOptions, DnsRecordType, ExitIpOptions, ProbePath,
    check_dns_leak, probe_dns, probe_exit_ip,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// HTTP echo mock
// ---------------------------------------------------------------------------

/// HTTP mock recording every request head it received.
struct HttpMock {
    /// Address the mock listens on.
    addr: SocketAddr,
    /// Request heads (`request line` plus headers), in arrival order.
    requests: Arc<Mutex<Vec<String>>>,
}

/// Reads one request head (up to the blank line) from `stream`.
async fn read_request_head<S>(stream: &mut S) -> Option<String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match timeout(RESPONSE_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => return None,
            Ok(Ok(read)) => {
                raw.extend_from_slice(&chunk[..read]);
                if raw.windows(4).any(|window| window == b"\r\n\r\n") {
                    return Some(String::from_utf8_lossy(&raw).into_owned());
                }
                if raw.len() > 64 * 1024 {
                    return Some(String::from_utf8_lossy(&raw).into_owned());
                }
            }
        }
    }
}

/// Builds the framed `HTTP` response for the mock.
fn http_response(status: u16, body: &[u8], chunked: bool) -> Vec<u8> {
    let reason = if status == 200 { "OK" } else { "Error" };
    let mut response =
        format!("HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\n").into_bytes();
    if chunked {
        response.extend_from_slice(b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
        let split = body.len() / 2;
        for part in [&body[..split], &body[split..]] {
            response.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            response.extend_from_slice(part);
            response.extend_from_slice(b"\r\n");
        }
        response.extend_from_slice(b"0\r\n\r\n");
    } else {
        response.extend_from_slice(
            format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        );
        response.extend_from_slice(body);
    }
    response
}

/// Spawns a plain-HTTP mock answering every request with the exact
/// pre-framed `response` bytes, recording request heads.
async fn spawn_http_mock_raw(response: Vec<u8>) -> HttpMock {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP mock");
    let addr = listener.local_addr().expect("HTTP mock addr");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                break;
            };
            let recorded = Arc::clone(&recorded);
            let response = response.clone();
            tokio::spawn(async move {
                let Some(head) = read_request_head(&mut stream).await else {
                    return;
                };
                recorded.lock().expect("recorded requests lock").push(head);
                let _ = stream.write_all(&response).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            });
        }
    });
    HttpMock { addr, requests }
}

/// Spawns a plain-HTTP echo mock answering `status` with `body`.
async fn spawn_http_mock(body: Vec<u8>, status: u16, chunked: bool) -> HttpMock {
    spawn_http_mock_raw(http_response(status, &body, chunked)).await
}

/// Spawns an HTTP mock that accepts and then never answers.
async fn spawn_blackhole_http_mock() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind blackhole HTTP mock");
    let addr = listener.local_addr().expect("blackhole HTTP mock addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = read_request_head(&mut stream).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// HTTPS echo mock (self-signed CA injected into the probe options)
// ---------------------------------------------------------------------------

#[expect(
    deprecated,
    reason = "tests pin the ring provider to avoid the aws-lc-sys C build, matching the library"
)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Spawns an `HTTPS` echo mock and returns its address plus the client
/// config trusting its self-signed certificate.
async fn spawn_https_mock(body: Vec<u8>) -> (SocketAddr, Arc<rustls::ClientConfig>) {
    let params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("build cert params");
    let key = rcgen::KeyPair::generate().expect("generate key");
    let cert = params.self_signed(&key).expect("self-sign cert");
    let cert_der: rustls::pki_types::CertificateDer<'static> = cert.der().to_vec().into();
    let key_der: rustls::pki_types::PrivateKeyDer<'static> =
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());

    let mut server_config = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .expect("static TLS versions supported by ring")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("build server config");
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("trust self-signed mock cert");
    let client_config = Arc::new(
        rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .expect("static TLS versions supported by ring")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTPS mock");
    let addr = listener.local_addr().expect("HTTPS mock addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let body = body.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let _ = read_request_head(&mut tls).await;
                let _ = tls.write_all(&http_response(200, &body, false)).await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (addr, client_config)
}

// ---------------------------------------------------------------------------
// SOCKS5 mock (no-auth CONNECT, IP and domain targets)
// ---------------------------------------------------------------------------

/// `SOCKS5` mock recording every `CONNECT` destination it served.
struct SocksMock {
    /// Address the mock listens on.
    addr: SocketAddr,
    /// Destinations as `ip:port` strings, in arrival order.
    targets: Arc<Mutex<Vec<String>>>,
}

async fn spawn_socks5_mock() -> SocksMock {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind SOCKS5 mock");
    let addr = listener.local_addr().expect("SOCKS5 mock addr");
    let targets = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&targets);
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _peer)) = listener.accept().await else {
                break;
            };
            let recorded = Arc::clone(&recorded);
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
                // CONNECT request head: VER CMD RSV ATYP.
                let mut request = [0u8; 4];
                if client.read_exact(&mut request).await.is_err() {
                    return;
                }
                let target: SocketAddr = match request[3] {
                    1 => {
                        let mut octets = [0u8; 4];
                        if client.read_exact(&mut octets).await.is_err() {
                            return;
                        }
                        let mut port_buf = [0u8; 2];
                        if client.read_exact(&mut port_buf).await.is_err() {
                            return;
                        }
                        SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::from(octets)),
                            u16::from_be_bytes(port_buf),
                        )
                    }
                    3 => {
                        let mut len_buf = [0u8; 1];
                        if client.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let mut name = vec![0u8; usize::from(len_buf[0])];
                        if client.read_exact(&mut name).await.is_err() {
                            return;
                        }
                        let mut port_buf = [0u8; 2];
                        if client.read_exact(&mut port_buf).await.is_err() {
                            return;
                        }
                        let host = String::from_utf8_lossy(&name).into_owned();
                        // Deterministic stand-in for proxy-side DNS.
                        let ip: IpAddr = if host == "localhost" {
                            IpAddr::V4(Ipv4Addr::LOCALHOST)
                        } else {
                            match host.parse() {
                                Ok(ip) => ip,
                                Err(_) => return,
                            }
                        };
                        SocketAddr::new(ip, u16::from_be_bytes(port_buf))
                    }
                    _ => return,
                };
                recorded
                    .lock()
                    .expect("recorded targets lock")
                    .push(target.to_string());
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                };
                let bound: SocketAddr = upstream.local_addr().unwrap_or(target);
                let mut reply = vec![5, 0, 0, 1];
                match bound.ip() {
                    IpAddr::V4(ip) => reply.extend_from_slice(&ip.octets()),
                    IpAddr::V6(ip) => {
                        reply[3] = 4;
                        reply.extend_from_slice(&ip.octets());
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
    SocksMock { addr, targets }
}

// ---------------------------------------------------------------------------
// DNS mock (UDP and TCP on one port)
// ---------------------------------------------------------------------------

/// Behaviour knobs for the DNS mock's answers.
#[derive(Debug, Clone, Copy)]
struct DnsMockSpec {
    /// Address carried by the `A`/`AAAA` answer.
    answer_ip: IpAddr,
    /// Response code to return.
    rcode: u16,
    /// Set the `TC` bit (with a full-looking answer section).
    truncated: bool,
    /// Own the answer with a different name than the question's.
    wrong_owner: bool,
    /// Answer with `CNAME qname -> alias` plus the address at `alias`.
    cname_chain: bool,
}

fn dns_mock_spec(answer_ip: IpAddr) -> DnsMockSpec {
    DnsMockSpec {
        answer_ip,
        rcode: 0,
        truncated: false,
        wrong_owner: false,
        cname_chain: false,
    }
}

/// Encodes a dotted name as DNS labels.
fn encode_name(name: &str) -> Vec<u8> {
    let mut encoded = Vec::new();
    for label in name.split('.') {
        encoded.push(u8::try_from(label.len()).expect("test label fits in a byte"));
        encoded.extend_from_slice(label.as_bytes());
    }
    encoded.push(0);
    encoded
}

/// Appends one `A`/`AAAA` record with the given owner bytes.
fn append_answer_record(response: &mut Vec<u8>, owner: &[u8], qtype: u16, answer_ip: IpAddr) {
    response.extend_from_slice(owner);
    response.extend_from_slice(&qtype.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&60u32.to_be_bytes());
    match answer_ip {
        IpAddr::V4(ip) => {
            response.extend_from_slice(&4u16.to_be_bytes());
            response.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            response.extend_from_slice(&16u16.to_be_bytes());
            response.extend_from_slice(&ip.octets());
        }
    }
}

/// Builds one DNS response per `spec`: echoes the question, then (for
/// `rcode == 0`) the answer records the spec describes.
fn dns_response_spec(query: &[u8], spec: DnsMockSpec) -> Vec<u8> {
    assert!(query.len() >= 12, "mock received a truncated query");
    let mut offset = 12;
    while offset < query.len() && query[offset] != 0 {
        offset += usize::from(query[offset]) + 1;
    }
    let question_end = offset + 5;
    assert!(
        question_end <= query.len(),
        "mock received a malformed question"
    );
    let qtype = u16::from_be_bytes([query[offset + 1], query[offset + 2]]);

    let mut response = query[..12].to_vec();
    let mut flags = 0x8180u16 | (spec.rcode & 0x0F);
    if spec.truncated {
        flags |= 0x0200; // TC
    }
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    let ancount: u16 = match spec.rcode {
        0 if spec.cname_chain => 2,
        0 => 1,
        _ => 0,
    };
    response[6..8].copy_from_slice(&ancount.to_be_bytes());
    response.extend_from_slice(&query[12..question_end]);
    if spec.rcode == 0 && spec.cname_chain {
        let alias = encode_name("alias.example.test");
        response.extend_from_slice(&0xC00Cu16.to_be_bytes());
        response.extend_from_slice(&5u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(
            &u16::try_from(alias.len())
                .expect("alias fits framing")
                .to_be_bytes(),
        );
        response.extend_from_slice(&alias);
        append_answer_record(&mut response, &alias, qtype, spec.answer_ip);
    } else if spec.rcode == 0 && spec.wrong_owner {
        let owner = encode_name("other.example.test");
        append_answer_record(&mut response, &owner, qtype, spec.answer_ip);
    } else if spec.rcode == 0 {
        append_answer_record(
            &mut response,
            &0xC00Cu16.to_be_bytes(),
            qtype,
            spec.answer_ip,
        );
    }
    response
}

/// Spawns a DNS mock on one loopback port, answering UDP directly and
/// TCP length-prefixed (the framing a `SOCKS5` tunnel carries).
async fn spawn_dns_mock(answer_ip: IpAddr, rcode: u16) -> SocketAddr {
    let mut spec = dns_mock_spec(answer_ip);
    spec.rcode = rcode;
    spawn_dns_mock_spec(spec).await
}

/// Spawns a DNS mock from an explicit [`DnsMockSpec`].
///
/// UDP and TCP must share one port, but a UDP ephemeral port is not
/// reserved for TCP, so a parallel test can claim the number between
/// the two binds. The pair is retried until both listeners agree on
/// the same port.
async fn spawn_dns_mock_spec(spec: DnsMockSpec) -> SocketAddr {
    for _ in 0..32 {
        let Ok(udp) = UdpSocket::bind("127.0.0.1:0").await else {
            continue;
        };
        let addr = udp.local_addr().expect("DNS mock addr");
        let Ok(listener) = TcpListener::bind(addr).await else {
            continue;
        };
        let udp = Arc::new(udp);
        {
            let udp = Arc::clone(&udp);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, peer)) = udp.recv_from(&mut buffer).await {
                    let response = dns_response_spec(&buffer[..len], spec);
                    let _ = udp.send_to(&response, peer).await;
                }
            });
        }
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
                        let response = dns_response_spec(&message, spec);
                        let mut framed = u16::try_from(response.len())
                            .expect("mock response fits framing")
                            .to_be_bytes()
                            .to_vec();
                        framed.extend_from_slice(&response);
                        if stream.write_all(&framed).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        return addr;
    }
    panic!("could not bind one UDP+TCP loopback port for the DNS mock");
}

/// Spawns a UDP blackhole: receives queries and never answers.
async fn spawn_blackhole_dns_mock() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind blackhole DNS mock");
    let addr = socket.local_addr().expect("blackhole DNS mock addr");
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while socket.recv_from(&mut buffer).await.is_ok() {
            // Swallow every datagram; never reply.
        }
    });
    addr
}

fn exit_options(timeout_duration: Duration) -> ExitIpOptions {
    let mut options = ExitIpOptions::default();
    options.timeout = timeout_duration;
    options
}

fn dns_options(record_type: DnsRecordType, timeout_duration: Duration) -> DnsProbeOptions {
    let mut options = DnsProbeOptions::default();
    options.record_type = record_type;
    options.timeout = timeout_duration;
    options
}

#[tokio::test]
async fn exit_ip_direct_plain_text() {
    let mock = spawn_http_mock(b"203.0.113.7\n".to_vec(), 200, false).await;
    let url = format!("http://{}/ip", mock.addr);
    let result = probe_exit_ip(&url, ProbePath::Direct, &ExitIpOptions::default())
        .await
        .expect("plain-text echo should probe");
    assert_eq!(
        result.ip,
        "203.0.113.7".parse::<IpAddr>().expect("fixture IP parses")
    );
    let requests = mock.requests.lock().expect("recorded requests lock");
    assert_eq!(requests.len(), 1, "exactly one echo request");
    assert!(
        requests[0].starts_with("GET /ip HTTP/1.1"),
        "request line should be a plain GET: {:?}",
        requests[0]
    );
    assert!(
        requests[0].contains(&format!("Host: 127.0.0.1:{}", mock.addr.port())),
        "Host header should name the mock port: {:?}",
        requests[0]
    );
}

#[tokio::test]
async fn exit_ip_direct_json_and_chunked_bodies() {
    let json_mock = spawn_http_mock(br#"{"ip":"198.51.100.9"}"#.to_vec(), 200, false).await;
    let url = format!("http://{}/", json_mock.addr);
    let result = probe_exit_ip(&url, ProbePath::Direct, &ExitIpOptions::default())
        .await
        .expect("JSON echo should probe");
    assert_eq!(
        result.ip,
        "198.51.100.9".parse::<IpAddr>().expect("fixture IP parses")
    );

    let chunked_mock = spawn_http_mock(b"2001:db8::42\n".to_vec(), 200, true).await;
    let url = format!("http://{}/", chunked_mock.addr);
    let result = probe_exit_ip(&url, ProbePath::Direct, &ExitIpOptions::default())
        .await
        .expect("chunked echo should probe");
    assert_eq!(
        result.ip,
        "2001:db8::42".parse::<IpAddr>().expect("fixture IP parses")
    );
}

#[tokio::test]
async fn exit_ip_http_error_status_and_unusable_body() {
    let error_mock = spawn_http_mock(b"203.0.113.7".to_vec(), 500, false).await;
    let url = format!("http://{}/", error_mock.addr);
    let error = probe_exit_ip(&url, ProbePath::Direct, &ExitIpOptions::default())
        .await
        .expect_err("HTTP 500 should fail the probe");
    assert!(
        matches!(error, DiagnosticsError::HttpStatus { status: 500, .. }),
        "expected HttpStatus 500, got {error:?}"
    );

    let html_mock = spawn_http_mock(b"<html>203.0.113.7</html>".to_vec(), 200, false).await;
    let url = format!("http://{}/", html_mock.addr);
    let error = probe_exit_ip(&url, ProbePath::Direct, &ExitIpOptions::default())
        .await
        .expect_err("HTML body should fail the probe");
    assert!(
        matches!(error, DiagnosticsError::ParseExitIp { .. }),
        "expected ParseExitIp, got {error:?}"
    );
}

#[tokio::test]
async fn exit_ip_via_socks5_uses_domain_connect() {
    let http = spawn_http_mock(b"203.0.113.99\n".to_vec(), 200, false).await;
    let socks = spawn_socks5_mock().await;
    // A non-literal host must ride ATYP_DOMAIN: the proxy (mock)
    // resolves `localhost` itself, so no local lookup happens.
    let url = format!("http://localhost:{}/ip", http.addr.port());
    let result = probe_exit_ip(
        &url,
        ProbePath::Socks5(socks.addr),
        &ExitIpOptions::default(),
    )
    .await
    .expect("SOCKS5 echo should probe");
    assert_eq!(
        result.ip,
        "203.0.113.99".parse::<IpAddr>().expect("fixture IP parses")
    );
    assert_eq!(
        socks
            .targets
            .lock()
            .expect("recorded targets lock")
            .as_slice(),
        [format!("127.0.0.1:{}", http.addr.port())],
        "the proxy should have been asked for the echo endpoint exactly once"
    );
}

#[tokio::test]
async fn exit_ip_https_with_injected_client_config() {
    let (addr, client_config) = spawn_https_mock(b"198.51.100.20\n".to_vec()).await;
    let mut options = ExitIpOptions::default();
    options.tls_client_config = Some(client_config);
    let url = format!("https://127.0.0.1:{}/ip", addr.port());
    let result = probe_exit_ip(&url, ProbePath::Direct, &options)
        .await
        .expect("HTTPS echo should probe with the injected CA");
    assert_eq!(
        result.ip,
        "198.51.100.20"
            .parse::<IpAddr>()
            .expect("fixture IP parses")
    );
}

#[tokio::test]
async fn exit_ip_times_out_against_blackhole() {
    let addr = spawn_blackhole_http_mock().await;
    let url = format!("http://{addr}/ip");
    let options = exit_options(Duration::from_millis(200));
    let error = probe_exit_ip(&url, ProbePath::Direct, &options)
        .await
        .expect_err("a silent endpoint should time out");
    assert!(
        matches!(error, DiagnosticsError::Timeout { .. }),
        "expected Timeout, got {error:?}"
    );
}

#[tokio::test]
async fn exit_ip_rejects_unsupported_url_before_any_connection() {
    for url in [
        "ftp://127.0.0.1/ip",
        "127.0.0.1/ip",
        "http://127.0.0.1:0/ip",
    ] {
        let error = probe_exit_ip(url, ProbePath::Direct, &ExitIpOptions::default())
            .await
            .expect_err("unsupported URL should fail");
        assert!(
            matches!(error, DiagnosticsError::InvalidUrl { .. }),
            "URL {url:?} should give InvalidUrl, got {error:?}"
        );
    }
    let mut options = ExitIpOptions::default();
    options.timeout = Duration::ZERO;
    let error = probe_exit_ip("http://127.0.0.1/ip", ProbePath::Direct, &options)
        .await
        .expect_err("zero timeout should fail");
    assert!(
        matches!(error, DiagnosticsError::InvalidOptions { .. }),
        "zero timeout should give InvalidOptions, got {error:?}"
    );
}

#[tokio::test]
async fn dns_probe_direct_udp_a_and_aaaa() {
    let answer: IpAddr = "192.0.2.1".parse().expect("fixture IP parses");
    let server = spawn_dns_mock(answer, 0).await;
    let result = probe_dns(
        server,
        "example.test.",
        ProbePath::Direct,
        &DnsProbeOptions::default(),
    )
    .await
    .expect("direct UDP A probe should succeed");
    assert_eq!(result.server, server);
    assert_eq!(result.domain, "example.test");
    assert_eq!(result.record_type, DnsRecordType::A);
    assert_eq!(result.ips, vec![answer]);

    let answer6: IpAddr = "2001:db8::1".parse().expect("fixture IP parses");
    let server6 = spawn_dns_mock(answer6, 0).await;
    let options = dns_options(DnsRecordType::Aaaa, Duration::from_secs(5));
    let result = probe_dns(server6, "example.test", ProbePath::Direct, &options)
        .await
        .expect("direct UDP AAAA probe should succeed");
    assert_eq!(result.record_type, DnsRecordType::Aaaa);
    assert_eq!(result.ips, vec![answer6]);
}

#[tokio::test]
async fn dns_probe_via_socks5_tcp() {
    let answer: IpAddr = "192.0.2.55".parse().expect("fixture IP parses");
    let server = spawn_dns_mock(answer, 0).await;
    let socks = spawn_socks5_mock().await;
    let result = probe_dns(
        server,
        "probe.example.test",
        ProbePath::Socks5(socks.addr),
        &DnsProbeOptions::default(),
    )
    .await
    .expect("SOCKS5-tunnelled DNS probe should succeed");
    assert_eq!(result.ips, vec![answer]);
    assert_eq!(
        socks
            .targets
            .lock()
            .expect("recorded targets lock")
            .as_slice(),
        [server.to_string()],
        "the tunnelled query should CONNECT to the DNS server exactly once"
    );
}

#[tokio::test]
async fn dns_probe_rejects_bad_domain_and_nxdomain() {
    let answer: IpAddr = "192.0.2.1".parse().expect("fixture IP parses");
    let server = spawn_dns_mock(answer, 0).await;
    for domain in ["", "exa mple.test"] {
        let error = probe_dns(
            server,
            domain,
            ProbePath::Direct,
            &DnsProbeOptions::default(),
        )
        .await
        .expect_err("bad domain should fail before any query");
        assert!(
            matches!(error, DiagnosticsError::InvalidDomain { .. }),
            "domain {domain:?} should give InvalidDomain, got {error:?}"
        );
    }

    let nxdomain_server = spawn_dns_mock(answer, 3).await;
    let error = probe_dns(
        nxdomain_server,
        "missing.example.test",
        ProbePath::Direct,
        &DnsProbeOptions::default(),
    )
    .await
    .expect_err("NXDOMAIN should fail the probe");
    assert!(
        matches!(error, DiagnosticsError::DnsResponse { .. }),
        "expected DnsResponse, got {error:?}"
    );
    assert!(
        error.to_string().contains("Non-Existent Domain"),
        "failure should name the NXDOMAIN rcode: {error}"
    );
}

#[tokio::test]
async fn dns_leak_passes_without_and_with_matching_baseline() {
    let answer: IpAddr = "192.0.2.9".parse().expect("fixture IP parses");
    let target_server = spawn_dns_mock(answer, 0).await;
    let baseline_server = spawn_dns_mock(answer, 0).await;

    let report = check_dns_leak(
        target_server,
        "example.test",
        ProbePath::Direct,
        None,
        &DnsProbeOptions::default(),
    )
    .await;
    assert_eq!(report.status, DnsLeakStatus::Pass);
    assert!(report.is_pass());
    assert_eq!(report.target.expect("target result").ips, vec![answer]);

    let report = check_dns_leak(
        target_server,
        "example.test",
        ProbePath::Direct,
        Some(baseline_server),
        &DnsProbeOptions::default(),
    )
    .await;
    assert_eq!(report.status, DnsLeakStatus::Pass);
    assert_eq!(report.baseline.expect("baseline result").ips, vec![answer]);
    assert!(report.error.is_none());
}

#[tokio::test]
async fn dns_leak_mismatch_when_baseline_answers_differently() {
    let target_answer: IpAddr = "192.0.2.1".parse().expect("fixture IP parses");
    let baseline_answer: IpAddr = "192.0.2.2".parse().expect("fixture IP parses");
    let target_server = spawn_dns_mock(target_answer, 0).await;
    let baseline_server = spawn_dns_mock(baseline_answer, 0).await;

    let report = check_dns_leak(
        target_server,
        "example.test",
        ProbePath::Direct,
        Some(baseline_server),
        &DnsProbeOptions::default(),
    )
    .await;
    assert_eq!(report.status, DnsLeakStatus::Mismatch);
    assert!(!report.is_pass());
    assert_eq!(
        report.target.expect("target result").ips,
        vec![target_answer]
    );
    assert_eq!(
        report.baseline.expect("baseline result").ips,
        vec![baseline_answer]
    );
    assert!(report.error.is_none());
}

#[tokio::test]
async fn dns_leak_error_status_when_target_never_answers() {
    let blackhole = spawn_blackhole_dns_mock().await;
    let options = dns_options(DnsRecordType::A, Duration::from_millis(200));
    let report = check_dns_leak(blackhole, "example.test", ProbePath::Direct, None, &options).await;
    assert_eq!(report.status, DnsLeakStatus::Error);
    assert!(report.target.is_none());
    let error = report.error.expect("error detail should be present");
    assert!(
        error.contains("timed out"),
        "error should name the timeout: {error}"
    );
}

#[tokio::test]
async fn dns_leak_over_socks5_matches_direct_baseline() {
    let answer: IpAddr = "198.51.100.77".parse().expect("fixture IP parses");
    let target_server = spawn_dns_mock(answer, 0).await;
    let baseline_server = spawn_dns_mock(answer, 0).await;
    let socks = spawn_socks5_mock().await;

    let report = check_dns_leak(
        target_server,
        "tunneled.example.test",
        ProbePath::Socks5(socks.addr),
        Some(baseline_server),
        &DnsProbeOptions::default(),
    )
    .await;
    assert_eq!(
        report.status,
        DnsLeakStatus::Pass,
        "tunneled answer should match the direct baseline: {report:?}"
    );
    assert_eq!(
        socks
            .targets
            .lock()
            .expect("recorded targets lock")
            .as_slice(),
        [target_server.to_string()],
        "only the target side should traverse the proxy"
    );
}

#[tokio::test]
async fn exit_ip_https_via_socks5() {
    // The default real-world `diag --socks` shape: TLS handshake with
    // the echo endpoint over a `SOCKS5` CONNECT tunnel.
    let (addr, client_config) = spawn_https_mock(b"198.51.100.99\n".to_vec()).await;
    let socks = spawn_socks5_mock().await;
    let mut options = ExitIpOptions::default();
    options.tls_client_config = Some(client_config);
    let url = format!("https://127.0.0.1:{}/ip", addr.port());
    let result = probe_exit_ip(&url, ProbePath::Socks5(socks.addr), &options)
        .await
        .expect("HTTPS via SOCKS5 should probe");
    assert_eq!(
        result.ip,
        "198.51.100.99"
            .parse::<IpAddr>()
            .expect("fixture IP parses")
    );
    assert_eq!(
        socks
            .targets
            .lock()
            .expect("recorded targets lock")
            .as_slice(),
        [addr.to_string()],
        "the tunnel should CONNECT to the HTTPS endpoint exactly once"
    );
}

#[tokio::test]
async fn exit_ip_response_too_large_and_close_delimited() {
    // A Content-Length beyond the cap is rejected from the headers
    // alone, before the body is trusted.
    let big_body = vec![b'x'; 70_000];
    let big_mock = spawn_http_mock(big_body, 200, false).await;
    let url = format!("http://{}/", big_mock.addr);
    let error = probe_exit_ip(&url, ProbePath::Direct, &ExitIpOptions::default())
        .await
        .expect_err("an oversized echo response should fail");
    assert!(
        matches!(error, DiagnosticsError::ResponseTooLarge { .. }),
        "expected ResponseTooLarge, got {error:?}"
    );

    // No Content-Length at all: the body ends at connection close.
    let mut raw =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n".to_vec();
    raw.extend_from_slice(b"203.0.113.200\n");
    let close_mock = spawn_http_mock_raw(raw).await;
    let url = format!("http://{}/", close_mock.addr);
    let result = probe_exit_ip(&url, ProbePath::Direct, &ExitIpOptions::default())
        .await
        .expect("close-delimited echo should probe");
    assert_eq!(
        result.ip,
        "203.0.113.200"
            .parse::<IpAddr>()
            .expect("fixture IP parses")
    );
}

#[tokio::test]
async fn dns_probe_truncated_response_is_an_error() {
    let answer: IpAddr = "192.0.2.1".parse().expect("fixture IP parses");
    let mut spec = dns_mock_spec(answer);
    spec.truncated = true;
    let server = spawn_dns_mock_spec(spec).await;
    let error = probe_dns(
        server,
        "example.test",
        ProbePath::Direct,
        &DnsProbeOptions::default(),
    )
    .await
    .expect_err("a TC-bit response must not be reported as complete");
    assert!(
        matches!(error, DiagnosticsError::DnsResponse { .. }),
        "expected DnsResponse, got {error:?}"
    );
    assert!(
        error.to_string().contains("truncated"),
        "failure should name the truncation: {error}"
    );
}

#[tokio::test]
async fn dns_probe_follows_cname_chain_and_rejects_wrong_owner() {
    let answer: IpAddr = "192.0.2.3".parse().expect("fixture IP parses");
    let mut chain_spec = dns_mock_spec(answer);
    chain_spec.cname_chain = true;
    let chain_server = spawn_dns_mock_spec(chain_spec).await;
    let result = probe_dns(
        chain_server,
        "alias-owner.example.test",
        ProbePath::Direct,
        &DnsProbeOptions::default(),
    )
    .await
    .expect("a CNAME chain ending at the answer should resolve");
    assert_eq!(result.ips, vec![answer]);

    let mut wrong_spec = dns_mock_spec(answer);
    wrong_spec.wrong_owner = true;
    let wrong_server = spawn_dns_mock_spec(wrong_spec).await;
    let error = probe_dns(
        wrong_server,
        "example.test",
        ProbePath::Direct,
        &DnsProbeOptions::default(),
    )
    .await
    .expect_err("another name's records must not answer this question");
    assert!(
        matches!(error, DiagnosticsError::DnsResponse { .. }),
        "expected DnsResponse, got {error:?}"
    );
}

#[tokio::test]
async fn dns_leak_baseline_failure_is_error_but_keeps_target() {
    let answer: IpAddr = "192.0.2.9".parse().expect("fixture IP parses");
    let target_server = spawn_dns_mock(answer, 0).await;
    let blackhole = spawn_blackhole_dns_mock().await;
    let options = dns_options(DnsRecordType::A, Duration::from_millis(200));
    let report = check_dns_leak(
        target_server,
        "example.test",
        ProbePath::Direct,
        Some(blackhole),
        &options,
    )
    .await;
    assert_eq!(report.status, DnsLeakStatus::Error);
    assert_eq!(
        report.target.expect("target result is kept").ips,
        vec![answer]
    );
    assert!(report.baseline.is_none());
    let error = report.error.expect("error detail should be present");
    assert!(
        error.contains("baseline DNS probe failed"),
        "error should attribute the failure to the baseline: {error}"
    );
}
