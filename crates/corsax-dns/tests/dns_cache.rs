//! Offline, unprivileged integration tests for the DNS response cache.
//!
//! Every server binds `127.0.0.1:0`; the upstream is a local counting
//! mock whose TTL, response code, and truncation flag are test-controlled.
//! No test touches port 53, `/etc/resolv.conf`, or the public internet.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use corsax_dns::{
    DnsConfig, DnsError, DnsMode, DnsRoutingState, DnsServer, DnsServerOptions, DnsUpstreamPath,
};
use hickory_proto::op::{Message, ResponseCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;

const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    build_query_ex(id, name, qtype, 0x0100, None)
}

/// Query builder with explicit header flags and an optional EDNS OPT
/// record (`Some(dnssec_ok)` appends one with the DO bit as given).
fn build_query_ex(
    id: u16,
    name: &str,
    qtype: u16,
    flags: u16,
    edns_dnssec_ok: Option<bool>,
) -> Vec<u8> {
    let mut query = Vec::new();
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&flags.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    query.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    let arcount = u16::from(edns_dnssec_ok.is_some());
    query.extend_from_slice(&arcount.to_be_bytes()); // ARCOUNT
    for label in name.split('.') {
        query.push(u8::try_from(label.len()).expect("test label fits in a byte"));
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes()); // IN
    if let Some(dnssec_ok) = edns_dnssec_ok {
        query.push(0); // OPT root name
        query.extend_from_slice(&41u16.to_be_bytes()); // TYPE OPT
        query.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
        // TTL: extended RCODE | version | flags (DO is the top bit).
        let ttl_flags: u32 = if dnssec_ok { 0x8000 } else { 0 };
        query.extend_from_slice(&ttl_flags.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes()); // RDLEN: no options
    }
    query
}

/// Upstream mock knobs shared with the test.
#[derive(Debug)]
struct MockControls {
    ttl: AtomicU32,
    /// Low four bits of the response flags (`ResponseCode`).
    rcode: AtomicU8,
    truncate: AtomicBool,
}

/// A UDP DNS mock that counts every received query and answers with one
/// `A` record (`192.0.2.1`) whose TTL and rcode the test controls.
struct CountingMock {
    addr: SocketAddr,
    queries: Arc<AtomicUsize>,
    controls: Arc<MockControls>,
}

fn mock_response(query: &[u8], controls: &MockControls) -> Vec<u8> {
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
    let rcode = u16::from(controls.rcode.load(Ordering::SeqCst) & 0x0F);
    let truncation = if controls.truncate.load(Ordering::SeqCst) {
        0x0200u16
    } else {
        0
    };
    let mut response = query[..12].to_vec();
    // QR | RD | RA, plus the configured rcode and TC bit.
    let flags = 0x8180u16 | truncation | rcode;
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    // The mock never emits an OPT record, whatever the query carried.
    response[10..12].copy_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    if rcode == 0 {
        response[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    }
    response.extend_from_slice(&query[12..question_end]);
    if rcode == 0 {
        response.extend_from_slice(&0xC00Cu16.to_be_bytes()); // name pointer
        response.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        response.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        response.extend_from_slice(&controls.ttl.load(Ordering::SeqCst).to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        response.extend_from_slice(&[192, 0, 2, 1]);
    }
    response
}

async fn spawn_counting_mock() -> CountingMock {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind UDP mock"));
    let addr = socket.local_addr().expect("UDP mock addr");
    let queries = Arc::new(AtomicUsize::new(0));
    let controls = Arc::new(MockControls {
        ttl: AtomicU32::new(60),
        rcode: AtomicU8::new(0),
        truncate: AtomicBool::new(false),
    });
    let queries_writer = Arc::clone(&queries);
    let controls_writer = Arc::clone(&controls);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            queries_writer.fetch_add(1, Ordering::SeqCst);
            let response = mock_response(&buffer[..len], &controls_writer);
            let _ = socket.send_to(&response, peer).await;
        }
    });
    CountingMock {
        addr,
        queries,
        controls,
    }
}

impl CountingMock {
    fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }
}

async fn query_udp(server: SocketAddr, query: &[u8]) -> Vec<u8> {
    let bind_addr = if server.is_ipv6() {
        "[::1]:0"
    } else {
        "127.0.0.1:0"
    };
    let socket = UdpSocket::bind(bind_addr)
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

async fn query_tcp(server: SocketAddr, query: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(server)
        .await
        .expect("connect TCP client");
    let framed_len = u16::try_from(query.len()).expect("test query fits framing");
    stream
        .write_all(&framed_len.to_be_bytes())
        .await
        .expect("write frame length");
    stream.write_all(query).await.expect("write frame body");
    stream.flush().await.expect("flush frame");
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

fn parse_response(bytes: &[u8]) -> Message {
    Message::from_vec(bytes).expect("server response parses")
}

fn plain_config() -> DnsConfig {
    let mut config = DnsConfig::default();
    config.mode = DnsMode::Plain;
    config.servers = vec![IpAddr::from(Ipv4Addr::LOCALHOST)];
    config
}

fn options_for(upstream: SocketAddr) -> DnsServerOptions {
    let mut options = DnsServerOptions::default();
    options.plain_port = upstream.port();
    options
}

struct TestServer {
    addrs: Vec<SocketAddr>,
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

async fn start_server(
    addrs: &[SocketAddr],
    options: DnsServerOptions,
    config: DnsConfig,
) -> TestServer {
    let state = DnsRoutingState::new(config, DnsUpstreamPath::Direct);
    let server = DnsServer::bind_all(addrs.iter().copied(), state, options)
        .await
        .expect("bind test DNS server");
    let addrs = server.local_addrs().to_vec();
    let handle = server.handle();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(server.run(shutdown_rx));
    TestServer {
        addrs,
        handle,
        shutdown_tx,
        task,
    }
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback addr parses")
}

#[tokio::test]
async fn cache_hit_answers_with_new_id_and_decayed_ttl() {
    let upstream = spawn_counting_mock().await;
    let server = start_server(&[loopback()], options_for(upstream.addr), plain_config()).await;

    let first = query_udp(server.addrs[0], &build_query(0x1111, "example.test", 1)).await;
    assert_eq!(parse_response(&first).metadata.id, 0x1111);
    assert_eq!(upstream.queries(), 1);

    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let second = query_udp(server.addrs[0], &build_query(0x2222, "example.test", 1)).await;
    let second = parse_response(&second);
    assert_eq!(
        upstream.queries(),
        1,
        "a fresh cache entry must answer without touching the upstream"
    );
    assert_eq!(
        second.metadata.id, 0x2222,
        "the cached id must be rewritten"
    );
    assert_eq!(
        second.metadata.response_code,
        hickory_proto::op::ResponseCode::NoError
    );
    let ttl = second.answers[0].ttl;
    assert!(
        ttl < 60,
        "a cached answer must decay its TTL, got {ttl} after one second"
    );
    assert!(ttl > 0, "the entry must still be fresh, got TTL {ttl}");

    // Case-insensitive question names share the same entry, but the
    // echoed question keeps this query's 0x20 case.
    let third = query_udp(server.addrs[0], &build_query(0x3333, "ExAmPlE.TeSt", 1)).await;
    let third = parse_response(&third);
    assert_eq!(third.metadata.id, 0x3333);
    assert_eq!(
        third.queries[0].name().to_string(),
        "ExAmPlE.TeSt.",
        "a cache hit must echo the hitting query's question case"
    );
    assert_eq!(
        upstream.queries(),
        1,
        "question names must match case-insensitively"
    );

    server.stop().await;
}

#[tokio::test]
async fn expired_entry_triggers_a_fresh_upstream_query() {
    let upstream = spawn_counting_mock().await;
    upstream.controls.ttl.store(1, Ordering::SeqCst);
    let mut options = options_for(upstream.addr);
    options.cache.min_ttl = Duration::ZERO;
    let server = start_server(&[loopback()], options, plain_config()).await;

    let first = query_udp(server.addrs[0], &build_query(0x1001, "expiring.test", 1)).await;
    assert_eq!(parse_response(&first).answers[0].ttl, 1);
    assert_eq!(upstream.queries(), 1);

    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let second = query_udp(server.addrs[0], &build_query(0x1002, "expiring.test", 1)).await;
    assert_eq!(parse_response(&second).metadata.id, 0x1002);
    assert_eq!(
        upstream.queries(),
        2,
        "an expired entry must be re-queried upstream"
    );

    server.stop().await;
}

#[tokio::test]
async fn any_accepted_routing_update_invalidates_cached_answers() {
    let upstream = spawn_counting_mock().await;
    let config = plain_config();
    let server = start_server(&[loopback()], options_for(upstream.addr), config.clone()).await;

    let first = query_udp(server.addrs[0], &build_query(0x2001, "swap.test", 1)).await;
    assert_eq!(
        parse_response(&first).metadata.response_code,
        hickory_proto::op::ResponseCode::NoError
    );
    assert_eq!(upstream.queries(), 1);

    // A config update publishes a new routing generation.
    server
        .handle
        .set_config(config.clone())
        .expect("re-publishing the same config is accepted");
    let after_config = query_udp(server.addrs[0], &build_query(0x2002, "swap.test", 1)).await;
    assert_eq!(parse_response(&after_config).metadata.id, 0x2002);
    assert_eq!(
        upstream.queries(),
        2,
        "a config update must invalidate the previous generation"
    );

    // A rejected update publishes nothing: the entry primed above
    // keeps serving.
    let mut rejected = config.clone();
    rejected.mode = DnsMode::System;
    assert!(
        server.handle.set_config(rejected).is_err(),
        "System mode must be rejected"
    );
    let still_cached = query_udp(server.addrs[0], &build_query(0x2005, "swap.test", 1)).await;
    assert_eq!(parse_response(&still_cached).metadata.id, 0x2005);
    assert_eq!(
        upstream.queries(),
        2,
        "a rejected update must not invalidate the cache"
    );

    // A Direct -> SOCKS5 switch does too: with a dead proxy the query can
    // only fail (SERVFAIL), never come back from the pre-switch cache.
    let dead_proxy = "127.0.0.1:1".parse().expect("loopback proxy addr parses");
    server
        .handle
        .set_upstream_path(DnsUpstreamPath::Socks5(dead_proxy))
        .expect("switching to a SOCKS5 path is accepted");
    let after_switch = query_udp(server.addrs[0], &build_query(0x2003, "swap.test", 1)).await;
    assert_eq!(
        parse_response(&after_switch).metadata.response_code,
        hickory_proto::op::ResponseCode::ServFail,
        "a pre-switch answer must never be served after the switch"
    );
    assert_eq!(
        upstream.queries(),
        2,
        "the direct upstream must not be touched"
    );

    // Switching back keeps the same listener and queries upstream again.
    server
        .handle
        .set_upstream_path(DnsUpstreamPath::Direct)
        .expect("switching back to Direct is accepted");
    let after_return = query_udp(server.addrs[0], &build_query(0x2004, "swap.test", 1)).await;
    assert_eq!(parse_response(&after_return).metadata.id, 0x2004);
    assert_eq!(upstream.queries(), 3);

    server.stop().await;
}

#[tokio::test]
async fn cache_is_bounded_and_evicts_oldest_first() {
    let upstream = spawn_counting_mock().await;
    let mut options = options_for(upstream.addr);
    options.cache.max_entries = 1;
    let server = start_server(&[loopback()], options, plain_config()).await;

    query_udp(server.addrs[0], &build_query(1, "a.test", 1)).await;
    query_udp(server.addrs[0], &build_query(2, "b.test", 1)).await;
    assert_eq!(upstream.queries(), 2);

    // `a.test` was evicted to make room for `b.test`.
    query_udp(server.addrs[0], &build_query(3, "a.test", 1)).await;
    assert_eq!(upstream.queries(), 3, "the oldest entry must be evicted");

    // `b.test` was evicted by the re-inserted `a.test`.
    query_udp(server.addrs[0], &build_query(4, "b.test", 1)).await;
    assert_eq!(upstream.queries(), 4);

    // The surviving entry is still served from cache.
    query_udp(server.addrs[0], &build_query(5, "b.test", 1)).await;
    assert_eq!(upstream.queries(), 4, "the newest entry must be cached");

    server.stop().await;
}

#[tokio::test]
async fn error_and_truncated_responses_are_never_cached() {
    let upstream = spawn_counting_mock().await;
    // NXDomain answers here carry no SOA, so a positive floor is needed
    // for the negative-cache assertion below.
    let mut options = options_for(upstream.addr);
    options.cache.min_ttl = Duration::from_secs(30);
    let server = start_server(&[loopback()], options, plain_config()).await;

    for rcode in [
        ResponseCode::ServFail,
        ResponseCode::FormErr,
        ResponseCode::Refused,
    ] {
        upstream.controls.rcode.store(rcode.low(), Ordering::SeqCst);
        let first = query_udp(server.addrs[0], &build_query(0x3001, "fail.test", 1)).await;
        assert_eq!(parse_response(&first).metadata.response_code, rcode);
        let before = upstream.queries();
        let second = query_udp(server.addrs[0], &build_query(0x3002, "fail.test", 1)).await;
        assert_eq!(parse_response(&second).metadata.response_code, rcode);
        assert_eq!(
            upstream.queries(),
            before + 1,
            "{rcode:?} responses must not be cached"
        );
    }

    upstream.controls.rcode.store(0, Ordering::SeqCst);
    upstream.controls.truncate.store(true, Ordering::SeqCst);
    let truncated = query_udp(server.addrs[0], &build_query(0x3003, "trunc.test", 1)).await;
    assert!(parse_response(&truncated).metadata.truncation);
    let before = upstream.queries();
    query_udp(server.addrs[0], &build_query(0x3004, "trunc.test", 1)).await;
    assert_eq!(
        upstream.queries(),
        before + 1,
        "truncated responses must not be cached"
    );

    // NXDomain is a cacheable negative answer.
    upstream.controls.truncate.store(false, Ordering::SeqCst);
    upstream.controls.rcode.store(3, Ordering::SeqCst);
    let nx = query_udp(server.addrs[0], &build_query(0x3005, "missing.test", 1)).await;
    assert_eq!(
        parse_response(&nx).metadata.response_code,
        ResponseCode::NXDomain
    );
    let before = upstream.queries();
    let nx_cached = query_udp(server.addrs[0], &build_query(0x3006, "missing.test", 1)).await;
    let nx_cached = parse_response(&nx_cached);
    assert_eq!(nx_cached.metadata.id, 0x3006);
    assert_eq!(upstream.queries(), before, "NXDomain answers may be cached");

    server.stop().await;
}

#[tokio::test]
async fn disabled_cache_forwards_every_query() {
    let upstream = spawn_counting_mock().await;
    let mut options = options_for(upstream.addr);
    options.cache.enabled = false;
    let server = start_server(&[loopback()], options, plain_config()).await;

    for id in 1..=3 {
        query_udp(server.addrs[0], &build_query(id, "uncached.test", 1)).await;
    }
    assert_eq!(
        upstream.queries(),
        3,
        "a disabled cache must forward every query"
    );

    server.stop().await;
}

#[tokio::test]
async fn listeners_share_one_cache_and_one_routing_generation() {
    let upstream = spawn_counting_mock().await;
    let config = plain_config();
    let ipv6_loopback: SocketAddr = "[::1]:0".parse().expect("ipv6 loopback addr parses");
    let server = start_server(
        &[loopback(), ipv6_loopback],
        options_for(upstream.addr),
        config.clone(),
    )
    .await;
    assert_eq!(server.addrs.len(), 2);
    assert!(
        server.addrs[1].is_ipv6(),
        "the second listener must be the IPv6 loopback"
    );
    assert_ne!(
        server.addrs[0], server.addrs[1],
        "two port-0 listeners get distinct ports"
    );
    assert_eq!(
        server.handle.local_addr(),
        server.addrs[0],
        "the compatibility accessor reports the first listener"
    );

    let first = query_udp(server.addrs[0], &build_query(0x4001, "shared.test", 1)).await;
    assert_eq!(parse_response(&first).metadata.id, 0x4001);
    assert_eq!(upstream.queries(), 1);

    let via_second = query_udp(server.addrs[1], &build_query(0x4002, "shared.test", 1)).await;
    assert_eq!(parse_response(&via_second).metadata.id, 0x4002);
    assert_eq!(
        upstream.queries(),
        1,
        "both listeners must answer from the same cache"
    );

    server
        .handle
        .set_config(config)
        .expect("config update is accepted");
    query_udp(server.addrs[1], &build_query(0x4003, "shared.test", 1)).await;
    assert_eq!(
        upstream.queries(),
        2,
        "a routing update invalidates the cache for every listener"
    );

    server.stop().await;
}

#[tokio::test]
async fn query_shaping_flags_separate_cache_entries() {
    let upstream = spawn_counting_mock().await;
    let server = start_server(&[loopback()], options_for(upstream.addr), plain_config()).await;

    // RD=1, no EDNS: prime and hit.
    query_udp(
        server.addrs[0],
        &build_query_ex(1, "shape.test", 1, 0x0100, None),
    )
    .await;
    query_udp(
        server.addrs[0],
        &build_query_ex(2, "shape.test", 1, 0x0100, None),
    )
    .await;
    assert_eq!(upstream.queries(), 1, "identical shaping must hit");

    // RD=0 is a different upstream conversation (referral vs recursion).
    query_udp(
        server.addrs[0],
        &build_query_ex(3, "shape.test", 1, 0x0000, None),
    )
    .await;
    assert_eq!(upstream.queries(), 2, "RD=0 must not reuse the RD=1 entry");
    let no_rd_hit = query_udp(
        server.addrs[0],
        &build_query_ex(4, "shape.test", 1, 0x0000, None),
    )
    .await;
    assert_eq!(upstream.queries(), 2, "RD=0 answers cache separately");
    assert!(
        !parse_response(&no_rd_hit).metadata.recursion_desired,
        "the RD=0 answer must carry RD=0"
    );

    // EDNS presence and the DO bit likewise separate entries.
    query_udp(
        server.addrs[0],
        &build_query_ex(5, "shape.test", 1, 0x0100, Some(false)),
    )
    .await;
    assert_eq!(
        upstream.queries(),
        3,
        "EDNS queries must not reuse the plain entry"
    );
    query_udp(
        server.addrs[0],
        &build_query_ex(6, "shape.test", 1, 0x0100, Some(true)),
    )
    .await;
    assert_eq!(upstream.queries(), 4, "DO=1 must not reuse the DO=0 entry");
    query_udp(
        server.addrs[0],
        &build_query_ex(7, "shape.test", 1, 0x0100, Some(true)),
    )
    .await;
    assert_eq!(upstream.queries(), 4, "identical EDNS shaping must hit");

    server.stop().await;
}

#[tokio::test]
async fn cache_is_shared_between_udp_and_tcp_ingress() {
    let upstream = spawn_counting_mock().await;
    let server = start_server(&[loopback()], options_for(upstream.addr), plain_config()).await;

    query_udp(server.addrs[0], &build_query(0x5001, "transport.test", 1)).await;
    assert_eq!(upstream.queries(), 1);

    let via_tcp = query_tcp(server.addrs[0], &build_query(0x5002, "transport.test", 1)).await;
    assert_eq!(parse_response(&via_tcp).metadata.id, 0x5002);
    assert_eq!(
        upstream.queries(),
        1,
        "a TCP query must hit the UDP-primed entry"
    );

    query_tcp(server.addrs[0], &build_query(0x5003, "tcp-primed.test", 1)).await;
    assert_eq!(upstream.queries(), 2);
    query_udp(server.addrs[0], &build_query(0x5004, "tcp-primed.test", 1)).await;
    assert_eq!(
        upstream.queries(),
        2,
        "a UDP query must hit the TCP-primed entry"
    );

    server.stop().await;
}

#[tokio::test]
async fn invalid_cache_options_are_rejected_at_bind() {
    let upstream = spawn_counting_mock().await;
    let state = || DnsRoutingState::new(plain_config(), DnsUpstreamPath::Direct);

    let mut options = options_for(upstream.addr);
    options.cache.min_ttl = Duration::from_secs(10);
    options.cache.max_ttl = Duration::from_secs(5);
    let err = DnsServer::bind_all([loopback()], state(), options)
        .await
        .expect_err("min_ttl above max_ttl must be rejected");
    assert!(
        matches!(err, DnsError::InvalidOptions { .. }),
        "expected InvalidOptions, got {err:?}"
    );

    let mut options = options_for(upstream.addr);
    options.cache.max_entries = 0;
    let err = DnsServer::bind_all([loopback()], state(), options)
        .await
        .expect_err("zero entries with an enabled cache must be rejected");
    assert!(
        matches!(err, DnsError::InvalidOptions { .. }),
        "expected InvalidOptions, got {err:?}"
    );
}

#[tokio::test]
async fn partial_bind_failure_releases_earlier_listeners() {
    let upstream = spawn_counting_mock().await;
    let occupied = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind occupying UDP socket");
    let occupied_addr = occupied.local_addr().expect("occupied addr");

    let probe = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind probe UDP socket");
    let first_addr = probe.local_addr().expect("probe addr");
    drop(probe);

    // The first address binds fine; the second fails (UDP port taken),
    // so the whole bind_all must fail and release the first listener.
    let err = DnsServer::bind_all(
        [first_addr, occupied_addr],
        DnsRoutingState::new(plain_config(), DnsUpstreamPath::Direct),
        options_for(upstream.addr),
    )
    .await
    .expect_err("second listener cannot bind the occupied port");
    assert!(
        matches!(err, DnsError::Bind { .. }),
        "expected Bind, got {err:?}"
    );

    let rebound = DnsServer::bind(
        first_addr,
        DnsRoutingState::new(plain_config(), DnsUpstreamPath::Direct),
        options_for(upstream.addr),
    )
    .await
    .expect("the first listener must have been released");
    assert_eq!(rebound.local_addr(), first_addr);
}
