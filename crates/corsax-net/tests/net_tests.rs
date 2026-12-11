//! Public-API integration tests for `corsax-net`.
//!
//! A loopback TCP echo server stands in for the final destination
//! behind the chain upstream: the proxy under test connects to the
//! echo server as its mock upstream, so bytes sent by a client must
//! come back unchanged and be counted by the [`Speedometer`].

use std::net::SocketAddr;
use std::time::Duration;

use corsax_domain::{LanShareConfig, TunnelMode};
use corsax_net::{LocalProxyConfig, LocalProxyServer, ProxyError, Speedometer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

/// How long a client exchange may take before the test fails instead of
/// hanging.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

/// Runs the echo loop on `listener` until the test runtime shuts down.
fn spawn_echo_loop(listener: TcpListener) {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0_u8; 8192];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            if stream.write_all(&buffer[..count]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
}

/// Spawns a TCP echo server on an ephemeral loopback port and returns
/// its address.
async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("echo server should bind");
    let addr = listener
        .local_addr()
        .expect("echo server should have an address");
    spawn_echo_loop(listener);
    addr
}

/// Returns a loopback address with nothing listening on it.
async fn reserve_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve listener should bind");
    listener
        .local_addr()
        .expect("reserved listener should have an address")
}

/// Builds a payload of `len` bytes cycling through byte values from
/// `seed`, so a corrupted or truncated echo cannot accidentally match.
fn payload_with_seed(len: usize, seed: usize) -> Vec<u8> {
    (0..len)
        .map(|index| u8::try_from((index + seed) % 251).expect("byte pattern fits in u8"))
        .collect()
}

/// Sends `payload` through the proxy at `proxy_addr` and returns the
/// echoed bytes. The client is dropped on return.
async fn exchange_payload(proxy_addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(proxy_addr)
        .await
        .expect("client should connect to proxy");
    client
        .write_all(payload)
        .await
        .expect("client should write payload");
    let mut received = vec![0_u8; payload.len()];
    client
        .read_exact(&mut received)
        .await
        .expect("client should read echoed payload");
    received
}

/// Starts a proxy forwarding to `upstream_addr`, counting into `meter`,
/// and returns its address plus the shutdown sender and run task.
async fn start_proxy(
    upstream_addr: SocketAddr,
    meter: Speedometer,
) -> (
    SocketAddr,
    watch::Sender<bool>,
    tokio::task::JoinHandle<Result<(), ProxyError>>,
) {
    let config = LocalProxyConfig::new(TunnelMode::LocalProxy, upstream_addr);
    let server = LocalProxyServer::bind_with_speedometer(config, meter)
        .await
        .expect("proxy should bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(server.run(shutdown_rx));
    (addr, shutdown_tx, task)
}

/// Requests shutdown and asserts the run task resolves cleanly.
async fn stop_proxy(
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), ProxyError>>,
) {
    shutdown_tx
        .send(true)
        .expect("shutdown receiver should be alive");
    timeout(EXCHANGE_TIMEOUT, task)
        .await
        .expect("proxy should stop promptly")
        .expect("proxy task should not panic")
        .expect("proxy should shut down cleanly");
}

#[tokio::test]
async fn payload_echoes_through_proxy_and_is_metered() {
    let upstream_addr = spawn_echo_server().await;
    let meter = Speedometer::new();
    let (proxy_addr, shutdown_tx, proxy_task) = start_proxy(upstream_addr, meter.clone()).await;
    assert!(
        proxy_addr.ip().is_loopback(),
        "local proxy mode should bind loopback, got {proxy_addr}"
    );

    // Larger than the echo server's 8 KiB buffer and than a 64 KiB
    // block, so the relay must stream across many reads and writes.
    let payload = payload_with_seed(70_003, 0);
    let payload_len = u64::try_from(payload.len()).expect("payload length fits in u64");

    let mut client = timeout(EXCHANGE_TIMEOUT, TcpStream::connect(proxy_addr))
        .await
        .expect("connect should complete")
        .expect("client should connect to proxy");
    client
        .write_all(&payload)
        .await
        .expect("client should write payload");
    let mut received = vec![0_u8; payload.len()];
    timeout(EXCHANGE_TIMEOUT, client.read_exact(&mut received))
        .await
        .expect("read should complete")
        .expect("client should read echoed payload");
    assert_eq!(received, payload, "echoed payload must arrive intact");

    // Metering happens as writes succeed, so totals are already exact
    // while the connection is still open — before any half-close.
    assert_eq!(
        meter.total_tx_bytes(),
        payload_len,
        "tx should count client-to-upstream bytes as they are written"
    );
    assert_eq!(
        meter.total_rx_bytes(),
        payload_len,
        "rx should count upstream-to-client bytes as they are written"
    );
    let snapshot = meter.snapshot();
    assert_eq!(snapshot.total_tx_bytes, payload_len);
    assert_eq!(snapshot.total_rx_bytes, payload_len);

    client
        .shutdown()
        .await
        .expect("client should half-close writing side");
    stop_proxy(shutdown_tx, proxy_task).await;
}

#[tokio::test]
async fn concurrent_clients_aggregate_into_one_meter() {
    let upstream_addr = spawn_echo_server().await;
    let meter = Speedometer::new();
    let (proxy_addr, shutdown_tx, proxy_task) = start_proxy(upstream_addr, meter.clone()).await;

    let first = payload_with_seed(10_000, 3);
    let second = payload_with_seed(20_001, 97);
    let first_len = u64::try_from(first.len()).expect("length fits in u64");
    let second_len = u64::try_from(second.len()).expect("length fits in u64");

    let first_task = tokio::spawn({
        let first = first.clone();
        async move {
            let received = exchange_payload(proxy_addr, &first).await;
            assert_eq!(received, first, "first client's echo must arrive intact");
        }
    });
    let second_task = tokio::spawn(async move {
        let received = exchange_payload(proxy_addr, &second).await;
        assert_eq!(received, second, "second client's echo must arrive intact");
    });
    timeout(EXCHANGE_TIMEOUT, async {
        first_task
            .await
            .expect("first client task should not panic");
        second_task
            .await
            .expect("second client task should not panic");
    })
    .await
    .expect("both exchanges should complete");

    assert_eq!(
        meter.total_tx_bytes(),
        first_len + second_len,
        "tx should aggregate both clients"
    );
    assert_eq!(
        meter.total_rx_bytes(),
        first_len + second_len,
        "rx should aggregate both clients"
    );

    stop_proxy(shutdown_tx, proxy_task).await;
}

#[tokio::test]
async fn shutdown_aborts_in_flight_relay_and_closes_listener() {
    let upstream_addr = spawn_echo_server().await;
    let meter = Speedometer::new();
    let (proxy_addr, shutdown_tx, proxy_task) = start_proxy(upstream_addr, meter.clone()).await;

    // Open a relay, complete an exchange, and hold the connection open
    // across shutdown.
    let payload = payload_with_seed(4096, 7);
    let payload_len = u64::try_from(payload.len()).expect("payload length fits in u64");
    let mut client = TcpStream::connect(proxy_addr)
        .await
        .expect("client should connect to proxy");
    client
        .write_all(&payload)
        .await
        .expect("client should write payload");
    let mut received = vec![0_u8; payload.len()];
    client
        .read_exact(&mut received)
        .await
        .expect("client should read echoed payload");
    assert_eq!(received, payload, "echoed payload must arrive intact");
    assert_eq!(meter.total_tx_bytes(), payload_len);
    assert_eq!(meter.total_rx_bytes(), payload_len);

    stop_proxy(shutdown_tx, proxy_task).await;

    // Bytes written before the abort remain counted, exactly once.
    assert_eq!(meter.total_tx_bytes(), payload_len);
    assert_eq!(meter.total_rx_bytes(), payload_len);
    drop(client);

    let after = TcpStream::connect(proxy_addr).await;
    assert!(
        after.is_err(),
        "listener should refuse connections after shutdown, connected to {proxy_addr}"
    );
}

#[tokio::test]
async fn dropping_shutdown_sender_stops_proxy() {
    let upstream_addr = spawn_echo_server().await;
    let meter = Speedometer::new();
    let (proxy_addr, shutdown_tx, proxy_task) = start_proxy(upstream_addr, meter).await;

    drop(shutdown_tx);
    timeout(EXCHANGE_TIMEOUT, proxy_task)
        .await
        .expect("proxy should stop promptly after sender drop")
        .expect("proxy task should not panic")
        .expect("proxy should shut down cleanly after sender drop");

    let after = TcpStream::connect(proxy_addr).await;
    assert!(
        after.is_err(),
        "listener should refuse connections after sender-drop shutdown"
    );
}

#[tokio::test]
async fn refused_upstream_drops_client_and_proxy_recovers() {
    let upstream_addr = reserve_loopback_addr().await;
    let meter = Speedometer::new();
    let (proxy_addr, shutdown_tx, proxy_task) = start_proxy(upstream_addr, meter).await;

    // With nothing listening upstream, the relay drops the client but
    // the proxy itself keeps accepting.
    let mut client = TcpStream::connect(proxy_addr)
        .await
        .expect("client should connect to proxy");
    let mut buffer = [0_u8; 16];
    let read = timeout(EXCHANGE_TIMEOUT, client.read(&mut buffer))
        .await
        .expect("read should complete")
        .expect("read should not error");
    assert_eq!(read, 0, "client should see EOF when the upstream refuses");

    // Once the upstream appears on the same address, the next client
    // is served normally.
    let listener = TcpListener::bind(upstream_addr)
        .await
        .expect("echo server should bind the reserved upstream address");
    spawn_echo_loop(listener);
    let payload = payload_with_seed(1234, 11);
    let received = timeout(EXCHANGE_TIMEOUT, exchange_payload(proxy_addr, &payload))
        .await
        .expect("second exchange should complete");
    assert_eq!(received, payload, "second client's echo must arrive intact");

    stop_proxy(shutdown_tx, proxy_task).await;
}

#[tokio::test]
async fn binding_a_taken_port_returns_bind_error() {
    let upstream_addr = SocketAddr::from(([127, 0, 0, 1], 1080));
    let config = LocalProxyConfig::new(TunnelMode::LocalProxy, upstream_addr);
    let first = LocalProxyServer::bind(config)
        .await
        .expect("first proxy should bind");
    let taken = first.local_addr();

    let mut second_config = LocalProxyConfig::new(TunnelMode::LocalProxy, upstream_addr);
    second_config.listen_port = taken.port();
    let error = LocalProxyServer::bind(second_config)
        .await
        .expect_err("binding a taken loopback port should fail");
    match error {
        ProxyError::Bind { addr, .. } => assert_eq!(addr, taken),
        other => panic!("expected ProxyError::Bind for {taken}, got {other:?}"),
    }
    drop(first);
}

#[tokio::test]
async fn speedometer_counts_and_samples_rates() {
    let meter = Speedometer::new();
    let cloned = meter.clone();

    meter.record_rx(2048);
    cloned.record_tx(1024);
    sleep(Duration::from_millis(25)).await;

    let snapshot = meter.snapshot();
    assert_eq!(snapshot.total_rx_bytes, 2048);
    assert_eq!(snapshot.total_tx_bytes, 1024);
    assert!(
        snapshot.rx_bytes_per_sec > 0,
        "rx rate should be positive after recorded bytes and elapsed time"
    );
    assert!(
        snapshot.tx_bytes_per_sec > 0,
        "tx rate should be positive after recorded bytes and elapsed time"
    );
    assert!(
        snapshot.uptime_secs <= 1,
        "uptime should start near zero, got {}",
        snapshot.uptime_secs
    );

    // No new bytes since the last snapshot: the baseline moved, so the
    // rates drop to zero while totals keep accumulating.
    let second = meter.snapshot();
    assert_eq!(second.rx_bytes_per_sec, 0);
    assert_eq!(second.tx_bytes_per_sec, 0);
    assert_eq!(second.total_rx_bytes, 2048);
    assert_eq!(second.total_tx_bytes, 1024);
}

#[tokio::test]
async fn lan_share_binds_wildcard_address() {
    let upstream_addr = SocketAddr::from(([127, 0, 0, 1], 1080));
    let mut lan_share = LanShareConfig::default();
    lan_share.enabled = true;
    let mut config = LocalProxyConfig::new(TunnelMode::LocalProxy, upstream_addr);
    config.lan_share = lan_share;

    let server = LocalProxyServer::bind(config)
        .await
        .expect("LAN-shared proxy should bind");
    assert!(
        server.local_addr().ip().is_unspecified(),
        "LAN sharing should bind 0.0.0.0, got {}",
        server.local_addr()
    );
    assert_ne!(
        server.local_addr().port(),
        0,
        "ephemeral port should be resolved after bind"
    );
    assert!(server.lan_share().enabled);
    assert_eq!(server.mode(), TunnelMode::LocalProxy);
}
