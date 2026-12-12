//! Public-API integration tests for the TUN data plane.
//!
//! Everything runs unprivileged and in memory: the forwarder under test
//! sits on a [`VirtualTunHandle`], a second `smoltcp` stack (the
//! "client") is backed by the same virtual device, and a mock SOCKS5
//! server on loopback stands in for the chain upstream plus the final
//! destination (it records every `CONNECT` destination and then echoes,
//! refuses, half-closes, or bulk-sends depending on mode). No host
//! routing is touched.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;

use corsax_net::{Speedometer, TunConfig, TunError, TunForwarder, VirtualTunHandle};
use smoltcp::iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{
    Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

/// TUN-side address from the default [`TunConfig`].
const TUN_IP: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
/// Address of the virtual client stack, on the TUN subnet.
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);
/// How long any single client/engine exchange may take.
const TEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Poll cadence of the virtual client stack.
const CLIENT_POLL_INTERVAL: Duration = Duration::from_millis(1);

/// Mock behaviour: echo tunnelled payload back.
const MODE_ECHO: u8 = 0;
/// Mock behaviour: refuse `CONNECT` with reply code 5.
const MODE_REFUSE: u8 = 1;
/// Mock behaviour: succeed, immediately half-close the write side,
/// then read whatever the client still sends.
const MODE_HALF_CLOSE_READ: u8 = 2;
/// Mock behaviour: succeed, then bulk-send a fixed pattern response.
const MODE_BULK: u8 = 3;
/// Mock behaviour: succeed, half-close write, delay, then slowly read
/// until EOF (records whether a clean EOF arrived after the payload).
const MODE_HALF_CLOSE_SLOW_READ: u8 = 4;

/// Builds a payload cycling through byte values from `seed`, so a
/// corrupted or truncated echo cannot accidentally match.
fn payload_with_seed(len: usize, seed: usize) -> Vec<u8> {
    (0..len)
        .map(|index| u8::try_from((index + seed) % 251).expect("byte pattern fits in u8"))
        .collect()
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

/// A mock SOCKS5 server that records `CONNECT` destinations and,
/// depending on mode, echoes / refuses / half-closes / bulk-sends.
struct MockSocks {
    /// Address connections are accepted on.
    addr: SocketAddr,
    /// Destinations from every parsed `CONNECT` request, in order.
    dests: Arc<std::sync::Mutex<Vec<SocketAddr>>>,
    /// Current behaviour mode (`MODE_*` constants).
    mode: Arc<AtomicU8>,
    /// Bytes read in half-close mode, for assertions.
    recorded_read: Arc<std::sync::Mutex<Vec<u8>>>,
    /// Bytes written so far in bulk mode.
    bulk_written: Arc<AtomicUsize>,
    /// Whether a clean EOF arrived after the recorded payload
    /// (half-close modes).
    saw_eof: Arc<AtomicBool>,
}

/// Spawns the mock SOCKS5 server on an ephemeral loopback port.
async fn spawn_mock_socks(mode: u8, bulk_len: usize) -> MockSocks {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock SOCKS5 server should bind");
    spawn_mock_on(listener, mode, bulk_len)
}

/// Spawns the mock SOCKS5 server on a specific address (used after a
/// refused-upstream phase freed the address).
async fn spawn_mock_socks_at(addr: SocketAddr, mode: u8, bulk_len: usize) -> MockSocks {
    let listener = TcpListener::bind(addr)
        .await
        .expect("mock SOCKS5 server should bind the reserved address");
    spawn_mock_on(listener, mode, bulk_len)
}

fn spawn_mock_on(listener: TcpListener, mode: u8, bulk_len: usize) -> MockSocks {
    let mock = MockSocks {
        addr: listener.local_addr().expect("mock should have an address"),
        dests: Arc::new(std::sync::Mutex::new(Vec::new())),
        mode: Arc::new(AtomicU8::new(mode)),
        recorded_read: Arc::new(std::sync::Mutex::new(Vec::new())),
        bulk_written: Arc::new(AtomicUsize::new(0)),
        saw_eof: Arc::new(AtomicBool::new(false)),
    };
    let dests = Arc::clone(&mock.dests);
    let mode = Arc::clone(&mock.mode);
    let recorded = Arc::clone(&mock.recorded_read);
    let written = Arc::clone(&mock.bulk_written);
    let saw_eof = Arc::clone(&mock.saw_eof);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let dests = Arc::clone(&dests);
            let mode = Arc::clone(&mode);
            let recorded = Arc::clone(&recorded);
            let written = Arc::clone(&written);
            let saw_eof = Arc::clone(&saw_eof);
            tokio::spawn(Box::pin(handle_mock_connection(
                stream, dests, mode, recorded, written, saw_eof, bulk_len,
            )));
        }
    });
    mock
}

/// Handles one mock SOCKS5 connection: greeting, `CONNECT`, then the
/// mode's payload behaviour.
async fn handle_mock_connection(
    mut stream: TcpStream,
    dests: Arc<std::sync::Mutex<Vec<SocketAddr>>>,
    mode: Arc<AtomicU8>,
    recorded_read: Arc<std::sync::Mutex<Vec<u8>>>,
    bulk_written: Arc<AtomicUsize>,
    saw_eof: Arc<AtomicBool>,
    bulk_len: usize,
) {
    let mut greeting = [0_u8; 3];
    if stream.read_exact(&mut greeting).await.is_err() || greeting != [5, 1, 0] {
        return;
    }
    if stream.write_all(&[5, 0]).await.is_err() {
        return;
    }
    let mut header = [0_u8; 4];
    if stream.read_exact(&mut header).await.is_err() || header[0] != 5 || header[1] != 1 {
        return;
    }
    if header[3] != 1 {
        // The mock only speaks the IPv4 address form the forwarder sends.
        return;
    }
    let mut bound = [0_u8; 6];
    if stream.read_exact(&mut bound).await.is_err() {
        return;
    }
    let dest = SocketAddr::from((
        Ipv4Addr::new(bound[0], bound[1], bound[2], bound[3]),
        u16::from_be_bytes([bound[4], bound[5]]),
    ));
    dests
        .lock()
        .expect("mock destination lock poisoned")
        .push(dest);

    let mode = mode.load(Ordering::SeqCst);
    if mode == MODE_REFUSE {
        let _ = stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return;
    }
    if stream
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
        .await
        .is_err()
    {
        return;
    }

    match mode {
        MODE_HALF_CLOSE_READ | MODE_HALF_CLOSE_SLOW_READ => {
            // EOF toward the client first; then read until the client
            // FINs, recording everything it still sends. The slow
            // variant pauses before reading so engine-side backlogs
            // build up behind the delayed reader.
            if stream.shutdown().await.is_err() {
                return;
            }
            if mode == MODE_HALF_CLOSE_SLOW_READ {
                sleep(Duration::from_millis(500)).await;
            }
            let mut buffer = [0_u8; 8192];
            loop {
                match stream.read(&mut buffer).await {
                    Ok(0) => {
                        saw_eof.store(true, Ordering::SeqCst);
                        break;
                    }
                    Err(_) => break,
                    Ok(count) => recorded_read
                        .lock()
                        .expect("recorded read lock poisoned")
                        .extend_from_slice(&buffer[..count]),
                }
            }
        }
        MODE_BULK => {
            let mut offset = 0_usize;
            let mut chunk = vec![0_u8; 8192];
            while offset < bulk_len {
                let count = chunk.len().min(bulk_len - offset);
                for (index, byte) in chunk[..count].iter_mut().enumerate() {
                    *byte = u8::try_from((offset + index) % 251).expect("byte pattern fits in u8");
                }
                if stream.write_all(&chunk[..count]).await.is_err() {
                    return;
                }
                offset += count;
                bulk_written.store(offset, Ordering::SeqCst);
            }
            if stream.shutdown().await.is_err() {
                return;
            }
            let mut buffer = [0_u8; 8192];
            while stream.read(&mut buffer).await.is_ok_and(|count| count > 0) {}
        }
        _ => {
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
        }
    }
}

/// `smoltcp` device backing the virtual client stack over a
/// [`VirtualTunHandle`]: transmitting injects packets toward the
/// forwarder, receiving takes packets the forwarder emitted.
struct ClientDevice {
    peer: VirtualTunHandle,
}

struct ClientRxToken {
    packet: Vec<u8>,
}

impl smoltcp::phy::RxToken for ClientRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

struct ClientTxToken {
    peer: VirtualTunHandle,
}

impl smoltcp::phy::TxToken for ClientTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0_u8; len];
        let result = f(&mut buffer);
        // The device token contract has no failure path; a full queue
        // drops the packet inside the handle (which logs it), and TCP
        // retransmission covers the loss.
        debug_assert!(
            self.peer.inject_inbound(&buffer),
            "virtual inbound queue should not fill during tests"
        );
        result
    }
}

impl Device for ClientDevice {
    type RxToken<'a> = ClientRxToken;
    type TxToken<'a> = ClientTxToken;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.peer.try_take_outbound()?;
        Some((
            ClientRxToken { packet },
            ClientTxToken {
                peer: self.peer.clone(),
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(ClientTxToken {
            peer: self.peer.clone(),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.peer.mtu();
        caps
    }
}

/// A minimal `smoltcp` TCP client stack driven manually by the test.
struct VirtualClient {
    iface: Interface,
    device: ClientDevice,
    sockets: SocketSet<'static>,
    tcp_handle: SocketHandle,
    local_port: u16,
}

impl VirtualClient {
    fn new(peer: VirtualTunHandle, local_port: u16) -> Self {
        let mut device = ClientDevice { peer };
        let mut config = InterfaceConfig::new(HardwareAddress::Ip);
        config.random_seed = 0xC0FF_EE11;
        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::from(CLIENT_IP), 24))
                .expect("client address should fit");
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(TUN_IP)
            .expect("client default route should fit");
        let socket = TcpSocket::new(
            TcpSocketBuffer::new(vec![0_u8; 32 * 1024]),
            TcpSocketBuffer::new(vec![0_u8; 32 * 1024]),
        );
        let mut sockets = SocketSet::new(Vec::new());
        let tcp_handle = sockets.add(socket);
        Self {
            iface,
            device,
            sockets,
            tcp_handle,
            local_port,
        }
    }

    fn tcp(&mut self) -> &mut TcpSocket<'static> {
        self.sockets.get_mut::<TcpSocket>(self.tcp_handle)
    }

    fn poll(&mut self) {
        self.iface
            .poll(Instant::now(), &mut self.device, &mut self.sockets);
    }

    /// Starts connecting to `dest` from this client's local port.
    fn connect(&mut self, dest: SocketAddrV4) {
        self.poll();
        let socket = self.sockets.get_mut::<TcpSocket>(self.tcp_handle);
        socket
            .connect(self.iface.context(), dest, self.local_port)
            .expect("client connect should be accepted by the stack");
    }

    /// Aborts the socket locally (emitting a reset on the next poll).
    fn abort(&mut self) {
        self.tcp().abort();
        self.poll();
    }

    /// Starts closing the sending half.
    fn close_write(&mut self) {
        self.poll();
        self.tcp().close();
    }

    /// Polls until the handshake completes.
    async fn wait_established(&mut self) {
        timeout(TEST_TIMEOUT, async {
            loop {
                self.poll();
                match self.tcp().state() {
                    TcpState::Established => return,
                    TcpState::Closed | TcpState::TimeWait => {
                        panic!("client socket closed before establishing")
                    }
                    _ => sleep(CLIENT_POLL_INTERVAL).await,
                }
            }
        })
        .await
        .expect("client handshake should complete promptly");
    }

    /// Polls until the socket reaches `Closed` or `TimeWait`, returning
    /// the terminal state observed.
    async fn wait_closed(&mut self) -> TcpState {
        timeout(TEST_TIMEOUT, async {
            loop {
                self.poll();
                let state = self.tcp().state();
                if matches!(state, TcpState::Closed | TcpState::TimeWait) {
                    return state;
                }
                sleep(CLIENT_POLL_INTERVAL).await;
            }
        })
        .await
        .expect("client socket should close promptly")
    }

    /// Polls until the socket is reset by the peer (`Closed`, never
    /// `TimeWait` — resets do not pass through `TimeWait`).
    async fn wait_reset(&mut self) {
        let state = self.wait_closed().await;
        assert_eq!(
            state,
            TcpState::Closed,
            "reset flow must end Closed, got {state:?}"
        );
    }

    /// Queues all of `data`, polling the stack as buffers drain.
    async fn send_all(&mut self, data: &[u8]) {
        timeout(TEST_TIMEOUT, async {
            let mut sent = 0_usize;
            while sent < data.len() {
                self.poll();
                match self.tcp().send_slice(&data[sent..]) {
                    Ok(count) => sent += count,
                    Err(error) => panic!("client send failed at {sent} bytes: {error:?}"),
                }
                if sent < data.len() {
                    sleep(CLIENT_POLL_INTERVAL).await;
                }
            }
        })
        .await
        .expect("client send should complete promptly");
    }

    /// Reads exactly `len` bytes, polling the stack until they arrive.
    async fn recv_exact(&mut self, len: usize) -> Vec<u8> {
        timeout(TEST_TIMEOUT, async {
            let mut received = Vec::with_capacity(len);
            let mut buffer = vec![0_u8; 8192];
            while received.len() < len {
                self.poll();
                match self.tcp().recv_slice(&mut buffer) {
                    Ok(0) => sleep(CLIENT_POLL_INTERVAL).await,
                    Ok(count) => received.extend_from_slice(&buffer[..count]),
                    Err(error) => {
                        panic!(
                            "client receive failed after {} of {len} bytes: {error:?}",
                            received.len()
                        )
                    }
                }
            }
            received
        })
        .await
        .expect("client receive should complete promptly")
    }
}

/// Asserts a clean (non-reset) close: either `TimeWait` (this side
/// closed first) or `Closed` (passive side). Which one occurs depends
/// on who-closed-first timing, so clean-close tests accept both and
/// rely on their payload/meter assertions for discrimination; reset
/// tests use `wait_reset`'s strict `Closed` instead.
fn assert_clean_close(state: TcpState) {
    assert!(
        matches!(state, TcpState::Closed | TcpState::TimeWait),
        "clean close must end Closed or TimeWait, got {state:?}"
    );
}

/// Starts a virtual forwarder and returns the peer handle, its
/// speedometer, the shutdown sender, and the run task.
fn start_forwarder(
    upstream: SocketAddr,
) -> (
    VirtualTunHandle,
    Speedometer,
    watch::Sender<bool>,
    tokio::task::JoinHandle<Result<(), TunError>>,
) {
    let (forwarder, handle) = TunForwarder::with_virtual_device(TunConfig::new(upstream))
        .expect("virtual forwarder should build");
    let meter = forwarder.speedometer().clone();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(forwarder.run(shutdown_rx));
    (handle, meter, shutdown_tx, task)
}

/// Requests shutdown and asserts the run task resolves cleanly.
async fn stop_forwarder(
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), TunError>>,
) {
    shutdown_tx
        .send(true)
        .expect("shutdown receiver should be alive");
    timeout(TEST_TIMEOUT, task)
        .await
        .expect("forwarder should stop promptly")
        .expect("forwarder task should not panic")
        .expect("forwarder should shut down cleanly");
}

#[tokio::test]
async fn tcp_flow_round_trips_through_socks5_connect_and_is_metered() {
    let socks = spawn_mock_socks(MODE_ECHO, 0).await;
    let (handle, meter, shutdown_tx, task) = start_forwarder(socks.addr);

    // Off-subnet destination: exercises the AnyIP + default-route path
    // the forwarder uses for real TUN-routed traffic.
    let dest = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 443);
    let mut client = VirtualClient::new(handle.clone(), 40_000);
    client.connect(dest);
    client.wait_established().await;

    // Larger than one MTU, so the relay must stream across segments.
    let first = payload_with_seed(5000, 3);
    client.send_all(&first).await;
    let echoed = client.recv_exact(first.len()).await;
    assert_eq!(echoed, first, "first payload must echo back intact");

    let first_len = u64::try_from(first.len()).expect("payload length fits in u64");
    assert_eq!(
        meter.total_tx_bytes(),
        first_len,
        "tx must count client-to-upstream payload"
    );
    assert_eq!(
        meter.total_rx_bytes(),
        first_len,
        "rx must count upstream-to-client payload"
    );

    // A second exchange on the same flow keeps relaying and metering.
    let second = payload_with_seed(1234, 91);
    client.send_all(&second).await;
    let echoed = client.recv_exact(second.len()).await;
    assert_eq!(echoed, second, "second payload must echo back intact");
    let second_len = u64::try_from(second.len()).expect("payload length fits in u64");
    assert_eq!(meter.total_tx_bytes(), first_len + second_len);
    assert_eq!(meter.total_rx_bytes(), first_len + second_len);

    let snapshot = meter.snapshot();
    assert_eq!(snapshot.total_tx_bytes, first_len + second_len);
    assert_eq!(snapshot.total_rx_bytes, first_len + second_len);

    {
        let dests = socks.dests.lock().expect("mock destination lock poisoned");
        assert_eq!(
            *dests,
            vec![SocketAddr::from(dest)],
            "SOCKS5 CONNECT must ask for the flow's original destination"
        );
    }

    stop_forwarder(shutdown_tx, task).await;
}

#[tokio::test]
async fn client_fin_closes_upstream_and_flow_cleanly() {
    let socks = spawn_mock_socks(MODE_ECHO, 0).await;
    let (handle, meter, shutdown_tx, task) = start_forwarder(socks.addr);

    let dest = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 9000);
    let mut client = VirtualClient::new(handle, 40_001);
    client.connect(dest);
    client.wait_established().await;

    let payload = payload_with_seed(3000, 41);
    client.send_all(&payload).await;
    let echoed = client.recv_exact(payload.len()).await;
    assert_eq!(echoed, payload, "payload must echo back intact before FIN");

    // FIN from the client must forward EOF to the upstream, whose own
    // EOF then closes the client half cleanly, not via a reset.
    client.close_write();
    assert_clean_close(client.wait_closed().await);

    let payload_len = u64::try_from(payload.len()).expect("payload length fits in u64");
    assert_eq!(meter.total_tx_bytes(), payload_len);
    assert_eq!(meter.total_rx_bytes(), payload_len);

    stop_forwarder(shutdown_tx, task).await;
}

#[tokio::test]
async fn immediate_send_and_fin_is_not_truncated() {
    let socks = spawn_mock_socks(MODE_ECHO, 0).await;
    let (handle, _meter, shutdown_tx, task) = start_forwarder(socks.addr);

    let dest = SocketAddrV4::new(TUN_IP, 8080);
    let mut client = VirtualClient::new(handle, 40_002);
    client.connect(dest);
    client.wait_established().await;

    // Data and FIN leave back-to-back so the engine can observe
    // Established, data, and CloseWait within one poll batch.
    let payload = payload_with_seed(200, 7);
    client.send_all(&payload).await;
    client.close_write();

    let echoed = client.recv_exact(payload.len()).await;
    assert_eq!(
        echoed, payload,
        "payload sent just before FIN must not be truncated"
    );
    assert_clean_close(client.wait_closed().await);

    stop_forwarder(shutdown_tx, task).await;
}

#[tokio::test]
async fn upstream_eof_still_forwards_client_bytes() {
    let socks = spawn_mock_socks(MODE_HALF_CLOSE_READ, 0).await;
    let (handle, meter, shutdown_tx, task) = start_forwarder(socks.addr);

    let dest = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 77), 25);
    let mut client = VirtualClient::new(handle, 40_003);
    client.connect(dest);
    client.wait_established().await;

    // The upstream half-closes its write side at once, then reads.
    // The client payload sent afterwards must still reach it.
    let payload = payload_with_seed(1500, 23);
    client.send_all(&payload).await;
    client.close_write();

    assert_clean_close(client.wait_closed().await);

    timeout(TEST_TIMEOUT, async {
        loop {
            let done = {
                let recorded = socks
                    .recorded_read
                    .lock()
                    .expect("recorded read lock poisoned");
                *recorded == payload
            };
            if done {
                return;
            }
            sleep(CLIENT_POLL_INTERVAL).await;
        }
    })
    .await
    .expect("upstream must record the post-EOF payload promptly");

    let payload_len = u64::try_from(payload.len()).expect("payload length fits in u64");
    assert_eq!(meter.total_tx_bytes(), payload_len);
    assert_eq!(
        meter.total_rx_bytes(),
        0,
        "half-close mock sends no payload back"
    );

    stop_forwarder(shutdown_tx, task).await;
}

#[tokio::test]
async fn upstream_eof_first_slow_reader_still_gets_full_payload_and_eof() {
    // Regression for the read-EOF-first ordering: the engine closes
    // its side on upstream EOF (FinWait*), the client FIN arrives
    // later from a state that is never CloseWait, and a large payload
    // is still queued toward a slow-reading upstream. The engine must
    // record the peer FIN, drain everything, and only then forward
    // EOF — the mock must see the full payload followed by a clean
    // EOF, with nothing dropped at relay abort time.
    let socks = spawn_mock_socks(MODE_HALF_CLOSE_SLOW_READ, 0).await;
    let (handle, meter, shutdown_tx, task) = start_forwarder(socks.addr);

    let dest = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 99), 25);
    let mut client = VirtualClient::new(handle, 40_004);
    client.connect(dest);
    client.wait_established().await;

    let payload = payload_with_seed(2 * 1024 * 1024, 29);
    client.send_all(&payload).await;
    client.close_write();
    assert_clean_close(client.wait_closed().await);

    timeout(TEST_TIMEOUT, async {
        loop {
            let done = {
                let recorded = socks
                    .recorded_read
                    .lock()
                    .expect("recorded read lock poisoned");
                *recorded == payload && socks.saw_eof.load(Ordering::SeqCst)
            };
            if done {
                return;
            }
            sleep(CLIENT_POLL_INTERVAL).await;
        }
    })
    .await
    .expect("upstream must see the full payload followed by a clean EOF");

    let payload_len = u64::try_from(payload.len()).expect("payload length fits in u64");
    assert_eq!(meter.total_tx_bytes(), payload_len);

    stop_forwarder(shutdown_tx, task).await;
}

#[tokio::test]
async fn refused_upstream_resets_flow_and_forwarder_recovers() {
    // Reserve-then-rebind is inherent to the refused-then-recover
    // pattern (nothing may listen during the refused phase).
    let upstream = reserve_loopback_addr().await;
    let (handle, meter, shutdown_tx, task) = start_forwarder(upstream);
    let dest = SocketAddrV4::new(TUN_IP, 9000);

    // With nothing listening at the SOCKS5 address, the terminated
    // flow is reset instead of taking the forwarder down.
    let mut client = VirtualClient::new(handle.clone(), 40_010);
    client.connect(dest);
    client.wait_reset().await;

    // Once the upstream appears on the same address, new flows work.
    let _socks = spawn_mock_socks_at(upstream, MODE_ECHO, 0).await;
    let mut client = VirtualClient::new(handle.clone(), 40_011);
    client.connect(dest);
    client.wait_established().await;
    let payload = payload_with_seed(4321, 17);
    client.send_all(&payload).await;
    let echoed = client.recv_exact(payload.len()).await;
    assert_eq!(echoed, payload, "recovered flow must echo back intact");

    let payload_len = u64::try_from(payload.len()).expect("payload length fits in u64");
    assert_eq!(meter.total_tx_bytes(), payload_len);
    assert_eq!(meter.total_rx_bytes(), payload_len);

    stop_forwarder(shutdown_tx, task).await;
}

#[tokio::test]
async fn socks5_rejection_resets_flow_and_forwarder_recovers() {
    let socks = spawn_mock_socks(MODE_REFUSE, 0).await;
    let (handle, _meter, shutdown_tx, task) = start_forwarder(socks.addr);
    let dest = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 8443);

    let mut client = VirtualClient::new(handle.clone(), 40_020);
    client.connect(dest);
    client.wait_reset().await;
    {
        let dests = socks.dests.lock().expect("mock destination lock poisoned");
        assert_eq!(
            *dests,
            vec![SocketAddr::from(dest)],
            "rejected CONNECT must still be recorded"
        );
    }

    // Flipping the mock to accept lets the next flow through, proving
    // the rejection reset only the first flow.
    socks.mode.store(MODE_ECHO, Ordering::SeqCst);
    let mut client = VirtualClient::new(handle.clone(), 40_021);
    client.connect(dest);
    client.wait_established().await;
    let payload = payload_with_seed(2048, 55);
    client.send_all(&payload).await;
    let echoed = client.recv_exact(payload.len()).await;
    assert_eq!(echoed, payload, "accepted flow must echo back intact");

    stop_forwarder(shutdown_tx, task).await;
}

#[tokio::test]
async fn many_sequential_destinations_do_not_exhaust_sockets() {
    let socks = spawn_mock_socks(MODE_ECHO, 0).await;
    let (handle, meter, shutdown_tx, task) = start_forwarder(socks.addr);

    // More distinct destinations than the 32-socket budget: idle
    // listeners must be evicted rather than later destinations being
    // refused forever. Each flow aborts (RST) so flow slots free up.
    let payload = payload_with_seed(64, 5);
    for index in 0..40_u16 {
        let port = 20_000_u16.checked_add(index).expect("test port fits");
        let dest = SocketAddrV4::new(TUN_IP, port);
        let client_port = 41_000_u16.checked_add(index).expect("client port fits");
        let mut client = VirtualClient::new(handle.clone(), client_port);
        client.connect(dest);
        client.wait_established().await;
        client.send_all(&payload).await;
        let echoed = client.recv_exact(payload.len()).await;
        assert_eq!(echoed, payload, "destination {dest} must echo back intact");
        client.abort();
    }

    let total = 40_u64 * u64::try_from(payload.len()).expect("payload length fits in u64");
    assert_eq!(meter.total_tx_bytes(), total);
    assert_eq!(meter.total_rx_bytes(), total);

    stop_forwarder(shutdown_tx, task).await;
}

#[tokio::test]
async fn aborted_handshake_does_not_wedge_forwarder() {
    let socks = spawn_mock_socks(MODE_ECHO, 0).await;
    let (handle, _meter, shutdown_tx, task) = start_forwarder(socks.addr);
    let dest = SocketAddrV4::new(TUN_IP, 8080);

    // SYN, then RST before the handshake completes, repeated past the
    // socket budget so any leaked SynReceived slot shows up.
    for attempt in 0..40_u16 {
        let client_port = 40_030_u16.checked_add(attempt).expect("client port fits");
        let mut client = VirtualClient::new(handle.clone(), client_port);
        client.connect(dest);
        client.poll();
        client.abort();
    }
    sleep(Duration::from_millis(50)).await;

    // The next, well-formed flow is served normally.
    let mut client = VirtualClient::new(handle.clone(), 40_070);
    client.connect(dest);
    client.wait_established().await;
    let payload = payload_with_seed(512, 13);
    client.send_all(&payload).await;
    let echoed = client.recv_exact(payload.len()).await;
    assert_eq!(
        echoed, payload,
        "flow after aborted handshake must echo intact"
    );

    stop_forwarder(shutdown_tx, task).await;
}

#[tokio::test]
async fn slow_client_stalls_bulk_upstream_without_loss() {
    // Well above every kernel buffer in the path plus the engine's
    // bounded queues, so the mock must stall while the client refuses
    // to read — and then deliver everything once the client reads.
    let bulk_len = 16 * 1024 * 1024_usize;
    let socks = spawn_mock_socks(MODE_BULK, bulk_len).await;
    let (handle, meter, shutdown_tx, task) = start_forwarder(socks.addr);

    let dest = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 200), 443);
    let mut client = VirtualClient::new(handle, 40_040);
    client.connect(dest);
    client.wait_established().await;

    // Poll the client stack (ACKs flow) but never receive: watch the
    // mock's write counter plateau below the full payload.
    let plateau = timeout(TEST_TIMEOUT, async {
        let mut last = 0_usize;
        let mut stable_samples = 0_u32;
        loop {
            client.poll();
            sleep(Duration::from_millis(25)).await;
            let written = socks.bulk_written.load(Ordering::SeqCst);
            if written == last && written > 0 {
                stable_samples += 1;
                if stable_samples >= 20 {
                    return written;
                }
            } else {
                stable_samples = 0;
                last = written;
            }
        }
    })
    .await;
    let written = plateau.expect("bulk upstream should plateau while the client stalls");
    assert!(
        written < bulk_len,
        "upstream must stall under backpressure, wrote {written} of {bulk_len} bytes"
    );

    // Now drain: every byte must arrive intact and in order.
    let expected = payload_with_seed(bulk_len, 0);
    let received = client.recv_exact(bulk_len).await;
    assert_eq!(
        received, expected,
        "bulk payload must arrive intact after the stall"
    );

    let bulk_total = u64::try_from(bulk_len).expect("bulk length fits in u64");
    assert_eq!(meter.total_rx_bytes(), bulk_total);
    assert_eq!(
        meter.total_tx_bytes(),
        0,
        "client sent no payload in bulk mode"
    );

    client.close_write();
    assert_clean_close(client.wait_closed().await);

    stop_forwarder(shutdown_tx, task).await;
}

#[tokio::test]
async fn clean_shutdown_via_watch_channel_stops_forwarder() {
    let socks = spawn_mock_socks(MODE_ECHO, 0).await;
    let (handle, _meter, shutdown_tx, task) = start_forwarder(socks.addr);

    let dest = SocketAddrV4::new(TUN_IP, 8080);
    let mut client = VirtualClient::new(handle.clone(), 40_050);
    client.connect(dest);
    client.wait_established().await;

    stop_forwarder(shutdown_tx, task).await;

    // The virtual device is closed once the engine has stopped, so a
    // peer read ends instead of hanging.
    let after = timeout(Duration::from_secs(5), handle.take_outbound()).await;
    assert_eq!(after, Ok(None), "peer reads should end after shutdown");
}

#[tokio::test]
async fn dropping_shutdown_sender_stops_forwarder() {
    let socks = spawn_mock_socks(MODE_ECHO, 0).await;
    let (_handle, _meter, shutdown_tx, task) = start_forwarder(socks.addr);

    drop(shutdown_tx);
    timeout(TEST_TIMEOUT, task)
        .await
        .expect("forwarder should stop promptly after sender drop")
        .expect("forwarder task should not panic")
        .expect("forwarder should shut down cleanly after sender drop");
}

#[tokio::test]
async fn invalid_config_is_rejected_without_a_device() {
    let mut config = TunConfig::new(SocketAddr::from(([127, 0, 0, 1], 1080)));
    config.prefix_len = 33;
    let error = TunForwarder::with_virtual_device(config)
        .expect_err("invalid prefix length should be rejected");
    assert!(
        matches!(error, TunError::InvalidConfig { .. }),
        "expected InvalidConfig, got {error:?}"
    );
}
