//! Unprivileged integration tests for `corsax-netd`.
//!
//! The daemon under test runs on the mock backend over a temporary
//! Unix socket: no root, no `CAP_NET_ADMIN`, and no host routing
//! changes. Tests cover `SO_PEERCRED` authorization, the full
//! `OpenTun` -> `SCM_RIGHTS` -> `ProtectSocket` -> `CloseTun`
//! round-trip, rollback on disconnect and on shutdown, stale
//! socket handling, and malformed IPC input.

use std::env;
use std::fs;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::id;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use corsax_dns::{DnsConfig, DnsMode, DnsServerOptions};
use corsax_net::{
    DnsUpstreamPath, NetdClient, NetdDnsStatus, NetdError, NetdRequest, NetdResponse, TunConfig,
    TunForwarder, TunSetupConfig, decode_frame, encode_frame, recv_message, send_message,
};
use corsax_netd::{BackendError, MockBackend, NetdDaemon, NetdDaemonError, TunBackend, TunSession};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

/// Counter keeping parallel test directories unique.
static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);
/// Upper bound for any single wait in these tests.
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// A temporary directory removed when the test finishes.
struct TempDir {
    /// Directory created for this test.
    path: PathBuf,
}

impl TempDir {
    fn new(test_name: &str) -> Self {
        let ordinal = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = env::temp_dir().join(format!("corsax-netd-test-{test_name}-{}-{ordinal}", id()));
        fs::create_dir_all(&path).expect("temporary test directory should be creatable");
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Best-effort test cleanup: a leftover temp dir must not panic.
        match fs::remove_dir_all(&self.path) {
            Ok(()) | Err(_) => {}
        }
    }
}

/// Returns the effective uid of this test process (owner of
/// `/proc/self`).
fn current_uid() -> u32 {
    fs::metadata("/proc/self")
        .expect("/proc/self metadata should be readable")
        .uid()
}

/// Returns the effective gid of this test process (group of
/// `/proc/self`).
fn current_gid() -> u32 {
    fs::metadata("/proc/self")
        .expect("/proc/self metadata should be readable")
        .gid()
}

/// A daemon that was spawned for one test.
struct SpawnedDaemon {
    /// Mock backend handle recording daemon-side events.
    mock: MockBackend,
    /// Shutdown signal sender.
    shutdown_tx: watch::Sender<bool>,
    /// Daemon run task.
    task: JoinHandle<Result<(), NetdDaemonError>>,
}

impl SpawnedDaemon {
    /// Requests shutdown and asserts the daemon stops cleanly.
    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        timeout(TEST_TIMEOUT, self.task)
            .await
            .expect("daemon should stop promptly after shutdown")
            .expect("daemon task should not panic")
            .expect("daemon should shut down cleanly");
    }
}

/// Spawns a mock-backed daemon on `socket_path` authorizing
/// `allowed_uid`, waiting until its socket accepts a client.
async fn spawn_daemon(socket_path: &Path, allowed_uid: u32) -> SpawnedDaemon {
    spawn_daemon_with_gid(socket_path, allowed_uid, None).await
}

/// Spawns a mock-backed daemon with an explicit socket gid (for
/// allowed uids that have no `/etc/passwd` entry to derive one
/// from, as in the unauthorized-peer test).
async fn spawn_daemon_with_gid(
    socket_path: &Path,
    allowed_uid: u32,
    socket_gid: Option<u32>,
) -> SpawnedDaemon {
    let (mut daemon, mock) = NetdDaemon::with_mock_backend(socket_path, allowed_uid);
    daemon.set_allowed_gid(socket_gid);
    spawn_daemon_instance(daemon, mock, socket_path).await
}

/// Spawns a mock-backed daemon with DNS hosting on `dns_listen`
/// (the actual bound address is reported via `Status` when the
/// requested port is `0`).
async fn spawn_daemon_with_dns(
    socket_path: &Path,
    allowed_uid: u32,
    socket_gid: Option<u32>,
    dns_listen: SocketAddr,
    dns_config: DnsConfig,
    dns_options: DnsServerOptions,
) -> SpawnedDaemon {
    spawn_daemon_with_dns_addrs(
        socket_path,
        allowed_uid,
        socket_gid,
        vec![dns_listen],
        dns_config,
        dns_options,
    )
    .await
}

/// Spawns a mock-backed daemon with DNS hosting on every address in
/// `dns_listen` (the actual bound addresses are reported via
/// `Status` when the requested ports are `0`).
async fn spawn_daemon_with_dns_addrs(
    socket_path: &Path,
    allowed_uid: u32,
    socket_gid: Option<u32>,
    dns_listen: Vec<SocketAddr>,
    dns_config: DnsConfig,
    dns_options: DnsServerOptions,
) -> SpawnedDaemon {
    let (mut daemon, mock) = NetdDaemon::with_mock_backend(socket_path, allowed_uid);
    daemon.set_allowed_gid(socket_gid);
    daemon.set_dns_hosting_addrs(dns_listen, dns_config, dns_options);
    spawn_daemon_instance(daemon, mock, socket_path).await
}

/// Runs one prepared daemon to readiness and wraps it for a test.
async fn spawn_daemon_instance(
    daemon: NetdDaemon,
    mock: MockBackend,
    socket_path: &Path,
) -> SpawnedDaemon {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(daemon.run(shutdown_rx));
    wait_until_listening(socket_path).await;
    SpawnedDaemon {
        mock,
        shutdown_tx,
        task,
    }
}

/// Waits until a client can connect and complete a status request,
/// or (for daemons that will reject this uid) until the socket
/// file exists and accepts a bare connection.
async fn wait_until_listening(socket_path: &Path) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        if socket_path.exists() {
            // A bare connect proves the listener backlog is live;
            // authorized daemons answer status right after.
            if UnixStream::connect(socket_path).is_ok() {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "daemon socket {} never started listening",
            socket_path.display()
        );
        sleep(Duration::from_millis(10)).await;
    }
}

/// Connects a client, retrying briefly while the daemon starts.
fn connect_client(socket_path: &Path) -> NetdClient {
    NetdClient::connect(socket_path).expect("client should connect to the test daemon")
}

/// Polls `condition` until it holds or the test times out.
async fn wait_until(mut condition: impl FnMut() -> bool, description: &str) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        if condition() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description}"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

/// Sends one raw request on a bare stream and decodes the response.
fn raw_round_trip(
    stream: &UnixStream,
    request: &NetdRequest,
    fd: Option<BorrowedFd<'_>>,
) -> NetdResponse {
    let frame = encode_frame(request).expect("raw request should encode");
    send_message(stream, &frame, fd).expect("raw request should send");
    let (payload, _fds) = recv_message(stream).expect("raw response should arrive");
    assert!(!payload.is_empty(), "daemon answered with an empty frame");
    decode_frame(&payload).expect("raw response should decode")
}

/// Asserts a response is an `Error` with the expected stable code.
fn assert_error_code(response: &NetdResponse, expected_code: &str) {
    match response {
        NetdResponse::Error { code, .. } => {
            assert_eq!(code, expected_code, "unexpected daemon error code");
        }
        other => panic!("expected daemon error {expected_code}, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn open_protect_close_round_trip_hands_off_a_usable_descriptor() {
    let dir = TempDir::new("round-trip");
    let socket_path = dir.join("netd.sock");
    let daemon = spawn_daemon(&socket_path, current_uid()).await;
    let mock = daemon.mock.clone();

    let mut client = connect_client(&socket_path);
    let status = client.status().expect("initial status should answer");
    assert!(!status.active, "daemon should start with no active TUN");

    let config = TunSetupConfig::default();
    let fd = client
        .open_tun(&config)
        .expect("open_tun should hand back a descriptor");
    assert_eq!(mock.open_count(), 1, "mock backend should record the open");
    assert_eq!(mock.active_config(), Some(config.clone()));

    // The handed-off descriptor pairs directly with the data
    // plane: constructing a forwarder from it must succeed.
    let upstream: SocketAddr = "127.0.0.1:1080".parse().expect("upstream parses");
    let forwarder = TunForwarder::from_owned_fd(fd, config.tun_config(upstream))
        .expect("handed-off descriptor should build a TunForwarder");
    drop(forwarder);

    // ProtectSocket passes a real socket: the daemon stamps (here:
    // records) the mark without taking ownership of it.
    let (socket_a, _socket_b) = UnixStream::pair().expect("socketpair should be creatable");
    client
        .protect_socket(&socket_a, config.fwmark)
        .expect("protect_socket should succeed");
    assert_eq!(mock.protected_marks(), vec![config.fwmark]);

    let status = client.status().expect("status should answer");
    assert!(status.active, "TUN should be active after open_tun");
    assert_eq!(status.interface_name.as_deref(), Some("corsax-tun"));
    assert_eq!(status.ipv4_cidr.as_deref(), Some("10.200.0.1/24"));
    assert_eq!(status.fwmark, Some(config.fwmark));

    client.close_tun().expect("close_tun should succeed");
    assert_eq!(mock.close_count(), 1, "close should tear the session down");
    assert_eq!(mock.active_config(), None);

    let status = client.status().expect("status should answer");
    assert!(!status.active, "TUN should be inactive after close_tun");

    // Closing again is a daemon error, not a silent success.
    match client.close_tun() {
        Err(NetdError::Daemon { code, .. }) => {
            assert_eq!(code, "not_active", "second close should report not_active");
        }
        other => panic!("second close_tun should be a daemon error, got {other:?}"),
    }

    drop(client);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unauthorized_uid_is_rejected_before_any_request_runs() {
    let dir = TempDir::new("unauthorized");
    let socket_path = dir.join("netd.sock");
    let wrong_uid = current_uid().checked_add(1).expect("uid overflow");
    // The synthetic wrong uid has no passwd entry to derive a
    // socket gid from, so pass this process's gid explicitly (as
    // an operator would with --allowed-gid).
    let daemon = spawn_daemon_with_gid(&socket_path, wrong_uid, Some(current_gid())).await;

    let mut client = connect_client(&socket_path);
    match client.status() {
        Err(NetdError::Daemon { code, message }) => {
            assert_eq!(
                code, "unauthorized",
                "rejection should carry the unauthorized code"
            );
            assert!(
                message.contains(&current_uid().to_string()),
                "rejection should name the peer uid, got {message:?}"
            );
        }
        other => panic!("unauthorized peer should be rejected, got {other:?}"),
    }
    assert_eq!(
        daemon.mock.open_count(),
        0,
        "no backend work may happen for an unauthorized peer"
    );

    drop(client);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn client_disconnect_without_close_rolls_back_the_tun() {
    let dir = TempDir::new("disconnect");
    let socket_path = dir.join("netd.sock");
    let daemon = spawn_daemon(&socket_path, current_uid()).await;
    let mock = daemon.mock.clone();

    let mut client = connect_client(&socket_path);
    let fd = client
        .open_tun(&TunSetupConfig::default())
        .expect("open_tun should succeed");
    drop(fd);
    assert!(mock.active_config().is_some());

    // Disconnect without CloseTun: the daemon must notice EOF and
    // roll the session back on its own.
    drop(client);
    wait_until(
        || mock.close_count() == 1 && mock.active_config().is_none(),
        "disconnect rollback",
    )
    .await;

    // The daemon itself survives and serves the next client.
    let mut client = connect_client(&socket_path);
    let status = client.status().expect("daemon should still answer");
    assert!(!status.active, "rolled-back TUN must not report active");

    drop(client);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn daemon_shutdown_rolls_back_and_removes_the_socket() {
    let dir = TempDir::new("shutdown");
    let socket_path = dir.join("netd.sock");
    let daemon = spawn_daemon(&socket_path, current_uid()).await;
    let mock = daemon.mock.clone();
    let shutdown_tx = daemon.shutdown_tx.clone();
    let task = daemon.task;

    let mut client = connect_client(&socket_path);
    let fd = client
        .open_tun(&TunSetupConfig::default())
        .expect("open_tun should succeed");
    drop(fd);

    shutdown_tx
        .send(true)
        .expect("shutdown receiver should be alive");
    drop(client);
    timeout(TEST_TIMEOUT, task)
        .await
        .expect("daemon should stop promptly")
        .expect("daemon task should not panic")
        .expect("daemon should shut down cleanly");

    assert_eq!(mock.close_count(), 1, "shutdown must roll the TUN back");
    assert_eq!(mock.active_config(), None);
    assert!(
        !socket_path.exists(),
        "shutdown must remove the socket file"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn second_opener_and_foreign_close_are_rejected() {
    let dir = TempDir::new("exclusive");
    let socket_path = dir.join("netd.sock");
    let daemon = spawn_daemon(&socket_path, current_uid()).await;

    let mut owner = connect_client(&socket_path);
    let fd = owner
        .open_tun(&TunSetupConfig::default())
        .expect("first open_tun should succeed");
    drop(fd);

    let mut intruder = connect_client(&socket_path);
    match intruder.open_tun(&TunSetupConfig::default()) {
        Err(NetdError::Daemon { code, .. }) => {
            assert_eq!(
                code, "already_active",
                "second open should be already_active"
            );
        }
        other => panic!("second open_tun should be rejected, got {other:?}"),
    }
    match intruder.close_tun() {
        Err(NetdError::Daemon { code, .. }) => {
            assert_eq!(
                code, "unauthorized",
                "closing another connection's TUN should be unauthorized"
            );
        }
        other => panic!("foreign close_tun should be rejected, got {other:?}"),
    }
    assert!(
        daemon.mock.active_config().is_some(),
        "rejected attempts must not disturb the active TUN"
    );

    owner.close_tun().expect("owner close_tun should succeed");
    drop(intruder);
    drop(owner);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_wire_input_is_answered_and_the_daemon_survives() {
    let dir = TempDir::new("malformed");
    let socket_path = dir.join("netd.sock");
    let daemon = spawn_daemon(&socket_path, current_uid()).await;

    // Unframed garbage gets an invalid_request answer, then the
    // connection is closed (its framing can no longer be trusted).
    let mut raw = UnixStream::connect(&socket_path).expect("raw connect should succeed");
    raw.write_all(b"this is not a framed netd request")
        .expect("garbage should be writable");
    let (payload, _fds) = recv_message(&raw).expect("daemon should answer garbage");
    let response: NetdResponse = decode_frame(&payload).expect("error answer should decode");
    assert_error_code(&response, "invalid_request");

    // A well-framed but invalid config is revalidated daemon-side.
    let mut bad_config = TunSetupConfig::default();
    bad_config.fwmark = 0;
    bad_config.interface_name = "bad;name".to_owned();
    let raw = UnixStream::connect(&socket_path).expect("raw connect should succeed");
    let response = raw_round_trip(&raw, &NetdRequest::OpenTun { config: bad_config }, None);
    assert_error_code(&response, "invalid_config");
    assert_eq!(
        daemon.mock.open_count(),
        0,
        "invalid config must not open a TUN"
    );

    // Descriptor-contract violations: ProtectSocket without a
    // descriptor, and Status carrying one.
    let (socket_a, _socket_b) = UnixStream::pair().expect("socketpair should be creatable");
    let response = raw_round_trip(&raw, &NetdRequest::Status, Some(socket_a.as_fd()));
    assert_error_code(&response, "invalid_request");

    let raw = UnixStream::connect(&socket_path).expect("raw connect should succeed");
    let response = raw_round_trip(&raw, &NetdRequest::ProtectSocket { fwmark: 0xCA05 }, None);
    assert_error_code(&response, "invalid_request");

    // None of the above hurt the daemon: a normal client still works.
    let mut client = connect_client(&socket_path);
    let status = client
        .status()
        .expect("daemon should survive malformed input");
    assert!(!status.active);

    drop(client);
    drop(raw);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn socket_file_is_mode_0660() {
    let dir = TempDir::new("mode");
    let socket_path = dir.join("netd.sock");
    let daemon = spawn_daemon(&socket_path, current_uid()).await;

    // The listener accepts connections (what spawn waits for)
    // before bind_listener finishes chmodding the socket file,
    // so poll briefly for the applied mode instead of racing it.
    let deadline = Instant::now() + TEST_TIMEOUT;
    let mode = loop {
        let mode = fs::metadata(&socket_path)
            .expect("socket metadata should be readable")
            .permissions()
            .mode()
            & 0o777;
        if mode == 0o660 {
            break mode;
        }
        assert!(
            Instant::now() < deadline,
            "daemon socket mode never became 0o660 (last {mode:o})"
        );
        sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(mode, 0o660, "daemon socket must be owner/group rw only");

    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_socket_is_replaced_but_regular_files_and_live_daemons_are_refused() {
    let dir = TempDir::new("stale");

    // A regular file at the socket path is never deleted.
    let occupied = dir.join("occupied.sock");
    fs::write(&occupied, b"precious").expect("regular file fixture should write");
    let (daemon, _mock) = NetdDaemon::with_mock_backend(&occupied, current_uid());
    let (_tx, rx) = watch::channel(false);
    let error = timeout(TEST_TIMEOUT, daemon.run(rx))
        .await
        .expect("run should return promptly")
        .expect_err("non-socket path should be refused");
    assert!(
        matches!(error, NetdDaemonError::RefusingNonSocket { .. }),
        "expected RefusingNonSocket, got {error:?}"
    );
    assert_eq!(
        fs::read(&occupied).expect("regular file should survive"),
        b"precious",
        "regular file must not be removed"
    );

    // A stale socket (listener dropped, file left) is replaced.
    let stale = dir.join("stale.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&stale).expect("stale listener should bind");
    drop(listener);
    assert!(
        stale.exists(),
        "dropped listener should leave its socket file"
    );
    let running = spawn_daemon(&stale, current_uid()).await;

    // A second daemon on the live socket is refused.
    let (second, _mock) = NetdDaemon::with_mock_backend(&stale, current_uid());
    let (_tx, rx) = watch::channel(false);
    let error = timeout(TEST_TIMEOUT, second.run(rx))
        .await
        .expect("run should return promptly")
        .expect_err("second daemon should be refused");
    assert!(
        matches!(error, NetdDaemonError::SocketInUse { .. }),
        "expected SocketInUse, got {error:?}"
    );

    running.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn client_side_validation_rejects_bad_configs_without_sending() {
    let dir = TempDir::new("client-validation");
    let socket_path = dir.join("netd.sock");
    let daemon = spawn_daemon(&socket_path, current_uid()).await;

    let mut client = connect_client(&socket_path);
    let mut bad = TunSetupConfig::default();
    bad.mtu = 100;
    match client.open_tun(&bad) {
        Err(NetdError::InvalidConfig { .. }) => {}
        other => panic!("bad MTU should be rejected client-side, got {other:?}"),
    }
    assert_eq!(
        daemon.mock.open_count(),
        0,
        "nothing should reach the backend"
    );

    // Invalid protect marks are rejected locally too, and a good
    // config converts to a validating TunConfig.
    let (socket_a, _socket_b) = UnixStream::pair().expect("socketpair should be creatable");
    match client.protect_socket(&socket_a, 0) {
        Err(NetdError::InvalidConfig { .. }) => {}
        other => panic!("zero fwmark should be rejected client-side, got {other:?}"),
    }
    let tun: TunConfig =
        TunSetupConfig::default().tun_config("127.0.0.1:1080".parse().expect("upstream parses"));
    tun.validate().expect("converted config should validate");

    drop(client);
    daemon.stop().await;
}

/// Backend wrapping the mock with a deliberately slow teardown, so
/// tests can observe the daemon while a close is in flight.
#[derive(Debug)]
struct SlowCloseBackend {
    /// Inner mock backend recording the actual open/close events.
    mock: MockBackend,
}

impl TunBackend for SlowCloseBackend {
    fn open_tun(&self, config: &TunSetupConfig) -> Result<Box<dyn TunSession>, BackendError> {
        let inner = self.mock.open_tun(config)?;
        Ok(Box::new(SlowCloseSession { inner }))
    }

    fn protect_socket(&self, fd: BorrowedFd<'_>, fwmark: u32) -> Result<(), BackendError> {
        self.mock.protect_socket(fd, fwmark)
    }
}

/// Mock session whose teardown sleeps before delegating.
struct SlowCloseSession {
    /// Wrapped mock session.
    inner: Box<dyn TunSession>,
}

impl TunSession for SlowCloseSession {
    fn config(&self) -> &TunSetupConfig {
        self.inner.config()
    }

    fn tun_fd(&self) -> BorrowedFd<'_> {
        self.inner.tun_fd()
    }

    fn teardown(&mut self) -> Result<(), BackendError> {
        std::thread::sleep(Duration::from_millis(600));
        self.inner.teardown()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_openers_exactly_one_wins() {
    let dir = TempDir::new("concurrent-open");
    let socket_path = dir.join("netd.sock");
    let daemon = spawn_daemon(&socket_path, current_uid()).await;

    // Two clients race to open. The loser's rollback (if any) must
    // never disturb the winner: exactly one backend open happens.
    let mut handles = Vec::new();
    for _ in 0..2 {
        let path = socket_path.clone();
        handles.push(std::thread::spawn(move || {
            let mut client = NetdClient::connect(&path).expect("client should connect");
            let outcome = match client.open_tun(&TunSetupConfig::default()) {
                Ok(fd) => {
                    drop(fd);
                    "ok".to_owned()
                }
                Err(NetdError::Daemon { code, .. }) => code,
                Err(other) => format!("other:{other:?}"),
            };
            (outcome, client)
        }));
    }
    let mut outcomes = Vec::new();
    let mut clients = Vec::new();
    for handle in handles {
        let (outcome, client) = handle.join().expect("opener thread should not panic");
        outcomes.push(outcome);
        clients.push(client);
    }
    outcomes.sort();
    assert_eq!(
        outcomes,
        vec!["already_active".to_owned(), "ok".to_owned()],
        "exactly one opener should win"
    );
    assert_eq!(
        daemon.mock.open_count(),
        1,
        "the losing opener must not reach the backend"
    );

    // Exactly one close succeeds (the winner's). The loser's close
    // is refused — `unauthorized` while the winner is still active,
    // or `not_active` after it closed, depending on loop order.
    let mut close_oks = 0_usize;
    for mut client in clients {
        match client.close_tun() {
            Ok(()) => close_oks += 1,
            Err(NetdError::Daemon { code, .. }) => {
                assert!(
                    code == "not_active" || code == "unauthorized",
                    "loser close should be refused, got code {code}"
                );
            }
            other => {
                panic!("close after race should succeed or be refused, got {other:?}")
            }
        }
        drop(client);
    }
    assert_eq!(close_oks, 1, "exactly the winner's close should succeed");
    assert_eq!(daemon.mock.close_count(), 1);

    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn open_during_slow_close_is_rejected_until_teardown_finishes() {
    let dir = TempDir::new("slow-close");
    let socket_path = dir.join("netd.sock");
    let mock = MockBackend::new();
    let backend = std::sync::Arc::new(SlowCloseBackend { mock: mock.clone() });
    let daemon = NetdDaemon::new(&socket_path, current_uid(), backend);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(daemon.run(shutdown_rx));
    wait_until_listening(&socket_path).await;

    let mut owner = connect_client(&socket_path);
    let fd = owner
        .open_tun(&TunSetupConfig::default())
        .expect("open should succeed");
    drop(fd);

    // Close on a thread: its teardown sleeps ~600ms, during which
    // the slot must stay occupied.
    let close_thread = std::thread::spawn(move || {
        let mut owner = owner;
        let result = owner.close_tun();
        (result, owner)
    });
    sleep(Duration::from_millis(150)).await;

    let mut contender = connect_client(&socket_path);
    match contender.open_tun(&TunSetupConfig::default()) {
        Err(NetdError::Daemon { code, .. }) => assert_eq!(
            code, "already_active",
            "open during teardown should be refused as already_active"
        ),
        other => panic!("open during close should be rejected, got {other:?}"),
    }

    let (close_result, owner) = close_thread.join().expect("close thread should not panic");
    close_result.expect("slow close should eventually succeed");
    assert_eq!(mock.close_count(), 1);

    // Now the slot is free again.
    let fd = contender
        .open_tun(&TunSetupConfig::default())
        .expect("open after teardown should succeed");
    drop(fd);
    contender
        .close_tun()
        .expect("contender close should succeed");

    drop(owner);
    drop(contender);
    shutdown_tx
        .send(true)
        .expect("shutdown receiver should be alive");
    timeout(TEST_TIMEOUT, task)
        .await
        .expect("daemon should stop promptly")
        .expect("daemon task should not panic")
        .expect("daemon should shut down cleanly");
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_with_an_idle_connected_client_completes() {
    let dir = TempDir::new("shutdown-idle");
    let socket_path = dir.join("netd.sock");
    let daemon = spawn_daemon(&socket_path, current_uid()).await;
    let mock = daemon.mock.clone();
    let shutdown_tx = daemon.shutdown_tx.clone();
    let task = daemon.task;

    let mut client = connect_client(&socket_path);
    let fd = client
        .open_tun(&TunSetupConfig::default())
        .expect("open should succeed");
    drop(fd);
    // The client stays connected and idle across shutdown: the
    // daemon must wake its handler, roll back, and stop without
    // the client disconnecting first.
    shutdown_tx
        .send(true)
        .expect("shutdown receiver should be alive");
    timeout(TEST_TIMEOUT, task)
        .await
        .expect("daemon should stop promptly even with an idle client connected")
        .expect("daemon task should not panic")
        .expect("daemon should shut down cleanly");

    assert_eq!(
        mock.close_count(),
        1,
        "shutdown must roll the idle client's TUN back"
    );
    assert_eq!(mock.active_config(), None);
    assert!(
        !socket_path.exists(),
        "shutdown must remove the socket file"
    );

    drop(client);
}

// ---------------------------------------------------------------------------
// Hosted-DNS tests. Every listener binds 127.0.0.1:0 (or a port
// obtained that way): no port 53, no root, no /etc/resolv.conf.
// The plain mock serves UDP and TCP DNS on one loopback port so
// the daemon's `plain_port` option can target it on both the
// Direct (UDP) and SOCKS5 (TCP) paths. Mocks answer with one A
// record (192.0.2.1, RFC 5737 TEST-NET-1).
// ---------------------------------------------------------------------------

/// Bound for one hosted-DNS query round-trip.
const DNS_RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

fn build_dns_query(id: u16, name: &str) -> Vec<u8> {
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
    query.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    query.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    query
}

fn mock_dns_response(query: &[u8]) -> Vec<u8> {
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
    let mut response = query[..12].to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes()); // QR|RD|RA, no error
    response[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    response.extend_from_slice(&query[12..question_end]);
    response.extend_from_slice(&0xC00Cu16.to_be_bytes()); // pointer to question
    response.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    response.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    response.extend_from_slice(&60u32.to_be_bytes()); // TTL
    response.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
    response.extend_from_slice(&[192, 0, 2, 1]);
    response
}

fn assert_good_dns_response(bytes: &[u8], expected_id: u16) {
    assert!(
        bytes.len() >= 12,
        "response shorter than a header: {bytes:?}"
    );
    assert_eq!(
        u16::from_be_bytes([bytes[0], bytes[1]]),
        expected_id,
        "response id must echo query id"
    );
    assert_eq!(bytes[3] & 0x0F, 0, "response rcode must be NoError");
    assert_eq!(
        &bytes[6..8],
        &1u16.to_be_bytes(),
        "mock adds exactly one answer"
    );
}

async fn query_hosted_dns_udp(server: SocketAddr, query: &[u8]) -> Vec<u8> {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral UDP query client");
    socket
        .connect(server)
        .await
        .expect("connect UDP query client");
    socket.send(query).await.expect("send hosted DNS query");
    let mut buffer = vec![0u8; 4096];
    let received = timeout(DNS_RESPONSE_TIMEOUT, socket.recv(&mut buffer))
        .await
        .expect("hosted DNS response timed out")
        .expect("hosted DNS recv failed");
    buffer.truncate(received);
    buffer
}

/// Asserts no DNS response arrives within a short window (used
/// after daemon shutdown, when the listener must be gone).
async fn assert_hosted_dns_silent(server: SocketAddr, query: &[u8]) {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral UDP query client");
    socket
        .connect(server)
        .await
        .expect("connect UDP query client");
    socket.send(query).await.expect("send hosted DNS query");
    let mut buffer = vec![0u8; 4096];
    let outcome = timeout(Duration::from_millis(1500), socket.recv(&mut buffer)).await;
    match outcome {
        // Elapsed (nobody answered) and connection-refused (the
        // connected UDP socket hears ICMP port-unreachable from
        // the now-closed listener) both prove the server is gone.
        Err(_) | Ok(Err(_)) => {}
        Ok(Ok(received)) => {
            panic!("hosted DNS server answered after shutdown ({received} bytes)")
        }
    }
}

/// A plain-DNS mock serving UDP and TCP on one loopback port.
struct PlainDnsMock {
    /// Shared UDP/TCP address (`127.0.0.1:<ephemeral>`).
    addr: SocketAddr,
    /// UDP queries answered.
    udp_queries: Arc<AtomicUsize>,
    /// TCP queries answered.
    tcp_queries: Arc<AtomicUsize>,
}

async fn spawn_plain_dns_mock() -> PlainDnsMock {
    for _attempt in 0..16 {
        let udp_socket = match UdpSocket::bind("127.0.0.1:0").await {
            Ok(socket) => Arc::new(socket),
            Err(_) => continue,
        };
        let addr = udp_socket.local_addr().expect("UDP mock addr");
        let Ok(tcp_listener) = TcpListener::bind(addr).await else {
            continue;
        };
        let udp_queries = Arc::new(AtomicUsize::new(0));
        let tcp_queries = Arc::new(AtomicUsize::new(0));
        {
            let socket = Arc::clone(&udp_socket);
            let counter = Arc::clone(&udp_queries);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let response = mock_dns_response(&buffer[..len]);
                    let _ = socket.send_to(&response, peer).await;
                }
            });
        }
        {
            let counter = Arc::clone(&tcp_queries);
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _peer)) = tcp_listener.accept().await else {
                        break;
                    };
                    let counter = Arc::clone(&counter);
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
                            counter.fetch_add(1, Ordering::SeqCst);
                            let response = mock_dns_response(&message);
                            let mut framed = u16::try_from(response.len())
                                .expect("fits framing")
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
        }
        return PlainDnsMock {
            addr,
            udp_queries,
            tcp_queries,
        };
    }
    panic!("could not bind a dual UDP/TCP plain DNS mock on one port");
}

/// A no-auth SOCKS5 CONNECT mock recording its targets.
struct Socks5Mock {
    /// Proxy listener address.
    addr: SocketAddr,
    /// CONNECT tunnels established.
    connections: Arc<AtomicUsize>,
    /// CONNECT target addresses, in order.
    targets: Arc<Mutex<Vec<SocketAddr>>>,
}

async fn spawn_socks5_mock() -> Socks5Mock {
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
    Socks5Mock {
        addr,
        connections,
        targets,
    }
}

/// Plain config whose upstream is the loopback mock (the mock
/// port itself arrives via `DnsServerOptions::plain_port`).
fn plain_dns_config() -> DnsConfig {
    let mut config = DnsConfig::default();
    config.mode = DnsMode::Plain;
    config.servers = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    config.enable_ipv6 = false;
    config
}

fn dns_options_for(mock: &PlainDnsMock) -> DnsServerOptions {
    let mut options = DnsServerOptions::default();
    options.plain_port = mock.addr.port();
    options
}

/// Polls `Status` on fresh connections until the hosted DNS
/// upstream path equals `expected`, returning that snapshot.
async fn wait_for_dns_path(socket_path: &Path, expected: DnsUpstreamPath) -> NetdDnsStatus {
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        let mut client = connect_client(socket_path);
        if let Ok(status) = client.status()
            && let Some(dns) = status.dns.clone()
            && dns.upstream_path == expected
        {
            return dns;
        }
        assert!(
            Instant::now() < deadline,
            "hosted DNS upstream never became {expected:?}"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

/// Returns a currently-free loopback UDP address (for tests
/// whose client may not ask `Status` for the bound address).
async fn free_loopback_udp_addr() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral UDP probe");
    socket.local_addr().expect("probe addr")
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_hosting_starts_direct_and_resolves_via_mock_upstream() {
    let dir = TempDir::new("dns-direct");
    let socket_path = dir.join("netd.sock");
    let plain = spawn_plain_dns_mock().await;
    let socks = spawn_socks5_mock().await;
    let config = plain_dns_config();
    let daemon = spawn_daemon_with_dns(
        &socket_path,
        current_uid(),
        None,
        "127.0.0.1:0".parse().expect("dns listen parses"),
        config.clone(),
        dns_options_for(&plain),
    )
    .await;

    let mut client = connect_client(&socket_path);
    let status = client.status().expect("status should answer");
    let dns = status.dns.expect("daemon should report hosted DNS");
    assert_eq!(dns.upstream_path, DnsUpstreamPath::Direct);
    assert_eq!(dns.config, config);
    assert_ne!(dns.listen_addr.port(), 0, "ephemeral port should be bound");
    assert!(dns.listen_addr.ip().is_loopback());

    let response =
        query_hosted_dns_udp(dns.listen_addr, &build_dns_query(0xD001, "example.test")).await;
    assert_good_dns_response(&response, 0xD001);
    assert!(
        plain.udp_queries.load(Ordering::SeqCst) >= 1,
        "Direct query should reach the mock upstream over UDP"
    );
    assert_eq!(
        socks.connections.load(Ordering::SeqCst),
        0,
        "Direct mode must not touch any SOCKS5 proxy"
    );

    drop(client);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn repeatable_dns_listen_shares_hot_swap_and_shuts_down_every_listener() {
    let dir = TempDir::new("dns-multi-listen");
    let socket_path = dir.join("netd.sock");
    let plain = spawn_plain_dns_mock().await;
    let socks = spawn_socks5_mock().await;
    let config = plain_dns_config();
    let daemon = spawn_daemon_with_dns_addrs(
        &socket_path,
        current_uid(),
        None,
        vec![
            "127.0.0.1:0".parse().expect("dns listen parses"),
            "127.0.0.1:0".parse().expect("dns listen parses"),
        ],
        config.clone(),
        dns_options_for(&plain),
    )
    .await;

    let mut client = connect_client(&socket_path);
    let status = client.status().expect("status should answer");
    let dns = status.dns.expect("daemon should report hosted DNS");
    assert_eq!(
        dns.listen_addr, dns.listen_addrs[0],
        "the primary address must stay the first listener"
    );
    assert_eq!(
        dns.listen_addrs.len(),
        2,
        "Status must report every bound listener, got {:?}",
        dns.listen_addrs
    );
    assert_ne!(
        dns.listen_addrs[0], dns.listen_addrs[1],
        "two ephemeral listeners must bind distinct ports"
    );
    let listen_addrs = dns.listen_addrs.clone();

    // Direct mode: both listeners answer through the same server.
    let response =
        query_hosted_dns_udp(listen_addrs[0], &build_dns_query(0xE001, "one.test")).await;
    assert_good_dns_response(&response, 0xE001);
    let response =
        query_hosted_dns_udp(listen_addrs[1], &build_dns_query(0xE002, "two.test")).await;
    assert_good_dns_response(&response, 0xE002);
    assert_eq!(
        plain.udp_queries.load(Ordering::SeqCst),
        2,
        "both listeners must query the Direct upstream"
    );
    assert_eq!(socks.connections.load(Ordering::SeqCst), 0);

    // One SetDns hot-swap moves every listener to the SOCKS5 path.
    client
        .set_dns(&config, DnsUpstreamPath::Socks5(socks.addr))
        .expect("set_dns to SOCKS5 should succeed");
    for (listener, (id, name)) in listen_addrs
        .iter()
        .zip([(0xE003u16, "three.test"), (0xE004, "four.test")])
    {
        let response = query_hosted_dns_udp(*listener, &build_dns_query(id, name)).await;
        assert_good_dns_response(&response, id);
    }
    assert_eq!(
        socks.connections.load(Ordering::SeqCst),
        2,
        "each listener must follow the same swapped upstream path"
    );
    assert_eq!(
        socks.targets.lock().expect("target log lock").as_slice(),
        [plain.addr, plain.addr],
        "every listener must tunnel to the configured upstream"
    );

    drop(client);
    daemon.stop().await;

    // Shutdown closes every listener, not just the first one.
    for listener in listen_addrs {
        assert_hosted_dns_silent(listener, &build_dns_query(0xE005, "after.stop.test")).await;
    }
}

#[test]
fn empty_dns_hosting_addrs_disables_hosting() {
    let dir = TempDir::new("dns-empty-hosting");
    let (mut daemon, _mock) = NetdDaemon::with_mock_backend(dir.join("netd.sock"), current_uid());

    daemon.set_dns_hosting(
        "127.0.0.1:0".parse().expect("dns listen parses"),
        plain_dns_config(),
        DnsServerOptions::default(),
    );
    assert_eq!(
        daemon.dns_listen_addr(),
        Some("127.0.0.1:0".parse().expect("dns listen parses"))
    );

    // An empty address list disables hosting entirely rather than
    // arming a server that can only fail at startup.
    daemon.set_dns_hosting_addrs(
        Vec::<SocketAddr>::new(),
        plain_dns_config(),
        DnsServerOptions::default(),
    );
    assert_eq!(daemon.dns_listen_addr(), None);
    assert_eq!(daemon.dns_listen_addrs(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn set_dns_to_socks5_routes_queries_through_mock_proxy() {
    let dir = TempDir::new("dns-socks5");
    let socket_path = dir.join("netd.sock");
    let plain = spawn_plain_dns_mock().await;
    let socks = spawn_socks5_mock().await;
    let config = plain_dns_config();
    let daemon = spawn_daemon_with_dns(
        &socket_path,
        current_uid(),
        None,
        "127.0.0.1:0".parse().expect("dns listen parses"),
        config.clone(),
        dns_options_for(&plain),
    )
    .await;

    let mut client = connect_client(&socket_path);
    let tun_config = TunSetupConfig::default();
    let fd = client
        .open_tun(&tun_config)
        .expect("open_tun should succeed");
    drop(fd);

    client
        .set_dns(&config, DnsUpstreamPath::Socks5(socks.addr))
        .expect("set_dns to SOCKS5 should succeed");
    let status = client.status().expect("status should answer");
    let dns = status.dns.expect("daemon should report hosted DNS");
    assert_eq!(dns.upstream_path, DnsUpstreamPath::Socks5(socks.addr));

    let response =
        query_hosted_dns_udp(dns.listen_addr, &build_dns_query(0xD002, "example.test")).await;
    assert_good_dns_response(&response, 0xD002);
    assert_eq!(
        socks.connections.load(Ordering::SeqCst),
        1,
        "query should tunnel through the mock SOCKS5 proxy exactly once"
    );
    assert_eq!(
        socks.targets.lock().expect("target log lock").as_slice(),
        [plain.addr],
        "SOCKS5 CONNECT must target the configured upstream"
    );
    assert!(
        plain.tcp_queries.load(Ordering::SeqCst) >= 1,
        "proxied plain DNS should arrive over TCP"
    );
    assert_eq!(
        plain.udp_queries.load(Ordering::SeqCst),
        0,
        "SOCKS5 mode must not query the upstream directly"
    );
    // While the TUN captures the default route, the daemon's
    // socket hook stamps its fwmark on the upstream socket; the
    // mock backend records that instead of a privileged setsockopt.
    assert_eq!(
        daemon.mock.protected_marks(),
        vec![tun_config.fwmark],
        "DNS socket hook should mark the SOCKS5 upstream socket"
    );

    client.close_tun().expect("close_tun should succeed");
    drop(client);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn set_dns_to_socks5_is_refused_while_another_client_owns_the_path() {
    let dir = TempDir::new("dns-in-use");
    let socket_path = dir.join("netd.sock");
    let plain = spawn_plain_dns_mock().await;
    let socks = spawn_socks5_mock().await;
    let config = plain_dns_config();
    let daemon = spawn_daemon_with_dns(
        &socket_path,
        current_uid(),
        None,
        "127.0.0.1:0".parse().expect("dns listen parses"),
        config.clone(),
        dns_options_for(&plain),
    )
    .await;

    // The first client owns the TUN and moves hosted DNS onto its
    // exit proxy.
    let mut owner = connect_client(&socket_path);
    let fd = owner
        .open_tun(&TunSetupConfig::default())
        .expect("open_tun should succeed");
    drop(fd);
    owner
        .set_dns(&config, DnsUpstreamPath::Socks5(socks.addr))
        .expect("the owning client should apply the SOCKS5 path");

    // A second client cannot re-point the shared DNS server mid-TUN:
    // the owner's queries would leave through the wrong proxy, and
    // the newcomer's rollback would then strand it on Direct while
    // the fwmark bypass is still armed.
    let mut intruder = connect_client(&socket_path);
    match intruder.set_dns(&config, DnsUpstreamPath::Socks5(socks.addr)) {
        Err(NetdError::Daemon { code, .. }) => assert_eq!(
            code,
            corsax_net::ERROR_CODE_DNS_IN_USE,
            "a cross-client SOCKS5 switch should be refused"
        ),
        other => panic!("cross-client SOCKS5 SetDns should be refused, got {other:?}"),
    }
    // The owner's path survived the attempt, and re-applying it is
    // still allowed (same client, same path).
    let status = intruder.status().expect("status should answer");
    assert_eq!(
        status
            .dns
            .expect("daemon should report hosted DNS")
            .upstream_path,
        DnsUpstreamPath::Socks5(socks.addr),
        "the refused switch must not disturb the owner's path"
    );
    owner
        .set_dns(&config, DnsUpstreamPath::Socks5(socks.addr))
        .expect("the owner should be able to re-apply its own path");

    // Reverting to Direct is not ownership-checked: it is the
    // fail-closed direction every teardown path uses.
    intruder
        .set_dns(&config, DnsUpstreamPath::Direct)
        .expect("Direct should stay available to any client");

    drop(owner);
    drop(intruder);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn close_tun_reverts_dns_to_direct() {
    let dir = TempDir::new("dns-close-revert");
    let socket_path = dir.join("netd.sock");
    let plain = spawn_plain_dns_mock().await;
    let socks = spawn_socks5_mock().await;
    let config = plain_dns_config();
    let daemon = spawn_daemon_with_dns(
        &socket_path,
        current_uid(),
        None,
        "127.0.0.1:0".parse().expect("dns listen parses"),
        config.clone(),
        dns_options_for(&plain),
    )
    .await;

    let mut client = connect_client(&socket_path);
    let fd = client
        .open_tun(&TunSetupConfig::default())
        .expect("open_tun should succeed");
    drop(fd);
    client
        .set_dns(&config, DnsUpstreamPath::Socks5(socks.addr))
        .expect("set_dns to SOCKS5 should succeed");
    let dns_listen = client
        .status()
        .expect("status should answer")
        .dns
        .expect("dns snapshot")
        .listen_addr;
    let response = query_hosted_dns_udp(dns_listen, &build_dns_query(0xD003, "example.test")).await;
    assert_good_dns_response(&response, 0xD003);
    assert_eq!(socks.connections.load(Ordering::SeqCst), 1);

    client.close_tun().expect("close_tun should succeed");
    let status = client.status().expect("status should answer");
    let dns = status.dns.expect("daemon should report hosted DNS");
    assert_eq!(
        dns.upstream_path,
        DnsUpstreamPath::Direct,
        "CloseTun must revert DNS to Direct"
    );
    assert_eq!(dns.config, config, "revert keeps the applied config");

    let response =
        query_hosted_dns_udp(dns.listen_addr, &build_dns_query(0xD004, "example.test")).await;
    assert_good_dns_response(&response, 0xD004);
    assert_eq!(
        socks.connections.load(Ordering::SeqCst),
        1,
        "after revert, queries must bypass the SOCKS5 proxy again"
    );
    assert!(
        plain.udp_queries.load(Ordering::SeqCst) >= 1,
        "after revert, queries should go direct over UDP"
    );

    drop(client);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn client_disconnect_after_set_dns_and_open_tun_reverts_dns_to_direct() {
    let dir = TempDir::new("dns-disconnect-revert");
    let socket_path = dir.join("netd.sock");
    let plain = spawn_plain_dns_mock().await;
    let socks = spawn_socks5_mock().await;
    let config = plain_dns_config();
    let daemon = spawn_daemon_with_dns(
        &socket_path,
        current_uid(),
        None,
        "127.0.0.1:0".parse().expect("dns listen parses"),
        config.clone(),
        dns_options_for(&plain),
    )
    .await;

    let mut client = connect_client(&socket_path);
    let fd = client
        .open_tun(&TunSetupConfig::default())
        .expect("open_tun should succeed");
    drop(fd);
    client
        .set_dns(&config, DnsUpstreamPath::Socks5(socks.addr))
        .expect("set_dns to SOCKS5 should succeed");
    let dns_listen = client
        .status()
        .expect("status should answer")
        .dns
        .expect("dns snapshot")
        .listen_addr;
    let response = query_hosted_dns_udp(dns_listen, &build_dns_query(0xD005, "example.test")).await;
    assert_good_dns_response(&response, 0xD005);
    assert_eq!(socks.connections.load(Ordering::SeqCst), 1);

    // Disconnect without CloseTun: the daemon must notice EOF,
    // roll the TUN back, and revert DNS to Direct on its own.
    drop(client);
    let dns = wait_for_dns_path(&socket_path, DnsUpstreamPath::Direct).await;
    assert_eq!(dns.listen_addr, dns_listen, "revert must not rebind DNS");

    let response = query_hosted_dns_udp(dns_listen, &build_dns_query(0xD006, "example.test")).await;
    assert_good_dns_response(&response, 0xD006);
    assert_eq!(
        socks.connections.load(Ordering::SeqCst),
        1,
        "after disconnect revert, queries must bypass SOCKS5"
    );
    assert!(
        daemon.mock.active_config().is_none(),
        "disconnect must also roll the TUN back"
    );

    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unauthorized_uid_is_rejected_on_set_dns() {
    let dir = TempDir::new("dns-unauthorized");
    let socket_path = dir.join("netd.sock");
    let plain = spawn_plain_dns_mock().await;
    let socks = spawn_socks5_mock().await;
    let config = plain_dns_config();
    // The unauthorized client cannot ask Status for the bound
    // address, so pin a currently-free loopback port instead.
    let dns_listen = free_loopback_udp_addr().await;
    let wrong_uid = current_uid().checked_add(1).expect("uid overflow");
    let daemon = spawn_daemon_with_dns(
        &socket_path,
        wrong_uid,
        Some(current_gid()),
        dns_listen,
        config.clone(),
        dns_options_for(&plain),
    )
    .await;

    let mut client = connect_client(&socket_path);
    match client.set_dns(&config, DnsUpstreamPath::Socks5(socks.addr)) {
        Err(NetdError::Daemon { code, .. }) => {
            assert_eq!(code, "unauthorized", "SetDns should be unauthorized");
        }
        other => panic!("unauthorized SetDns should be rejected, got {other:?}"),
    }

    // The rejected request never reached the DNS server: it
    // still answers Direct and the proxy was never contacted.
    let response = query_hosted_dns_udp(dns_listen, &build_dns_query(0xD007, "example.test")).await;
    assert_good_dns_response(&response, 0xD007);
    assert_eq!(socks.connections.load(Ordering::SeqCst), 0);

    drop(client);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn set_dns_without_dns_hosting_is_rejected() {
    let dir = TempDir::new("dns-not-enabled");
    let socket_path = dir.join("netd.sock");
    let daemon = spawn_daemon(&socket_path, current_uid()).await;

    let mut client = connect_client(&socket_path);
    let status = client.status().expect("status should answer");
    assert_eq!(status.dns, None, "no DNS hosting should report no DNS");

    match client.set_dns(&plain_dns_config(), DnsUpstreamPath::Direct) {
        Err(NetdError::Daemon { code, .. }) => {
            assert_eq!(
                code, "dns_not_enabled",
                "SetDns without hosting should be dns_not_enabled"
            );
        }
        other => panic!("SetDns without hosting should be rejected, got {other:?}"),
    }

    drop(client);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn set_dns_with_invalid_config_is_rejected_and_keeps_running_config() {
    let dir = TempDir::new("dns-invalid-config");
    let socket_path = dir.join("netd.sock");
    let plain = spawn_plain_dns_mock().await;
    let socks = spawn_socks5_mock().await;
    let config = plain_dns_config();
    let daemon = spawn_daemon_with_dns(
        &socket_path,
        current_uid(),
        None,
        "127.0.0.1:0".parse().expect("dns listen parses"),
        config.clone(),
        dns_options_for(&plain),
    )
    .await;

    let mut client = connect_client(&socket_path);

    // System mode is rejected by the DNS server's validation.
    match client.set_dns(&DnsConfig::default(), DnsUpstreamPath::Direct) {
        Err(NetdError::Daemon { code, .. }) => {
            assert_eq!(
                code, "invalid_config",
                "System mode should be invalid_config"
            );
        }
        other => panic!("System-mode SetDns should be rejected, got {other:?}"),
    }

    // DoQ cannot traverse SOCKS5 CONNECT.
    let mut doq_config = plain_dns_config();
    doq_config.mode = DnsMode::DoQ;
    match client.set_dns(&doq_config, DnsUpstreamPath::Socks5(socks.addr)) {
        Err(NetdError::Daemon { code, .. }) => {
            assert_eq!(
                code, "invalid_config",
                "DoQ over SOCKS5 should be invalid_config"
            );
        }
        other => panic!("DoQ-over-SOCKS5 SetDns should be rejected, got {other:?}"),
    }

    // Neither rejection disturbed the running configuration.
    let status = client.status().expect("status should answer");
    let dns = status.dns.expect("daemon should report hosted DNS");
    assert_eq!(dns.config, config);
    assert_eq!(dns.upstream_path, DnsUpstreamPath::Direct);
    let response =
        query_hosted_dns_udp(dns.listen_addr, &build_dns_query(0xD008, "example.test")).await;
    assert_good_dns_response(&response, 0xD008);
    assert_eq!(socks.connections.load(Ordering::SeqCst), 0);

    drop(client);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn clean_daemon_shutdown_stops_hosted_dns_server() {
    let dir = TempDir::new("dns-shutdown");
    let socket_path = dir.join("netd.sock");
    let plain = spawn_plain_dns_mock().await;
    let daemon = spawn_daemon_with_dns(
        &socket_path,
        current_uid(),
        None,
        "127.0.0.1:0".parse().expect("dns listen parses"),
        plain_dns_config(),
        dns_options_for(&plain),
    )
    .await;

    let mut client = connect_client(&socket_path);
    let dns_listen = client
        .status()
        .expect("status should answer")
        .dns
        .expect("dns snapshot")
        .listen_addr;
    let response = query_hosted_dns_udp(dns_listen, &build_dns_query(0xD009, "example.test")).await;
    assert_good_dns_response(&response, 0xD009);
    drop(client);

    daemon.stop().await;

    // stop() returns only after the DNS task was awaited, so the
    // listener is gone and queries go unanswered.
    assert_hosted_dns_silent(dns_listen, &build_dns_query(0xD00A, "example.test")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn socks_owner_disconnect_reverts_dns_without_touching_tun() {
    let dir = TempDir::new("dns-socks-owner-disconnect");
    let socket_path = dir.join("netd.sock");
    let plain = spawn_plain_dns_mock().await;
    let socks = spawn_socks5_mock().await;
    let config = plain_dns_config();
    let daemon = spawn_daemon_with_dns(
        &socket_path,
        current_uid(),
        None,
        "127.0.0.1:0".parse().expect("dns listen parses"),
        config.clone(),
        dns_options_for(&plain),
    )
    .await;

    // One connection owns the TUN; a second one applies the
    // SOCKS5 DNS path. The two triggers are distinct: dropping
    // the second must revert DNS but leave the TUN (and its
    // owner) completely alone.
    let mut tun_owner = connect_client(&socket_path);
    let fd = tun_owner
        .open_tun(&TunSetupConfig::default())
        .expect("open_tun should succeed");
    drop(fd);

    let mut dns_client = connect_client(&socket_path);
    dns_client
        .set_dns(&config, DnsUpstreamPath::Socks5(socks.addr))
        .expect("set_dns to SOCKS5 should succeed");
    let dns_listen = dns_client
        .status()
        .expect("status should answer")
        .dns
        .expect("dns snapshot")
        .listen_addr;
    let response = query_hosted_dns_udp(dns_listen, &build_dns_query(0xD00B, "example.test")).await;
    assert_good_dns_response(&response, 0xD00B);
    assert_eq!(socks.connections.load(Ordering::SeqCst), 1);

    drop(dns_client);
    let dns = wait_for_dns_path(&socket_path, DnsUpstreamPath::Direct).await;
    assert_eq!(dns.listen_addr, dns_listen, "revert must not rebind DNS");
    assert!(
        daemon.mock.active_config().is_some(),
        "dropping the DNS-setting connection must not tear down another client's TUN"
    );

    let response = query_hosted_dns_udp(dns_listen, &build_dns_query(0xD00C, "example.test")).await;
    assert_good_dns_response(&response, 0xD00C);
    assert_eq!(
        socks.connections.load(Ordering::SeqCst),
        1,
        "after the revert, queries must bypass SOCKS5 again"
    );

    // The TUN owner is unaffected and can still close cleanly.
    tun_owner
        .close_tun()
        .expect("tun owner close should succeed");
    drop(tun_owner);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_dns_upstream_is_fwmarked_while_tun_captures_default_route() {
    let dir = TempDir::new("dns-direct-fwmark");
    let socket_path = dir.join("netd.sock");
    let plain = spawn_plain_dns_mock().await;
    let config = plain_dns_config();
    let daemon = spawn_daemon_with_dns(
        &socket_path,
        current_uid(),
        None,
        "127.0.0.1:0".parse().expect("dns listen parses"),
        config,
        dns_options_for(&plain),
    )
    .await;

    let mut client = connect_client(&socket_path);
    let tun_config = TunSetupConfig::default();
    assert!(tun_config.install_default_route);
    let fd = client
        .open_tun(&tun_config)
        .expect("open_tun should succeed");
    drop(fd);
    assert!(
        daemon.mock.protected_marks().is_empty(),
        "no DNS socket should be marked before the first query"
    );

    // Still Direct (no SetDns): the hook's stated purpose is to
    // stamp this UDP upstream socket so the lookup bypasses the
    // tunnel instead of looping into it.
    let dns_listen = client
        .status()
        .expect("status should answer")
        .dns
        .expect("dns snapshot")
        .listen_addr;
    let response = query_hosted_dns_udp(dns_listen, &build_dns_query(0xD00D, "example.test")).await;
    assert_good_dns_response(&response, 0xD00D);
    assert!(
        plain.udp_queries.load(Ordering::SeqCst) >= 1,
        "the Direct query should reach the mock upstream"
    );
    assert_eq!(
        daemon.mock.protected_marks(),
        vec![tun_config.fwmark],
        "the Direct UDP upstream socket should be stamped with the TUN fwmark"
    );

    // After CloseTun the mark cell is cleared: the next Direct
    // query goes out unmarked and records no new mark.
    client.close_tun().expect("close_tun should succeed");
    let response = query_hosted_dns_udp(dns_listen, &build_dns_query(0xD00E, "example.test")).await;
    assert_good_dns_response(&response, 0xD00E);
    assert_eq!(
        daemon.mock.protected_marks(),
        vec![tun_config.fwmark],
        "no socket should be marked after CloseTun"
    );

    drop(client);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_bind_failure_is_loud_and_never_binds_the_control_socket() {
    let dir = TempDir::new("dns-bind-failure");
    let plain = spawn_plain_dns_mock().await;

    // (a) The requested DNS address is already taken.
    let blocker = std::net::UdpSocket::bind("127.0.0.1:0").expect("blocker should bind");
    let taken: SocketAddr = blocker.local_addr().expect("blocker addr");
    let socket_path = dir.join("netd.sock");
    let (mut daemon, _mock) = NetdDaemon::with_mock_backend(&socket_path, current_uid());
    daemon.set_dns_hosting(taken, plain_dns_config(), dns_options_for(&plain));
    let (_tx, rx) = watch::channel(false);
    let error = timeout(TEST_TIMEOUT, daemon.run(rx))
        .await
        .expect("run should return promptly")
        .expect_err("occupied DNS address should fail startup");
    assert!(
        matches!(error, NetdDaemonError::DnsBind { .. }),
        "expected DnsBind, got {error:?}"
    );
    assert!(
        !socket_path.exists(),
        "DNS binds first: the control socket must never appear on DNS failure"
    );
    drop(blocker);

    // (b) The initial config is invalid (System mode cannot bind).
    let socket_path = dir.join("netd2.sock");
    let (mut daemon, _mock) = NetdDaemon::with_mock_backend(&socket_path, current_uid());
    daemon.set_dns_hosting(
        "127.0.0.1:0".parse().expect("dns listen parses"),
        DnsConfig::default(),
        dns_options_for(&plain),
    );
    let (_tx, rx) = watch::channel(false);
    let error = timeout(TEST_TIMEOUT, daemon.run(rx))
        .await
        .expect("run should return promptly")
        .expect_err("System-mode initial config should fail startup");
    assert!(
        matches!(error, NetdDaemonError::DnsBind { .. }),
        "expected DnsBind, got {error:?}"
    );
    assert!(!socket_path.exists());

    // (c) The control socket cannot bind (regular file at the
    // path): the already-started DNS server must be stopped
    // again, releasing its address.
    let socket_path = dir.join("netd3.sock");
    fs::write(&socket_path, b"precious").expect("regular file fixture should write");
    let dns_listen = free_loopback_udp_addr().await;
    let (mut daemon, _mock) = NetdDaemon::with_mock_backend(&socket_path, current_uid());
    daemon.set_dns_hosting(dns_listen, plain_dns_config(), dns_options_for(&plain));
    let (_tx, rx) = watch::channel(false);
    let error = timeout(TEST_TIMEOUT, daemon.run(rx))
        .await
        .expect("run should return promptly")
        .expect_err("non-socket control path should fail startup");
    assert!(
        matches!(error, NetdDaemonError::RefusingNonSocket { .. }),
        "expected RefusingNonSocket, got {error:?}"
    );
    let rebound = std::net::UdpSocket::bind(dns_listen)
        .expect("DNS address should be released after startup failure");
    drop(rebound);
    assert_eq!(
        fs::read(&socket_path).expect("regular file should survive"),
        b"precious",
        "regular file must not be removed on startup failure"
    );
}
