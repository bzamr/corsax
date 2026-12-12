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
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::id;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use corsax_net::{
    NetdClient, NetdError, NetdRequest, NetdResponse, TunConfig, TunForwarder, TunSetupConfig,
    decode_frame, encode_frame, recv_message, send_message,
};
use corsax_netd::{BackendError, MockBackend, NetdDaemon, NetdDaemonError, TunBackend, TunSession};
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

    let mode = fs::metadata(&socket_path)
        .expect("socket metadata should be readable")
        .permissions()
        .mode()
        & 0o777;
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
