use std::env;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use corsax_netd::send_fd;

use super::*;

fn temp_socket(name: &str) -> std::path::PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let index = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = env::temp_dir().join(format!(
        "corsax-tunnel-test-{}-{index}-{name}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

fn pipe_read_fd() -> OwnedFd {
    let mut fds = [0_i32; 2];
    // SAFETY: `fds` has room for the two descriptors written by pipe(2).
    let result = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(
        result,
        0,
        "pipe failed: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: pipe returned two open, owned descriptors.
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: pipe returned two open, owned descriptors.
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    drop(write_fd);
    read_fd
}

fn serve_ok(
    path: &Path,
    request_slot: Arc<std::sync::Mutex<Option<Request>>>,
) -> thread::JoinHandle<()> {
    let listener = UnixListener::bind(path).expect("bind fake netd");
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let request = Request::read_from(&mut stream).expect("read request");
        *request_slot.lock().expect("request lock poisoned") = Some(request);
        Response::Ok.write_to(&mut stream).expect("write response");
        let fd = pipe_read_fd();
        send_fd(&stream, fd.as_raw_fd()).expect("send fd");
        // Keep the connection open until the client closes it.
        let mut byte = [0_u8; 1];
        loop {
            match stream.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => panic!("client unexpectedly wrote to netd stream"),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    })
}

#[test]
fn builds_cgroup_v2_create_tun_request() {
    let request = build_create_tun_request(4321).expect("valid request");
    assert_eq!(request.command, RequestCommand::CreateTun);
    assert_eq!(request.table_id.get(), 520);
    assert_eq!(request.bypass_mark.get(), 0x00c0_ffee);
    assert_eq!(request.ifname.as_str(), "corsax0");
    assert_eq!(request.priorities.high.get(), 1000);
    assert_eq!(request.priorities.mid.get(), 1001);
    assert_eq!(request.priorities.low.get(), 1002);
    assert_eq!(request.tun_prefix.addr(), Ipv4Addr::new(10, 20, 30, 1));
    assert_eq!(request.tun_prefix.prefix_len().get(), 24);
    assert_eq!(
        request.bypass,
        BypassSelector::cgroup_v2(4321).expect("valid selector")
    );
}

#[test]
fn rejects_zero_plugin_pid_in_request() {
    let error = build_create_tun_request(0).expect_err("zero pid must be rejected");
    assert!(error.contains("plugin pid"), "{error}");
}

#[test]
fn open_tun_sends_request_and_receives_fd() {
    let path = temp_socket("ok");
    let request_slot = Arc::new(std::sync::Mutex::new(None));
    let server = serve_ok(&path, Arc::clone(&request_slot));

    let (stream, fd) = open_tun(&path, 9876).expect("open tun");
    let request = request_slot
        .lock()
        .expect("request lock poisoned")
        .clone()
        .expect("server recorded a request");
    assert_eq!(
        request.bypass,
        BypassSelector::cgroup_v2(9876).expect("valid selector")
    );
    // SAFETY: `fd` is an open owned descriptor and F_GETFD only inspects it.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    assert!(
        flags >= 0,
        "received fd must be valid: {}",
        std::io::Error::last_os_error()
    );

    drop(stream);
    drop(fd);
    server.join().expect("server thread exits on EOF");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn system_failure_hint_points_to_netd_logs() {
    let message = describe_response_error(ResponseErrorCode::SystemFailure);
    assert!(message.contains("corsax-netd"), "{message}");
    assert!(message.contains("logs"), "{message}");
}

#[test]
fn open_tun_reports_netd_error_response() {
    let path = temp_socket("busy");
    let listener = UnixListener::bind(&path).expect("bind fake netd");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let _ = Request::read_from(&mut stream).expect("read request");
        let error = Response::Error(ResponseErrorCode::Busy);
        error.write_to(&mut stream).expect("write error response");
    });

    let error = open_tun(&path, 1234).expect_err("busy response must fail");
    assert!(error.detail.contains("corsax-netd"), "{error}");
    assert!(
        error
            .detail
            .contains("another tunnel session is already active"),
        "{error}"
    );
    server.join().expect("server thread");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn open_tun_missing_socket_reports_clear_error() {
    let path = temp_socket("missing");
    let error = open_tun(&path, 1234).expect_err("missing socket must fail");
    assert!(
        error.detail.contains("corsax-netd is not running"),
        "{error}"
    );
    assert!(
        error.detail.contains(&path.display().to_string()),
        "{error}"
    );
    let structured = error.netd_connection.expect("structured missing error");
    assert_eq!(structured.kind, std::io::ErrorKind::NotFound);
    assert!(structured.is_unavailable());
}

#[test]
fn open_tun_refused_socket_reports_clear_error() {
    let path = temp_socket("refused");
    let listener = UnixListener::bind(&path).expect("bind temporary socket");
    drop(listener);

    let error = open_tun(&path, 1234).expect_err("refused socket must fail");
    assert!(
        error.detail.contains("corsax-netd is not running"),
        "{error}"
    );
    assert!(
        error.detail.contains(&path.display().to_string()),
        "{error}"
    );
    let structured = error.netd_connection.expect("structured refused error");
    assert_eq!(structured.kind, std::io::ErrorKind::ConnectionRefused);
    assert!(structured.is_unavailable());
    let _ = std::fs::remove_file(&path);
}

#[derive(Debug)]
struct OrderRecordingDataPlane {
    peer: UnixStream,
    stream_open_during_shutdown: Arc<AtomicBool>,
    shutdown_started: Arc<AtomicBool>,
}

impl DataPlane for OrderRecordingDataPlane {
    fn shutdown(mut self: Box<Self>) {
        self.peer
            .set_nonblocking(true)
            .expect("set fake peer nonblocking");
        let mut byte = [0_u8; 1];
        let open = matches!(
            self.peer.read(&mut byte),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        );
        self.stream_open_during_shutdown
            .store(open, Ordering::SeqCst);
        self.shutdown_started.store(true, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn session_shuts_down_data_plane_before_closing_netd_stream() {
    let (client, server_peer) = UnixStream::pair().expect("create socket pair");
    let stream_open_during_shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_started = Arc::new(AtomicBool::new(false));
    let session = TunnelSession {
        data_plane: Box::new(OrderRecordingDataPlane {
            peer: server_peer.try_clone().expect("clone socket pair"),
            stream_open_during_shutdown: Arc::clone(&stream_open_during_shutdown),
            shutdown_started: Arc::clone(&shutdown_started),
        }),
        netd_stream: client,
    };

    session.shutdown();

    assert!(shutdown_started.load(Ordering::SeqCst));
    assert!(
        stream_open_during_shutdown.load(Ordering::SeqCst),
        "netd stream must stay open while the data plane shuts down"
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut peer = server_peer;
    peer.set_nonblocking(true).expect("set peer nonblocking");
    let mut byte = [0_u8; 1];
    loop {
        match peer.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => panic!("unexpected data on socket pair"),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "netd stream did not close after shutdown"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("read failed: {error}"),
        }
    }
}
