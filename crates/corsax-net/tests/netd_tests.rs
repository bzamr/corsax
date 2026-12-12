//! Client-side integration tests for the `corsax-netd` IPC client.
//!
//! A fake daemon on a temporary Unix socket (a std thread speaking
//! the shared framing helpers) exercises `NetdClient` without the
//! real daemon or any privilege: descriptor handoff on `OpenTun`,
//! daemon error mapping, missing-descriptor protocol errors, and a
//! daemon that simply goes away.

use std::env;
use std::fs::{self, File};
use std::io::Write as _;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::id;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use corsax_net::{
    NetdClient, NetdError, NetdRequest, NetdResponse, TunSetupConfig, decode_frame, encode_frame,
    recv_message, send_message,
};

/// Counter keeping parallel test directories unique.
static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Builds a unique temporary socket path (parent must exist).
fn temp_socket_path(test_name: &str) -> PathBuf {
    let ordinal = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = env::temp_dir().join(format!("corsax-net-test-{test_name}-{}-{ordinal}", id()));
    fs::create_dir_all(&dir).expect("temporary test directory should be creatable");
    dir.join("netd.sock")
}

/// Removes the temporary socket directory for `path`.
fn cleanup(path: &Path) {
    if let Some(parent) = path.parent() {
        match fs::remove_dir_all(parent) {
            Ok(()) | Err(_) => {}
        }
    }
}

/// Binds a one-shot fake daemon listener; the returned thread runs
/// `handler` for the first accepted connection.
fn spawn_fake_daemon<F>(socket_path: &PathBuf, handler: F) -> thread::JoinHandle<()>
where
    F: FnOnce(UnixStream) + Send + 'static,
{
    let listener = UnixListener::bind(socket_path).expect("fake daemon should bind");
    thread::spawn(move || {
        let (stream, _peer) = listener.accept().expect("fake daemon should accept");
        handler(stream);
    })
}

/// Reads exactly one request frame from the fake daemon's client.
fn read_request(stream: &UnixStream) -> NetdRequest {
    let (payload, _fds) = recv_message(stream).expect("request should arrive");
    decode_frame(&payload).expect("request should decode")
}

/// Sends one response frame (optionally with a descriptor).
fn write_response(stream: &UnixStream, response: &NetdResponse, file: Option<&File>) {
    let frame = encode_frame(response).expect("response should encode");
    send_message(stream, &frame, file.map(AsFd::as_fd)).expect("response should send");
}

#[test]
fn open_tun_receives_the_passed_descriptor() {
    let socket_path = temp_socket_path("open-tun");
    let server = spawn_fake_daemon(&socket_path, |stream| {
        let request = read_request(&stream);
        assert!(
            matches!(request, NetdRequest::OpenTun { .. }),
            "fake daemon should receive OpenTun, got {request:?}"
        );
        // /dev/null stands in for the TUN device descriptor.
        let file = File::open("/dev/null").expect("/dev/null should open");
        write_response(
            &stream,
            &NetdResponse::TunOpened {
                interface_name: "corsax-tun".to_owned(),
            },
            Some(&file),
        );
    });

    let mut client = NetdClient::connect(&socket_path).expect("client should connect");
    let fd = client
        .open_tun(&TunSetupConfig::default())
        .expect("open_tun should return the passed descriptor");
    // The descriptor is live and dup-able (an owned, valid fd).
    let dup = fd
        .as_fd()
        .try_clone_to_owned()
        .expect("passed descriptor should be dup-able");
    drop(dup);
    drop(fd);
    drop(client);
    server.join().expect("fake daemon thread should finish");
    cleanup(&socket_path);
}

#[test]
fn open_tun_without_a_descriptor_is_a_protocol_error() {
    let socket_path = temp_socket_path("open-tun-nofd");
    let server = spawn_fake_daemon(&socket_path, |stream| {
        let _request = read_request(&stream);
        write_response(
            &stream,
            &NetdResponse::TunOpened {
                interface_name: "corsax-tun".to_owned(),
            },
            None,
        );
    });

    let mut client = NetdClient::connect(&socket_path).expect("client should connect");
    match client.open_tun(&TunSetupConfig::default()) {
        Err(NetdError::Protocol { .. }) => {}
        other => panic!("descriptor-less TunOpened should be a protocol error, got {other:?}"),
    }
    drop(client);
    server.join().expect("fake daemon thread should finish");
    cleanup(&socket_path);
}

#[test]
fn daemon_error_responses_map_to_daemon_errors_for_every_method() {
    let socket_path = temp_socket_path("daemon-error");
    let server = spawn_fake_daemon(&socket_path, |stream| {
        for _ in 0..3 {
            let _request = read_request(&stream);
            write_response(
                &stream,
                &NetdResponse::Error {
                    code: "unauthorized".to_owned(),
                    message: "peer uid 9999 is not authorized".to_owned(),
                },
                None,
            );
        }
    });

    let mut client = NetdClient::connect(&socket_path).expect("client should connect");
    for operation in ["status", "close_tun", "protect_socket"] {
        let result = match operation {
            "status" => client.status().map(|_| ()),
            "close_tun" => client.close_tun(),
            _ => {
                let (socket_a, _socket_b) =
                    UnixStream::pair().expect("socketpair should be creatable");
                client.protect_socket(&socket_a, 0xCA05)
            }
        };
        match result {
            Err(NetdError::Daemon { code, message }) => {
                assert_eq!(code, "unauthorized", "{operation} error code");
                assert!(message.contains("9999"), "{operation} message: {message}");
            }
            other => panic!("{operation} should map the daemon error, got {other:?}"),
        }
    }
    drop(client);
    server.join().expect("fake daemon thread should finish");
    cleanup(&socket_path);
}

#[test]
fn daemon_closing_without_answering_is_a_protocol_error() {
    let socket_path = temp_socket_path("daemon-close");
    let server = spawn_fake_daemon(&socket_path, |stream| {
        let (payload, _fds) = recv_message(&stream).expect("request should arrive");
        assert!(!payload.is_empty(), "request frame should be non-empty");
        // Close without answering.
        drop(stream);
    });

    let mut client = NetdClient::connect(&socket_path).expect("client should connect");
    // Shorten the wait: after the peer closes, the client sees EOF
    // immediately rather than its 30s response timeout.
    match client.status() {
        Err(NetdError::Protocol { .. }) => {}
        other => panic!("silent close should be a protocol error, got {other:?}"),
    }
    drop(client);
    server.join().expect("fake daemon thread should finish");
    cleanup(&socket_path);
}

#[test]
fn protocol_failure_breaks_the_client_until_reconnect() {
    let socket_path = temp_socket_path("broken-client");
    let server = spawn_fake_daemon(&socket_path, |mut stream| {
        let _request = read_request(&stream);
        // Answer with bytes that are not a frame at all.
        stream
            .write_all(b"garbage, not a frame")
            .expect("garbage should be writable");
        // A broken client must not send a second request: prove it
        // by observing silence (bounded wait) after the garbage.
        stream
            .set_read_timeout(Some(Duration::from_millis(700)))
            .expect("read timeout should apply");
        if let Ok((payload, _fds)) = recv_message(&stream) {
            assert!(payload.is_empty(), "broken client sent a follow-up frame");
        }
    });

    let mut client = NetdClient::connect(&socket_path).expect("client should connect");
    match client.status() {
        Err(NetdError::Protocol { .. }) => {}
        other => panic!("garbage response should be a protocol error, got {other:?}"),
    }
    assert!(client.is_broken(), "client should mark itself broken");
    match client.status() {
        Err(NetdError::Protocol { reason }) => {
            assert!(
                reason.contains("unusable"),
                "broken client should refuse with reconnect guidance, got {reason:?}"
            );
        }
        other => panic!("broken client should refuse further requests, got {other:?}"),
    }
    drop(client);
    server.join().expect("fake daemon thread should finish");
    cleanup(&socket_path);
}

#[test]
fn open_tun_with_a_mismatched_interface_name_is_a_protocol_error() {
    let socket_path = temp_socket_path("open-tun-wrong-name");
    let server = spawn_fake_daemon(&socket_path, |stream| {
        let _request = read_request(&stream);
        let file = File::open("/dev/null").expect("/dev/null should open");
        write_response(
            &stream,
            &NetdResponse::TunOpened {
                interface_name: "someone-elses-tun".to_owned(),
            },
            Some(&file),
        );
    });

    let mut client = NetdClient::connect(&socket_path).expect("client should connect");
    match client.open_tun(&TunSetupConfig::default()) {
        Err(NetdError::Protocol { .. }) => {}
        other => panic!("mismatched interface should be a protocol error, got {other:?}"),
    }
    assert!(client.is_broken(), "client should mark itself broken");
    drop(client);
    server.join().expect("fake daemon thread should finish");
    cleanup(&socket_path);
}

#[test]
fn received_descriptors_have_cloexec_set() {
    let (sender, receiver) = UnixStream::pair().expect("socketpair should be creatable");
    let file = File::open("/dev/null").expect("/dev/null should open");
    let frame = encode_frame(&NetdRequest::Status).expect("status frame should encode");
    send_message(&sender, &frame, Some(file.as_fd())).expect("send should succeed");

    let (_payload, fds) = recv_message(&receiver).expect("receive should succeed");
    assert_eq!(fds.len(), 1, "exactly one descriptor should arrive");
    let fdinfo = fs::read_to_string(format!("/proc/self/fdinfo/{}", fds[0].as_raw_fd()))
        .expect("fdinfo should be readable");
    let flags_line = fdinfo
        .lines()
        .find(|line| line.starts_with("flags:"))
        .expect("fdinfo should carry flags");
    let flags = u32::from_str_radix(
        flags_line.split_whitespace().nth(1).expect("flags value"),
        8,
    )
    .expect("flags should be octal");
    assert_ne!(
        flags & 0o2_000_000,
        0,
        "received descriptor must have O_CLOEXEC set, flags={flags:o}"
    );
}

#[test]
fn empty_frames_are_refused_before_sending() {
    // A zero-length sendmsg would silently drop the ancillary
    // descriptor, so send_message refuses empty frames outright
    // (and the receiver therefore never sees descriptors attached
    // to an empty message; recv_message still drains ancillary
    // data before its EOF check as a belt-and-braces guard).
    let (sender, _receiver) = UnixStream::pair().expect("socketpair should be creatable");
    let file = File::open("/dev/null").expect("/dev/null should open");
    match send_message(&sender, &[], Some(file.as_fd())) {
        Err(NetdError::Protocol { .. }) => {}
        other => panic!("empty frame should be refused, got {other:?}"),
    }
    match send_message(&sender, &[], None) {
        Err(NetdError::Protocol { .. }) => {}
        other => panic!("empty frame should be refused, got {other:?}"),
    }
}

#[test]
fn more_passed_descriptors_than_the_buffer_holds_truncate() {
    // recv_message stages control space for exactly one descriptor;
    // eight passed descriptors overflow it far past the alignment
    // rounding and must surface as CTRUNC rather than being
    // silently half-received.
    let (sender, receiver) = UnixStream::pair().expect("socketpair should be creatable");
    let file = File::open("/dev/null").expect("/dev/null should open");
    let fds = [
        file.as_fd(),
        file.as_fd(),
        file.as_fd(),
        file.as_fd(),
        file.as_fd(),
        file.as_fd(),
        file.as_fd(),
        file.as_fd(),
    ];
    let mut control_space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
    let mut control = rustix::net::SendAncillaryBuffer::new(&mut control_space);
    assert!(
        control.push(rustix::net::SendAncillaryMessage::ScmRights(&fds)),
        "ancillary staging should succeed"
    );
    let frame = encode_frame(&NetdRequest::Status).expect("status frame should encode");
    let iov = [rustix::io::IoSlice::new(&frame)];
    rustix::net::sendmsg(&sender, &iov, &mut control, rustix::net::SendFlags::empty())
        .expect("raw sendmsg should succeed");

    match recv_message(&receiver) {
        Err(NetdError::Protocol { .. }) => {}
        other => panic!("eight descriptors should truncate, got {other:?}"),
    }
}

#[test]
fn oversized_frame_is_rejected_without_buffering_it_whole() {
    let (mut sender, receiver) = UnixStream::pair().expect("socketpair should be creatable");
    let oversized = vec![b'x'; corsax_net::MAX_IPC_MESSAGE_BYTES + 1024];
    sender
        .write_all(&oversized)
        .expect("oversized fixture should be writable");
    match recv_message(&receiver) {
        Err(NetdError::Protocol { .. }) => {}
        other => panic!("oversized frame should be rejected, got {other:?}"),
    }
}

#[test]
fn connecting_to_a_missing_socket_reports_the_path() {
    let socket_path = temp_socket_path("missing");
    cleanup(&socket_path);
    match NetdClient::connect(&socket_path) {
        Err(NetdError::Connect { path, .. }) => {
            assert_eq!(path, socket_path, "error should name the socket path");
        }
        other => panic!("missing socket should be a connect error, got {other:?}"),
    }
}
