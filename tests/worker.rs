#![cfg(unix)]

mod common;

// Include the private worker modules in this test crate so their shutdown API
// can be exercised without making application-internal types public.
#[path = "../src/connection.rs"]
mod connection;
#[cfg(target_os = "linux")]
#[path = "../src/forwarder/mod.rs"]
mod forwarder;
#[path = "../src/mode.rs"]
mod mode;
#[cfg(target_os = "linux")]
#[path = "../src/tunnel/mod.rs"]
mod tunnel;

use std::fs;
use std::path::PathBuf;
use std::process::Command as ProcessCommand;
use std::thread;
use std::time::{Duration, Instant};

use common::{PluginFixture, read_trimmed};
use connection::{Command, ConnectionStatus, WorkerEvent, WorkerHandle};
use mode::RouteMode;
use serde_json::{Value, json};

fn wait_for_event(
    worker: &WorkerHandle,
    predicate: impl Fn(&WorkerEvent) -> bool,
    timeout: Duration,
) -> WorkerEvent {
    let deadline = Instant::now() + timeout;
    loop {
        for event in worker.drain_events() {
            if predicate(&event) {
                return event;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for worker event"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_status(worker: &WorkerHandle, expected: ConnectionStatus) {
    let event = wait_for_event(
        worker,
        |event| {
            matches!(
                event,
                WorkerEvent::Status { status, .. } if *status == expected
            )
        },
        Duration::from_secs(15),
    );
    if let WorkerEvent::Status { status, .. } = event {
        assert_eq!(status.label(), expected.label());
    }
}

fn process_exists(pid: u32) -> bool {
    ProcessCommand::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[test]
fn quit_stops_plugin_and_removes_socket() {
    let fixture = PluginFixture::dummy(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    }));
    let mut worker = WorkerHandle::spawn(Some(fixture.path().to_path_buf()));
    worker.send(Command::Connect).expect("send connect");
    wait_for_status(&worker, ConnectionStatus::Connected);
    worker.send(Command::Disconnect).expect("send disconnect");
    wait_for_status(&worker, ConnectionStatus::Disconnected);
    worker.send(Command::Connect).expect("send reconnect");
    wait_for_status(&worker, ConnectionStatus::Connected);

    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");
    assert!(socket_path.exists(), "socket should exist while connected");
    assert!(process_exists(pid), "plugin should be running");

    worker.send(Command::Quit).expect("send quit");
    wait_for_event(
        &worker,
        |event| matches!(event, WorkerEvent::QuitComplete),
        Duration::from_secs(8),
    );
    worker.join();

    assert!(!socket_path.exists(), "quit must remove the UDS socket");
    assert!(!process_exists(pid), "quit must reap the plugin process");
}

#[test]
fn start_receives_configured_object() {
    let fixture = PluginFixture::dummy(json!({
        "start_config_file": "start-config.json",
    }));
    let config = json!({
        "ovpn_path": "/tmp/profile.ovpn",
        "keyring_key": "vpn-primary",
        "dns_servers": ["1.1.1.1"],
    })
    .as_object()
    .expect("config object")
    .clone();
    let mut worker = WorkerHandle::spawn_with_config(Some(fixture.path().to_path_buf()), config);
    worker.send(Command::Connect).expect("send connect");
    wait_for_status(&worker, ConnectionStatus::Connected);

    let received =
        fs::read(fixture.path().join("start-config.json")).expect("read captured start config");
    let received: Value = serde_json::from_slice(&received).expect("captured config is JSON");
    assert_eq!(
        received,
        json!({
            "ovpn_path": "/tmp/profile.ovpn",
            "keyring_key": "vpn-primary",
            "dns_servers": ["1.1.1.1"],
        })
    );

    worker.send(Command::Quit).expect("send quit");
    wait_for_event(
        &worker,
        |event| matches!(event, WorkerEvent::QuitComplete),
        Duration::from_secs(8),
    );
    worker.join();
}

#[test]
fn start_receives_empty_object_by_default() {
    let fixture = PluginFixture::dummy(json!({
        "start_config_file": "start-config.json",
    }));
    let mut worker = WorkerHandle::spawn(Some(fixture.path().to_path_buf()));
    worker.send(Command::Connect).expect("send connect");
    wait_for_status(&worker, ConnectionStatus::Connected);

    let received =
        fs::read(fixture.path().join("start-config.json")).expect("read captured start config");
    let received: Value = serde_json::from_slice(&received).expect("captured config is JSON");
    assert_eq!(received, json!({}));

    worker.send(Command::Quit).expect("send quit");
    wait_for_event(
        &worker,
        |event| matches!(event, WorkerEvent::QuitComplete),
        Duration::from_secs(8),
    );
    worker.join();
}

#[cfg(target_os = "linux")]
mod tun_worker_tests {
    use std::env;
    use std::io::Read;
    use std::net::SocketAddr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::process::Command as ProcessCommand;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use corsax_netd::{BypassSelector, Request, Response, ResponseErrorCode, send_fd};
    use serde_json::{Map, json};

    use super::{
        Command, ConnectionStatus, PluginFixture, RouteMode, WorkerEvent, WorkerHandle,
        process_exists, read_trimmed, wait_for_event, wait_for_status,
    };
    use crate::tunnel::{DataPlane, ForwarderStart};

    enum FakeNetdReply {
        Ok,
        Error(ResponseErrorCode),
    }

    struct FakeNetd {
        socket_path: PathBuf,
        request: Arc<Mutex<Option<Request>>>,
        closed: Arc<AtomicBool>,
        thread: Option<thread::JoinHandle<()>>,
    }

    impl FakeNetd {
        fn start(name: &str, reply: FakeNetdReply, expect_absent: Option<PathBuf>) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let index = COUNTER.fetch_add(1, Ordering::Relaxed);
            let socket_path = env::temp_dir().join(format!(
                "corsax-worker-netd-{}-{index}-{name}.sock",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&socket_path);
            let listener = UnixListener::bind(&socket_path).expect("bind fake netd socket");
            let request = Arc::new(Mutex::new(None));
            let closed = Arc::new(AtomicBool::new(false));
            let request_slot = Arc::clone(&request);
            let closed_flag = Arc::clone(&closed);
            let thread = thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept netd client");
                let request = Request::read_from(&mut stream).expect("read netd request");
                if let Some(path) = expect_absent {
                    assert!(
                        !path.exists(),
                        "netd received the TUN request after the plugin was started"
                    );
                }
                *request_slot.lock().expect("netd request lock poisoned") = Some(request);
                match reply {
                    FakeNetdReply::Ok => {
                        Response::Ok
                            .write_to(&mut stream)
                            .expect("write netd ok response");
                        let fd = pipe_read_fd();
                        send_fd(&stream, fd.as_raw_fd()).expect("send fake TUN fd");
                        drop(fd);
                    }
                    FakeNetdReply::Error(code) => {
                        Response::Error(code)
                            .write_to(&mut stream)
                            .expect("write netd error response");
                    }
                }
                let mut byte = [0_u8; 1];
                loop {
                    match stream.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => panic!("client unexpectedly wrote to netd stream"),
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
                closed_flag.store(true, Ordering::SeqCst);
            });
            Self {
                socket_path,
                request,
                closed,
                thread: Some(thread),
            }
        }

        fn request(&self) -> Request {
            self.request
                .lock()
                .expect("netd request lock poisoned")
                .clone()
                .expect("fake netd recorded a request")
        }

        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }

        fn wait_closed(&mut self, timeout: Duration) {
            let deadline = Instant::now() + timeout;
            while !self.is_closed() {
                assert!(
                    Instant::now() < deadline,
                    "netd client stream did not close within {timeout:?}"
                );
                thread::sleep(Duration::from_millis(10));
            }
            if let Some(thread) = self.thread.take() {
                thread.join().expect("fake netd thread panicked");
            }
        }
    }

    impl Drop for FakeNetd {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.socket_path);
        }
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

    #[derive(Debug)]
    struct RecordingDataPlane {
        shutdown_called: Arc<AtomicBool>,
        plugin_alive_during_shutdown: Arc<AtomicBool>,
        plugin_pid: u32,
    }

    impl DataPlane for RecordingDataPlane {
        fn shutdown(self: Box<Self>) {
            let alive = process_exists(self.plugin_pid);
            self.plugin_alive_during_shutdown
                .store(alive, Ordering::SeqCst);
            self.shutdown_called.store(true, Ordering::SeqCst);
        }
    }

    struct ForwarderProbe {
        started: Arc<AtomicBool>,
        shutdown: Arc<AtomicBool>,
        socks5_addr: Arc<Mutex<Option<SocketAddr>>>,
        plugin_pid: Arc<Mutex<Option<u32>>>,
        plugin_alive_during_shutdown: Arc<AtomicBool>,
    }

    impl ForwarderProbe {
        fn socks5_addr(&self) -> Option<SocketAddr> {
            *self.socks5_addr.lock().expect("socks5 addr lock poisoned")
        }

        fn plugin_pid(&self) -> Option<u32> {
            *self.plugin_pid.lock().expect("plugin pid lock poisoned")
        }
    }

    fn recording_forwarder(pid_file: PathBuf) -> (ForwarderStart, ForwarderProbe) {
        let probe = ForwarderProbe {
            started: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(AtomicBool::new(false)),
            socks5_addr: Arc::new(Mutex::new(None)),
            plugin_pid: Arc::new(Mutex::new(None)),
            plugin_alive_during_shutdown: Arc::new(AtomicBool::new(false)),
        };
        let started = Arc::clone(&probe.started);
        let shutdown_called = Arc::clone(&probe.shutdown);
        let socks5_slot = Arc::clone(&probe.socks5_addr);
        let pid_slot = Arc::clone(&probe.plugin_pid);
        let plugin_alive = Arc::clone(&probe.plugin_alive_during_shutdown);
        let starter: ForwarderStart = Box::new(move |_fd: OwnedFd, socks5_addr: SocketAddr| {
            let pid: u32 = read_trimmed(&pid_file)
                .parse()
                .expect("plugin pid file contains a u32");
            *pid_slot.lock().expect("plugin pid lock poisoned") = Some(pid);
            *socks5_slot.lock().expect("socks5 addr lock poisoned") = Some(socks5_addr);
            started.store(true, Ordering::SeqCst);
            Ok(Box::new(RecordingDataPlane {
                shutdown_called,
                plugin_alive_during_shutdown: plugin_alive,
                plugin_pid: pid,
            }) as Box<dyn DataPlane>)
        });
        (starter, probe)
    }

    fn quit_worker(worker: &mut WorkerHandle) {
        let _ = worker.send(Command::Quit);
        wait_for_event(
            worker,
            |event| matches!(event, WorkerEvent::QuitComplete),
            Duration::from_secs(8),
        );
        worker.join();
    }

    #[test]
    fn proxy_only_never_contacts_netd() {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let socket_path = env::temp_dir().join(format!(
            "corsax-worker-proxy-only-{}-{index}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("bind netd sentinel socket");
        listener
            .set_nonblocking(true)
            .expect("set sentinel nonblocking");

        let fixture = PluginFixture::dummy(json!({}));
        let mut worker = WorkerHandle::spawn_with_test_network(
            Some(fixture.path().to_path_buf()),
            Map::new(),
            RouteMode::ProxyOnly,
            socket_path.clone(),
            None,
        );
        worker.send(Command::Connect).expect("send connect");
        wait_for_status(&worker, ConnectionStatus::Connected);
        worker.send(Command::Disconnect).expect("send disconnect");
        wait_for_status(&worker, ConnectionStatus::Disconnected);

        match listener.accept() {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("proxy_only must not connect to netd, got {other:?}"),
        }

        quit_worker(&mut worker);
        let _ = std::fs::remove_file(&socket_path);
    }

    #[test]
    fn tun_failure_closes_netd_stream_and_stops_plugin() {
        let fixture = PluginFixture::dummy(json!({
            "pid_file": "dummy.pid",
            "socket_path_file": "socket.path",
            "start_config_file": "start-config.json",
        }));
        let mut netd = FakeNetd::start(
            "failure",
            FakeNetdReply::Ok,
            Some(fixture.path().join("start-config.json")),
        );
        let mut worker = WorkerHandle::spawn_with_test_network(
            Some(fixture.path().to_path_buf()),
            Map::new(),
            RouteMode::Tun,
            netd.socket_path.clone(),
            None,
        );
        worker.send(Command::Connect).expect("send connect");
        wait_for_status(&worker, ConnectionStatus::Error);

        let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
            .parse()
            .expect("pid file contains a number");
        let request = netd.request();
        assert_eq!(
            request.bypass,
            BypassSelector::cgroup_v2(pid).expect("valid cgroup selector")
        );
        netd.wait_closed(Duration::from_secs(5));
        assert!(
            !process_exists(pid),
            "tun connect failure must stop the plugin process"
        );
        let plugin_socket = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
        assert!(
            !plugin_socket.exists(),
            "tun connect failure must remove the plugin UDS socket"
        );

        quit_worker(&mut worker);
    }

    #[test]
    fn tun_disconnect_tears_down_forwarder_netd_and_plugin_in_order() {
        let fixture = PluginFixture::dummy(json!({
            "pid_file": "dummy.pid",
            "socket_path_file": "socket.path",
            "start_config_file": "start-config.json",
        }));
        let mut netd = FakeNetd::start(
            "disconnect",
            FakeNetdReply::Ok,
            Some(fixture.path().join("start-config.json")),
        );
        let (starter, probe) = recording_forwarder(fixture.path().join("dummy.pid"));
        let mut worker = WorkerHandle::spawn_with_test_network(
            Some(fixture.path().to_path_buf()),
            Map::new(),
            RouteMode::Tun,
            netd.socket_path.clone(),
            Some(starter),
        );
        worker.send(Command::Connect).expect("send connect");
        wait_for_status(&worker, ConnectionStatus::Connected);

        let pid = probe.plugin_pid().expect("forwarder captured plugin pid");
        let request = netd.request();
        assert_eq!(
            request.bypass,
            BypassSelector::cgroup_v2(pid).expect("valid cgroup selector")
        );
        assert!(probe.started.load(Ordering::SeqCst), "forwarder must start");
        let socks5_addr = probe.socks5_addr().expect("forwarder captured socks5 addr");
        assert!(socks5_addr.ip().is_loopback(), "{socks5_addr}");
        assert_ne!(socks5_addr.port(), 0, "{socks5_addr}");
        assert!(
            !netd.is_closed(),
            "netd stream must stay open while connected"
        );
        assert!(
            process_exists(pid),
            "plugin must be running while connected"
        );

        worker.send(Command::Disconnect).expect("send disconnect");
        wait_for_status(&worker, ConnectionStatus::Disconnected);

        assert!(
            probe.shutdown.load(Ordering::SeqCst),
            "disconnect must shut down the forwarder"
        );
        assert!(
            probe.plugin_alive_during_shutdown.load(Ordering::SeqCst),
            "forwarder must shut down before the plugin is stopped"
        );
        netd.wait_closed(Duration::from_secs(5));
        assert!(!process_exists(pid), "disconnect must reap the plugin");
        let plugin_socket = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
        assert!(
            !plugin_socket.exists(),
            "disconnect must remove the plugin socket"
        );

        quit_worker(&mut worker);
    }

    #[test]
    fn tun_quit_closes_netd_and_stops_plugin() {
        let fixture = PluginFixture::dummy(json!({
            "pid_file": "dummy.pid",
            "socket_path_file": "socket.path",
        }));
        let mut netd = FakeNetd::start("quit", FakeNetdReply::Ok, None);
        let (starter, probe) = recording_forwarder(fixture.path().join("dummy.pid"));
        let mut worker = WorkerHandle::spawn_with_test_network(
            Some(fixture.path().to_path_buf()),
            Map::new(),
            RouteMode::Tun,
            netd.socket_path.clone(),
            Some(starter),
        );
        worker.send(Command::Connect).expect("send connect");
        wait_for_status(&worker, ConnectionStatus::Connected);
        let pid = probe.plugin_pid().expect("forwarder captured plugin pid");
        assert!(process_exists(pid), "plugin must be running before quit");

        worker.send(Command::Quit).expect("send quit");
        wait_for_event(
            &worker,
            |event| matches!(event, WorkerEvent::QuitComplete),
            Duration::from_secs(8),
        );
        worker.join();

        assert!(
            probe.shutdown.load(Ordering::SeqCst),
            "quit must shut down the forwarder"
        );
        assert!(
            probe.plugin_alive_during_shutdown.load(Ordering::SeqCst),
            "quit must shut down the forwarder before stopping the plugin"
        );
        netd.wait_closed(Duration::from_secs(5));
        assert!(!process_exists(pid), "quit must reap the plugin");
        let plugin_socket = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
        assert!(
            !plugin_socket.exists(),
            "quit must remove the plugin socket"
        );
    }

    #[test]
    fn tun_plugin_crash_cleans_up_forwarder_and_netd() {
        let fixture = PluginFixture::dummy(json!({
            "pid_file": "dummy.pid",
            "socket_path_file": "socket.path",
        }));
        let mut netd = FakeNetd::start("crash", FakeNetdReply::Ok, None);
        let (starter, probe) = recording_forwarder(fixture.path().join("dummy.pid"));
        let mut worker = WorkerHandle::spawn_with_test_network(
            Some(fixture.path().to_path_buf()),
            Map::new(),
            RouteMode::Tun,
            netd.socket_path.clone(),
            Some(starter),
        );
        worker.send(Command::Connect).expect("send connect");
        wait_for_status(&worker, ConnectionStatus::Connected);
        let pid = probe.plugin_pid().expect("forwarder captured plugin pid");

        let status = ProcessCommand::new("kill")
            .args(["-KILL", &pid.to_string()])
            .status()
            .expect("run kill");
        assert!(status.success(), "kill -KILL {pid} failed");

        wait_for_status(&worker, ConnectionStatus::Error);
        assert!(
            probe.shutdown.load(Ordering::SeqCst),
            "plugin crash cleanup must shut down the forwarder"
        );
        netd.wait_closed(Duration::from_secs(5));
        let plugin_socket = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
        assert!(
            !plugin_socket.exists(),
            "plugin crash cleanup must remove the plugin socket"
        );

        quit_worker(&mut worker);
    }

    #[test]
    fn tun_netd_error_response_surfaces_without_starting_plugin() {
        let fixture = PluginFixture::dummy(json!({
            "pid_file": "dummy.pid",
            "socket_path_file": "socket.path",
            "start_config_file": "start-config.json",
        }));
        let mut netd = FakeNetd::start(
            "netd-error",
            FakeNetdReply::Error(ResponseErrorCode::Busy),
            Some(fixture.path().join("start-config.json")),
        );
        let mut worker = WorkerHandle::spawn_with_test_network(
            Some(fixture.path().to_path_buf()),
            Map::new(),
            RouteMode::Tun,
            netd.socket_path.clone(),
            None,
        );
        worker.send(Command::Connect).expect("send connect");
        let event = wait_for_event(
            &worker,
            |event| {
                matches!(
                    event,
                    WorkerEvent::Status {
                        status: ConnectionStatus::Error,
                        ..
                    }
                )
            },
            Duration::from_secs(15),
        );
        let detail = match event {
            WorkerEvent::Status { detail, .. } => detail.unwrap_or_default(),
            WorkerEvent::QuitComplete => panic!("expected status error"),
        };
        assert!(detail.contains("corsax-netd"), "{detail}");
        assert!(detail.contains("another tunnel session"), "{detail}");
        assert!(
            !fixture.path().join("start-config.json").exists(),
            "plugin start must not run when netd rejects TUN creation"
        );
        netd.wait_closed(Duration::from_secs(5));
        let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
            .parse()
            .expect("pid file contains a number");
        assert!(
            !process_exists(pid),
            "plugin must be stopped after netd error"
        );

        quit_worker(&mut worker);
    }
}
