#![cfg(unix)]

mod common;

// Include the private worker modules in this test crate so their shutdown API
// can be exercised without making application-internal types public.
#[path = "../src/config.rs"]
mod config;
#[path = "../src/connection.rs"]
mod connection;
#[cfg(target_os = "linux")]
#[allow(dead_code)]
#[path = "../src/forwarder/mod.rs"]
mod forwarder;
#[allow(dead_code)]
#[path = "../src/lifecycle.rs"]
mod lifecycle;
#[path = "../src/netd.rs"]
mod netd;
#[cfg(target_os = "linux")]
#[path = "../src/tunnel/mod.rs"]
mod tunnel;

// Storage modules live in the `corsax-storage` crate.
use corsax_storage::{logging, mode, settings, state};

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::thread;
use std::time::{Duration, Instant};

use common::{PluginFixture, TestDir, read_trimmed};
use connection::{Command, ConnectionStatus, WorkerEvent, WorkerHandle, WorkerOptions};
use lifecycle::ReconnectPolicy;
use logging::LogService;
use mode::RouteMode;
use serde_json::{Value, json};

fn spawn_worker(
    plugin_path: Option<PathBuf>,
    config: Option<serde_json::Map<String, Value>>,
) -> WorkerHandle {
    WorkerHandle::spawn_with_options(WorkerOptions {
        plugin_path,
        config,
        mode: RouteMode::ProxyOnly,
        netd_socket: None,
        state_path: None,
        settings_path: None,
        discovery_root: None,
        selected_plugin_id: None,
        selected_location: None,
        secret_store: std::sync::Arc::new(corsax_storage::secret_store::MemorySecretStore::new()),
        plugin_override: None,
        mode_override: None,
        logs: logging::LogService::disabled(),
    })
}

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

fn wait_for_error_detail(worker: &WorkerHandle) -> String {
    let event = wait_for_event(
        worker,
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
    match event {
        WorkerEvent::Status { detail, .. } => detail.unwrap_or_default(),
        WorkerEvent::QuitComplete
        | WorkerEvent::PluginSettings(_)
        | WorkerEvent::Locations { .. } => {
            panic!("expected an error status")
        }
    }
}

fn plugin_id(fixture: &PluginFixture) -> String {
    let manifest: Value = serde_json::from_slice(
        &fs::read(fixture.path().join("manifest.json")).expect("read test manifest"),
    )
    .expect("parse test manifest");
    manifest["id"].as_str().expect("manifest id").to_owned()
}

fn wait_for_log_contains(logs: &LogService, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if logs
            .entries()
            .iter()
            .any(|entry| entry.message.contains(needle))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for log containing {needle:?}; logs: {:?}",
            logs.entries()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn runtime_settings_options(
    plugin_path: Option<PathBuf>,
    settings_path: Option<PathBuf>,
    mode: RouteMode,
    logs: LogService,
) -> WorkerOptions {
    WorkerOptions {
        plugin_path,
        config: Some(serde_json::Map::new()),
        mode,
        netd_socket: None,
        state_path: None,
        settings_path,
        discovery_root: None,
        selected_plugin_id: None,
        selected_location: None,
        secret_store: std::sync::Arc::new(corsax_storage::secret_store::MemorySecretStore::new()),
        plugin_override: None,
        mode_override: None,
        logs,
    }
}

fn wait_for_state(path: &Path, expected: &state::PersistedState) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let actual = state::load_state(path);
        if actual == *expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "state did not become {expected:?}; last value was {actual:?}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn quit_worker(worker: &mut WorkerHandle) {
    worker.send(Command::Quit).expect("send quit");
    wait_for_event(
        worker,
        |event| matches!(event, WorkerEvent::QuitComplete),
        Duration::from_secs(8),
    );
    worker.join();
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
    let mut worker = spawn_worker(
        Some(fixture.path().to_path_buf()),
        Some(serde_json::Map::new()),
    );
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
    let mut worker = spawn_worker(Some(fixture.path().to_path_buf()), Some(config));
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
    let mut worker = spawn_worker(
        Some(fixture.path().to_path_buf()),
        Some(serde_json::Map::new()),
    );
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

#[test]
fn connect_loads_automatic_config_and_persists_last_used_state() {
    let fixture = PluginFixture::dummy(json!({
        "start_config_file": "start-config.json",
    }));
    let manifest: Value = serde_json::from_slice(
        &fs::read(fixture.path().join("manifest.json")).expect("read test manifest"),
    )
    .expect("parse test manifest");
    let plugin_id = manifest["id"].as_str().expect("manifest id").to_owned();
    fs::write(
        fixture.path().join("config.json"),
        r#"{"source": "automatic"}"#,
    )
    .expect("write automatic config");
    let state_path = fixture.path().join("state.json");

    let mut worker = WorkerHandle::spawn_with_options(WorkerOptions {
        plugin_path: Some(fixture.path().to_path_buf()),
        config: None,
        mode: RouteMode::ProxyOnly,
        netd_socket: None,
        state_path: Some(state_path.clone()),
        settings_path: None,
        discovery_root: None,
        selected_plugin_id: None,
        selected_location: None,
        secret_store: std::sync::Arc::new(corsax_storage::secret_store::MemorySecretStore::new()),
        plugin_override: None,
        mode_override: None,
        logs: logging::LogService::disabled(),
    });
    worker.send(Command::Connect).expect("send connect");
    wait_for_status(&worker, ConnectionStatus::Connected);

    let received =
        fs::read(fixture.path().join("start-config.json")).expect("read captured start config");
    let received: Value = serde_json::from_slice(&received).expect("captured config is JSON");
    assert_eq!(received, json!({"source": "automatic"}));
    let persisted = state::load_state(&state_path);
    assert_eq!(persisted.selected_plugin_id(), Some(plugin_id.as_str()));
    assert_eq!(persisted.mode(), RouteMode::ProxyOnly);

    worker.send(Command::Quit).expect("send quit");
    wait_for_event(
        &worker,
        |event| matches!(event, WorkerEvent::QuitComplete),
        Duration::from_secs(8),
    );
    worker.join();
}

#[test]
fn select_plugin_loads_new_plugin_config_on_next_connect() {
    let first = PluginFixture::dummy(json!({ "start_config_file": "start-config.json" }));
    let second = PluginFixture::dummy(json!({ "start_config_file": "start-config.json" }));
    let first_id = plugin_id(&first);
    let second_id = plugin_id(&second);
    let temp = TestDir::new();
    fs::write(first.path().join("config.json"), r#"{"source":"first"}"#)
        .expect("write first automatic config");
    fs::write(second.path().join("config.json"), r#"{"source":"second"}"#)
        .expect("write second automatic config");
    let state_path = temp.path().join("state.json");

    let mut worker = WorkerHandle::spawn_with_options(WorkerOptions {
        plugin_path: Some(first.path().to_path_buf()),
        config: None,
        mode: RouteMode::ProxyOnly,
        netd_socket: None,
        state_path: Some(state_path.clone()),
        settings_path: None,
        discovery_root: None,
        selected_plugin_id: Some(first_id),
        selected_location: None,
        secret_store: std::sync::Arc::new(corsax_storage::secret_store::MemorySecretStore::new()),
        plugin_override: None,
        mode_override: None,
        logs: logging::LogService::disabled(),
    });
    worker
        .send(Command::SelectPlugin {
            plugin_id: second_id.clone(),
            plugin_path: second.path().to_path_buf(),
        })
        .expect("send plugin selection");
    wait_for_state(
        &state_path,
        &state::PersistedState::new(Some(second_id.clone()), RouteMode::ProxyOnly),
    );

    worker.send(Command::Connect).expect("send connect");
    wait_for_status(&worker, ConnectionStatus::Connected);
    let received =
        fs::read(second.path().join("start-config.json")).expect("read selected plugin config");
    let received: Value = serde_json::from_slice(&received).expect("captured config is JSON");
    assert_eq!(received, json!({ "source": "second" }));
    assert!(
        !first.path().join("start-config.json").exists(),
        "the first plugin must not receive the second plugin's start"
    );
    quit_worker(&mut worker);
}

#[test]
fn select_plugin_with_missing_config_sends_empty_object() {
    let first = PluginFixture::dummy(json!({ "start_config_file": "start-config.json" }));
    let second = PluginFixture::dummy(json!({ "start_config_file": "start-config.json" }));
    let first_id = plugin_id(&first);
    let second_id = plugin_id(&second);
    fs::write(first.path().join("config.json"), r#"{"source":"first"}"#)
        .expect("write first automatic config");
    let state_path = first.path().join("state.json");

    let mut worker = WorkerHandle::spawn_with_options(WorkerOptions {
        plugin_path: Some(first.path().to_path_buf()),
        config: None,
        mode: RouteMode::ProxyOnly,
        netd_socket: None,
        state_path: Some(state_path.clone()),
        settings_path: None,
        discovery_root: None,
        selected_plugin_id: Some(first_id),
        selected_location: None,
        secret_store: std::sync::Arc::new(corsax_storage::secret_store::MemorySecretStore::new()),
        plugin_override: None,
        mode_override: None,
        logs: logging::LogService::disabled(),
    });
    worker
        .send(Command::SelectPlugin {
            plugin_id: second_id.clone(),
            plugin_path: second.path().to_path_buf(),
        })
        .expect("send plugin selection");
    worker.send(Command::Connect).expect("send connect");
    wait_for_status(&worker, ConnectionStatus::Connected);

    let received =
        fs::read(second.path().join("start-config.json")).expect("read selected plugin config");
    let received: Value = serde_json::from_slice(&received).expect("captured config is JSON");
    assert_eq!(
        received,
        json!({}),
        "missing config must not reuse the first plugin's config"
    );
    assert_eq!(
        state::load_state(&state_path).selected_plugin_id(),
        Some(second_id.as_str())
    );
    quit_worker(&mut worker);
}

#[cfg(target_os = "linux")]
#[test]
fn live_mode_switch_disabled_rejects_while_connected() {
    let fixture = PluginFixture::dummy(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    }));
    let temp = TestDir::new();
    let settings_path = temp.path().join("settings.json");
    let initial = settings::Settings {
        allow_live_mode_switch: false,
        ..settings::Settings::default()
    };
    settings::save_settings(&settings_path, &initial).expect("write settings");
    let logs = LogService::disabled();
    let mut worker = WorkerHandle::spawn_with_options(runtime_settings_options(
        Some(fixture.path().to_path_buf()),
        Some(settings_path.clone()),
        RouteMode::ProxyOnly,
        logs.clone(),
    ));
    worker.send(Command::Connect).expect("send connect");
    wait_for_status(&worker, ConnectionStatus::Connected);
    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");
    assert!(
        process_exists(pid),
        "plugin must be running while connected"
    );

    worker
        .send(Command::SetMode(RouteMode::Tun))
        .expect("send blocked mode switch");
    wait_for_log_contains(&logs, "blocked while connected");

    assert!(
        process_exists(pid),
        "a rejected live switch must not stop or restart the active plugin"
    );
    assert_eq!(
        settings::load_settings(&settings_path).active_mode(),
        RouteMode::ProxyOnly,
        "a rejected mode switch must not be persisted"
    );
    let connected = worker.drain_events();
    assert!(
        !connected.iter().any(|event| matches!(
            event,
            WorkerEvent::Status {
                status: ConnectionStatus::Error,
                ..
            } | WorkerEvent::Status {
                status: ConnectionStatus::Disconnected,
                ..
            }
        )),
        "rejected live switch must keep the connection active: {connected:?}"
    );

    worker.send(Command::Disconnect).expect("send disconnect");
    wait_for_status(&worker, ConnectionStatus::Disconnected);
    quit_worker(&mut worker);
}

#[test]
fn auto_reconnect_retries_are_bounded_after_plugin_crash() {
    let fixture = PluginFixture::dummy(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    }));
    let temp = TestDir::new();
    let settings_path = temp.path().join("settings.json");
    let initial = settings::Settings {
        auto_reconnect: true,
        ..settings::Settings::default()
    };
    settings::save_settings(&settings_path, &initial).expect("write settings");
    let logs = LogService::disabled();
    let policy = ReconnectPolicy::new(2, Duration::from_millis(10), Duration::from_millis(30));
    let mut worker = WorkerHandle::spawn_with_options_and_policy(
        runtime_settings_options(
            Some(fixture.path().to_path_buf()),
            Some(settings_path),
            RouteMode::ProxyOnly,
            logs.clone(),
        ),
        policy,
    );
    worker.send(Command::Connect).expect("send connect");
    wait_for_status(&worker, ConnectionStatus::Connected);
    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");

    // Make every reconnect launch fail in `start` so the policy is exercised.
    let behavior_path = fixture.path().join("dummy-behavior.json");
    let mut behavior: Value =
        serde_json::from_slice(&fs::read(&behavior_path).expect("read behavior"))
            .expect("parse behavior");
    behavior["fail_start"] = json!(true);
    fs::write(
        &behavior_path,
        serde_json::to_vec(&behavior).expect("serialize behavior"),
    )
    .expect("write failing behavior");

    let status = ProcessCommand::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -KILL {pid} failed");

    wait_for_log_contains(&logs, "automatic reconnect attempt 1/2");
    wait_for_log_contains(&logs, "automatic reconnect attempt 2/2");
    wait_for_status(&worker, ConnectionStatus::Error);
    thread::sleep(Duration::from_millis(150));
    let attempts = logs
        .entries()
        .iter()
        .filter(|entry| {
            entry.message.starts_with("automatic reconnect attempt ")
                && !entry.message.contains(" failed")
        })
        .count();
    assert_eq!(
        attempts,
        2,
        "reconnect attempts must stay bounded: {:?}",
        logs.entries()
    );
    assert!(
        !logs
            .entries()
            .iter()
            .any(|entry| entry.message.contains("automatic reconnect attempt 3/2")),
        "policy must not exceed max_attempts"
    );
    quit_worker(&mut worker);
}

#[test]
fn explicit_disconnect_cancels_pending_auto_reconnect_immediately() {
    let fixture = PluginFixture::dummy(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    }));
    let temp = TestDir::new();
    let settings_path = temp.path().join("settings.json");
    let initial = settings::Settings {
        auto_reconnect: true,
        ..settings::Settings::default()
    };
    settings::save_settings(&settings_path, &initial).expect("write settings");
    let logs = LogService::disabled();
    let policy = ReconnectPolicy::new(3, Duration::from_millis(250), Duration::from_millis(500));
    let mut worker = WorkerHandle::spawn_with_options_and_policy(
        runtime_settings_options(
            Some(fixture.path().to_path_buf()),
            Some(settings_path),
            RouteMode::ProxyOnly,
            logs.clone(),
        ),
        policy,
    );
    worker.send(Command::Connect).expect("send connect");
    wait_for_status(&worker, ConnectionStatus::Connected);
    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");
    let status = ProcessCommand::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -KILL {pid} failed");

    wait_for_log_contains(&logs, "unexpected disconnect; reconnecting attempt 1/3");
    worker.send(Command::Disconnect).expect("send disconnect");
    wait_for_status(&worker, ConnectionStatus::Disconnected);
    thread::sleep(Duration::from_millis(400));
    assert!(
        !logs
            .entries()
            .iter()
            .any(|entry| entry.message.contains("automatic reconnect attempt")),
        "explicit disconnect must cancel the pending reconnect: {:?}",
        logs.entries()
    );
    let events = worker.drain_events();
    assert!(
        !events.iter().any(|event| matches!(
            event,
            WorkerEvent::Status {
                status: ConnectionStatus::Connected,
                ..
            } | WorkerEvent::Status {
                status: ConnectionStatus::Connecting,
                ..
            }
        )),
        "no reconnect may run after explicit disconnect: {events:?}"
    );
    quit_worker(&mut worker);
}

#[test]
fn mode_change_applies_to_next_connect_without_host_tun() {
    let fixture = PluginFixture::dummy(json!({}));
    let unused_netd = fixture.path().join("unused-netd.sock");
    let mut worker = WorkerHandle::spawn_with_test_network(
        Some(fixture.path().to_path_buf()),
        serde_json::Map::new(),
        RouteMode::Tun,
        unused_netd,
        None,
    );
    worker
        .send(Command::SetMode(RouteMode::ProxyOnly))
        .expect("send mode change");
    worker.send(Command::Connect).expect("send connect");
    wait_for_status(&worker, ConnectionStatus::Connected);
    worker.send(Command::Disconnect).expect("send disconnect");
    wait_for_status(&worker, ConnectionStatus::Disconnected);
    quit_worker(&mut worker);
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
        Command, ConnectionStatus, PluginFixture, RouteMode, TestDir, WorkerEvent, WorkerHandle,
        WorkerOptions, process_exists, read_trimmed, wait_for_error_detail, wait_for_event,
        wait_for_log_contains, wait_for_status,
    };
    use crate::lifecycle::ReconnectPolicy;
    use crate::settings;
    use crate::tunnel::{DataPlane, ForwarderStart};
    use corsax_storage::logging::LogService;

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
    fn live_mode_switch_enabled_restarts_active_connection_in_new_mode() {
        let fixture = PluginFixture::dummy(json!({
            "pid_file": "dummy.pid",
            "socket_path_file": "socket.path",
            "start_config_file": "start-config.json",
        }));
        let temp = TestDir::new();
        let settings_path = temp.path().join("settings.json");
        let initial = settings::Settings {
            allow_live_mode_switch: true,
            ..settings::Settings::default()
        };
        settings::save_settings(&settings_path, &initial).expect("write settings");

        let mut netd = FakeNetd::start("live-switch", FakeNetdReply::Ok, None);
        let (starter, probe) = recording_forwarder(fixture.path().join("dummy.pid"));
        let logs = LogService::disabled();
        let options = WorkerOptions {
            plugin_path: Some(fixture.path().to_path_buf()),
            config: Some(Map::new()),
            mode: RouteMode::Tun,
            netd_socket: None,
            state_path: None,
            settings_path: Some(settings_path.clone()),
            discovery_root: None,
            selected_plugin_id: None,
            selected_location: None,
            secret_store: std::sync::Arc::new(
                corsax_storage::secret_store::MemorySecretStore::new(),
            ),
            plugin_override: None,
            mode_override: None,
            logs: logs.clone(),
        };
        let mut worker = WorkerHandle::spawn_with_test_network_options(
            options,
            netd.socket_path.clone(),
            Some(starter),
            ReconnectPolicy::standard(),
        );
        worker.send(Command::Connect).expect("send tun connect");
        wait_for_status(&worker, ConnectionStatus::Connected);
        let first_pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
            .parse()
            .expect("pid file contains a number");
        assert!(process_exists(first_pid));
        assert!(probe.started.load(Ordering::SeqCst));

        worker
            .send(Command::SetMode(RouteMode::ProxyOnly))
            .expect("send live mode switch");
        wait_for_log_contains(&logs, "mode-switch connection restarted");
        wait_for_status(&worker, ConnectionStatus::Connected);

        assert!(
            probe.shutdown.load(Ordering::SeqCst),
            "live switch must cleanly stop the previous TUN forwarder"
        );
        netd.wait_closed(Duration::from_secs(5));
        let second_pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
            .parse()
            .expect("pid file contains a number");
        assert_ne!(
            first_pid, second_pid,
            "live switch must start a fresh plugin connection"
        );
        assert!(
            !process_exists(first_pid),
            "live switch must reap the old plugin process"
        );
        assert!(
            logs.entries().iter().any(|entry| entry
                .message
                .contains("restarting active connection for mode switch from tun to proxy_only")),
            "restart sequence was not logged: {:?}",
            logs.entries()
        );
        assert_eq!(
            settings::load_settings(&settings_path).active_mode(),
            RouteMode::ProxyOnly,
            "live switch must persist the new mode"
        );

        worker.send(Command::Disconnect).expect("send disconnect");
        wait_for_status(&worker, ConnectionStatus::Disconnected);
        quit_worker(&mut worker);
    }

    #[test]
    fn missing_netd_error_can_be_retried_explicitly_in_proxy_mode() {
        let fixture = PluginFixture::dummy(json!({}));
        let temp = TestDir::new();
        let socket_path = temp.path().join("missing-netd.sock");
        let mut worker = WorkerHandle::spawn_with_test_network(
            Some(fixture.path().to_path_buf()),
            Map::new(),
            RouteMode::Tun,
            socket_path.clone(),
            None,
        );
        worker.send(Command::Connect).expect("send tun connect");

        let detail = wait_for_error_detail(&worker);
        assert!(detail.contains("corsax-netd is not running"), "{detail}");
        assert!(
            detail.contains(&socket_path.display().to_string()),
            "{detail}"
        );

        // A sentinel proves that the explicit Proxy retry does not contact netd.
        let listener = UnixListener::bind(&socket_path).expect("bind netd sentinel");
        listener
            .set_nonblocking(true)
            .expect("set sentinel nonblocking");
        worker
            .send(Command::SetMode(RouteMode::ProxyOnly))
            .expect("select proxy");
        worker.send(Command::Connect).expect("retry connect");
        wait_for_status(&worker, ConnectionStatus::Connected);
        match listener.accept() {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("proxy retry contacted netd: {other:?}"),
        }

        worker.send(Command::Disconnect).expect("send disconnect");
        wait_for_status(&worker, ConnectionStatus::Disconnected);
        quit_worker(&mut worker);
        drop(listener);
        let _ = std::fs::remove_file(&socket_path);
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
            WorkerEvent::QuitComplete
            | WorkerEvent::PluginSettings(_)
            | WorkerEvent::Locations { .. } => {
                panic!("expected status error")
            }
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

#[test]
fn location_commands_persist_selection_and_route_legacy_discovery() {
    let fixture = PluginFixture::dummy(json!({}));
    let temp = TestDir::new();
    let settings_path = temp.path().join("settings.json");
    let plugin_path = fixture.path().to_path_buf();
    let plugin_id = plugin_id(&fixture);
    let selection = corsax_storage::locations::LocationSelection::new(plugin_id, "berlin");
    let mut worker = WorkerHandle::spawn_with_options(runtime_settings_options(
        Some(plugin_path.clone()),
        Some(settings_path),
        RouteMode::ProxyOnly,
        LogService::disabled(),
    ));
    worker
        .send(Command::SelectLocation {
            plugin_path: plugin_path.clone(),
            selection: selection.clone(),
        })
        .expect("send location selection");
    worker
        .send(Command::Locations {
            request_id: 7003,
            plugin_path: plugin_path.clone(),
        })
        .expect("send location discovery");
    let event = wait_for_event(
        &worker,
        |event| {
            matches!(
                event,
                WorkerEvent::Locations {
                    request_id: 7003,
                    ..
                }
            )
        },
        Duration::from_secs(15),
    );
    match event {
        WorkerEvent::Locations { result, .. } => {
            let discovery = result.expect("legacy location discovery");
            assert!(!discovery.has_locations);
            assert!(discovery.locations.is_empty());
        }
        _ => panic!("expected location discovery event"),
    }
    let persisted = corsax_storage::locations::load_location_selection(
        &corsax_storage::paths::CorsaxPaths::new(temp.path()),
    )
    .expect("persisted location selection");
    assert_eq!(persisted, selection);
    quit_worker(&mut worker);
}

#[test]
fn settings_commands_route_metadata_and_action_results() {
    let fixture = PluginFixture::dummy(json!({}));
    let plugin_path = fixture.path().to_path_buf();
    let mut worker = spawn_worker(Some(plugin_path.clone()), Some(serde_json::Map::new()));
    worker
        .send(Command::PluginMetadata {
            request_id: 7001,
            plugin_path: plugin_path.clone(),
        })
        .expect("send metadata command");
    let event = wait_for_event(
        &worker,
        |event| {
            matches!(
                event,
                WorkerEvent::PluginSettings(connection::PluginSettingsEvent::Metadata {
                    request_id: 7001,
                    ..
                })
            )
        },
        Duration::from_secs(15),
    );
    match event {
        WorkerEvent::PluginSettings(connection::PluginSettingsEvent::Metadata {
            result, ..
        }) => {
            let metadata = result.expect("metadata result");
            assert_eq!(metadata.hello.id, plugin_id(&fixture));
            assert!(metadata.schemas.config_schema.is_none());
        }
        _ => panic!("expected metadata event"),
    }

    worker
        .send(Command::PluginAction {
            request_id: 7002,
            plugin_path,
            params: Default::default(),
        })
        .expect("send action command");
    let event = wait_for_event(
        &worker,
        |event| {
            matches!(
                event,
                WorkerEvent::PluginSettings(connection::PluginSettingsEvent::Action {
                    request_id: 7002,
                    ..
                })
            )
        },
        Duration::from_secs(15),
    );
    match event {
        WorkerEvent::PluginSettings(connection::PluginSettingsEvent::Action { result, .. }) => {
            assert!(result.is_err(), "unsupported action should return an error");
        }
        _ => panic!("expected action event"),
    }
    quit_worker(&mut worker);
}
