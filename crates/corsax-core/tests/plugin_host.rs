#![cfg(unix)]

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::time::{Duration, Instant};

use corsax_core::{HostError, PluginHost, PluginState, SDK_VERSION, StartParams};
use serde_json::{Map, Value, json};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

const PLUGIN_ID: &str = "io.example.dummy";
const PLUGIN_VERSION: &str = "0.1.0";

fn dummy_manifest() -> Value {
    json!({
        "id": PLUGIN_ID,
        "name": "Dummy Plugin",
        "version": PLUGIN_VERSION,
        "sdk_version": SDK_VERSION,
        "entrypoint": "bin/dummy_plugin",
    })
}

#[derive(Debug, Clone)]
struct LogEntry {
    #[allow(dead_code)]
    level: Level,
    #[allow(dead_code)]
    target: String,
    message: String,
}

struct CaptureInner {
    entries: Mutex<Vec<LogEntry>>,
}

impl CaptureInner {
    fn contains(&self, needle: &str) -> bool {
        self.entries
            .lock()
            .expect("log capture lock poisoned")
            .iter()
            .any(|entry| entry.message.contains(needle))
    }

    fn snapshot(&self) -> Vec<LogEntry> {
        self.entries
            .lock()
            .expect("log capture lock poisoned")
            .clone()
    }
}

struct CaptureSubscriber {
    inner: Arc<CaptureInner>,
}

impl Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        self.inner
            .entries
            .lock()
            .expect("log capture lock poisoned")
            .push(LogEntry {
                level: *event.metadata().level(),
                target: event.metadata().target().to_owned(),
                message: visitor.message,
            });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[derive(Default)]
struct MessageVisitor {
    message: String,
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_owned();
        }
    }
}

fn logs() -> Arc<CaptureInner> {
    static INNER: OnceLock<Arc<CaptureInner>> = OnceLock::new();
    static INIT: Once = Once::new();
    let inner = INNER.get_or_init(|| {
        Arc::new(CaptureInner {
            entries: Mutex::new(Vec::new()),
        })
    });
    INIT.call_once(|| {
        let subscriber = CaptureSubscriber {
            inner: Arc::clone(inner),
        };
        tracing::subscriber::set_global_default(subscriber).expect("install capture subscriber");
    });
    Arc::clone(inner)
}

fn wait_for_log(needle: &str) {
    let inner = logs();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if inner.contains(needle) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!(
        "timed out waiting for log containing {needle:?}; captured logs: {:#?}",
        inner.snapshot()
    );
}

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!("corsax-core-test-{}-{index}", std::process::id()));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale test dir");
        }
        fs::create_dir_all(&path).expect("create test dir");
        Self { path }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct PluginFixture {
    dir: TestDir,
    id: String,
}

impl PluginFixture {
    fn new(manifest: Value, behavior: Option<Value>) -> Self {
        let id = manifest
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or(PLUGIN_ID)
            .to_owned();
        let dir = TestDir::new();
        let bin_dir = dir.path.join("bin");
        fs::create_dir_all(&bin_dir).expect("create plugin bin dir");
        let entrypoint = bin_dir.join("dummy_plugin");
        copy_executable(dummy_plugin_binary(), &entrypoint);
        let mut permissions = fs::metadata(&entrypoint)
            .expect("dummy plugin metadata")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&entrypoint, permissions).expect("make dummy plugin executable");
        fs::write(
            dir.path.join("manifest.json"),
            serde_json::to_vec(&manifest).expect("serialize manifest"),
        )
        .expect("write manifest");
        if let Some(behavior) = behavior {
            fs::write(
                dir.path.join("dummy-behavior.json"),
                serde_json::to_vec(&behavior).expect("serialize behavior"),
            )
            .expect("write behavior");
        }
        Self { dir, id }
    }

    fn dummy(behavior: Option<Value>) -> Self {
        static ID_COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
        let id = format!("io.example.dummy.{}-{index}", std::process::id());
        let mut manifest = dummy_manifest();
        manifest["id"] = json!(id);
        let mut behavior = behavior.unwrap_or_else(|| Value::Object(Map::new()));
        if let Value::Object(map) = &mut behavior {
            map.entry("hello_id".to_owned())
                .or_insert_with(|| json!(id));
        } else {
            behavior = json!({ "hello_id": id });
        }
        Self::new(manifest, Some(behavior))
    }

    fn path(&self) -> &Path {
        &self.dir.path
    }

    fn id(&self) -> &str {
        &self.id
    }
}

fn copy_executable(source: &Path, destination: &Path) {
    // Copy in a child process: an open write fd in a test thread would be
    // inherited by concurrent forks and cause ETXTBSY when the copy is spawned.
    let status = Command::new("cp")
        .arg(source)
        .arg(destination)
        .status()
        .expect("run cp for dummy plugin");
    assert!(
        status.success(),
        "copying dummy plugin from {} to {} failed: {status}",
        source.display(),
        destination.display()
    );
}

fn dummy_plugin_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let output = Command::new(cargo)
            .current_dir(manifest_dir)
            .args([
                "build",
                "-p",
                "corsax-core",
                "--example",
                "dummy_plugin",
                "--message-format=json",
                "--locked",
            ])
            .output()
            .expect("run cargo build for dummy plugin");
        assert!(
            output.status.success(),
            "building dummy plugin failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let Ok(message) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if message.get("reason").and_then(Value::as_str) == Some("compiler-artifact")
                && message.pointer("/target/name").and_then(Value::as_str) == Some("dummy_plugin")
                && let Some(executable) = message.get("executable").and_then(Value::as_str)
            {
                return PathBuf::from(executable);
            }
        }
        panic!("cargo build did not report dummy_plugin executable; output:\n{stdout}");
    })
}

fn read_trimmed(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
        .trim()
        .to_owned()
}

fn process_exists(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn wait_for_state(host: &PluginHost, expected: PluginState) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while host.state() != expected {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for state {expected:?}; current state {:?}, last_error {:?}",
            host.state(),
            host.last_error()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn end_to_end_lifecycle() {
    let _ = logs();
    let fixture = PluginFixture::dummy(Some(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    })));

    let mut host = PluginHost::load(fixture.path()).expect("load plugin");
    assert_eq!(host.manifest().id, fixture.id());
    assert_eq!(host.state(), PluginState::Stopped);

    let hello = host.launch().expect("launch plugin");
    assert_eq!(hello.id, fixture.id());
    assert_eq!(hello.version, PLUGIN_VERSION);
    assert_eq!(hello.sdk_version, SDK_VERSION);
    assert_eq!(host.state(), PluginState::Stopped);

    let mut config = Map::new();
    config.insert("region".to_owned(), Value::String("eu".to_owned()));
    let started = host
        .start(StartParams {
            config,
            ..StartParams::default()
        })
        .expect("start plugin");
    let socks_addr: std::net::SocketAddr = started
        .socks5_addr
        .parse()
        .expect("start returns a socket address");
    assert!(
        socks_addr.ip().is_loopback(),
        "socks5 endpoint must be loopback"
    );
    assert_ne!(socks_addr.port(), 0);
    assert_eq!(host.state(), PluginState::Running);
    let error = host
        .start(StartParams::default())
        .expect_err("start while running must be rejected");
    assert!(
        matches!(error, HostError::InvalidState { .. }),
        "unexpected error: {error:?}"
    );
    assert_eq!(host.state(), PluginState::Running);

    let plugin_id = fixture.id();
    wait_for_log(&format!(
        "plugin {plugin_id}: dummy plugin connected to host"
    ));
    wait_for_log(&format!("plugin {plugin_id}: dummy tunnel started"));
    wait_for_log(&format!(
        "plugin {plugin_id} stdout: dummy plugin stdout ready"
    ));
    wait_for_log(&format!(
        "plugin {plugin_id} stderr: dummy plugin stderr diagnostics"
    ));

    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
    assert!(
        socket_path.exists(),
        "socket should exist while plugin runs"
    );
    let mode = fs::metadata(&socket_path)
        .expect("socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "control socket must be user-only");

    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");
    assert!(process_exists(pid), "plugin process should be alive");

    let status = host.status().expect("status request");
    assert_eq!(status.state, PluginState::Running);
    assert_eq!(status.message, None);

    let stopped = host.stop().expect("stop plugin");
    assert!(stopped.ok);
    assert_eq!(host.state(), PluginState::Stopped);
    assert!(
        !socket_path.exists(),
        "socket file must be removed after stop"
    );
    assert!(!process_exists(pid), "plugin child should have exited");
}

#[test]
fn pid_tracks_the_launched_plugin_process() {
    let _ = logs();
    let fixture = PluginFixture::dummy(Some(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    })));

    let mut host = PluginHost::load(fixture.path()).expect("load plugin");
    assert_eq!(host.pid(), None, "unlaunched host has no plugin pid");

    host.launch().expect("launch plugin");
    let pid = host.pid().expect("launched host exposes its pid");
    let file_pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");
    assert_eq!(pid, file_pid, "reported pid must match the child process");
    assert!(process_exists(pid), "reported plugin process must be alive");

    host.stop().expect("stop plugin");
    assert_eq!(host.pid(), None, "stopped host has no plugin pid");
    assert!(!process_exists(file_pid), "plugin process must be reaped");
}

#[test]
fn sdk_version_mismatch_transitions_to_error() {
    let _ = logs();
    let fixture = PluginFixture::dummy(Some(json!({
        "hello_sdk_version": SDK_VERSION + 1,
        "socket_path_file": "socket.path",
    })));

    let mut host = PluginHost::load(fixture.path()).expect("load plugin");
    let error = host
        .launch()
        .expect_err("launch must reject mismatched sdk version");
    match error {
        HostError::SdkVersionMismatch { expected, actual } => {
            assert_eq!(expected, SDK_VERSION);
            assert_eq!(actual, SDK_VERSION + 1);
        }
        other => panic!("unexpected launch error: {other:?}"),
    }
    assert_eq!(host.state(), PluginState::Error);
    let last_error = host.last_error().expect("last error is recorded");
    assert!(last_error.contains("sdk_version mismatch"), "{last_error}");

    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
    assert!(
        !socket_path.exists(),
        "socket file must be removed after failed handshake"
    );
}

#[test]
fn manifest_sdk_version_mismatch_transitions_to_error() {
    let _ = logs();
    let mut manifest = dummy_manifest();
    manifest["sdk_version"] = json!(SDK_VERSION + 1);
    let fixture = PluginFixture::new(manifest, None);

    let mut host = PluginHost::load(fixture.path()).expect("load plugin");
    let error = host
        .launch()
        .expect_err("launch must reject mismatched manifest sdk version");
    match error {
        HostError::SdkVersionMismatch { expected, actual } => {
            assert_eq!(expected, SDK_VERSION);
            assert_eq!(actual, SDK_VERSION + 1);
        }
        other => panic!("unexpected launch error: {other:?}"),
    }
    assert_eq!(host.state(), PluginState::Error);
    assert!(
        host.last_error()
            .is_some_and(|message| message.contains("sdk_version mismatch"))
    );
    host.stop()
        .expect("stopping a host that failed to launch is harmless");
    assert_eq!(
        host.state(),
        PluginState::Error,
        "stop must not clear a launch error"
    );
    assert!(
        host.last_error()
            .is_some_and(|message| message.contains("sdk_version mismatch"))
    );
}

#[test]
fn force_killed_plugin_transitions_to_error_without_socket() {
    let _ = logs();
    let fixture = PluginFixture::dummy(Some(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    })));
    let mut host = PluginHost::load(fixture.path()).expect("load plugin");
    host.launch().expect("launch plugin");
    host.start(StartParams {
        config: Map::new(),
        ..StartParams::default()
    })
    .expect("start plugin");
    assert_eq!(host.state(), PluginState::Running);

    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");
    let kill_status = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .expect("run kill");
    assert!(kill_status.success(), "kill -KILL {pid} failed");

    wait_for_state(&host, PluginState::Error);
    assert!(
        !socket_path.exists(),
        "socket file must be removed after plugin crash"
    );
    let last_error = host.last_error().expect("last error is recorded");
    assert!(last_error.contains("exited unexpectedly"), "{last_error}");
    assert!(last_error.contains("signal 9"), "{last_error}");
    let plugin_id = fixture.id();
    wait_for_log(&format!(
        "plugin {plugin_id} exited unexpectedly: terminated by signal 9"
    ));
    assert!(!process_exists(pid), "crashed plugin should be reaped");

    let error = host
        .start(StartParams::default())
        .expect_err("start must be rejected after the plugin exited");
    assert!(
        matches!(error, HostError::Disconnected { .. }),
        "unexpected error: {error:?}"
    );
    assert_eq!(host.state(), PluginState::Error);
    assert!(
        host.last_error()
            .is_some_and(|message| message.contains("terminated by signal 9"))
    );
}

#[test]
fn crash_before_connect_transitions_to_error() {
    let _ = logs();
    let fixture = PluginFixture::dummy(Some(json!({
        "exit_before_connect": true,
        "socket_path_file": "socket.path",
    })));
    let mut host = PluginHost::load(fixture.path()).expect("load plugin");
    let started = Instant::now();
    let error = host
        .launch()
        .expect_err("launch must fail when the plugin exits before connecting");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "launch waited for the full handshake timeout: {elapsed:?}"
    );
    match error {
        HostError::Disconnected { reason } => {
            assert!(reason.contains("exited before connecting"), "{reason}");
            assert!(reason.contains("code 1"), "{reason}");
        }
        other => panic!("unexpected launch error: {other:?}"),
    }
    assert_eq!(host.state(), PluginState::Error);
    assert!(
        host.last_error()
            .is_some_and(|message| message.contains("exited before connecting"))
    );
    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
    assert!(
        !socket_path.exists(),
        "socket file must be removed after startup failure"
    );
}

#[test]
fn hello_identity_mismatch_transitions_to_error() {
    let _ = logs();
    let cases = [
        (
            json!({
                "hello_id": "io.example.other",
                "socket_path_file": "socket.path",
            }),
            "hello id",
        ),
        (
            json!({
                "hello_version": "9.9.9",
                "socket_path_file": "socket.path",
            }),
            "hello version",
        ),
    ];
    for (behavior, expected) in cases {
        let fixture = PluginFixture::dummy(Some(behavior));
        let mut host = PluginHost::load(fixture.path()).expect("load plugin");
        let error = host
            .launch()
            .expect_err("launch must reject mismatched hello identity");
        assert!(
            matches!(error, HostError::HandshakeMismatch { .. }),
            "unexpected error: {error:?}"
        );
        assert!(
            error.to_string().contains(expected),
            "unexpected error message: {error}"
        );
        assert_eq!(host.state(), PluginState::Error);
        let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
        assert!(
            !socket_path.exists(),
            "socket file must be removed after failed handshake"
        );
    }
}

#[test]
fn start_rpc_error_transitions_to_error() {
    let _ = logs();
    let fixture = PluginFixture::dummy(Some(json!({
        "fail_start": true,
    })));
    let mut host = PluginHost::load(fixture.path()).expect("load plugin");
    host.launch().expect("launch plugin");
    let error = host
        .start(StartParams::default())
        .expect_err("start must fail with the plugin error");
    match error {
        HostError::Rpc { code, message } => {
            assert_eq!(code, -32000);
            assert!(message.contains("dummy start failure"), "{message}");
        }
        other => panic!("unexpected start error: {other:?}"),
    }
    assert_eq!(host.state(), PluginState::Error);
    assert!(
        host.last_error()
            .is_some_and(|message| message.contains("dummy start failure"))
    );
}

#[test]
fn stop_force_kills_unresponsive_plugin() {
    let _ = logs();
    let fixture = PluginFixture::dummy(Some(json!({
        "hang_on_stop": true,
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    })));
    let mut host = PluginHost::load(fixture.path()).expect("load plugin");
    host.launch().expect("launch plugin");
    host.start(StartParams::default()).expect("start plugin");
    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");

    let started = Instant::now();
    let stopped = host.stop().expect("stop plugin");
    let elapsed = started.elapsed();
    assert!(stopped.ok);
    assert!(
        elapsed >= Duration::from_millis(2500),
        "stop did not wait for the grace period: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(8),
        "stop took too long: {elapsed:?}"
    );
    assert_eq!(host.state(), PluginState::Stopped);
    assert!(
        !socket_path.exists(),
        "socket file must be removed after forced stop"
    );
    assert!(!process_exists(pid), "unresponsive plugin should be killed");
}

#[test]
fn drop_stops_plugin_and_removes_socket() {
    let _ = logs();
    let fixture = PluginFixture::dummy(Some(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    })));
    let mut host = PluginHost::load(fixture.path()).expect("load plugin");
    host.launch().expect("launch plugin");
    host.start(StartParams::default()).expect("start plugin");
    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");

    drop(host);
    assert!(!socket_path.exists(), "socket file must be removed on drop");
    assert!(!process_exists(pid), "plugin should stop on drop");
}

#[test]
fn load_rejects_invalid_or_missing_manifest() {
    let fixture = TestDir::new();
    fs::write(fixture.path.join("manifest.json"), b"not json").expect("write invalid manifest");
    let error = PluginHost::load(&fixture.path).expect_err("invalid JSON must be rejected");
    assert!(
        matches!(error, HostError::InvalidManifest { .. }),
        "unexpected error: {error:?}"
    );

    fs::write(fixture.path.join("manifest.json"), br#"{"id":"only-id"}"#)
        .expect("write incomplete manifest");
    let error = PluginHost::load(&fixture.path).expect_err("missing fields must be rejected");
    assert!(
        matches!(error, HostError::InvalidManifest { .. }),
        "unexpected error: {error:?}"
    );

    fs::remove_file(fixture.path.join("manifest.json")).expect("remove manifest");
    let error = PluginHost::load(&fixture.path).expect_err("missing manifest must be rejected");
    assert!(
        matches!(error, HostError::ManifestRead { .. }),
        "unexpected error: {error:?}"
    );
}

#[test]
fn load_rejects_symlinked_manifest() {
    let fixture = TestDir::new();
    let outside = TestDir::new();
    let outside_manifest = outside.path.join("manifest.json");
    fs::write(
        &outside_manifest,
        serde_json::to_vec(&dummy_manifest()).expect("serialize manifest"),
    )
    .expect("write outside manifest");
    std::os::unix::fs::symlink(&outside_manifest, fixture.path.join("manifest.json"))
        .expect("create symlinked manifest");

    let error = corsax_core::load_plugin_manifest(&fixture.path)
        .expect_err("symlinked manifest must be rejected by discovery loader");
    assert!(
        matches!(error, HostError::InvalidManifest { .. }),
        "unexpected error: {error:?}"
    );
    let error = PluginHost::load(&fixture.path)
        .expect_err("symlinked manifest must be rejected by plugin host");
    assert!(
        matches!(error, HostError::InvalidManifest { .. }),
        "unexpected error: {error:?}"
    );
}

#[test]
fn load_rejects_nonexistent_plugin_directory() {
    let fixture = TestDir::new();
    let missing = fixture.path.join("missing");
    let error = PluginHost::load(&missing).expect_err("missing plugin directory must be rejected");
    assert!(
        matches!(error, HostError::PluginDirectory { .. }),
        "unexpected error: {error:?}"
    );
}

#[test]
fn load_ignores_unknown_manifest_fields() {
    let fixture = TestDir::new();
    let bin_dir = fixture.path.join("bin");
    fs::create_dir_all(&bin_dir).expect("create bin dir");
    let entrypoint = bin_dir.join("plugin");
    fs::write(&entrypoint, b"#!/bin/sh\n").expect("write entrypoint");
    let mut permissions = fs::metadata(&entrypoint)
        .expect("entrypoint metadata")
        .permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&entrypoint, permissions).expect("make executable");
    let mut manifest = dummy_manifest();
    manifest["entrypoint"] = json!("bin/plugin");
    manifest["future_field"] = json!({"enabled": true});
    fs::write(
        fixture.path.join("manifest.json"),
        serde_json::to_vec(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");

    let host = PluginHost::load(&fixture.path).expect("manifest with unknown field loads");
    assert_eq!(host.manifest().id, PLUGIN_ID);
    assert_eq!(host.manifest().entrypoint, "bin/plugin");
}

#[test]
fn validate_plugin_folder_checks_entrypoint_without_launching() {
    let fixture = TestDir::new();
    let mut manifest = dummy_manifest();
    manifest["entrypoint"] = json!("bin/plugin");
    fs::write(
        fixture.path.join("manifest.json"),
        serde_json::to_vec(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");

    // The manifest-only loader used by discovery accepts a missing entrypoint.
    assert!(corsax_core::load_plugin_manifest(&fixture.path).is_ok());
    // The host-side folder validator rejects it.
    let error = corsax_core::validate_plugin_folder(&fixture.path)
        .expect_err("missing entrypoint must be rejected");
    assert!(
        matches!(error, HostError::InvalidEntrypoint { .. }),
        "unexpected error: {error:?}"
    );

    manifest["entrypoint"] = json!("../outside");
    fs::write(
        fixture.path.join("manifest.json"),
        serde_json::to_vec(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    let error = corsax_core::validate_plugin_folder(&fixture.path)
        .expect_err("escaping entrypoint must be rejected");
    assert!(
        matches!(error, HostError::InvalidEntrypoint { .. }),
        "unexpected error: {error:?}"
    );

    let bin_dir = fixture.path.join("bin");
    fs::create_dir_all(&bin_dir).expect("create bin dir");
    let entrypoint = bin_dir.join("plugin");
    fs::write(&entrypoint, b"#!/bin/sh\n").expect("write entrypoint");
    let mut permissions = fs::metadata(&entrypoint)
        .expect("entrypoint metadata")
        .permissions();
    permissions.set_mode(0o644);
    fs::set_permissions(&entrypoint, permissions).expect("remove executable bits");
    manifest["entrypoint"] = json!("bin/plugin");
    fs::write(
        fixture.path.join("manifest.json"),
        serde_json::to_vec(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    let error = corsax_core::validate_plugin_folder(&fixture.path)
        .expect_err("non-executable entrypoint must be rejected");
    assert!(
        matches!(error, HostError::InvalidEntrypoint { .. }),
        "unexpected error: {error:?}"
    );

    let mut permissions = fs::metadata(&entrypoint)
        .expect("entrypoint metadata")
        .permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&entrypoint, permissions).expect("make entrypoint executable");
    let validated =
        corsax_core::validate_plugin_folder(&fixture.path).expect("valid plugin folder");
    assert_eq!(validated.id, PLUGIN_ID);
    assert_eq!(validated.entrypoint, "bin/plugin");
}

#[test]
fn load_rejects_escaping_or_non_executable_entrypoints() {
    let fixture = TestDir::new();
    let mut manifest = dummy_manifest();
    manifest["entrypoint"] = json!("../outside");
    fs::write(
        fixture.path.join("manifest.json"),
        serde_json::to_vec(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    let error = PluginHost::load(&fixture.path).expect_err("escaping entrypoint is rejected");
    assert!(
        matches!(error, HostError::InvalidEntrypoint { .. }),
        "unexpected error: {error:?}"
    );

    manifest["entrypoint"] = json!("/bin/sh");
    fs::write(
        fixture.path.join("manifest.json"),
        serde_json::to_vec(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    let error = PluginHost::load(&fixture.path).expect_err("absolute entrypoint is rejected");
    assert!(
        matches!(error, HostError::InvalidEntrypoint { .. }),
        "unexpected error: {error:?}"
    );

    let bin_dir = fixture.path.join("bin");
    fs::create_dir_all(&bin_dir).expect("create bin dir");
    let outside = TestDir::new();
    let outside_entrypoint = outside.path.join("plugin");
    fs::write(&outside_entrypoint, b"#!/bin/sh\n").expect("write outside entrypoint");
    let mut permissions = fs::metadata(&outside_entrypoint)
        .expect("outside entrypoint metadata")
        .permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&outside_entrypoint, permissions).expect("make outside executable");
    let link = bin_dir.join("link");
    std::os::unix::fs::symlink(&outside_entrypoint, &link).expect("create escaping symlink");
    manifest["entrypoint"] = json!("bin/link");
    fs::write(
        fixture.path.join("manifest.json"),
        serde_json::to_vec(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    let error = PluginHost::load(&fixture.path).expect_err("symlink escape is rejected");
    assert!(
        matches!(error, HostError::InvalidEntrypoint { .. }),
        "unexpected error: {error:?}"
    );

    let entrypoint = bin_dir.join("plugin");
    fs::write(&entrypoint, b"#!/bin/sh\n").expect("write entrypoint");
    let mut permissions = fs::metadata(&entrypoint)
        .expect("entrypoint metadata")
        .permissions();
    permissions.set_mode(0o644);
    fs::set_permissions(&entrypoint, permissions).expect("remove executable bits");
    manifest["entrypoint"] = json!("bin/plugin");
    fs::write(
        fixture.path.join("manifest.json"),
        serde_json::to_vec(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    let error = PluginHost::load(&fixture.path).expect_err("non-executable entrypoint is rejected");
    assert!(
        matches!(error, HostError::InvalidEntrypoint { .. }),
        "unexpected error: {error:?}"
    );
}
