//! End-to-end CLI tests driving the real `corsax-cli` binary.
//!
//! The main test runs `keygen` -> `pack` -> `verify` against a fixture
//! `wireguard` manifest and a fake entrypoint, asserting on the printed
//! manifest metadata. Companion tests check that verification rejects a
//! bundle under the wrong publisher key, that packing rejects an
//! unsupported `manifest_version`, and that `up` validates per-hop JSON
//! configs (`--config` / `--hop-config`) and listen options before any
//! bundle is verified. The Unix-only TUN tests drive `--mode tun`
//! against a missing netd socket (rollback) and against a temporary
//! mock `corsax-netd` Unix-socket server speaking the real wire
//! protocol (open/close assertions, clean SIGINT teardown) — no root,
//! no `CAP_NET_ADMIN`, and no host routing changes anywhere.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::fd::AsFd as _;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio, id};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
#[cfg(unix)]
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Counter keeping parallel test directories unique within one process.
static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A temporary directory removed when the test finishes.
struct TempDir {
    /// Directory created for this test.
    path: PathBuf,
}

impl TempDir {
    /// Creates a fresh directory below the shared test root.
    fn new(test_name: &str) -> Self {
        let ordinal = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = env::temp_dir().join(format!("corsax-cli-test-{test_name}-{}-{ordinal}", id()));
        fs::create_dir_all(&path).expect("temporary test directory should be creatable");
        Self { path }
    }

    /// Returns the path of `name` inside this directory.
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

/// Locates the `corsax-cli` binary built alongside this test binary.
fn cli_path() -> PathBuf {
    if let Some(path) = option_env!("CARGO_BIN_EXE_corsax-cli") {
        return PathBuf::from(path);
    }
    if let Some(path) = option_env!("CARGO_BIN_EXE_corsax_cli") {
        return PathBuf::from(path);
    }
    env::current_exe()
        .expect("test binary path should be available")
        .parent()
        .expect("test binary should lie in a directory")
        .join("corsax-cli")
}

/// Runs the CLI with `args`, expecting it to spawn cleanly.
fn run_cli(args: &[&str]) -> Output {
    Command::new(cli_path())
        .args(args)
        .output()
        .expect("corsax-cli binary should run")
}

/// Renders an [`Output`] for assertion messages.
fn output_text(output: &Output) -> String {
    format!(
        "status={}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Asserts that `output` succeeded, dumping its streams on failure.
fn assert_success(output: &Output, context: &str) {
    assert!(
        output.status.success(),
        "{context} failed: {}",
        output_text(output)
    );
}

/// Writes a `wireguard` manifest with the given format version to `path`.
fn write_manifest(path: &Path, manifest_version: u32) {
    let contents = format!(
        r#"{{
  "manifest_version": {manifest_version},
  "id": "wireguard",
  "name": "WireGuard",
  "version": "1.2.3",
  "license": "MIT",
  "entrypoint": "bin/wireguard",
  "target_triple": "x86_64-unknown-linux-gnu",
  "config_schema": {{ "type": "object" }}
}}
"#
    );
    fs::write(path, contents).expect("fixture manifest should be writable");
}

/// Writes the fake plugin executable packed as the bundle entrypoint.
fn write_bin(path: &Path) {
    fs::write(path, b"#!/bin/sh\n# fake wireguard plugin for CLI tests\n")
        .expect("fixture entrypoint should be writable");
}

/// Runs `keygen` into `dir` and asserts both key files were written.
fn keygen_into(dir: &Path) {
    let dir_text = dir.to_string_lossy().into_owned();
    let output = run_cli(&["keygen", "--out-dir", &dir_text]);
    assert_success(&output, "keygen");
}

#[test]
fn keygen_pack_verify_end_to_end() {
    let temp = TempDir::new("e2e");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);

    let signing_key = keys_dir.join("signing.key");
    let verifying_key = keys_dir.join("verifying.pub");
    assert_eq!(
        fs::read(&signing_key)
            .expect("signing key should be readable")
            .len(),
        32,
        "signing.key must hold one raw 32-byte secret seed"
    );
    assert_eq!(
        fs::read(&verifying_key)
            .expect("verifying key should be readable")
            .len(),
        32,
        "verifying.pub must hold one raw 32-byte verifying key"
    );

    let manifest = temp.join("manifest.json");
    write_manifest(&manifest, 1);
    let bin = temp.join("wireguard");
    write_bin(&bin);
    let bundle = temp.join("wireguard.cxp");

    let pack = run_cli(&[
        "pack",
        "--manifest",
        &manifest.to_string_lossy(),
        "--bin",
        &bin.to_string_lossy(),
        "--key",
        &signing_key.to_string_lossy(),
        "--out",
        &bundle.to_string_lossy(),
    ]);
    assert_success(&pack, "pack");
    assert!(
        fs::metadata(&bundle)
            .expect("packed bundle should exist")
            .len()
            > 0,
        "packed bundle must not be empty"
    );

    let verify = run_cli(&[
        "verify",
        &bundle.to_string_lossy(),
        "--pubkey",
        &verifying_key.to_string_lossy(),
    ]);
    assert_success(&verify, "verify");
    let stdout = String::from_utf8_lossy(&verify.stdout).into_owned();
    for expected in [
        "id: wireguard",
        "name: WireGuard",
        "version: 1.2.3",
        "manifest_version: 1",
        "license: MIT",
    ] {
        assert!(
            stdout.contains(expected),
            "verify output should contain {expected:?}, got:\n{stdout}"
        );
    }
}

#[test]
fn keygen_refuses_to_overwrite_existing_keys() {
    let temp = TempDir::new("keygen-twice");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);

    let second = run_cli(&["keygen", "--out-dir", &keys_dir.to_string_lossy()]);
    assert!(
        !second.status.success(),
        "second keygen into the same directory should fail: {}",
        output_text(&second)
    );
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("already exists"),
        "refusal should name the existing key file: {}",
        output_text(&second)
    );
}

#[test]
fn verify_rejects_bundle_signed_by_another_key() {
    let temp = TempDir::new("wrong-key");
    let signer_keys = temp.join("signer-keys");
    let stranger_keys = temp.join("stranger-keys");
    keygen_into(&signer_keys);
    keygen_into(&stranger_keys);

    let manifest = temp.join("manifest.json");
    write_manifest(&manifest, 1);
    let bin = temp.join("wireguard");
    write_bin(&bin);
    let bundle = temp.join("wireguard.cxp");
    let pack = run_cli(&[
        "pack",
        "--manifest",
        &manifest.to_string_lossy(),
        "--bin",
        &bin.to_string_lossy(),
        "--key",
        &signer_keys.join("signing.key").to_string_lossy(),
        "--out",
        &bundle.to_string_lossy(),
    ]);
    assert_success(&pack, "pack");

    let verify = run_cli(&[
        "verify",
        &bundle.to_string_lossy(),
        "--pubkey",
        &stranger_keys.join("verifying.pub").to_string_lossy(),
    ]);
    assert!(
        !verify.status.success(),
        "verification under a stranger's key should fail: {}",
        output_text(&verify)
    );
    assert!(
        String::from_utf8_lossy(&verify.stderr).contains("not trusted"),
        "failure should report the untrusted signer: {}",
        output_text(&verify)
    );
}

#[test]
fn pack_rejects_unsupported_manifest_version() {
    let temp = TempDir::new("bad-version");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);

    let manifest = temp.join("manifest.json");
    write_manifest(&manifest, 99);
    let bin = temp.join("wireguard");
    write_bin(&bin);
    let bundle = temp.join("wireguard.cxp");

    let pack = run_cli(&[
        "pack",
        "--manifest",
        &manifest.to_string_lossy(),
        "--bin",
        &bin.to_string_lossy(),
        "--key",
        &keys_dir.join("signing.key").to_string_lossy(),
        "--out",
        &bundle.to_string_lossy(),
    ]);
    assert!(
        !pack.status.success(),
        "packing manifest_version 99 should fail: {}",
        output_text(&pack)
    );
    assert!(
        String::from_utf8_lossy(&pack.stderr).contains("unsupported manifest_version 99"),
        "failure should name the unsupported version: {}",
        output_text(&pack)
    );
    assert!(
        !bundle.exists(),
        "a rejected manifest must not leave a bundle behind"
    );
}

/// Packs the fixture bundle into `temp` signed by the keys in `keys_dir`.
fn pack_fixture_bundle(temp: &Path, keys_dir: &Path) -> PathBuf {
    let manifest = temp.join("manifest.json");
    write_manifest(&manifest, 1);
    let bin = temp.join("wireguard");
    write_bin(&bin);
    let bundle = temp.join("wireguard.cxp");

    let pack = run_cli(&[
        "pack",
        "--manifest",
        &manifest.to_string_lossy(),
        "--bin",
        &bin.to_string_lossy(),
        "--key",
        &keys_dir.join("signing.key").to_string_lossy(),
        "--out",
        &bundle.to_string_lossy(),
    ]);
    assert_success(&pack, "pack");
    bundle
}

/// Runs `up` for one bundle with `extra` arguments appended.
fn run_up(bundle: &Path, pubkey: &Path, extra: &[&str]) -> Output {
    let bundle_text = bundle.to_string_lossy().into_owned();
    let pubkey_text = pubkey.to_string_lossy().into_owned();
    let mut args = vec!["up", "--plugin", &bundle_text, "--pubkey", &pubkey_text];
    args.extend_from_slice(extra);
    run_cli(&args)
}

/// Asserts `up` failed before verifying anything, with `expected` on stderr.
fn assert_up_rejected_before_verification(output: &Output, expected: &str, context: &str) {
    assert!(
        !output.status.success(),
        "{context} should fail: {}",
        output_text(output)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(expected),
        "{context} failure should contain {expected:?}: {}",
        output_text(output)
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("verified "),
        "{context} should fail before bundle verification: {}",
        output_text(output)
    );
}

#[test]
fn up_rejects_invalid_json_hop_config() {
    let temp = TempDir::new("up-bad-json");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fixture_bundle(&temp.path, &keys_dir);
    let config = temp.join("bad.json");
    fs::write(&config, "{ not json").expect("fixture config should be writable");

    let config_text = config.to_string_lossy().into_owned();
    let output = run_up(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &["--config", &config_text],
    );
    assert_up_rejected_before_verification(
        &output,
        "invalid JSON in hop config",
        "up with an invalid-JSON --config",
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("bad.json"),
        "failure should name the offending config file: {}",
        output_text(&output)
    );
}

#[test]
fn up_rejects_missing_hop_config_file() {
    let temp = TempDir::new("up-missing-config");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fixture_bundle(&temp.path, &keys_dir);
    let missing = temp.join("missing.json");

    let missing_text = missing.to_string_lossy().into_owned();
    let output = run_up(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &["--config", &missing_text],
    );
    assert_up_rejected_before_verification(
        &output,
        "failed to read",
        "up with a missing --config file",
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("missing.json"),
        "failure should name the missing config file: {}",
        output_text(&output)
    );
}

#[test]
fn up_accepts_non_object_hop_config() {
    // Any JSON value is a valid hop config at the CLI layer: the plugin
    // validates params against its own manifest schema. A missing
    // bundle proves the config was accepted and verification was reached.
    let temp = TempDir::new("up-array-config");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let config = temp.join("array.json");
    fs::write(&config, "[1, 2, 3]").expect("fixture config should be writable");
    let missing_bundle = temp.join("missing.cxp");

    let config_text = config.to_string_lossy().into_owned();
    let output = run_up(
        &missing_bundle,
        &keys_dir.join("verifying.pub"),
        &["--config", &config_text],
    );
    assert!(
        !output.status.success(),
        "up with a missing bundle should fail: {}",
        output_text(&output)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("plugin verification failed"),
        "a non-object hop config should pass validation and reach verification: {}",
        output_text(&output)
    );
}

#[test]
fn up_rejects_out_of_range_hop_config_index() {
    let temp = TempDir::new("up-index-range");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fixture_bundle(&temp.path, &keys_dir);
    let config = temp.join("hop.json");
    fs::write(&config, r#"{"endpoint":"one"}"#).expect("fixture config should be writable");

    let spec = format!("1={}", config.display());
    let output = run_up(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &["--hop-config", &spec],
    );
    assert_up_rejected_before_verification(
        &output,
        "hop index 1 out of range",
        "up with --hop-config 1 against a one-hop chain",
    );
}

#[test]
fn up_rejects_malformed_hop_config_spec() {
    let temp = TempDir::new("up-malformed-spec");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fixture_bundle(&temp.path, &keys_dir);

    let output = run_up(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &["--hop-config", "hop.json"],
    );
    assert_up_rejected_before_verification(
        &output,
        "invalid --hop-config",
        "up with a --hop-config spec missing its index",
    );
}

#[test]
fn up_rejects_duplicate_hop_config_for_same_hop() {
    let temp = TempDir::new("up-duplicate-config");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fixture_bundle(&temp.path, &keys_dir);
    let first = temp.join("first.json");
    fs::write(&first, r#"{"endpoint":"one"}"#).expect("fixture config should be writable");
    let second = temp.join("second.json");
    fs::write(&second, r#"{"endpoint":"two"}"#).expect("fixture config should be writable");

    let first_text = first.to_string_lossy().into_owned();
    let spec = format!("0={}", second.display());
    let output = run_up(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &["--config", &first_text, "--hop-config", &spec],
    );
    assert_up_rejected_before_verification(
        &output,
        "duplicate config for hop index 0",
        "up with --config and --hop-config 0 both set",
    );
}

#[test]
fn up_rejects_conflicting_listen_options() {
    let temp = TempDir::new("up-listen-conflict");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fixture_bundle(&temp.path, &keys_dir);

    let output = run_up(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &["--listen", "127.0.0.1:1080", "--lan-port", "8080"],
    );
    assert_up_rejected_before_verification(
        &output,
        "--listen and --lan-port cannot be combined",
        "up with both --listen and --lan-port",
    );
}

/// Fake plugin speaking just enough JSON-RPC for `up`: it logs the
/// `config` from its `start` request, binds the requested listen
/// address as a TCP echo server, and exits on `stop`. When the hop
/// config carries a `stop_marker` path it writes that file on `stop`,
/// letting rollback tests prove the plugin was stopped via the
/// filesystem instead of racing event-bus output.
const FAKE_PLUGIN_SCRIPT: &str = r#"#!/usr/bin/env python3
import json
import socket
import sys
import threading


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def echo_loop(listener):
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return

        def handle(client):
            try:
                while True:
                    data = client.recv(65536)
                    if not data:
                        break
                    client.sendall(data)
            except OSError:
                pass
            finally:
                client.close()

        threading.Thread(target=handle, args=(conn,), daemon=True).start()


stop_marker = None
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        req = json.loads(line)
    except Exception:
        continue
    method = req.get("method")
    rid = req.get("id")
    if method == "start":
        params = (req.get("params") or {}).get("start") or {}
        hop_config = params.get("config")
        if isinstance(hop_config, dict):
            stop_marker = hop_config.get("stop_marker")
        send({
            "jsonrpc": "2.0",
            "method": "plugin_notification",
            "params": {"log": {"level": "info", "message": "mock-config " + json.dumps(params.get("config"))}},
        })
        host, port = params["socks_listen_addr"].rsplit(":", 1)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, int(port)))
        listener.listen(16)
        threading.Thread(target=echo_loop, args=(listener,), daemon=True).start()
        send({"jsonrpc": "2.0", "id": rid, "result": {"ok": {"payload": {"exit_ip": "203.0.113.7", "country": "NL"}}}})
    elif method == "stop":
        if stop_marker:
            with open(stop_marker, "w") as fh:
                fh.write("stopped")
        send({"jsonrpc": "2.0", "id": rid, "result": {"ok": {"payload": None}}})
        break
    else:
        send({"jsonrpc": "2.0", "id": rid, "result": {"ok": {"payload": None}}})
"#;

/// How long the spawned `up` process may take for each expected line.
const UP_LINE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long to wait for `up` to exit after SIGINT before failing.
const UP_EXIT_TIMEOUT: Duration = Duration::from_secs(10);

/// A spawned `up` child killed on drop if the test has not reaped it.
struct ManagedChild(Child);

impl Drop for ManagedChild {
    fn drop(&mut self) {
        match self.0.try_wait() {
            Ok(Some(_)) | Err(_) => {}
            Ok(None) => {
                if self.0.kill().is_ok() {
                    match self.0.wait() {
                        Ok(_) | Err(_) => {}
                    }
                }
            }
        }
    }
}

/// Collects stdout lines until every needle has been seen, in any order.
///
/// Event-bus lines race with lines printed directly by the `up` task,
/// so conditions must be collected order-independently. One deadline
/// bounds the whole wait: telemetry lines arrive every second forever,
/// so a per-line timeout would never fire if the expected line is
/// missing.
fn up_collect_until(lines: &mpsc::Receiver<String>, collected: &mut Vec<String>, needles: &[&str]) {
    let deadline = Instant::now() + UP_LINE_TIMEOUT;
    let mut pending: Vec<&str> = needles.to_vec();
    while !pending.is_empty() {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            panic!(
                "timed out waiting for {pending:?} from up; collected output:\n{}",
                collected.join("\n")
            );
        };
        match lines.recv_timeout(remaining) {
            Ok(line) => {
                pending.retain(|needle| !line.contains(needle));
                collected.push(line);
            }
            Err(error) => panic!(
                "timed out waiting for {pending:?} from up: {error}; collected output:\n{}",
                collected.join("\n")
            ),
        }
    }
}

/// Parses the socket address printed after `local proxy listening on `.
fn parse_listening_addr(line: &str) -> SocketAddr {
    line.strip_prefix("local proxy listening on ")
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|text| text.parse().ok())
        .unwrap_or_else(|| panic!("listening line should carry a socket address: {line}"))
}

/// Sends `payload` to the echo server at `addr` and asserts it returns intact.
fn assert_echo_round_trip(addr: SocketAddr, payload: &[u8]) {
    let mut stream = TcpStream::connect(addr).expect("client should connect to the echo server");
    stream
        .set_read_timeout(Some(UP_EXIT_TIMEOUT))
        .expect("read timeout should be set");
    stream
        .set_write_timeout(Some(UP_EXIT_TIMEOUT))
        .expect("write timeout should be set");
    stream.write_all(payload).expect("client should write");
    let mut echoed = vec![0_u8; payload.len()];
    stream
        .read_exact(&mut echoed)
        .expect("echoed payload should arrive");
    assert_eq!(echoed, payload, "payload should echo back intact");
}

/// Packs [`FAKE_PLUGIN_SCRIPT`] as the fixture bundle into `temp`.
fn pack_fake_plugin_bundle(temp: &Path, keys_dir: &Path) -> PathBuf {
    let manifest = temp.join("manifest.json");
    write_manifest(&manifest, 1);
    let bin = temp.join("fake_plugin.py");
    fs::write(&bin, FAKE_PLUGIN_SCRIPT).expect("fixture plugin script should be writable");
    let bundle = temp.join("wireguard.cxp");
    let pack = run_cli(&[
        "pack",
        "--manifest",
        &manifest.to_string_lossy(),
        "--bin",
        &bin.to_string_lossy(),
        "--key",
        &keys_dir.join("signing.key").to_string_lossy(),
        "--out",
        &bundle.to_string_lossy(),
    ]);
    assert_success(&pack, "pack");
    bundle
}

/// Spawns `up` piping stdout, and feeds its lines into a channel.
fn spawn_up(bundle: &Path, pubkey: &Path, config: &Path) -> (ManagedChild, mpsc::Receiver<String>) {
    spawn_up_with_args(
        bundle,
        pubkey,
        config,
        &["--listen".to_owned(), "127.0.0.1:0".to_owned()],
    )
}

/// Spawns `up` for one bundle and hop config with extra raw arguments.
fn spawn_up_with_args(
    bundle: &Path,
    pubkey: &Path,
    config: &Path,
    extra: &[String],
) -> (ManagedChild, mpsc::Receiver<String>) {
    let mut args: Vec<String> = vec![
        "up".to_owned(),
        "--plugin".to_owned(),
        bundle.to_string_lossy().into_owned(),
        "--pubkey".to_owned(),
        pubkey.to_string_lossy().into_owned(),
        "--config".to_owned(),
        config.to_string_lossy().into_owned(),
    ];
    args.extend(extra.iter().cloned());
    let child = Command::new(cli_path())
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("corsax-cli up should spawn");
    let mut child = ManagedChild(child);
    let stdout = child.0.stdout.take().expect("up stdout should be piped");
    let (line_tx, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(line) => {
                    if line_tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    (child, lines)
}

/// Polls `up` until it exits or [`UP_EXIT_TIMEOUT`] elapses.
fn wait_for_up_exit(child: &mut ManagedChild, collected: &[String]) -> ExitStatus {
    let mut waited = 0_u32;
    loop {
        if let Some(status) = child.0.try_wait().expect("up exit should be pollable") {
            return status;
        }
        waited += 1;
        assert!(
            Duration::from_millis(50 * u64::from(waited)) < UP_EXIT_TIMEOUT,
            "up should exit promptly after SIGINT; collected:\n{}",
            collected.join("\n")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn up_forwards_traffic_through_local_proxy_and_meters_it() {
    let temp = TempDir::new("up-proxy-e2e");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);

    let bundle = pack_fake_plugin_bundle(&temp.path, &keys_dir);

    let config = temp.join("hop.json");
    fs::write(&config, r#"{"endpoint":"one.example:51820"}"#)
        .expect("fixture config should be writable");

    let (mut child, lines) = spawn_up(&bundle, &keys_dir.join("verifying.pub"), &config);
    let pid = child.0.id();

    let mut collected: Vec<String> = Vec::new();
    // The mock-config event-bus line races with the directly printed
    // listening line, so collect until both have been seen.
    up_collect_until(
        &lines,
        &mut collected,
        &["local proxy listening on", "mock-config"],
    );
    let listening = collected
        .iter()
        .find(|line| line.contains("local proxy listening on"))
        .expect("listening line should have been collected");
    let proxy_addr = parse_listening_addr(listening);
    assert!(
        collected
            .iter()
            .any(|line| line.contains("mock-config") && line.contains("one.example:51820")),
        "the hop config should reach the plugin start request; collected:\n{}",
        collected.join("\n")
    );

    // The payload echoes back through proxy -> exit hop and is metered
    // in both directions by the shared speedometer.
    assert_echo_round_trip(proxy_addr, b"hello-corsax-proxy");

    up_collect_until(&lines, &mut collected, &["total_rx=18"]);
    let telemetry = collected
        .iter()
        .find(|line| line.contains("total_rx=18"))
        .expect("telemetry line should have been collected");
    assert!(
        telemetry.contains("total_tx=18"),
        "telemetry should meter both directions: {telemetry}"
    );

    // SIGINT should shut the proxy down, then disconnect the chain and
    // exit successfully.
    let kill = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .expect("kill command should run");
    assert!(kill.success(), "kill -INT should be delivered to up");

    let status = wait_for_up_exit(&mut child, &collected);
    assert!(
        status.success(),
        "up should exit successfully after SIGINT, got {status}; collected:\n{}",
        collected.join("\n")
    );
    up_collect_until(&lines, &mut collected, &["disconnected"]);
}

#[test]
fn up_with_valid_hop_config_proceeds_to_verification() {
    let temp = TempDir::new("up-valid-config");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let config = temp.join("hop.json");
    fs::write(&config, r#"{"endpoint":"one"}"#).expect("fixture config should be writable");
    // No bundle is packed at this path, so verification is the first
    // step that can fail once the valid config has been accepted.
    let missing_bundle = temp.join("missing.cxp");

    let config_text = config.to_string_lossy().into_owned();
    let output = run_up(
        &missing_bundle,
        &keys_dir.join("verifying.pub"),
        &["--config", &config_text],
    );
    assert!(
        !output.status.success(),
        "up with a missing bundle should fail: {}",
        output_text(&output)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("plugin verification failed"),
        "a valid hop config should pass validation and reach verification: {}",
        output_text(&output)
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("invalid JSON"),
        "a valid hop config must not be reported as invalid JSON: {}",
        output_text(&output)
    );
}

#[test]
fn up_tun_rejects_listen_flag_before_verification() {
    let temp = TempDir::new("up-tun-listen");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fixture_bundle(&temp.path, &keys_dir);

    let output = run_up(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &["--mode", "tun", "--listen", "127.0.0.1:1080"],
    );
    assert_up_rejected_before_verification(
        &output,
        "--listen cannot be combined with --mode tun",
        "up with --listen in tun mode",
    );
}

#[cfg(unix)]
#[test]
fn up_tun_rejects_invalid_bypass_cidr_before_verification() {
    let temp = TempDir::new("up-tun-bad-bypass");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fixture_bundle(&temp.path, &keys_dir);

    let output = run_up(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &["--mode", "tun", "--bypass-cidr", "203.0.113.0/33"],
    );
    assert_up_rejected_before_verification(
        &output,
        "prefix length exceeds 32",
        "up with an invalid --bypass-cidr in tun mode",
    );
}

/// Events recorded by the mock `corsax-netd` server in TUN tests.
#[cfg(unix)]
#[derive(Debug, Default)]
struct MockNetdState {
    /// How many `open_tun` requests were served.
    open_count: usize,
    /// How many `close_tun` requests were served.
    close_count: usize,
    /// Setup config of the most recent `open_tun`.
    last_config: Option<corsax_net::TunSetupConfig>,
    /// Marks handed to `protect_socket` requests, in order.
    protected_marks: Vec<u32>,
}

/// Spawns the mock netd server thread on `socket_path` and returns its
/// recording state.
#[cfg(unix)]
fn spawn_mock_netd(socket_path: &Path) -> Arc<Mutex<MockNetdState>> {
    if socket_path.exists() {
        fs::remove_file(socket_path).expect("stale mock netd socket should be removable");
    }
    let listener = UnixListener::bind(socket_path).expect("mock netd listener should bind");
    let state = Arc::new(Mutex::new(MockNetdState::default()));
    let thread_state = Arc::clone(&state);
    std::thread::spawn(move || serve_mock_netd(&listener, &thread_state));
    state
}

/// Serves one mock netd connection on a thread.
///
/// `open_tun` hands one end of a socketpair to the client as the TUN
/// descriptor stand-in (the same shape as `corsax-netd`'s mock
/// backend), keeping both ends open until `close_tun` or disconnect
/// so the client's TUN forwarder sees a live, idle, pollable
/// descriptor instead of an immediate EOF.
#[cfg(unix)]
fn serve_mock_netd(listener: &UnixListener, state: &Arc<Mutex<MockNetdState>>) {
    let Ok((stream, _peer)) = listener.accept() else {
        return;
    };
    // (handed-out end, held peer end) plus the active setup config.
    let mut session: Option<(UnixStream, UnixStream)> = None;
    let mut session_config: Option<corsax_net::TunSetupConfig> = None;
    loop {
        let Ok((payload, _fds)) = corsax_net::recv_message(&stream) else {
            return;
        };
        if payload.is_empty() {
            return;
        }
        let Ok(request) = corsax_net::decode_frame::<corsax_net::NetdRequest>(&payload) else {
            return;
        };

        let mut fd_to_pass = None;
        let mut drop_session = false;
        let response = match &request {
            corsax_net::NetdRequest::OpenTun { config } => match UnixStream::pair() {
                Ok((handed, held)) => {
                    // Replace any previous session ends, dropping the
                    // superseded pair (a second open never happens in
                    // these tests, but keep it sound).
                    drop(session.replace((handed, held)));
                    session_config = Some(config.clone());
                    {
                        let mut recorded = state.lock().expect("mock netd state lock poisoned");
                        recorded.open_count += 1;
                        recorded.last_config = Some(config.clone());
                    }
                    if let Some((handed, _held)) = &session {
                        fd_to_pass = Some(handed.as_fd());
                    }
                    corsax_net::NetdResponse::TunOpened {
                        interface_name: config.interface_name.clone(),
                    }
                }
                Err(error) => corsax_net::NetdResponse::Error {
                    code: corsax_net::ERROR_CODE_BACKEND_ERROR.to_owned(),
                    message: format!("mock socketpair failed: {error}"),
                },
            },
            corsax_net::NetdRequest::CloseTun => {
                {
                    let mut recorded = state.lock().expect("mock netd state lock poisoned");
                    recorded.close_count += 1;
                }
                drop_session = true;
                corsax_net::NetdResponse::TunClosed
            }
            corsax_net::NetdRequest::ProtectSocket { fwmark } => {
                {
                    let mut recorded = state.lock().expect("mock netd state lock poisoned");
                    recorded.protected_marks.push(*fwmark);
                }
                corsax_net::NetdResponse::SocketProtected { fwmark: *fwmark }
            }
            corsax_net::NetdRequest::Status => corsax_net::NetdResponse::Status {
                status: match &session_config {
                    Some(config) => corsax_net::NetdStatus::from_config(config),
                    None => corsax_net::NetdStatus::inactive(),
                },
            },
            _other => corsax_net::NetdResponse::Error {
                code: corsax_net::ERROR_CODE_INVALID_REQUEST.to_owned(),
                message: "unsupported mock netd request".to_owned(),
            },
        };

        let Ok(frame) = corsax_net::encode_frame(&response) else {
            return;
        };
        if corsax_net::send_message(&stream, &frame, fd_to_pass).is_err() {
            return;
        }
        if drop_session {
            drop(session.take());
            session_config = None;
        }
    }
}

/// Polls the mock netd state until `condition` holds or the exit
/// timeout elapses.
#[cfg(unix)]
fn wait_for_mock_netd(
    state: &Arc<Mutex<MockNetdState>>,
    description: &str,
    mut condition: impl FnMut(&MockNetdState) -> bool,
) {
    let deadline = Instant::now() + UP_EXIT_TIMEOUT;
    loop {
        {
            let recorded = state.lock().expect("mock netd state lock poisoned");
            if condition(&recorded) {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Spawns `up --mode tun` against `netd_socket` with extra raw TUN
/// arguments appended.
#[cfg(unix)]
fn spawn_up_tun(
    bundle: &Path,
    pubkey: &Path,
    config: &Path,
    netd_socket: &Path,
    extra: &[String],
) -> (ManagedChild, mpsc::Receiver<String>) {
    let mut args = vec![
        "--mode".to_owned(),
        "tun".to_owned(),
        "--netd-socket".to_owned(),
        netd_socket.to_string_lossy().into_owned(),
    ];
    args.extend(extra.iter().cloned());
    spawn_up_with_args(bundle, pubkey, config, &args)
}

#[cfg(unix)]
#[test]
fn up_tun_missing_netd_socket_rolls_back_started_plugin() {
    let temp = TempDir::new("up-tun-no-netd");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fake_plugin_bundle(&temp.path, &keys_dir);

    // The marker file proves the started plugin received `stop`
    // during rollback, without racing event-bus output.
    let marker = temp.join("plugin-stopped.txt");
    let config = temp.join("hop.json");
    fs::write(
        &config,
        format!(
            r#"{{"endpoint":"one.example:51820","stop_marker":"{}"}}"#,
            marker.display()
        ),
    )
    .expect("fixture config should be writable");
    let missing_socket = temp.join("no-netd.sock");
    assert!(
        !missing_socket.exists(),
        "the netd socket fixture must not exist"
    );

    let config_text = config.to_string_lossy().into_owned();
    let socket_text = missing_socket.to_string_lossy().into_owned();
    let output = run_up(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &[
            "--config",
            &config_text,
            "--mode",
            "tun",
            "--netd-socket",
            &socket_text,
        ],
    );
    assert!(
        !output.status.success(),
        "up --mode tun without a netd socket should fail loudly: {}",
        output_text(&output)
    );
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        stderr.contains("failed to connect to netd socket"),
        "failure should name the netd connect step: {}",
        output_text(&output)
    );
    assert!(
        stderr.contains("no-netd.sock"),
        "failure should name the missing socket path: {}",
        output_text(&output)
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        stdout.contains("connected; press Ctrl+C to disconnect"),
        "the chain connects before netd is contacted: {stdout}"
    );
    assert!(
        !stdout.contains("TUN forwarding"),
        "TUN forwarding must not start without a descriptor: {stdout}"
    );
    assert!(
        marker.exists(),
        "rollback should stop the started plugin; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn up_tun_mock_netd_round_trip_and_sigint_teardown() {
    let temp = TempDir::new("up-tun-mock-netd");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fake_plugin_bundle(&temp.path, &keys_dir);

    let config = temp.join("hop.json");
    fs::write(&config, r#"{"endpoint":"one.example:51820"}"#)
        .expect("fixture config should be writable");

    let socket_path = temp.join("netd.sock");
    let netd_state = spawn_mock_netd(&socket_path);

    let tun_args: Vec<String> = [
        "--tun-name",
        "corsax0",
        "--tun-cidr",
        "10.201.0.1/24",
        "--fwmark",
        "0xCA05",
        "--bypass-cidr",
        "203.0.113.0/24",
        "--bypass-cidr",
        "198.51.100.7/32",
        "--lan-port",
        "0",
    ]
    .iter()
    .map(|arg| (*arg).to_owned())
    .collect();
    let (mut child, lines) = spawn_up_tun(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &config,
        &socket_path,
        &tun_args,
    );
    let pid = child.0.id();

    let mut collected: Vec<String> = Vec::new();
    up_collect_until(
        &lines,
        &mut collected,
        &[
            "TUN forwarding on corsax0 (10.201.0.1/24)",
            "local proxy listening on 0.0.0.0:",
            "mock-config",
        ],
    );
    let lan_line = collected
        .iter()
        .find(|line| line.contains("local proxy listening on 0.0.0.0:"))
        .expect("LAN listening line should have been collected");
    let lan_addr = parse_listening_addr(lan_line);
    assert!(
        lan_addr.ip().is_unspecified(),
        "TUN-mode --lan-port should bind the wildcard address, got {lan_addr}"
    );

    // The mock daemon saw exactly the configured setup arrive.
    wait_for_mock_netd(&netd_state, "the mock netd open_tun", |recorded| {
        recorded.open_count == 1
    });
    {
        let recorded = netd_state.lock().expect("mock netd state lock poisoned");
        let opened = recorded
            .last_config
            .as_ref()
            .expect("the mock netd should have recorded the open config");
        assert_eq!(opened.interface_name, "corsax0");
        assert_eq!(opened.ipv4_cidr(), "10.201.0.1/24");
        assert_eq!(opened.fwmark, 0xCA05);
        assert_eq!(
            opened.bypass_ipv4_cidrs,
            vec!["203.0.113.0/24".to_owned(), "198.51.100.7/32".to_owned()],
            "both --bypass-cidr values should reach the daemon in order"
        );
    }

    // The 1-second speedometer loop runs alongside the forwarder.
    up_collect_until(&lines, &mut collected, &["telemetry:"]);

    // The explicit `--lan-port` listener serves LAN clients alongside
    // the TUN device: a payload echoes back through it to the exit hop.
    let lan_connect_addr = SocketAddr::new(
        "127.0.0.1".parse().expect("loopback fixture should parse"),
        lan_addr.port(),
    );
    assert_echo_round_trip(lan_connect_addr, b"hello-corsax-lan");

    // SIGINT tears the forwarder down, closes the TUN through the
    // mock daemon, disconnects the chain, and exits successfully.
    let kill = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .expect("kill command should run");
    assert!(kill.success(), "kill -INT should be delivered to up");

    let status = wait_for_up_exit(&mut child, &collected);
    assert!(
        status.success(),
        "up --mode tun should exit successfully after SIGINT, got {status}; collected:\n{}",
        collected.join("\n")
    );
    up_collect_until(&lines, &mut collected, &["disconnected"]);

    wait_for_mock_netd(&netd_state, "the mock netd close_tun", |recorded| {
        recorded.close_count == 1
    });
    let recorded = netd_state.lock().expect("mock netd state lock poisoned");
    assert_eq!(recorded.open_count, 1, "exactly one TUN should be opened");
    assert_eq!(recorded.close_count, 1, "exactly one TUN should be closed");
    // Socket protection is deferred (see `run_tun_mode` in the CLI):
    // the loopback exit hop needs no marking, and no other socket is
    // ever handed to the daemon by this CLI today.
    assert!(
        recorded.protected_marks.is_empty(),
        "ProtectSocket stays unwired until the orchestrator surfaces sockets"
    );
}

#[cfg(unix)]
#[test]
fn up_tun_lan_port_bind_failure_rolls_back_open_tun_and_plugin() {
    let temp = TempDir::new("up-tun-lan-bind-fail");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fake_plugin_bundle(&temp.path, &keys_dir);

    let marker = temp.join("plugin-stopped.txt");
    let config = temp.join("hop.json");
    fs::write(
        &config,
        format!(
            r#"{{"endpoint":"one.example:51820","stop_marker":"{}"}}"#,
            marker.display()
        ),
    )
    .expect("fixture config should be writable");

    let socket_path = temp.join("netd.sock");
    let netd_state = spawn_mock_netd(&socket_path);

    // Occupy the LAN port first so the TUN-mode LAN bind fails after
    // the TUN was already opened: rollback must close that TUN
    // (the `Some(client)` branch) and stop the started plugin.
    let blocker = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("blocker listener should bind an ephemeral port");
    let taken_port = blocker
        .local_addr()
        .expect("blocker listener should report its address")
        .port()
        .to_string();

    let config_text = config.to_string_lossy().into_owned();
    let socket_text = socket_path.to_string_lossy().into_owned();
    let output = run_up(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &[
            "--config",
            &config_text,
            "--mode",
            "tun",
            "--netd-socket",
            &socket_text,
            "--lan-port",
            &taken_port,
        ],
    );
    assert!(
        !output.status.success(),
        "up --mode tun with a taken --lan-port should fail: {}",
        output_text(&output)
    );
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        stderr.contains("failed to bind local proxy listener"),
        "failure should name the LAN bind step: {}",
        output_text(&output)
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        stdout.contains("connected; press Ctrl+C to disconnect"),
        "the chain connects before the LAN bind is attempted: {stdout}"
    );
    assert!(
        !stdout.contains("TUN forwarding"),
        "TUN forwarding must not be announced after a startup rollback: {stdout}"
    );
    assert!(
        marker.exists(),
        "rollback should stop the started plugin; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    wait_for_mock_netd(&netd_state, "the rollback close_tun", |recorded| {
        recorded.open_count == 1 && recorded.close_count == 1
    });
    drop(blocker);
}
