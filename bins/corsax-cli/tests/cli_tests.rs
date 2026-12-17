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
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
#[cfg(unix)]
use std::os::fd::AsFd as _;
#[cfg(unix)]
use std::os::fd::BorrowedFd;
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
/// `config`, upstream, and listen address from its `start` request,
/// binds the requested listen address as a TCP echo server, and exits
/// on `stop`. A hop started with an upstream relays accepted payload
/// to that upstream instead of echoing, so multi-hop tests prove
/// traffic traverses every hop. It retries the requested bind
/// briefly, then falls back to an ephemeral port, reporting the bound
/// address in its log line and a `Ready` notification (the path a
/// plugin binding `127.0.0.1:0` takes). When the hop config carries a
/// `stop_marker` path it writes that file on `stop`; with `stop_log`
/// plus `hop_label` it appends its label instead, letting tests prove
/// stop order via the filesystem instead of racing event-bus output.
const FAKE_PLUGIN_SCRIPT: &str = r#"#!/usr/bin/env python3
import json
import socket
import sys
import threading
import time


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


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def relay_loop(listener, upstream):
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return

        def handle(client):
            try:
                host, port = upstream.rsplit(":", 1)
                dest = socket.create_connection((host, int(port)))
            except OSError:
                client.close()
                return
            threading.Thread(target=pump, args=(dest, client), daemon=True).start()
            pump(client, dest)
            dest.close()
            client.close()

        threading.Thread(target=handle, args=(conn,), daemon=True).start()


stop_marker = None
stop_log = None
hop_label = None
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
            stop_log = hop_config.get("stop_log")
            hop_label = hop_config.get("hop_label")
        upstream = params.get("upstream_socks_addr")
        host, port = params["socks_listen_addr"].rsplit(":", 1)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # The orchestrator frees its allocation probe before we bind,
        # so retry briefly, then fall back to an ephemeral port and
        # report the real address via Ready below.
        bound = False
        for _ in range(20):
            try:
                listener.bind((host, int(port)))
                bound = True
                break
            except OSError:
                time.sleep(0.05)
        if not bound:
            listener.bind((host, 0))
        listener.listen(16)
        bound_host, bound_port = listener.getsockname()[:2]
        bound_addr = str(bound_host) + ":" + str(bound_port)
        send({
            "jsonrpc": "2.0",
            "method": "plugin_notification",
            "params": {"log": {"level": "info", "message": "mock-config " + json.dumps(params.get("config")) + " upstream=" + str(upstream) + " listen=" + bound_addr}},
        })
        send({
            "jsonrpc": "2.0",
            "method": "plugin_notification",
            "params": {"ready": {"listen_addr": bound_addr}},
        })
        if upstream:
            threading.Thread(target=relay_loop, args=(listener, upstream), daemon=True).start()
        else:
            threading.Thread(target=echo_loop, args=(listener,), daemon=True).start()
        send({"jsonrpc": "2.0", "id": rid, "result": {"ok": {"payload": {"exit_ip": "203.0.113.7", "country": "NL"}}}})
    elif method == "stop":
        if stop_marker:
            with open(stop_marker, "w") as fh:
                fh.write("stopped")
        if stop_log and hop_label:
            with open(stop_log, "a") as fh:
                fh.write(hop_label + "\n")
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

/// Extracts `field`'s value from the collected `mock-config` log line
/// targeted at `hop_id` (either `wireguard-1` or `wireguard-2`).
fn collected_hop_field(collected: &[String], hop_id: &str, field: &str) -> String {
    let line = collected
        .iter()
        .find(|line| line.contains(&format!("{hop_id}:")) && line.contains("mock-config"))
        .unwrap_or_else(|| panic!("{hop_id} mock-config line should be collected"));
    line.split(field)
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("{hop_id} line should carry {field}: {line}"))
        .to_owned()
}

/// Parses the socket address printed after `local proxy listening on `.
fn parse_listening_addr(line: &str) -> SocketAddr {
    line.strip_prefix("local proxy listening on ")
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|text| text.parse().ok())
        .unwrap_or_else(|| panic!("listening line should carry a socket address: {line}"))
}

/// Extracts the exit-hop address from the collected TUN banner.
#[cfg(unix)]
fn exit_addr_from_banner(collected: &[String]) -> SocketAddr {
    let tun_line = collected
        .iter()
        .find(|line| line.contains("TUN forwarding on"))
        .unwrap_or_else(|| panic!("TUN forwarding line should have been collected: {collected:?}"));
    tun_line
        .split("to exit hop ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|text| text.parse().ok())
        .unwrap_or_else(|| panic!("TUN line should carry the exit hop: {tun_line}"))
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
    spawn_up_from_args(&args)
}

/// Spawns `up` with a fully built argument list, piping stdout into a
/// line channel like [`spawn_up_with_args`].
fn spawn_up_from_args(args: &[String]) -> (ManagedChild, mpsc::Receiver<String>) {
    let child = Command::new(cli_path())
        .args(args)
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

/// Sends SIGINT to a running `up`, asserts it exits successfully, and
/// collects the disconnect banner.
#[cfg(unix)]
fn interrupt_up_and_expect_success(
    child: &mut ManagedChild,
    lines: &mpsc::Receiver<String>,
    collected: &mut Vec<String>,
) {
    let pid = child.0.id();
    let kill = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .expect("kill command should run");
    assert!(kill.success(), "kill -INT should be delivered to up");

    let status = wait_for_up_exit(child, collected);
    assert!(
        status.success(),
        "up --mode tun should exit successfully after SIGINT, got {status}; collected:\n{}",
        collected.join("\n")
    );
    up_collect_until(lines, collected, &["disconnected"]);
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
fn up_multi_hop_forwards_through_local_proxy_and_meters_it() {
    let temp = TempDir::new("up-multi-hop-e2e");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);

    let bundle = pack_fake_plugin_bundle(&temp.path, &keys_dir);

    let stop_log = temp.join("stopped.txt");
    let stop_log_text = stop_log.to_string_lossy().into_owned();
    let config_zero = temp.join("hop0.json");
    fs::write(
        &config_zero,
        format!(
            r#"{{"endpoint":"hop-zero.example:51820","hop_label":"hop-1","stop_log":{stop_log_text:?}}}"#
        ),
    )
    .expect("hop 0 fixture config should be writable");
    let config_one = temp.join("hop1.json");
    fs::write(
        &config_one,
        format!(
            r#"{{"endpoint":"hop-one.example:51820","hop_label":"hop-2","stop_log":{stop_log_text:?}}}"#
        ),
    )
    .expect("hop 1 fixture config should be writable");

    let bundle_text = bundle.to_string_lossy().into_owned();
    let pubkey_text = keys_dir
        .join("verifying.pub")
        .to_string_lossy()
        .into_owned();
    let spec_zero = format!("0={}", config_zero.display());
    let spec_one = format!("1={}", config_one.display());
    let args = vec![
        "up".to_owned(),
        "--plugin".to_owned(),
        bundle_text.clone(),
        "--plugin".to_owned(),
        bundle_text,
        "--pubkey".to_owned(),
        pubkey_text,
        "--hop-config".to_owned(),
        spec_zero,
        "--hop-config".to_owned(),
        spec_one,
        "--listen".to_owned(),
        "127.0.0.1:0".to_owned(),
    ];
    let (mut child, lines) = spawn_up_from_args(&args);

    let mut collected: Vec<String> = Vec::new();
    up_collect_until(
        &lines,
        &mut collected,
        &[
            "local proxy listening on",
            "hop-zero.example:51820",
            "hop-one.example:51820",
        ],
    );
    let listening = collected
        .iter()
        .find(|line| line.contains("local proxy listening on"))
        .expect("listening line should have been collected");
    let proxy_addr = parse_listening_addr(listening);

    // Each hop's mock-config log line is targeted at its hop id
    // (`wireguard-1` first, `wireguard-2` second); hop 2 must have
    // been handed hop 1's listen address as its upstream, and the
    // proxy banner must forward to hop 2 (the exit hop).
    let first_listen = collected_hop_field(&collected, "wireguard-1", "listen=");
    let second_upstream = collected_hop_field(&collected, "wireguard-2", "upstream=");
    let second_listen = collected_hop_field(&collected, "wireguard-2", "listen=");
    assert_eq!(
        collected_hop_field(&collected, "wireguard-1", "upstream="),
        "None",
        "the first hop should have no upstream"
    );
    assert_eq!(
        second_upstream, first_listen,
        "hop 2 must chain onto hop 1's listen address"
    );
    assert_ne!(
        first_listen, second_listen,
        "each hop needs its own ephemeral port"
    );
    assert!(
        listening.contains(&format!("forwarding to {second_listen}")),
        "the local proxy should forward to the exit hop {second_listen}: {listening}"
    );

    // The payload echoes back through proxy -> exit hop -> hop 1 ->
    // echo server and is metered in both directions.
    assert_echo_round_trip(proxy_addr, b"hello-multi-hop!!");

    up_collect_until(&lines, &mut collected, &["total_rx=17"]);
    let telemetry = collected
        .iter()
        .find(|line| line.contains("total_rx=17"))
        .expect("telemetry line should have been collected");
    assert!(
        telemetry.contains("total_tx=17"),
        "telemetry should meter both directions: {telemetry}"
    );

    sigint_and_assert_reverse_stop(&mut child, &lines, &mut collected, &stop_log);
}

/// Sends SIGINT to a running multi-hop `up`, asserts clean exit, and
/// verifies from the plugins' shared stop log that teardown stopped
/// the exit hop before hop 1. (Both plugins append their label on
/// `stop`, before answering, and `up` only prints "disconnected"
/// after the orchestrator finished stopping them.)
fn sigint_and_assert_reverse_stop(
    child: &mut ManagedChild,
    lines: &mpsc::Receiver<String>,
    collected: &mut Vec<String>,
    stop_log: &Path,
) {
    let pid = child.0.id();
    let kill = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .expect("kill command should run");
    assert!(kill.success(), "kill -INT should be delivered to up");

    let status = wait_for_up_exit(child, collected);
    assert!(
        status.success(),
        "multi-hop up should exit successfully after SIGINT, got {status}; collected:\n{}",
        collected.join("\n")
    );
    up_collect_until(lines, collected, &["disconnected"]);

    let stopped =
        fs::read_to_string(stop_log).expect("both hops should have recorded receiving stop");
    assert_eq!(
        stopped.lines().collect::<Vec<_>>(),
        ["hop-2", "hop-1"],
        "SIGINT teardown should stop hops in reverse order"
    );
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

/// One lifecycle event the mock `corsax-netd` served, in arrival
/// order. `DnsRevertToDirect` is recorded by the mock itself when it
/// handles `CloseTun`, mirroring the real daemon's revert inside its
/// close dispatch.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum MockNetdEvent {
    /// An `open_tun` request was served.
    OpenTun,
    /// An `open_tun` request was refused with a backend error.
    OpenTunFailed,
    /// A `set_dns` request was accepted with this config and path.
    SetDns {
        /// Config the daemon now reports as active.
        config: corsax_domain::DnsConfig,
        /// Upstream path the request asked for.
        upstream_path: corsax_net::DnsUpstreamPath,
    },
    /// A `close_tun` request was served.
    CloseTun,
    /// The mock reverted the hosted path to `Direct` while handling
    /// `close_tun` (the real daemon's fail-closed teardown order).
    DnsRevertToDirect,
}

/// Events recorded by the mock `corsax-netd` server in TUN tests.
#[cfg(unix)]
#[derive(Debug, Default)]
struct MockNetdState {
    /// Lifecycle events in arrival order, so tests can assert exact
    /// request ordering instead of only counts.
    events: Vec<MockNetdEvent>,
    /// Setup config of the most recent `open_tun`.
    last_config: Option<corsax_net::TunSetupConfig>,
    /// Marks handed to `protect_socket` requests, in order.
    protected_marks: Vec<u32>,
    /// Address the mock reports as its hosted DNS listen address.
    dns_listen_addr: Option<SocketAddr>,
    /// Config the mock reports as its initial hosted DNS config.
    initial_dns_config: Option<corsax_domain::DnsConfig>,
    /// Whether `open_tun` answers a backend error instead of
    /// creating a session (models a daemon whose backend failed).
    fail_open: bool,
    /// Whether the mock starts with a TUN already active (another
    /// `up` session owns it), so `Status` reports `active: true`.
    initially_active: bool,
}

#[cfg(unix)]
impl MockNetdState {
    /// How many `open_tun` requests were served.
    fn open_count(&self) -> usize {
        self.events
            .iter()
            .filter(|event| matches!(event, MockNetdEvent::OpenTun))
            .count()
    }

    /// How many `close_tun` requests were served.
    fn close_count(&self) -> usize {
        self.events
            .iter()
            .filter(|event| matches!(event, MockNetdEvent::CloseTun))
            .count()
    }

    /// `(config, upstream path)` pairs from accepted `set_dns`
    /// requests, in order.
    fn dns_updates(&self) -> Vec<(corsax_domain::DnsConfig, corsax_net::DnsUpstreamPath)> {
        self.events
            .iter()
            .filter_map(|event| match event {
                MockNetdEvent::SetDns {
                    config,
                    upstream_path,
                } => Some((config.clone(), *upstream_path)),
                _ => None,
            })
            .collect()
    }
}

/// Spawns the mock netd server thread on `socket_path` and returns its
/// recording state.
#[cfg(unix)]
fn spawn_mock_netd(socket_path: &Path) -> Arc<Mutex<MockNetdState>> {
    spawn_mock_netd_inner(socket_path, None, None)
}

/// Spawns the mock netd with DNS hosting enabled at `dns_listen` over
/// `initial_config`, mirroring a daemon started with `--dns-listen`.
#[cfg(unix)]
fn spawn_mock_netd_with_dns(
    socket_path: &Path,
    dns_listen: SocketAddr,
    initial_config: corsax_domain::DnsConfig,
) -> Arc<Mutex<MockNetdState>> {
    spawn_mock_netd_inner(socket_path, Some(dns_listen), Some(initial_config))
}

/// Spawns the DNS-hosting mock with `open_tun` refusing every request
/// like a daemon backend failure.
///
/// The flag is set before the client can connect (the child process
/// starts after this returns), so no request observes it mid-flight.
#[cfg(unix)]
fn spawn_mock_netd_failing_open(
    socket_path: &Path,
    dns_listen: SocketAddr,
    initial_config: corsax_domain::DnsConfig,
) -> Arc<Mutex<MockNetdState>> {
    let state = spawn_mock_netd_inner(socket_path, Some(dns_listen), Some(initial_config));
    state
        .lock()
        .expect("mock netd state lock poisoned")
        .fail_open = true;
    state
}

/// Spawns the DNS-hosting mock with a TUN already active, as if
/// another `up` session owned the daemon (models a concurrent run).
#[cfg(unix)]
fn spawn_mock_netd_with_active_tun(
    socket_path: &Path,
    dns_listen: SocketAddr,
    initial_config: corsax_domain::DnsConfig,
) -> Arc<Mutex<MockNetdState>> {
    let state = spawn_mock_netd_inner(socket_path, Some(dns_listen), Some(initial_config));
    state
        .lock()
        .expect("mock netd state lock poisoned")
        .initially_active = true;
    state
}

/// Shared mock-netd spawn behind both hosting modes.
#[cfg(unix)]
fn spawn_mock_netd_inner(
    socket_path: &Path,
    dns_listen: Option<SocketAddr>,
    initial_config: Option<corsax_domain::DnsConfig>,
) -> Arc<Mutex<MockNetdState>> {
    if socket_path.exists() {
        fs::remove_file(socket_path).expect("stale mock netd socket should be removable");
    }
    let listener = UnixListener::bind(socket_path).expect("mock netd listener should bind");
    let state = Arc::new(Mutex::new(MockNetdState {
        dns_listen_addr: dns_listen,
        initial_dns_config: initial_config,
        ..MockNetdState::default()
    }));
    let thread_state = Arc::clone(&state);
    std::thread::spawn(move || serve_mock_netd(&listener, &thread_state));
    state
}

/// Builds a plain-DNS config pointing at `server` for the DNS tests.
#[cfg(unix)]
fn plain_dns_config(server: Ipv4Addr) -> corsax_domain::DnsConfig {
    let mut config = corsax_domain::DnsConfig::default();
    config.mode = corsax_domain::DnsMode::Plain;
    config.servers = vec![std::net::IpAddr::V4(server)];
    config.enable_ipv6 = false;
    config
}

/// Applies one mock `SetDns` request to the session snapshot,
/// recording it, or refuses it when hosting is disabled.
#[cfg(unix)]
fn mock_set_dns(
    state: &Arc<Mutex<MockNetdState>>,
    session_dns: &mut Option<corsax_net::NetdDnsStatus>,
    config: &corsax_domain::DnsConfig,
    upstream_path: corsax_net::DnsUpstreamPath,
) -> corsax_net::NetdResponse {
    if let Some(dns) = session_dns {
        dns.config.clone_from(config);
        dns.upstream_path = upstream_path;
        state
            .lock()
            .expect("mock netd state lock poisoned")
            .events
            .push(MockNetdEvent::SetDns {
                config: config.clone(),
                upstream_path,
            });
        corsax_net::NetdResponse::DnsUpdated {
            config: config.clone(),
            upstream_path,
        }
    } else {
        corsax_net::NetdResponse::Error {
            code: corsax_net::ERROR_CODE_DNS_NOT_ENABLED.to_owned(),
            message: "mock netd was started without DNS hosting".to_owned(),
        }
    }
}

/// Serves one mock `open_tun`: a configured failure answers a backend
/// error (recorded, so tests can prove it happened after the DNS
/// switch), otherwise a socketpair stands in for the TUN descriptor
/// and the handed-out end is returned for descriptor passing.
#[cfg(unix)]
fn mock_open_tun<'a>(
    state: &Arc<Mutex<MockNetdState>>,
    config: &corsax_net::TunSetupConfig,
    session: &'a mut Option<(UnixStream, UnixStream)>,
    session_config: &mut Option<corsax_net::TunSetupConfig>,
) -> (corsax_net::NetdResponse, Option<BorrowedFd<'a>>) {
    let mut recorded = state.lock().expect("mock netd state lock poisoned");
    if recorded.fail_open {
        recorded.events.push(MockNetdEvent::OpenTunFailed);
        return (
            corsax_net::NetdResponse::Error {
                code: corsax_net::ERROR_CODE_BACKEND_ERROR.to_owned(),
                message: "mock open_tun backend failure".to_owned(),
            },
            None,
        );
    }
    let Ok((handed, held)) = UnixStream::pair() else {
        return (
            corsax_net::NetdResponse::Error {
                code: corsax_net::ERROR_CODE_BACKEND_ERROR.to_owned(),
                message: "mock socketpair failed".to_owned(),
            },
            None,
        );
    };
    // Replace any previous session ends, dropping the superseded
    // pair (a second open never happens in these tests, but keep it
    // sound).
    drop(session.replace((handed, held)));
    session_config.replace(config.clone());
    recorded.events.push(MockNetdEvent::OpenTun);
    recorded.last_config = Some(config.clone());
    drop(recorded);
    (
        corsax_net::NetdResponse::TunOpened {
            interface_name: config.interface_name.clone(),
        },
        session.as_ref().map(|(handed, _held)| handed.as_fd()),
    )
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
    let mut session_config: Option<corsax_net::TunSetupConfig> = {
        let recorded = state.lock().expect("mock netd state lock poisoned");
        recorded
            .initially_active
            .then(corsax_net::TunSetupConfig::default)
    };
    // Hosted-DNS snapshot, seeded from the spawn-time hosting mode:
    // `Some` only when this mock was started with DNS hosting, and
    // kept across TUN cycles like the real daemon's listener.
    let mut session_dns: Option<corsax_net::NetdDnsStatus> = {
        let recorded = state.lock().expect("mock netd state lock poisoned");
        match (&recorded.dns_listen_addr, &recorded.initial_dns_config) {
            (Some(listen_addr), Some(config)) => Some(corsax_net::NetdDnsStatus::new(
                *listen_addr,
                config.clone(),
                corsax_net::DnsUpstreamPath::Direct,
            )),
            _ => None,
        }
    };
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

        let mut fd_to_pass: Option<BorrowedFd<'_>> = None;
        let mut drop_session = false;
        let response = match &request {
            corsax_net::NetdRequest::OpenTun { config } => {
                let (response, fd) =
                    mock_open_tun(state, config, &mut session, &mut session_config);
                fd_to_pass = fd;
                response
            }
            corsax_net::NetdRequest::CloseTun => {
                {
                    let mut recorded = state.lock().expect("mock netd state lock poisoned");
                    recorded.events.push(MockNetdEvent::CloseTun);
                    // Like the real daemon, closing the TUN reverts
                    // the hosted path to Direct (the listener and
                    // config stay), recorded in the same ordered log
                    // so tests can prove no pre-close switch was sent.
                    if session_dns.is_some() {
                        recorded.events.push(MockNetdEvent::DnsRevertToDirect);
                    }
                }
                if let Some(dns) = &mut session_dns {
                    dns.upstream_path = corsax_net::DnsUpstreamPath::Direct;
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
            corsax_net::NetdRequest::Status => {
                let base = match &session_config {
                    Some(config) => corsax_net::NetdStatus::from_config(config),
                    None => corsax_net::NetdStatus::inactive(),
                };
                corsax_net::NetdResponse::Status {
                    status: base.with_dns(session_dns.clone()),
                }
            }
            corsax_net::NetdRequest::SetDns {
                config,
                upstream_path,
            } => mock_set_dns(state, &mut session_dns, config, *upstream_path),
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
        recorded.open_count() == 1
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
    interrupt_up_and_expect_success(&mut child, &lines, &mut collected);

    wait_for_mock_netd(&netd_state, "the mock netd close_tun", |recorded| {
        recorded.close_count() == 1
    });
    let recorded = netd_state.lock().expect("mock netd state lock poisoned");
    assert_eq!(
        (recorded.open_count(), recorded.close_count()),
        (1, 1),
        "exactly one TUN should be opened and closed"
    );
    // Socket protection is deferred (see `run_tun_mode` in the CLI):
    // the SDK's ProtectSocket is a Host-to-plugin request whose
    // descriptor lives in the plugin's table, the loopback exit hop
    // needs no marking, and no host-owned socket is ever handed to
    // the daemon by this CLI today.
    assert!(
        recorded.protected_marks.is_empty(),
        "ProtectSocket stays unwired until plugin sockets reach the Host"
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
        recorded.open_count() == 1 && recorded.close_count() == 1
    });
    drop(blocker);
}

#[test]
fn up_tun_rejects_invalid_dns_config_before_verification() {
    let temp = TempDir::new("up-tun-bad-dns-config");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fixture_bundle(&temp.path, &keys_dir);
    let dns_config = temp.join("dns.json");
    fs::write(
        &dns_config,
        r#"{"mode":"system","servers":[],"endpoint":null,"enable_ipv6":true}"#,
    )
    .expect("fixture DNS config should be writable");

    let dns_text = dns_config.to_string_lossy().into_owned();
    let output = run_up(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &["--mode", "tun", "--dns-config", &dns_text],
    );
    assert_up_rejected_before_verification(
        &output,
        "invalid DNS config",
        "up --mode tun with a System-mode --dns-config",
    );
}

/// Spawns a plain-HTTP echo mock on a loopback port answering `body`.
fn spawn_http_echo_mock(body: String) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("HTTP echo mock should bind");
    let addr = listener.local_addr().expect("HTTP echo mock addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let body = body.clone();
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            raw.extend_from_slice(&chunk[..read]);
                            if raw.windows(4).any(|window| window == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            });
        }
    });
    addr
}

/// Spawns a no-auth `SOCKS5` mock forwarding to whatever it is asked
/// for and recording each `CONNECT` destination as `ip:port`.
fn spawn_socks5_mock() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("SOCKS5 mock should bind");
    let addr = listener.local_addr().expect("SOCKS5 mock addr");
    let targets = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&targets);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(client) = stream else {
                continue;
            };
            let recorded = Arc::clone(&recorded);
            std::thread::spawn(move || serve_socks5_connection(client, &recorded));
        }
    });
    (addr, targets)
}

/// Serves one `SOCKS5` mock connection: greeting, `CONNECT`, reply,
/// then bidirectional forwarding until either side closes.
fn serve_socks5_connection(mut client: TcpStream, recorded: &Arc<Mutex<Vec<String>>>) {
    let mut head = [0u8; 2];
    if client.read_exact(&mut head).is_err() {
        return;
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    if client.read_exact(&mut methods).is_err() {
        return;
    }
    if client.write_all(&[5, 0]).is_err() {
        return;
    }
    let mut request = [0u8; 4];
    if client.read_exact(&mut request).is_err() {
        return;
    }
    let target: SocketAddr = match request[3] {
        1 => {
            let mut octets = [0u8; 4];
            if client.read_exact(&mut octets).is_err() {
                return;
            }
            let mut port_buf = [0u8; 2];
            if client.read_exact(&mut port_buf).is_err() {
                return;
            }
            SocketAddr::new(
                std::net::IpAddr::V4(Ipv4Addr::from(octets)),
                u16::from_be_bytes(port_buf),
            )
        }
        3 => {
            let mut len_buf = [0u8; 1];
            if client.read_exact(&mut len_buf).is_err() {
                return;
            }
            let mut name = vec![0u8; usize::from(len_buf[0])];
            if client.read_exact(&mut name).is_err() {
                return;
            }
            let mut port_buf = [0u8; 2];
            if client.read_exact(&mut port_buf).is_err() {
                return;
            }
            let host = String::from_utf8_lossy(&name).into_owned();
            // Deterministic stand-in for proxy-side DNS.
            let ip: std::net::IpAddr = if host == "localhost" {
                std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                match host.parse() {
                    Ok(ip) => ip,
                    Err(_) => return,
                }
            };
            SocketAddr::new(ip, u16::from_be_bytes(port_buf))
        }
        _ => return,
    };
    recorded
        .lock()
        .expect("SOCKS5 target log lock poisoned")
        .push(target.to_string());
    let Ok(mut upstream) = TcpStream::connect(target) else {
        let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
        return;
    };
    let bound: SocketAddr = upstream.local_addr().unwrap_or(target);
    let mut reply = vec![5, 0, 0, 1];
    match bound.ip() {
        std::net::IpAddr::V4(ip) => reply.extend_from_slice(&ip.octets()),
        std::net::IpAddr::V6(ip) => {
            reply[3] = 4;
            reply.extend_from_slice(&ip.octets());
        }
    }
    reply.extend_from_slice(&bound.port().to_be_bytes());
    if client.write_all(&reply).is_err() {
        return;
    }
    let Ok(mut client_read) = client.try_clone() else {
        return;
    };
    let Ok(mut upstream_write) = upstream.try_clone() else {
        return;
    };
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut client_read, &mut upstream_write);
    });
    let _ = std::io::copy(&mut upstream, &mut client);
}

/// Builds one DNS response echoing the question with a single `A`
/// answer carrying `answer_ip`.
fn dns_mock_response(query: &[u8], answer_ip: Ipv4Addr) -> Vec<u8> {
    assert!(query.len() >= 12, "DNS mock received a truncated query");
    let mut offset = 12;
    while offset < query.len() && query[offset] != 0 {
        offset += usize::from(query[offset]) + 1;
    }
    let question_end = offset + 5;
    assert!(
        question_end <= query.len(),
        "DNS mock received a malformed question"
    );
    let mut response = query[..12].to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&query[12..question_end]);
    response.extend_from_slice(&0xC00Cu16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&60u32.to_be_bytes());
    response.extend_from_slice(&4u16.to_be_bytes());
    response.extend_from_slice(&answer_ip.octets());
    response
}

/// Spawns a DNS mock answering `A` queries with `answer_ip` over both
/// UDP and TCP on one loopback port (TCP carries the `SOCKS5` case).
///
/// The two listeners must share a port, but a UDP ephemeral port is
/// not reserved for TCP, so the pair is retried until both binds
/// succeed (tests run concurrently in one process).
fn spawn_dns_mock(answer_ip: Ipv4Addr) -> SocketAddr {
    for _ in 0..32 {
        let Ok(udp) = UdpSocket::bind("127.0.0.1:0") else {
            continue;
        };
        let addr = udp.local_addr().expect("DNS mock addr");
        let Ok(listener) = TcpListener::bind(addr) else {
            continue;
        };
        let udp_thread = udp.try_clone().expect("DNS UDP mock should clone");
        std::thread::spawn(move || {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, peer)) = udp_thread.recv_from(&mut buffer) {
                let response = dns_mock_response(&buffer[..len], answer_ip);
                let _ = udp_thread.send_to(&response, peer);
            }
        });
        drop(udp);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    continue;
                };
                std::thread::spawn(move || {
                    loop {
                        let mut len_buf = [0u8; 2];
                        if stream.read_exact(&mut len_buf).is_err() {
                            break;
                        }
                        let len = usize::from(u16::from_be_bytes(len_buf));
                        let mut message = vec![0u8; len];
                        if stream.read_exact(&mut message).is_err() {
                            break;
                        }
                        let response = dns_mock_response(&message, answer_ip);
                        let mut framed = u16::try_from(response.len())
                            .expect("mock response fits framing")
                            .to_be_bytes()
                            .to_vec();
                        framed.extend_from_slice(&response);
                        if stream.write_all(&framed).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        return addr;
    }
    panic!("could not bind one UDP+TCP loopback port for the DNS mock");
}

#[test]
fn diag_json_and_human_output_via_socks5_against_local_mocks() {
    let http_addr = spawn_http_echo_mock("203.0.113.7\n".to_owned());
    let dns_addr = spawn_dns_mock(Ipv4Addr::new(192, 0, 2, 1));
    let (socks_addr, socks_targets) = spawn_socks5_mock();

    let socks_text = socks_addr.to_string();
    let http_url = format!("http://{http_addr}/ip");
    let dns_text = dns_addr.to_string();

    let json_output = run_cli(&[
        "diag",
        "--socks",
        &socks_text,
        "--exit-ip-url",
        &http_url,
        "--dns-server",
        &dns_text,
        "--probe-domain",
        "example.test",
        "--json",
    ]);
    assert_success(&json_output, "diag --json via local mocks");
    let stdout = String::from_utf8_lossy(&json_output.stdout).into_owned();
    let value: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("diag --json should emit one JSON object");
    assert_eq!(value["exit_ip"]["status"], "ok", "diag JSON: {value}");
    assert_eq!(value["exit_ip"]["ip"], "203.0.113.7", "diag JSON: {value}");
    assert_eq!(value["dns"]["status"], "ok", "diag JSON: {value}");
    assert_eq!(value["dns"]["record_type"], "A", "diag JSON: {value}");
    assert_eq!(value["dns"]["domain"], "example.test", "diag JSON: {value}");
    assert_eq!(
        value["dns"]["ips"],
        serde_json::json!(["192.0.2.1"]),
        "diag JSON: {value}"
    );

    let recorded = socks_targets
        .lock()
        .expect("SOCKS5 target log lock poisoned");
    assert!(
        recorded.contains(&http_addr.to_string()),
        "the SOCKS5 mock should have tunnelled the exit-IP probe to {http_addr}, got {recorded:?}"
    );
    assert!(
        recorded.contains(&dns_addr.to_string()),
        "the SOCKS5 mock should have tunnelled the DNS probe to {dns_addr}, got {recorded:?}"
    );
    drop(recorded);

    let human_output = run_cli(&[
        "diag",
        "--socks",
        &socks_text,
        "--exit-ip-url",
        &http_url,
        "--dns-server",
        &dns_text,
        "--probe-domain",
        "example.test",
    ]);
    assert_success(&human_output, "diag (human) via local mocks");
    let stdout = String::from_utf8_lossy(&human_output.stdout).into_owned();
    assert!(
        stdout.contains("exit-ip: ip=203.0.113.7"),
        "human diag should print the exit IP: {stdout}"
    );
    assert!(
        stdout.contains("dns:") && stdout.contains("192.0.2.1") && stdout.contains("status=ok"),
        "human diag should print the DNS result with a bare-probe ok status: {stdout}"
    );
}

#[test]
fn diag_baseline_comparison_reports_leak_verdict() {
    let http_addr = spawn_http_echo_mock("203.0.113.7\n".to_owned());
    let target_dns = spawn_dns_mock(Ipv4Addr::new(192, 0, 2, 1));
    let matching_baseline = spawn_dns_mock(Ipv4Addr::new(192, 0, 2, 1));
    let mismatching_baseline = spawn_dns_mock(Ipv4Addr::new(192, 0, 2, 2));
    let (socks_addr, _socks_targets) = spawn_socks5_mock();

    let socks_text = socks_addr.to_string();
    let http_url = format!("http://{http_addr}/ip");
    let target_text = target_dns.to_string();
    let matching_text = matching_baseline.to_string();
    let mismatching_text = mismatching_baseline.to_string();

    // Equal address sets: the verdict is a real pass.
    let passing = run_cli(&[
        "diag",
        "--socks",
        &socks_text,
        "--exit-ip-url",
        &http_url,
        "--dns-server",
        &target_text,
        "--baseline-server",
        &matching_text,
        "--probe-domain",
        "example.test",
        "--json",
    ]);
    assert_success(&passing, "diag --baseline-server with matching answers");
    let stdout = String::from_utf8_lossy(&passing.stdout).into_owned();
    let value: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("diag --json should emit one JSON object");
    assert_eq!(value["dns"]["status"], "pass", "diag JSON: {value}");
    assert_eq!(
        value["dns"]["target"]["ips"],
        serde_json::json!(["192.0.2.1"]),
        "diag JSON: {value}"
    );
    assert_eq!(
        value["dns"]["baseline"]["ips"],
        serde_json::json!(["192.0.2.1"]),
        "diag JSON: {value}"
    );
    assert!(value["dns"]["error"].is_null(), "diag JSON: {value}");

    // Different address sets: the run fails, but the JSON verdict is
    // still emitted first so scripts can read it.
    let mismatching = run_cli(&[
        "diag",
        "--socks",
        &socks_text,
        "--exit-ip-url",
        &http_url,
        "--dns-server",
        &target_text,
        "--baseline-server",
        &mismatching_text,
        "--probe-domain",
        "example.test",
        "--json",
    ]);
    assert!(
        !mismatching.status.success(),
        "a mismatching baseline comparison should exit non-zero: {}",
        output_text(&mismatching)
    );
    let stdout = String::from_utf8_lossy(&mismatching.stdout).into_owned();
    let value: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("diag --json should emit one JSON object");
    assert_eq!(value["dns"]["status"], "mismatch", "diag JSON: {value}");
    assert_eq!(
        value["dns"]["target"]["ips"],
        serde_json::json!(["192.0.2.1"]),
        "diag JSON: {value}"
    );
    assert_eq!(
        value["dns"]["baseline"]["ips"],
        serde_json::json!(["192.0.2.2"]),
        "diag JSON: {value}"
    );
    let stderr = String::from_utf8_lossy(&mismatching.stderr).into_owned();
    assert!(
        stderr.contains("DNS leak check mismatch"),
        "the failure should describe the mismatch: {stderr}"
    );
}

#[test]
fn diag_probe_failure_prints_json_and_exits_non_zero() {
    // Nothing listens on port 1: the exit-IP probe fails immediately,
    // while `--json` output must still be one parseable object.
    let output = run_cli(&["diag", "--exit-ip-url", "http://127.0.0.1:1/ip", "--json"]);
    assert!(
        !output.status.success(),
        "a failed probe should exit non-zero: {}",
        output_text(&output)
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let value: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("failed diag --json should still emit JSON");
    assert_eq!(value["exit_ip"]["status"], "error", "diag JSON: {value}");
    assert!(
        value["exit_ip"]["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty()),
        "the JSON error should describe the failure: {value}"
    );
    assert!(value["dns"].is_null(), "diag JSON: {value}");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        stderr.contains("exit IP probe failed"),
        "stderr should explain the failed probe: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn up_tun_with_dns_config_switches_before_open_and_reverts_on_sigint() {
    let temp = TempDir::new("up-tun-dns-config");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fake_plugin_bundle(&temp.path, &keys_dir);

    let config = temp.join("hop.json");
    fs::write(&config, r#"{"endpoint":"one.example:51820"}"#)
        .expect("fixture config should be writable");
    let dns_config_path = temp.join("dns.json");
    fs::write(
        &dns_config_path,
        r#"{"mode":"plain","servers":["192.0.2.53"],"endpoint":null,"enable_ipv6":false}"#,
    )
    .expect("fixture DNS config should be writable");
    let user_dns_config = plain_dns_config(Ipv4Addr::new(192, 0, 2, 53));

    let socket_path = temp.join("netd.sock");
    let dns_listen: SocketAddr = "127.0.0.1:5353".parse().expect("DNS listen parses");
    let netd_state = spawn_mock_netd_with_dns(
        &socket_path,
        dns_listen,
        plain_dns_config(Ipv4Addr::new(192, 0, 2, 54)),
    );

    let tun_args: Vec<String> = vec![
        "--dns-config".to_owned(),
        dns_config_path.to_string_lossy().into_owned(),
    ];
    let (mut child, lines) = spawn_up_tun(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &config,
        &socket_path,
        &tun_args,
    );

    let mut collected: Vec<String> = Vec::new();
    up_collect_until(
        &lines,
        &mut collected,
        &["TUN forwarding on", "hosted DNS on 127.0.0.1:5353"],
    );
    let exit_addr = exit_addr_from_banner(&collected);

    // The hosted-DNS switch precedes the TUN open: opening the TUN
    // arms the daemon's fwmark hook, from which point Direct DNS
    // sockets bypass the tunnel, so the path must already be
    // `Socks5` before the TUN goes live.
    wait_for_mock_netd(
        &netd_state,
        "the mock netd SetDns and open_tun",
        |recorded| recorded.open_count() == 1,
    );
    {
        let recorded = netd_state.lock().expect("mock netd state lock poisoned");
        assert_eq!(
            recorded.events,
            vec![
                MockNetdEvent::SetDns {
                    config: user_dns_config.clone(),
                    upstream_path: corsax_net::DnsUpstreamPath::Socks5(exit_addr),
                },
                MockNetdEvent::OpenTun,
            ],
            "SetDns must carry the --dns-config over Socks5(exit), before open_tun"
        );
    }

    interrupt_up_and_expect_success(&mut child, &lines, &mut collected);

    // Teardown sends only `close_tun`; the daemon reverts the hosted
    // path to `Direct` inside its own close dispatch, after the TUN
    // is down and the fwmark cleared. An explicit pre-close
    // `SetDns(Direct)` would reopen a direct-egress window, so the
    // absence of a second `SetDns` is the point of this assertion.
    wait_for_mock_netd(&netd_state, "the mock netd close_tun", |recorded| {
        recorded.close_count() == 1
    });
    let recorded = netd_state.lock().expect("mock netd state lock poisoned");
    assert_eq!(
        recorded.events,
        vec![
            MockNetdEvent::SetDns {
                config: user_dns_config,
                upstream_path: corsax_net::DnsUpstreamPath::Socks5(exit_addr),
            },
            MockNetdEvent::OpenTun,
            MockNetdEvent::CloseTun,
            MockNetdEvent::DnsRevertToDirect,
        ],
        "teardown must rely on the daemon's own revert, not a pre-close SetDns"
    );
}

#[cfg(unix)]
#[test]
fn up_tun_dns_config_without_hosting_fails_and_rolls_back() {
    let temp = TempDir::new("up-tun-dns-no-hosting");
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
    let dns_config_path = temp.join("dns.json");
    fs::write(
        &dns_config_path,
        r#"{"mode":"plain","servers":["192.0.2.53"],"endpoint":null,"enable_ipv6":false}"#,
    )
    .expect("fixture DNS config should be writable");

    let socket_path = temp.join("netd.sock");
    let netd_state = spawn_mock_netd(&socket_path);

    let config_text = config.to_string_lossy().into_owned();
    let socket_text = socket_path.to_string_lossy().into_owned();
    let dns_text = dns_config_path.to_string_lossy().into_owned();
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
            "--dns-config",
            &dns_text,
        ],
    );
    assert!(
        !output.status.success(),
        "up --mode tun with --dns-config against a hosting-disabled netd should fail: {}",
        output_text(&output)
    );
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        stderr.contains("does not have DNS hosting enabled"),
        "failure should explain that netd has no DNS hosting: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        stdout.contains("connected; press Ctrl+C to disconnect"),
        "the chain connects before netd DNS is consulted: {stdout}"
    );
    assert!(
        !stdout.contains("TUN forwarding"),
        "TUN forwarding must not start when the DNS switch is refused: {stdout}"
    );
    assert!(
        marker.exists(),
        "rollback should stop the started plugin; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    // The refusal lands before `open_tun`, so no TUN is ever created
    // and the rollback has nothing to close.
    let recorded = netd_state.lock().expect("mock netd state lock poisoned");
    assert_eq!(
        recorded.open_count(),
        0,
        "the TUN must not open before the hosted-DNS switch is known to work"
    );
    assert_eq!(
        recorded.close_count(),
        0,
        "no TUN exists to close in the rollback"
    );
    assert!(
        recorded.dns_updates().is_empty(),
        "no SetDns should be applied when hosting is disabled, got {:?}",
        recorded.dns_updates()
    );
}

#[cfg(unix)]
#[test]
fn up_tun_without_dns_config_keeps_daemon_config_over_socks5() {
    let temp = TempDir::new("up-tun-dns-daemon-config");
    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);
    let bundle = pack_fake_plugin_bundle(&temp.path, &keys_dir);

    let config = temp.join("hop.json");
    fs::write(&config, r#"{"endpoint":"one.example:51820"}"#)
        .expect("fixture config should be writable");

    let socket_path = temp.join("netd.sock");
    let dns_listen: SocketAddr = "127.0.0.1:5353".parse().expect("DNS listen parses");
    let daemon_config = plain_dns_config(Ipv4Addr::new(192, 0, 2, 54));
    let netd_state = spawn_mock_netd_with_dns(&socket_path, dns_listen, daemon_config.clone());

    // No `--dns-config`: the daemon's own active config must be
    // re-sent over the tunnelled path, because `set_dns` always
    // carries a full config.
    let (mut child, lines) = spawn_up_tun(
        &bundle,
        &keys_dir.join("verifying.pub"),
        &config,
        &socket_path,
        &[],
    );

    let mut collected: Vec<String> = Vec::new();
    up_collect_until(
        &lines,
        &mut collected,
        &["TUN forwarding on", "hosted DNS on 127.0.0.1:5353"],
    );
    let exit_addr = exit_addr_from_banner(&collected);

    wait_for_mock_netd(
        &netd_state,
        "the mock netd SetDns and open_tun",
        |recorded| recorded.open_count() == 1,
    );
    {
        let recorded = netd_state.lock().expect("mock netd state lock poisoned");
        assert_eq!(
            recorded.events,
            vec![
                MockNetdEvent::SetDns {
                    config: daemon_config.clone(),
                    upstream_path: corsax_net::DnsUpstreamPath::Socks5(exit_addr),
                },
                MockNetdEvent::OpenTun,
            ],
            "the daemon's active config should be tunnelled before open_tun"
        );
    }

    interrupt_up_and_expect_success(&mut child, &lines, &mut collected);

    wait_for_mock_netd(&netd_state, "the mock netd close_tun", |recorded| {
        recorded.close_count() == 1
    });
    let recorded = netd_state.lock().expect("mock netd state lock poisoned");
    assert_eq!(
        recorded.events,
        vec![
            MockNetdEvent::SetDns {
                config: daemon_config,
                upstream_path: corsax_net::DnsUpstreamPath::Socks5(exit_addr),
            },
            MockNetdEvent::OpenTun,
            MockNetdEvent::CloseTun,
            MockNetdEvent::DnsRevertToDirect,
        ],
        "teardown must rely on the daemon's own revert, not a pre-close SetDns"
    );
}

#[cfg(unix)]
#[test]
fn up_tun_rejects_doq_daemon_dns_config_without_override() {
    let temp = TempDir::new("up-tun-dns-daemon-doq");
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
    let dns_listen: SocketAddr = "127.0.0.1:5353".parse().expect("DNS listen parses");
    let mut doq_config = plain_dns_config(Ipv4Addr::new(192, 0, 2, 53));
    doq_config.mode = corsax_domain::DnsMode::DoQ;
    doq_config.endpoint = Some("dns.example.test".to_owned());
    let netd_state = spawn_mock_netd_with_dns(&socket_path, dns_listen, doq_config);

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
        ],
    );
    assert!(
        !output.status.success(),
        "a DoQ daemon config cannot ride SOCKS5 and should fail startup: {}",
        output_text(&output)
    );
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        stderr.contains("DNS-over-QUIC") && stderr.contains("--dns-config"),
        "the failure should name the incompatible daemon config and the override: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        !stdout.contains("TUN forwarding"),
        "no TUN may open when the daemon's config cannot be tunnelled: {stdout}"
    );
    assert!(
        marker.exists(),
        "rollback should stop the started plugin; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let recorded = netd_state.lock().expect("mock netd state lock poisoned");
    assert_eq!(recorded.open_count(), 0, "the TUN must not open");
    assert!(
        recorded.dns_updates().is_empty(),
        "no SetDns should be attempted for a DoQ config, got {:?}",
        recorded.dns_updates()
    );
}

#[cfg(unix)]
#[test]
fn up_tun_failed_open_restores_pre_switch_dns_snapshot() {
    let temp = TempDir::new("up-tun-dns-failed-open");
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
    let dns_config_path = temp.join("dns.json");
    fs::write(
        &dns_config_path,
        r#"{"mode":"plain","servers":["192.0.2.53"],"endpoint":null,"enable_ipv6":false}"#,
    )
    .expect("fixture DNS config should be writable");
    let user_dns_config = plain_dns_config(Ipv4Addr::new(192, 0, 2, 53));
    let daemon_config = plain_dns_config(Ipv4Addr::new(192, 0, 2, 54));

    let socket_path = temp.join("netd.sock");
    let dns_listen: SocketAddr = "127.0.0.1:5353".parse().expect("DNS listen parses");
    let netd_state = spawn_mock_netd_failing_open(&socket_path, dns_listen, daemon_config.clone());

    let config_text = config.to_string_lossy().into_owned();
    let socket_text = socket_path.to_string_lossy().into_owned();
    let dns_text = dns_config_path.to_string_lossy().into_owned();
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
            "--dns-config",
            &dns_text,
        ],
    );
    assert!(
        !output.status.success(),
        "a daemon backend failure on open_tun should fail startup: {}",
        output_text(&output)
    );
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        stderr.contains("mock open_tun backend failure"),
        "the daemon's open failure should be surfaced: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        !stdout.contains("TUN forwarding"),
        "no TUN exists when open_tun failed: {stdout}"
    );
    assert!(
        marker.exists(),
        "rollback should stop the started plugin; stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // The switch is global, so a failed open must put back the exact
    // pre-switch snapshot (daemon config over Direct), not a guessed
    // `Direct` with the never-active override config.
    let recorded = netd_state.lock().expect("mock netd state lock poisoned");
    match recorded.events.as_slice() {
        [
            MockNetdEvent::SetDns {
                config: applied,
                upstream_path: corsax_net::DnsUpstreamPath::Socks5(_),
            },
            MockNetdEvent::OpenTunFailed,
            MockNetdEvent::SetDns {
                config: restored,
                upstream_path: corsax_net::DnsUpstreamPath::Direct,
            },
        ] => {
            assert_eq!(
                applied, &user_dns_config,
                "the --dns-config override should be applied first"
            );
            assert_eq!(
                restored, &daemon_config,
                "the failed open should restore the daemon's pre-switch config"
            );
        }
        other => panic!(
            "expected [SetDns(user, Socks5), OpenTunFailed, SetDns(snapshot, Direct)], got {other:?}"
        ),
    }
}

#[cfg(unix)]
#[test]
fn up_tun_refuses_when_netd_already_has_an_active_tun() {
    let temp = TempDir::new("up-tun-dns-already-active");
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
    let dns_listen: SocketAddr = "127.0.0.1:5353".parse().expect("DNS listen parses");
    let netd_state = spawn_mock_netd_with_active_tun(
        &socket_path,
        dns_listen,
        plain_dns_config(Ipv4Addr::new(192, 0, 2, 54)),
    );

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
        ],
    );
    assert!(
        !output.status.success(),
        "a second up must not disturb the daemon's live TUN: {}",
        output_text(&output)
    );
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        stderr.contains("already has an active TUN"),
        "the failure should name the live TUN: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        !stdout.contains("TUN forwarding"),
        "TUN forwarding must not start while another session owns it: {stdout}"
    );
    assert!(
        marker.exists(),
        "rollback should stop the started plugin; stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // The incumbent session must be untouched: no `SetDns` (the
    // switch is global) and no second `open_tun`.
    let recorded = netd_state.lock().expect("mock netd state lock poisoned");
    assert!(
        recorded.events.is_empty(),
        "no DNS switch or open may be attempted under a live TUN, got {:?}",
        recorded.events
    );
}

/// Locates the Corsax workspace root: the ancestor holding `Cargo.lock`.
fn workspace_root() -> PathBuf {
    let mut dir = Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf();
    loop {
        if dir.join("Cargo.lock").is_file() {
            return dir;
        }
        assert!(dir.pop(), "workspace root with Cargo.lock should exist");
    }
}

/// Path to the `corsax-plugin-sdk` crate checkout in this workspace.
fn sdk_crate_path() -> PathBuf {
    workspace_root().join("crates").join("corsax-plugin-sdk")
}

/// Parses a scaffolded project's `manifest.json` with the SDK manifest type.
fn read_generated_manifest(project: &Path) -> corsax_plugin_sdk::PluginManifest {
    let bytes = fs::read(project.join("manifest.json")).expect("manifest.json should be readable");
    serde_json::from_slice(&bytes).expect("manifest.json should parse as PluginManifest")
}

#[test]
fn plugin_new_scaffolds_git_sdk_project_with_valid_manifest() {
    let temp = TempDir::new("plugin-new-git");
    let project = temp.join("git-plugin");

    let output = run_cli(&[
        "plugin",
        "new",
        "--name",
        "git-plugin",
        "--dir",
        &project.to_string_lossy(),
        "--sdk-source",
        "git",
        "--sdk-git-url",
        "https://github.com/bzamr/corsax",
        "--sdk-git-ref",
        "v0.16.0",
        "--description",
        "Git SDK test plugin",
        "--license",
        "MIT OR Apache-2.0",
        "--no-prompt",
    ]);
    assert_success(&output, "plugin new with a git SDK");

    let cargo_toml =
        fs::read_to_string(project.join("Cargo.toml")).expect("Cargo.toml should be readable");
    assert!(
        cargo_toml.contains(
            r#"corsax-plugin-sdk = { git = "https://github.com/bzamr/corsax", tag = "v0.16.0" }"#
        ),
        "git SDK dependency should be rendered:\n{cargo_toml}"
    );

    let manifest = read_generated_manifest(&project);
    assert_eq!(manifest.id, "git-plugin");
    assert_eq!(manifest.name, "Git Plugin");
    assert_eq!(manifest.entrypoint, "git-plugin");
    assert_eq!(manifest.license, "MIT OR Apache-2.0");
    assert_eq!(
        manifest.manifest_version,
        corsax_plugin_sdk::CURRENT_MANIFEST_VERSION
    );
    assert!(
        !manifest.target_triple.is_empty(),
        "the wizard should fill in the host target triple"
    );
    assert_eq!(
        manifest.config_schema["required"],
        serde_json::json!(["endpoint"]),
        "the starter schema should require the endpoint"
    );

    let readme = fs::read_to_string(project.join("README.md")).expect("README should be readable");
    for command in [
        "cargo build --release",
        "corsax-cli keygen --out-dir keys",
        "corsax-cli pack",
        "corsax-cli verify",
    ] {
        assert!(readme.contains(command), "README should mention {command}");
    }
    let gitignore =
        fs::read_to_string(project.join(".gitignore")).expect(".gitignore should be readable");
    for ignored in ["/target/", "*.key", "*.cxp"] {
        assert!(
            gitignore.contains(ignored),
            ".gitignore should ignore {ignored}"
        );
    }
}

#[test]
fn plugin_new_path_sdk_builds_and_packs_end_to_end() {
    let temp = TempDir::new("plugin-new-e2e");
    let project = temp.join("e2e-plugin");
    let sdk = sdk_crate_path();

    let output = run_cli(&[
        "plugin",
        "new",
        "--name",
        "e2e-plugin",
        "--dir",
        &project.to_string_lossy(),
        "--sdk-path",
        &sdk.to_string_lossy(),
        "--no-prompt",
    ]);
    assert_success(&output, "plugin new with a path SDK");

    let cargo_toml =
        fs::read_to_string(project.join("Cargo.toml")).expect("Cargo.toml should be readable");
    assert!(
        cargo_toml.contains("corsax-plugin-sdk = { path = "),
        "path SDK dependency should be rendered:\n{cargo_toml}"
    );

    // Reuse the workspace lock so the offline build resolves exactly the
    // dependency versions already present in the local cargo cache.
    fs::copy(
        workspace_root().join("Cargo.lock"),
        project.join("Cargo.lock"),
    )
    .expect("workspace lock should be copyable");

    let build = Command::new("cargo")
        .arg("build")
        .arg("--offline")
        .current_dir(&project)
        .output()
        .expect("cargo should run");
    assert_success(&build, "cargo build of the generated plugin");

    let keys_dir = temp.join("keys");
    keygen_into(&keys_dir);

    let binary = project
        .join("target")
        .join("debug")
        .join(format!("e2e-plugin{}", env::consts::EXE_SUFFIX));
    let bundle = temp.join("e2e-plugin.cxp");
    let pack = run_cli(&[
        "pack",
        "--manifest",
        &project.join("manifest.json").to_string_lossy(),
        "--bin",
        &binary.to_string_lossy(),
        "--key",
        &keys_dir.join("signing.key").to_string_lossy(),
        "--out",
        &bundle.to_string_lossy(),
    ]);
    assert_success(&pack, "pack of the generated plugin");

    let verify = run_cli(&[
        "verify",
        &bundle.to_string_lossy(),
        "--pubkey",
        &keys_dir.join("verifying.pub").to_string_lossy(),
    ]);
    assert_success(&verify, "verify of the generated plugin");
    let stdout = String::from_utf8_lossy(&verify.stdout).into_owned();
    assert!(
        stdout.contains("id: e2e-plugin"),
        "core verification should accept the generated manifest:\n{stdout}"
    );
}

#[test]
fn plugin_new_rejects_invalid_names_and_non_empty_dirs() {
    let temp = TempDir::new("plugin-new-reject");
    let sdk = sdk_crate_path();

    let invalid = run_cli(&[
        "plugin",
        "new",
        "--name",
        "../escape",
        "--dir",
        &temp.join("escape").to_string_lossy(),
        "--sdk-path",
        &sdk.to_string_lossy(),
        "--no-prompt",
    ]);
    assert!(
        !invalid.status.success(),
        "a path-traversal name should be rejected: {}",
        output_text(&invalid)
    );
    assert!(
        String::from_utf8_lossy(&invalid.stderr).contains("invalid plugin name"),
        "the failure should name the invalid plugin name: {}",
        output_text(&invalid)
    );

    let occupied = temp.join("occupied");
    fs::create_dir_all(&occupied).expect("fixture directory should be creatable");
    fs::write(occupied.join("keep.txt"), "keep").expect("fixture file should be writable");
    let refused = run_cli(&[
        "plugin",
        "new",
        "--name",
        "occupied-plugin",
        "--dir",
        &occupied.to_string_lossy(),
        "--sdk-path",
        &sdk.to_string_lossy(),
        "--no-prompt",
    ]);
    assert!(
        !refused.status.success(),
        "a non-empty output directory should be refused: {}",
        output_text(&refused)
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("not empty"),
        "the failure should explain the directory is not empty: {}",
        output_text(&refused)
    );
}

#[test]
fn plugin_new_requires_a_name_without_a_terminal() {
    let temp = TempDir::new("plugin-new-no-name");
    let output = run_cli(&[
        "plugin",
        "new",
        "--dir",
        &temp.join("unnamed").to_string_lossy(),
        "--no-prompt",
    ]);
    assert!(
        !output.status.success(),
        "omitting --name without a terminal should fail: {}",
        output_text(&output)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("plugin name is required"),
        "the failure should ask for --name: {}",
        output_text(&output)
    );
}

#[test]
fn plugin_new_defaults_to_the_name_directory_outside_the_repo() {
    let temp = TempDir::new("plugin-new-default-dir");
    let sdk = sdk_crate_path();
    // Running from a directory outside the Corsax repo: the default
    // output is ./<name> under the current directory.
    let output = Command::new(cli_path())
        .args([
            "plugin",
            "new",
            "--name",
            "sibling-plugin",
            "--sdk-path",
            &sdk.to_string_lossy(),
            "--no-prompt",
        ])
        .current_dir(&temp.path)
        .output()
        .expect("corsax-cli binary should run");
    assert_success(&output, "plugin new with a default output directory");
    assert!(
        temp.join("sibling-plugin").join("manifest.json").is_file(),
        "the project should be created under ./<name>"
    );
}
