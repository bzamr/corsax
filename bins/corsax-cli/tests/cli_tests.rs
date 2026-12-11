//! End-to-end CLI tests driving the real `corsax-cli` binary.
//!
//! The main test runs `keygen` -> `pack` -> `verify` against a fixture
//! `wireguard` manifest and a fake entrypoint, asserting on the printed
//! manifest metadata. Companion tests check that verification rejects a
//! bundle under the wrong publisher key and that packing rejects an
//! unsupported `manifest_version`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, id};
use std::sync::atomic::{AtomicUsize, Ordering};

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
