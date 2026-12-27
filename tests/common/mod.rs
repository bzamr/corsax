use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use corsax_core::SDK_VERSION;
use serde_json::{Value, json};

pub(crate) struct TestDir {
    path: PathBuf,
}

impl TestDir {
    pub(crate) fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!("corsax-ui-test-{}-{index}", std::process::id()));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale UI test dir");
        }
        fs::create_dir_all(&path).expect("create UI test dir");
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub(crate) struct PluginFixture {
    dir: TestDir,
}

impl PluginFixture {
    pub(crate) fn dummy(mut behavior: Value) -> Self {
        static ID_COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
        let id = format!("io.example.dummy.ui-{}-{index}", std::process::id());
        if !behavior.is_object() {
            behavior = json!({});
        }
        behavior["hello_id"] = json!(id);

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
        let manifest = json!({
            "id": id,
            "name": "Dummy Plugin",
            "version": "0.1.0",
            "sdk_version": SDK_VERSION,
            "entrypoint": "bin/dummy_plugin",
        });
        fs::write(
            dir.path.join("manifest.json"),
            serde_json::to_vec(&manifest).expect("serialize manifest"),
        )
        .expect("write manifest");
        fs::write(
            dir.path.join("dummy-behavior.json"),
            serde_json::to_vec(&behavior).expect("serialize behavior"),
        )
        .expect("write behavior");
        Self { dir }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.dir.path
    }
}

fn copy_executable(source: &Path, destination: &Path) {
    // Copy in a child process so concurrent test threads cannot inherit an
    // open write fd and trigger ETXTBSY when the plugin is spawned.
    let status = Command::new("cp")
        .arg(source)
        .arg(destination)
        .status()
        .expect("run cp for dummy plugin");
    assert!(status.success(), "copying dummy plugin failed: {status}");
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

pub(crate) fn read_trimmed(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
        .trim()
        .to_owned()
}
