use std::env;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

use super::*;
use corsax_storage::secret_store::MemorySecretStore;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!("corsax-cxp-test-{}-{index}", std::process::id()));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale cxp test dir");
        }
        fs::create_dir_all(&path).expect("create cxp test dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn paths(&self) -> CorsaxPaths {
        CorsaxPaths::new(self.0.join(".corsax"))
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn target() -> HostTarget {
    HostTarget::new("testos", "testarch")
}

fn manifest(id: &str, version: &str, platform: &str, arch: &str) -> serde_json::Value {
    json!({
        "id": id,
        "name": "CXP Test Plugin",
        "version": version,
        "protocol_version": 1,
        "platform": platform,
        "arch": arch,
        "binary": "bin/plugin",
    })
}

fn build_archive(path: &Path, entries: &[(&str, &[u8])]) -> PathBuf {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create archive parent");
    }
    let file = File::create(path).expect("create cxp archive");
    let mut writer = ZipWriter::new(file);
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, bytes) in entries {
        writer
            .start_file(*name, options)
            .unwrap_or_else(|error| panic!("start entry {name}: {error}"));
        writer.write_all(bytes).expect("write archive entry");
    }
    writer.finish().expect("finish cxp archive");
    path.to_path_buf()
}

fn valid_entries<'a>(manifest_bytes: &'a [u8], binary: &'a [u8]) -> Vec<(&'a str, &'a [u8])> {
    vec![
        ("manifest.json", manifest_bytes),
        ("config_schema.json", br#"{"type":"object"}"#),
        (
            "ui_schema.json",
            br#"{"type":"VerticalLayout","elements":[]}"#,
        ),
        ("icon.png", b"png-bytes"),
        ("bin/plugin", binary),
    ]
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

fn dir_entries(dir: &Path) -> Vec<String> {
    let mut names = fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn valid_archive_installs_binary_and_optional_files() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let id = "io.example.cxp";
    let manifest_bytes = serde_json::to_vec(&manifest(id, "1.0.0", "testos", "testarch"))
        .expect("serialize manifest");
    let archive = build_archive(
        &temp.path().join("plugin.cxp"),
        &valid_entries(&manifest_bytes, b"#!/bin/sh\necho hi\n"),
    );

    let installed = install_for_target(&paths, &archive, &target()).expect("install valid cxp");
    let expected_root = fs::canonicalize(paths.plugins_dir()).expect("canonical plugins");
    assert_eq!(installed.id, id);
    assert_eq!(installed.path, expected_root.join(id));
    assert_eq!(
        fs::read(installed.path.join("bin/plugin")).expect("read binary"),
        b"#!/bin/sh\necho hi\n"
    );
    assert_eq!(
        fs::read(installed.path.join("config_schema.json")).expect("read config schema"),
        br#"{"type":"object"}"#
    );
    assert_eq!(
        fs::read(installed.path.join("ui_schema.json")).expect("read ui schema"),
        br#"{"type":"VerticalLayout","elements":[]}"#
    );
    assert_eq!(
        fs::read(installed.path.join("icon.png")).expect("read icon"),
        b"png-bytes"
    );
    assert!(paths.plugin_data_dir(id).is_dir(), "data dir created");
    assert!(dir_entries(&paths.plugin_data_dir(id)).is_empty());
    assert_eq!(dir_entries(&paths.plugins_dir()), vec![id.to_owned()]);

    let loaded = corsax_core::load_plugin_manifest(&installed.path).expect("load manifest");
    assert_eq!(loaded.id, id);
    assert_eq!(loaded.sdk_version, 1);
    assert_eq!(loaded.entrypoint, "bin/plugin");

    #[cfg(unix)]
    {
        assert_eq!(mode(&installed.path.join("bin/plugin")), 0o755);
        assert_eq!(mode(&installed.path.join("config_schema.json")), 0o644);
    }
}

#[test]
fn mismatched_platform_or_arch_is_rejected() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let id = "io.example.mismatch";
    let wrong_platform =
        serde_json::to_vec(&manifest(id, "1.0.0", "other-os", "testarch")).expect("manifest");
    let archive = build_archive(
        &temp.path().join("wrong-platform.cxp"),
        &valid_entries(&wrong_platform, b"binary"),
    );
    let error = install_for_target(&paths, &archive, &target()).expect_err("wrong platform");
    assert!(error.contains("platform"), "{error}");
    assert!(error.contains("other-os"), "{error}");
    assert!(!paths.plugin_dir(id).exists());

    let wrong_arch =
        serde_json::to_vec(&manifest(id, "1.0.0", "testos", "other-arch")).expect("manifest");
    let archive = build_archive(
        &temp.path().join("wrong-arch.cxp"),
        &valid_entries(&wrong_arch, b"binary"),
    );
    let error = install_for_target(&paths, &archive, &target()).expect_err("wrong arch");
    assert!(error.contains("arch"), "{error}");
    assert!(error.contains("other-arch"), "{error}");
    assert!(!paths.plugin_dir(id).exists());
}

#[test]
fn zip_slip_and_absolute_entries_are_rejected_without_side_effects() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let id = "io.example.zip-slip";
    let manifest_bytes =
        serde_json::to_vec(&manifest(id, "1.0.0", "testos", "testarch")).expect("manifest");
    let escaped = temp.path().join("evil.txt");

    let archive = build_archive(
        &temp.path().join("slip.cxp"),
        &[
            ("manifest.json", &manifest_bytes),
            ("bin/plugin", b"binary"),
            ("../evil.txt", b"evil"),
        ],
    );
    let error = install_for_target(&paths, &archive, &target()).expect_err("zip slip");
    assert!(
        error.contains("escape") || error.contains("relative"),
        "{error}"
    );
    assert!(!escaped.exists(), "outside file must not be created");
    assert!(!paths.plugin_dir(id).exists());

    let archive = build_archive(
        &temp.path().join("absolute.cxp"),
        &[
            ("manifest.json", &manifest_bytes),
            ("bin/plugin", b"binary"),
            ("/tmp/corsax-absolute-escape.txt", b"evil"),
        ],
    );
    let error = install_for_target(&paths, &archive, &target()).expect_err("absolute path");
    assert!(error.contains("relative"), "{error}");
    assert!(!Path::new("/tmp/corsax-absolute-escape.txt").exists());
}

#[test]
fn symlink_entry_is_rejected() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let id = "io.example.symlink-entry";
    let manifest_bytes =
        serde_json::to_vec(&manifest(id, "1.0.0", "testos", "testarch")).expect("manifest");
    let file = File::create(temp.path().join("symlink.cxp")).expect("create archive");
    let mut writer = ZipWriter::new(file);
    let options = SimpleFileOptions::default();
    writer
        .start_file("manifest.json", options)
        .expect("start manifest");
    writer.write_all(&manifest_bytes).expect("write manifest");
    writer
        .start_file("bin/plugin", options)
        .expect("start binary");
    writer.write_all(b"binary").expect("write binary");
    writer
        .add_symlink("linked", "/etc/passwd", SimpleFileOptions::default())
        .expect("add symlink");
    writer.finish().expect("finish archive");

    let error = install_for_target(&paths, &temp.path().join("symlink.cxp"), &target())
        .expect_err("symlink entry");
    assert!(error.contains("symlink"), "{error}");
    assert!(!paths.plugin_dir(id).exists());
}

#[test]
fn missing_binary_or_invalid_id_does_not_corrupt_existing_plugin() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let id = "io.example.keep";
    let manifest_v1 =
        serde_json::to_vec(&manifest(id, "1.0.0", "testos", "testarch")).expect("manifest");
    let archive_v1 = build_archive(
        &temp.path().join("v1.cxp"),
        &valid_entries(&manifest_v1, b"v1-binary"),
    );
    install_for_target(&paths, &archive_v1, &target()).expect("install v1");

    // Missing declared binary in an update must leave v1 intact.
    let manifest_v2 =
        serde_json::to_vec(&manifest(id, "2.0.0", "testos", "testarch")).expect("manifest");
    let missing_binary = build_archive(
        &temp.path().join("missing-binary.cxp"),
        &[("manifest.json", &manifest_v2), ("bin/other", b"v2-binary")],
    );
    let error = install_for_target(&paths, &missing_binary, &target()).expect_err("missing binary");
    assert!(error.contains("binary"), "{error}");
    assert_eq!(
        fs::read(paths.plugin_dir(id).join("bin/plugin")).expect("read v1 binary"),
        b"v1-binary"
    );
    let loaded = corsax_core::load_plugin_manifest(paths.plugin_dir(id)).expect("load v1 manifest");
    assert_eq!(loaded.version, "1.0.0");
    assert_eq!(dir_entries(&paths.plugins_dir()), vec![id.to_owned()]);

    // Invalid ids are rejected without creating a destination.
    for bad_id in ["../escape", "", "bad id", "a/b", "a..b"] {
        let bad_manifest =
            serde_json::to_vec(&manifest(bad_id, "1.0.0", "testos", "testarch")).expect("manifest");
        let archive = build_archive(
            &temp.path().join("bad-id.cxp"),
            &valid_entries(&bad_manifest, b"binary"),
        );
        let error = install_for_target(&paths, &archive, &target()).expect_err("invalid plugin id");
        assert!(
            error.contains("id") || error.contains("manifest"),
            "unexpected error: {error}"
        );
    }
    assert_eq!(
        fs::read(paths.plugin_dir(id).join("bin/plugin")).expect("v1 still intact"),
        b"v1-binary"
    );
}

#[test]
fn update_replaces_bundle_but_preserves_data_and_secrets() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let store = MemorySecretStore::new();
    let id = "io.example.update";
    let manifest_v1 =
        serde_json::to_vec(&manifest(id, "1.0.0", "testos", "testarch")).expect("manifest");
    let archive_v1 = build_archive(
        &temp.path().join("v1.cxp"),
        &valid_entries(&manifest_v1, b"v1-binary"),
    );
    let installed = install_for_target(&paths, &archive_v1, &target()).expect("install v1");

    let config_path = paths.plugin_config_file(id);
    let files_dir = paths.plugin_files_dir(id);
    fs::create_dir_all(&files_dir).expect("create files dir");
    fs::write(&config_path, br#"{"keep":true}"#).expect("write config");
    fs::write(files_dir.join("cert.pem"), b"cert-bytes").expect("write plugin file");
    store
        .set(id, "token", "secret-value")
        .expect("store plugin secret");
    store
        .set("io.example.other", "token", "other-secret")
        .expect("store other secret");

    let manifest_v2 =
        serde_json::to_vec(&manifest(id, "2.0.0", "testos", "testarch")).expect("manifest");
    let archive_v2 = build_archive(
        &temp.path().join("v2.cxp"),
        &[
            ("manifest.json", &manifest_v2),
            ("bin/plugin", b"v2-binary"),
            ("new.txt", b"new-file"),
        ],
    );
    let updated = update_for_target(&paths, &archive_v2, &target()).expect("update to v2");
    assert_eq!(updated.path, installed.path);
    assert_eq!(
        fs::read(updated.path.join("bin/plugin")).expect("read updated binary"),
        b"v2-binary"
    );
    assert_eq!(
        fs::read(updated.path.join("new.txt")).expect("read new file"),
        b"new-file"
    );
    assert!(!updated.path.join("config_schema.json").exists());
    let loaded = corsax_core::load_plugin_manifest(&updated.path).expect("load updated manifest");
    assert_eq!(loaded.version, "2.0.0");

    assert_eq!(
        fs::read(&config_path).expect("read preserved config"),
        br#"{"keep":true}"#
    );
    assert_eq!(
        fs::read(files_dir.join("cert.pem")).expect("read preserved file"),
        b"cert-bytes"
    );
    assert_eq!(
        store.get(id, "token").expect("get secret"),
        Some("secret-value".to_owned())
    );
    assert_eq!(
        store
            .get("io.example.other", "token")
            .expect("get other secret"),
        Some("other-secret".to_owned())
    );
    assert_eq!(dir_entries(&paths.plugins_dir()), vec![id.to_owned()]);
}

#[test]
fn remove_keeps_data_and_secrets_unless_delete_data_is_true() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let store = MemorySecretStore::new();
    let id = "io.example.remove";
    let manifest_bytes =
        serde_json::to_vec(&manifest(id, "1.0.0", "testos", "testarch")).expect("manifest");
    let archive = build_archive(
        &temp.path().join("plugin.cxp"),
        &valid_entries(&manifest_bytes, b"binary"),
    );
    install_for_target(&paths, &archive, &target()).expect("install");

    let config_path = paths.plugin_config_file(id);
    let files_dir = paths.plugin_files_dir(id);
    fs::create_dir_all(&files_dir).expect("create files dir");
    fs::write(&config_path, br#"{"keep":true}"#).expect("write config");
    fs::write(files_dir.join("cert.pem"), b"cert").expect("write plugin file");
    store.set(id, "token", "secret").expect("store secret");
    store
        .set("io.example.other", "token", "other")
        .expect("store other secret");

    remove(&paths, id, false, &store).expect("remove without deleting data");
    assert!(!paths.plugin_dir(id).exists());
    assert_eq!(
        fs::read(&config_path).expect("config survives"),
        br#"{"keep":true}"#
    );
    assert_eq!(
        fs::read(files_dir.join("cert.pem")).expect("file survives"),
        b"cert"
    );
    assert_eq!(
        store.get(id, "token").expect("secret survives"),
        Some("secret".to_owned())
    );

    install_for_target(&paths, &archive, &target()).expect("reinstall");
    remove(&paths, id, true, &store).expect("remove with data");
    assert!(!paths.plugin_dir(id).exists());
    assert!(!paths.plugin_data_dir(id).exists());
    assert_eq!(store.get(id, "token").expect("secret deleted"), None);
    assert_eq!(
        store
            .get("io.example.other", "token")
            .expect("other secret survives"),
        Some("other".to_owned())
    );
}

#[test]
fn install_uses_current_host_target_by_default() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let id = "io.example.current-host";
    let host = HostTarget::current();
    let manifest_bytes =
        serde_json::to_vec(&manifest(id, "1.0.0", &host.platform, &host.arch)).expect("manifest");
    let archive = build_archive(
        &temp.path().join("current.cxp"),
        &valid_entries(&manifest_bytes, b"binary"),
    );
    let installed = install(&paths, &archive).expect("install for current host");
    assert_eq!(installed.id, id);
}
