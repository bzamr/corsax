//! Synchronous management of the managed plugin folder layout.
//!
//! Managed plugins live in `<plugins_root>/<plugin_id>/` with their
//! `manifest.json`, entrypoint executable, and optional `config.json`.
//! Operations in this module are pure filesystem work: they never launch a
//! plugin or touch the network.

use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use corsax_core::{is_safe_plugin_id, validate_plugin_folder};

use crate::config::{PLUGIN_CONFIG_FILE, parse_plugin_config_bytes};

/// A plugin installed into the managed plugins directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPlugin {
    /// Manifest id of the installed plugin.
    pub id: String,
    /// Canonical absolute plugin folder path.
    pub path: PathBuf,
}

/// Installs or updates a plugin folder under `plugins_root/<manifest.id>`.
///
/// The source folder is validated (manifest and executable entrypoint) before
/// anything is copied. The complete folder is copied into a unique staging
/// directory, preserving file permissions, and then moved into place. When a
/// plugin is already installed, its existing `config.json` bytes and
/// permissions take precedence over any `config.json` in the source folder;
/// on a fresh install a source `config.json` is copied normally. Any failure
/// removes the staging directory and leaves a previously installed plugin
/// untouched.
///
/// # Errors
///
/// Returns a path-based message without file contents when the source is not
/// a valid plugin folder, contains symlinks, the destination is a symlink or
/// not a directory, or a filesystem operation fails.
pub fn install_plugin(source_dir: &Path, plugins_root: &Path) -> Result<InstalledPlugin, String> {
    let source_metadata = fs::symlink_metadata(source_dir).map_err(|error| {
        format!(
            "failed to inspect plugin source {}: {error}",
            source_dir.display()
        )
    })?;
    if source_metadata.file_type().is_symlink() {
        return Err(format!(
            "plugin source {} must not be a symlink",
            source_dir.display()
        ));
    }
    if !source_metadata.is_dir() {
        return Err(format!(
            "plugin source {} must be a directory",
            source_dir.display()
        ));
    }
    let source_dir = fs::canonicalize(source_dir).map_err(|error| {
        format!(
            "failed to resolve plugin source {}: {error}",
            source_dir.display()
        )
    })?;
    if !source_dir.is_dir() {
        return Err(format!(
            "plugin source {} must be a directory",
            source_dir.display()
        ));
    }

    // Validate the manifest and entrypoint before touching the managed root.
    let manifest = validate_plugin_folder(&source_dir)
        .map_err(|error| format!("invalid plugin source {}: {error}", source_dir.display()))?;
    let plugin_id = manifest.id;
    ensure_safe_plugin_id(&plugin_id)?;

    fs::create_dir_all(plugins_root).map_err(|error| {
        format!(
            "failed to create plugins directory {}: {error}",
            plugins_root.display()
        )
    })?;
    let root = fs::canonicalize(plugins_root).map_err(|error| {
        format!(
            "failed to resolve plugins directory {}: {error}",
            plugins_root.display()
        )
    })?;
    if !root.is_dir() {
        return Err(format!(
            "plugins directory {} is not a directory",
            plugins_root.display()
        ));
    }

    let destination = root.join(&plugin_id);
    let existing = destination_state(&destination, &root)?;

    let staging = unique_temp_dir(&root, ".corsax-staging")?;
    let _staging_guard = CleanupDir::new(&staging);
    copy_plugin_contents(&source_dir, &staging)?;

    if existing {
        preserve_existing_config(&destination, &staging)?;
    }

    if existing {
        let backup = unique_temp_path(&root, ".corsax-backup")?;
        fs::rename(&destination, &backup).map_err(|error| {
            format!(
                "failed to move previous plugin folder {} aside: {error}",
                destination.display()
            )
        })?;
        if let Err(error) = fs::rename(&staging, &destination) {
            let restore = fs::rename(&backup, &destination);
            return Err(match restore {
                Ok(()) => format!(
                    "failed to install plugin folder {}: {error}",
                    destination.display()
                ),
                Err(restore_error) => format!(
                    "failed to install plugin folder {}: {error}; failed to restore previous plugin from {}: {restore_error}",
                    destination.display(),
                    backup.display()
                ),
            });
        }
        if let Err(error) = fs::remove_dir_all(&backup) {
            tracing::warn!(
                target: "corsax",
                "failed to remove previous plugin backup {}: {error}",
                backup.display()
            );
        }
    } else {
        fs::rename(&staging, &destination).map_err(|error| {
            format!(
                "failed to install plugin folder {}: {error}",
                destination.display()
            )
        })?;
    }

    Ok(InstalledPlugin {
        id: plugin_id,
        path: destination,
    })
}

/// Imports a JSON config file as `<plugins_root>/<plugin_id>/config.json`.
///
/// The plugin id and existing plugin folder must be safe direct children of
/// the canonical plugins directory. The chosen file must be a regular,
/// non-symlink file containing a top-level JSON object. Its exact bytes are
/// written atomically with user-only permissions on Unix. Error messages never
/// include config contents.
///
/// # Errors
///
/// Returns a path-based message without file contents when the plugin id or
/// plugin folder is unsafe or missing, the source is not a regular JSON object
/// file, or the atomic write fails.
pub fn import_plugin_config(
    source_json: &Path,
    plugins_root: &Path,
    plugin_id: &str,
) -> Result<PathBuf, String> {
    ensure_safe_plugin_id(plugin_id)?;

    let root = fs::canonicalize(plugins_root).map_err(|error| {
        format!(
            "invalid plugins directory {}: {error}",
            plugins_root.display()
        )
    })?;
    if !root.is_dir() {
        return Err(format!(
            "plugins directory {} is not a directory",
            plugins_root.display()
        ));
    }
    let plugin_dir = resolve_installed_plugin_dir(&root, plugin_id)?;

    let source_metadata = fs::symlink_metadata(source_json).map_err(|error| {
        format!(
            "failed to read config file {}: {error}",
            source_json.display()
        )
    })?;
    if source_metadata.file_type().is_symlink() {
        return Err(format!(
            "config file {} must not be a symlink",
            source_json.display()
        ));
    }
    if !source_metadata.is_file() {
        return Err(format!(
            "config file {} must be a regular file",
            source_json.display()
        ));
    }
    let bytes = fs::read(source_json).map_err(|error| {
        format!(
            "failed to read config file {}: {error}",
            source_json.display()
        )
    })?;
    parse_plugin_config_bytes(&bytes, source_json)?;

    let target = plugin_dir.join(PLUGIN_CONFIG_FILE);
    match fs::symlink_metadata(&target) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "config file {} must not be a symlink",
                    target.display()
                ));
            }
            if !metadata.is_file() {
                return Err(format!(
                    "config file {} must be a regular file",
                    target.display()
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "failed to inspect config file {}: {error}",
                target.display()
            ));
        }
    }

    write_config_atomically(&target, &bytes)?;
    Ok(target)
}

fn ensure_safe_plugin_id(plugin_id: &str) -> Result<(), String> {
    if !is_safe_plugin_id(plugin_id) {
        return Err("plugin id is not a safe plugin folder name".to_owned());
    }
    let mut components = Path::new(plugin_id).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err("plugin id is not a safe plugin folder name".to_owned()),
    }
}

fn destination_state(destination: &Path, root: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(destination) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "plugin destination {} must not be a symlink",
                    destination.display()
                ));
            }
            if !metadata.is_dir() {
                return Err(format!(
                    "plugin destination {} must be a directory",
                    destination.display()
                ));
            }
            let resolved = fs::canonicalize(destination).map_err(|error| {
                format!(
                    "failed to resolve plugin destination {}: {error}",
                    destination.display()
                )
            })?;
            if !resolved.starts_with(root) || resolved.parent() != Some(root) {
                return Err(format!(
                    "plugin destination {} is outside the plugins directory",
                    destination.display()
                ));
            }
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!(
            "failed to inspect plugin destination {}: {error}",
            destination.display()
        )),
    }
}

fn resolve_installed_plugin_dir(root: &Path, plugin_id: &str) -> Result<PathBuf, String> {
    let candidate = root.join(plugin_id);
    let metadata = match fs::symlink_metadata(&candidate) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(format!(
                "plugin folder {} does not exist",
                candidate.display()
            ));
        }
        Err(error) => {
            return Err(format!(
                "failed to inspect plugin folder {}: {error}",
                candidate.display()
            ));
        }
    };
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "plugin folder {} must not be a symlink",
            candidate.display()
        ));
    }
    if !metadata.is_dir() {
        return Err(format!(
            "plugin folder {} is not a directory",
            candidate.display()
        ));
    }
    let resolved = fs::canonicalize(&candidate).map_err(|error| {
        format!(
            "failed to resolve plugin folder {}: {error}",
            candidate.display()
        )
    })?;
    if !resolved.starts_with(root) || resolved.parent() != Some(root) {
        return Err(format!(
            "plugin folder {} is outside the plugins directory",
            candidate.display()
        ));
    }
    Ok(resolved)
}

fn preserve_existing_config(existing_dir: &Path, staging_dir: &Path) -> Result<(), String> {
    let existing_config = existing_dir.join(PLUGIN_CONFIG_FILE);
    let metadata = match fs::symlink_metadata(&existing_config) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "failed to inspect existing plugin config {}: {error}",
                existing_config.display()
            ));
        }
    };
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "existing plugin config {} must not be a symlink",
            existing_config.display()
        ));
    }
    if !metadata.is_file() {
        return Err(format!(
            "existing plugin config {} must be a regular file",
            existing_config.display()
        ));
    }
    let staged_config = staging_dir.join(PLUGIN_CONFIG_FILE);
    fs::copy(&existing_config, &staged_config).map_err(|error| {
        format!(
            "failed to preserve existing plugin config {}: {error}",
            existing_config.display()
        )
    })?;
    fs::set_permissions(&staged_config, metadata.permissions()).map_err(|error| {
        format!(
            "failed to preserve existing plugin config permissions {}: {error}",
            existing_config.display()
        )
    })?;
    Ok(())
}

fn copy_plugin_contents(source_dir: &Path, staging_dir: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(source_dir).map_err(|error| {
        format!(
            "failed to inspect plugin source {}: {error}",
            source_dir.display()
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "plugin source {} must not be a symlink",
            source_dir.display()
        ));
    }
    if !metadata.is_dir() {
        return Err(format!(
            "plugin source {} must be a directory",
            source_dir.display()
        ));
    }
    copy_directory_entries(source_dir, staging_dir)?;
    fs::set_permissions(staging_dir, metadata.permissions()).map_err(|error| {
        format!(
            "failed to preserve plugin directory permissions {}: {error}",
            staging_dir.display()
        )
    })?;
    Ok(())
}

fn copy_directory_entries(source_dir: &Path, destination_dir: &Path) -> Result<(), String> {
    let entries = fs::read_dir(source_dir).map_err(|error| {
        format!(
            "failed to read plugin directory {}: {error}",
            source_dir.display()
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!(
                "failed to read plugin directory entry in {}: {error}",
                source_dir.display()
            )
        })?;
        let name = entry.file_name();
        copy_entry(&entry.path(), &destination_dir.join(name))?;
    }
    Ok(())
}

fn copy_entry(source: &Path, destination: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(source).map_err(|error| {
        format!(
            "failed to inspect plugin file {}: {error}",
            source.display()
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "plugin source contains a symlink: {}",
            source.display()
        ));
    }
    if metadata.is_dir() {
        fs::create_dir(destination).map_err(|error| {
            format!(
                "failed to create plugin directory {}: {error}",
                destination.display()
            )
        })?;
        copy_directory_entries(source, destination)?;
        fs::set_permissions(destination, metadata.permissions()).map_err(|error| {
            format!(
                "failed to preserve plugin directory permissions {}: {error}",
                destination.display()
            )
        })?;
        return Ok(());
    }
    if metadata.is_file() {
        fs::copy(source, destination)
            .map_err(|error| format!("failed to copy plugin file {}: {error}", source.display()))?;
        fs::set_permissions(destination, metadata.permissions()).map_err(|error| {
            format!(
                "failed to preserve plugin file permissions {}: {error}",
                destination.display()
            )
        })?;
        return Ok(());
    }
    Err(format!(
        "unsupported file type in plugin source: {}",
        source.display()
    ))
}

struct CleanupDir(PathBuf);

impl CleanupDir {
    fn new(path: &Path) -> Self {
        Self(path.to_path_buf())
    }
}

impl Drop for CleanupDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unique_temp_dir(root: &Path, prefix: &str) -> Result<PathBuf, String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = root.join(format!("{prefix}-{}-{index}", std::process::id()));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "failed to create temporary plugin directory {}: {error}",
                    candidate.display()
                ));
            }
        }
    }
}

fn unique_temp_path(root: &Path, prefix: &str) -> Result<PathBuf, String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = root.join(format!("{prefix}-{}-{index}", std::process::id()));
        match fs::symlink_metadata(&candidate) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => continue,
            Err(error) => {
                return Err(format!(
                    "failed to prepare temporary plugin path {}: {error}",
                    candidate.display()
                ));
            }
        }
    }
}

fn write_config_atomically(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let (temp, mut file) = create_temp_config_file(target)?;
    let write_result = (|| -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|error| {
                    format!(
                        "failed to set permissions on temporary config file {}: {error}",
                        temp.display()
                    )
                })?;
        }
        file.write_all(bytes).map_err(|error| {
            format!(
                "failed to write temporary config file {}: {error}",
                temp.display()
            )
        })?;
        file.sync_all().map_err(|error| {
            format!(
                "failed to sync temporary config file {}: {error}",
                temp.display()
            )
        })
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = fs::rename(&temp, target) {
        let _ = fs::remove_file(&temp);
        return Err(format!(
            "failed to replace config file {}: {error}",
            target.display()
        ));
    }
    Ok(())
}

fn create_temp_config_file(target: &Path) -> Result<(PathBuf, fs::File), String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut name = target.as_os_str().to_os_string();
        name.push(format!(".tmp.{}.{index}", std::process::id()));
        let temp = PathBuf::from(name);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&temp) {
            Ok(file) => return Ok((temp, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "failed to create temporary config file {}: {error}",
                    temp.display()
                ));
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::env;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;

    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let index = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "corsax-plugins-test-{}-{index}",
                std::process::id()
            ));
            if path.exists() {
                fs::remove_dir_all(&path).expect("remove stale plugins test dir");
            }
            fs::create_dir_all(&path).expect("create plugins test dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_file(path: &Path, contents: &[u8], mode: u32) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent directory");
        }
        fs::write(path, contents).expect("write test file");
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .expect("set test file permissions");
    }

    fn write_plugin(dir: &Path, id: &str, version: &str, binary: &[u8]) {
        fs::create_dir_all(dir).expect("create plugin source dir");
        let manifest = json!({
            "id": id,
            "name": "Test Plugin",
            "version": version,
            "sdk_version": corsax_core::SDK_VERSION,
            "entrypoint": "bin/plugin",
        });
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec(&manifest).expect("serialize manifest"),
        )
        .expect("write manifest");
        write_file(&dir.join("bin/plugin"), binary, 0o755);
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    fn entries(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect()
    }

    #[test]
    fn fresh_install_copies_tree_and_preserves_permissions() {
        let temp = TestDir::new();
        let source = temp.path().join("source");
        let plugins_root = temp.path().join("plugins");
        let id = "io.example.install";
        write_plugin(&source, id, "1.0.0", b"#!/bin/sh\necho v1\n");
        write_file(&source.join("libexec/helper"), b"helper-bytes", 0o750);
        write_file(&source.join("data/nested/readme.txt"), b"nested", 0o640);
        write_file(&source.join("config.json"), br#"{"region":"eu"}"#, 0o644);

        let installed = install_plugin(&source, &plugins_root).expect("install plugin");
        let expected_root = fs::canonicalize(&plugins_root).expect("canonical plugins root");
        assert_eq!(installed.id, id);
        assert_eq!(installed.path, expected_root.join(id));
        assert!(installed.path.is_absolute());
        assert_eq!(
            fs::read(installed.path.join("manifest.json"))
                .expect("read installed manifest")
                .as_slice(),
            fs::read(source.join("manifest.json"))
                .expect("read source manifest")
                .as_slice()
        );
        assert_eq!(
            fs::read(installed.path.join("bin/plugin"))
                .expect("read installed binary")
                .as_slice(),
            b"#!/bin/sh\necho v1\n".as_slice()
        );
        assert_eq!(mode(&installed.path.join("bin/plugin")), 0o755);
        assert_eq!(
            fs::read(installed.path.join("libexec/helper"))
                .expect("read nested binary")
                .as_slice(),
            b"helper-bytes".as_slice()
        );
        assert_eq!(mode(&installed.path.join("libexec/helper")), 0o750);
        assert_eq!(
            fs::read(installed.path.join("data/nested/readme.txt"))
                .expect("read nested file")
                .as_slice(),
            b"nested".as_slice()
        );
        assert_eq!(mode(&installed.path.join("data/nested/readme.txt")), 0o640);
        assert_eq!(
            fs::read(installed.path.join("config.json"))
                .expect("read copied config")
                .as_slice(),
            br#"{"region":"eu"}"#.as_slice()
        );
        assert_eq!(mode(&installed.path.join("config.json")), 0o644);
        assert_eq!(entries(&plugins_root), vec![id.to_owned()]);
    }

    #[test]
    fn update_preserves_existing_config_and_replaces_files() {
        let temp = TestDir::new();
        let source = temp.path().join("source");
        let plugins_root = temp.path().join("plugins");
        let id = "io.example.update";
        write_plugin(&source, id, "1.0.0", b"v1");
        write_file(&source.join("obsolete.txt"), b"old", 0o644);
        let installed = install_plugin(&source, &plugins_root).expect("initial install");
        let config_path = installed.path.join("config.json");
        let existing_config = br#"{"secret":"existing-value"}"#;
        write_file(&config_path, existing_config, 0o640);

        let source_v2 = temp.path().join("source-v2");
        write_plugin(&source_v2, id, "2.0.0", b"v2");
        write_file(&source_v2.join("new.txt"), b"new", 0o644);
        write_file(
            &source_v2.join("config.json"),
            br#"{"secret":"incoming-value"}"#,
            0o644,
        );

        let updated = install_plugin(&source_v2, &plugins_root).expect("update plugin");
        assert_eq!(updated.id, id);
        assert_eq!(updated.path, installed.path);
        assert_eq!(
            fs::read(updated.path.join("bin/plugin"))
                .expect("read updated binary")
                .as_slice(),
            b"v2".as_slice()
        );
        assert_eq!(
            fs::read(updated.path.join("new.txt"))
                .expect("read new file")
                .as_slice(),
            b"new".as_slice()
        );
        assert!(!updated.path.join("obsolete.txt").exists());
        let manifest: serde_json::Value = serde_json::from_slice(
            &fs::read(updated.path.join("manifest.json")).expect("read updated manifest"),
        )
        .expect("parse manifest");
        assert_eq!(manifest["version"], "2.0.0");
        assert_eq!(
            fs::read(&config_path)
                .expect("read preserved config")
                .as_slice(),
            existing_config.as_slice()
        );
        assert_eq!(mode(&config_path), 0o640);
        assert_eq!(entries(&plugins_root), vec![id.to_owned()]);
    }

    #[test]
    fn update_failure_leaves_previous_plugin_intact() {
        let temp = TestDir::new();
        let source = temp.path().join("source");
        let plugins_root = temp.path().join("plugins");
        let id = "io.example.rollback";
        write_plugin(&source, id, "1.0.0", b"v1");
        let installed = install_plugin(&source, &plugins_root).expect("initial install");
        let config_path = installed.path.join("config.json");
        let outside = temp.path().join("outside.json");
        write_file(&outside, b"outside", 0o600);
        symlink(&outside, &config_path).expect("create config symlink");

        let source_v2 = temp.path().join("source-v2");
        write_plugin(&source_v2, id, "2.0.0", b"v2");
        let error = install_plugin(&source_v2, &plugins_root).expect_err("symlink config");
        assert!(error.contains("symlink"), "{error}");
        assert_eq!(
            fs::read(installed.path.join("bin/plugin"))
                .expect("read previous binary")
                .as_slice(),
            b"v1".as_slice()
        );
        assert_eq!(
            fs::read(&outside).expect("read outside config").as_slice(),
            b"outside".as_slice()
        );
        assert_eq!(mode(&outside), 0o600);
        assert_eq!(entries(&plugins_root), vec![id.to_owned()]);
    }

    #[test]
    fn invalid_manifest_is_rejected_without_creating_destination() {
        let temp = TestDir::new();
        let source = temp.path().join("invalid");
        fs::create_dir_all(&source).expect("create invalid source");
        fs::write(source.join("manifest.json"), b"not json").expect("write invalid manifest");
        let plugins_root = temp.path().join("plugins");
        let error = install_plugin(&source, &plugins_root).expect_err("invalid manifest");
        assert!(error.contains("invalid plugin source"), "{error}");
        assert!(
            !plugins_root.exists(),
            "destination root must not be created"
        );

        let unsafe_source = temp.path().join("unsafe");
        write_plugin(&unsafe_source, "../escape", "1.0.0", b"v1");
        let error = install_plugin(&unsafe_source, &plugins_root)
            .expect_err("unsafe manifest id must be rejected");
        assert!(error.contains("invalid plugin source"), "{error}");
        assert!(
            !plugins_root.exists(),
            "unsafe id must not create destination"
        );
    }

    #[test]
    fn missing_and_non_executable_entrypoints_are_rejected() {
        let temp = TestDir::new();
        let plugins_root = temp.path().join("plugins");
        let missing = temp.path().join("missing-entrypoint");
        write_plugin(&missing, "io.example.missing-binary", "1.0.0", b"v1");
        fs::remove_file(missing.join("bin/plugin")).expect("remove entrypoint");
        let error = install_plugin(&missing, &plugins_root).expect_err("missing entrypoint");
        assert!(error.contains("entrypoint"), "{error}");
        assert!(!plugins_root.exists());

        let non_executable = temp.path().join("non-executable");
        write_plugin(&non_executable, "io.example.non-executable", "1.0.0", b"v1");
        fs::set_permissions(
            non_executable.join("bin/plugin"),
            fs::Permissions::from_mode(0o644),
        )
        .expect("make entrypoint non-executable");
        let error =
            install_plugin(&non_executable, &plugins_root).expect_err("non-executable entrypoint");
        assert!(error.contains("executable"), "{error}");
        assert!(!plugins_root.exists());
    }

    #[test]
    fn source_symlinks_are_rejected() {
        let temp = TestDir::new();
        let plugins_root = temp.path().join("plugins");
        let real_source = temp.path().join("real-source");
        write_plugin(&real_source, "io.example.symlink", "1.0.0", b"v1");
        let link_source = temp.path().join("linked-source");
        symlink(&real_source, &link_source).expect("create source symlink");
        let error = install_plugin(&link_source, &plugins_root).expect_err("source symlink");
        assert!(error.contains("symlink"), "{error}");
        assert!(!plugins_root.exists());

        let nested = temp.path().join("nested-link-source");
        write_plugin(&nested, "io.example.nested-link", "1.0.0", b"v1");
        let outside = temp.path().join("outside.txt");
        write_file(&outside, b"outside", 0o644);
        symlink(&outside, nested.join("data-link")).expect("create nested symlink");
        let error = install_plugin(&nested, &plugins_root).expect_err("nested symlink");
        assert!(error.contains("symlink"), "{error}");
        let dest = fs::canonicalize(&plugins_root)
            .expect("plugins root was created")
            .join("io.example.nested-link");
        assert!(!dest.exists(), "symlinked source must not be installed");
        assert!(
            entries(&plugins_root).is_empty(),
            "staging directory must be removed: {:?}",
            entries(&plugins_root)
        );
    }

    #[test]
    fn install_rejects_symlink_or_non_directory_destination() {
        let temp = TestDir::new();
        let source = temp.path().join("source");
        write_plugin(&source, "io.example.destination", "1.0.0", b"v1");
        let plugins_root = temp.path().join("plugins");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&outside).expect("create outside dir");
        fs::create_dir_all(&plugins_root).expect("create plugins root");
        symlink(&outside, plugins_root.join("io.example.destination"))
            .expect("create destination symlink");
        let error = install_plugin(&source, &plugins_root).expect_err("symlink destination");
        assert!(error.contains("symlink"), "{error}");
        assert!(
            entries(&outside).is_empty(),
            "symlink target must stay untouched"
        );
        assert_eq!(
            entries(&plugins_root),
            vec!["io.example.destination".to_owned()]
        );

        let other_source = temp.path().join("other-source");
        write_plugin(&other_source, "io.example.file", "1.0.0", b"v1");
        let file_destination = plugins_root.join("io.example.file");
        fs::write(&file_destination, b"existing file").expect("write destination file");
        let error = install_plugin(&other_source, &plugins_root).expect_err("file destination");
        assert!(error.contains("directory"), "{error}");
        assert_eq!(
            fs::read(&file_destination)
                .expect("read destination file")
                .as_slice(),
            b"existing file".as_slice()
        );
    }

    #[test]
    fn import_plugin_config_copies_exact_bytes_with_user_only_mode() {
        let temp = TestDir::new();
        let plugins_root = temp.path().join("plugins");
        let id = "io.example.config";
        let plugin_dir = plugins_root.join(id);
        fs::create_dir_all(&plugin_dir).expect("create installed plugin dir");
        let source = temp.path().join("chosen-config.json");
        let bytes: &[u8] = br#"{
  "ovpn_path": "/tmp/profile.ovpn",
  "retries": 2
}
"#;
        write_file(&source, bytes, 0o644);

        let target =
            import_plugin_config(&source, &plugins_root, id).expect("import plugin config");
        let canonical_root = fs::canonicalize(&plugins_root).expect("canonical plugins root");
        assert_eq!(target, canonical_root.join(id).join("config.json"));
        assert_eq!(
            fs::read(&target).expect("read imported config").as_slice(),
            bytes
        );
        assert_eq!(mode(&target), 0o600);
        assert_eq!(entries(&plugin_dir), vec!["config.json".to_owned()]);

        let replacement: &[u8] = br#"{"replaced":true}"#;
        let replacement_source = temp.path().join("replacement.json");
        write_file(&replacement_source, replacement, 0o666);
        let target = import_plugin_config(&replacement_source, &plugins_root, id)
            .expect("replace plugin config");
        assert_eq!(
            fs::read(&target).expect("read replaced config").as_slice(),
            replacement
        );
        assert_eq!(mode(&target), 0o600);
    }

    #[test]
    fn import_rejects_invalid_or_non_object_json_without_leaking_contents() {
        let temp = TestDir::new();
        let plugins_root = temp.path().join("plugins");
        let id = "io.example.config-invalid";
        let plugin_dir = plugins_root.join(id);
        fs::create_dir_all(&plugin_dir).expect("create installed plugin dir");
        let target = plugin_dir.join("config.json");

        let secret = "hunter2-secret-value";
        let invalid = temp.path().join("invalid.json");
        write_file(
            &invalid,
            format!("{{\"secret\": \"{secret}\"").as_bytes(),
            0o600,
        );
        let error = import_plugin_config(&invalid, &plugins_root, id).expect_err("invalid JSON");
        assert!(error.contains("invalid JSON in config file"), "{error}");
        assert!(
            !error.contains(secret),
            "error leaked config contents: {error}"
        );
        assert!(!target.exists());

        let non_object = temp.path().join("array.json");
        write_file(&non_object, format!("[\"{secret}\"]").as_bytes(), 0o600);
        let error = import_plugin_config(&non_object, &plugins_root, id).expect_err("array JSON");
        assert!(error.contains("must contain a JSON object"), "{error}");
        assert!(
            !error.contains(secret),
            "error leaked config contents: {error}"
        );
        assert!(!target.exists());
        assert!(entries(&plugin_dir).is_empty());

        let existing = br#"{"keep":true}"#;
        write_file(&target, existing, 0o600);
        let error = import_plugin_config(&invalid, &plugins_root, id).expect_err("invalid JSON");
        assert!(
            !error.contains(secret),
            "error leaked config contents: {error}"
        );
        assert_eq!(
            fs::read(&target).expect("read existing config").as_slice(),
            existing.as_slice()
        );
        assert_eq!(entries(&plugin_dir), vec!["config.json".to_owned()]);
    }

    #[test]
    fn import_rejects_symlink_or_non_file_source() {
        let temp = TestDir::new();
        let plugins_root = temp.path().join("plugins");
        let id = "io.example.config-source";
        let plugin_dir = plugins_root.join(id);
        fs::create_dir_all(&plugin_dir).expect("create installed plugin dir");
        let real = temp.path().join("real.json");
        write_file(&real, br#"{"ok":true}"#, 0o600);
        let link = temp.path().join("link.json");
        symlink(&real, &link).expect("create source symlink");
        let error = import_plugin_config(&link, &plugins_root, id).expect_err("symlink source");
        assert!(error.contains("symlink"), "{error}");
        let directory = temp.path().join("config-dir");
        fs::create_dir_all(&directory).expect("create source directory");
        let error =
            import_plugin_config(&directory, &plugins_root, id).expect_err("directory source");
        assert!(error.contains("regular file"), "{error}");
        assert!(!plugin_dir.join("config.json").exists());
        assert!(entries(&plugin_dir).is_empty());
    }

    #[test]
    fn import_rejects_unsafe_ids_and_invalid_plugin_folders() {
        let temp = TestDir::new();
        let plugins_root = temp.path().join("plugins");
        fs::create_dir_all(&plugins_root).expect("create plugins root");
        let source = temp.path().join("config.json");
        write_file(&source, br#"{"ok":true}"#, 0o600);

        for id in [
            "../secret",
            "nested/id",
            "..",
            ".",
            "/tmp/secret",
            "a\\b",
            "",
        ] {
            assert!(
                import_plugin_config(&source, &plugins_root, id).is_err(),
                "unsafe plugin id was accepted: {id:?}"
            );
        }

        let error = import_plugin_config(&source, &plugins_root, "io.example.missing")
            .expect_err("missing plugin folder");
        assert!(error.contains("does not exist"), "{error}");

        let outside = temp.path().join("outside-plugin");
        fs::create_dir_all(&outside).expect("create outside plugin dir");
        symlink(&outside, plugins_root.join("io.example.symlink"))
            .expect("create plugin folder symlink");
        let error = import_plugin_config(&source, &plugins_root, "io.example.symlink")
            .expect_err("symlink plugin folder");
        assert!(error.contains("symlink"), "{error}");
        assert!(!outside.join("config.json").exists());

        let file_plugin = plugins_root.join("io.example.file");
        fs::write(&file_plugin, b"not a folder").expect("write plugin file");
        let error = import_plugin_config(&source, &plugins_root, "io.example.file")
            .expect_err("non-directory plugin folder");
        assert!(error.contains("not a directory"), "{error}");

        let missing_root = temp.path().join("missing-plugins");
        assert!(
            import_plugin_config(&source, &missing_root, "io.example.any").is_err(),
            "missing plugins root must be rejected"
        );
        assert!(
            !missing_root.exists(),
            "import must not create missing plugins root"
        );
    }
}
