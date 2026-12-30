//! `.cxp` plugin package installation, update, and removal.
//!
//! A `.cxp` file is a ZIP archive containing a plugin runtime bundle for a
//! single `platform`/`arch` pair. Installation validates the archive manifest
//! and every entry name before extracting into a staging directory inside
//! `plugins/`, then swaps the staged bundle into place atomically. Persistent
//! data under `data/<plugin_id>/` and OS keyring secrets are never touched by
//! install or update; removal only deletes them when explicitly requested.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use corsax_core::{is_safe_plugin_id, validate_plugin_folder};
use serde::Deserialize;
use zip::ZipArchive;

use crate::plugins::InstalledPlugin;
use corsax_storage::paths::CorsaxPaths;
use corsax_storage::secret_store::SecretStore;

/// Manifest expected at the root of a `.cxp` archive.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CxpManifest {
    /// Stable plugin identifier used as the `plugins/<plugin_id>/` folder name.
    pub id: String,
    /// Human-readable plugin name.
    pub name: String,
    /// Plugin version string.
    pub version: String,
    /// Plugin wire protocol version.
    pub protocol_version: u32,
    /// Target operating system, matching [`std::env::consts::OS`].
    pub platform: String,
    /// Target CPU architecture, matching [`std::env::consts::ARCH`].
    pub arch: String,
    /// Executable path relative to the plugin bundle root.
    pub binary: String,
}

/// Host platform and architecture used for `.cxp` compatibility checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostTarget {
    /// Host operating system identifier.
    pub platform: String,
    /// Host CPU architecture identifier.
    pub arch: String,
}

impl HostTarget {
    /// Creates a target description for tests or explicit compatibility checks.
    #[must_use]
    pub fn new(platform: impl Into<String>, arch: impl Into<String>) -> Self {
        Self {
            platform: platform.into(),
            arch: arch.into(),
        }
    }

    /// Returns the current host target from Rust's target constants.
    #[must_use]
    pub fn current() -> Self {
        Self::new(std::env::consts::OS, std::env::consts::ARCH)
    }
}

/// Installs or updates a plugin from a `.cxp` archive for the current host.
///
/// Existing `data/<plugin_id>/` files and keyring secrets are preserved. The
/// plugin bundle is replaced atomically only after the archive validates and
/// extracts completely.
///
/// # Errors
///
/// Returns a path- or field-based message when the archive is unreadable or
/// malformed, the manifest or archive entry is unsafe, the package target does
/// not match the host, the declared binary is missing, or a filesystem
/// operation fails.
pub fn install(paths: &CorsaxPaths, archive_path: &Path) -> Result<InstalledPlugin, String> {
    install_for_target(paths, archive_path, &HostTarget::current())
}

/// Installs or updates a plugin from a `.cxp` archive for an explicit target.
///
/// Tests can override the host platform and architecture without depending on
/// the machine running the test.
///
/// # Errors
///
/// Returns the same errors as [`install`], including a mismatch between the
/// manifest `platform`/`arch` and `target`.
pub fn install_for_target(
    paths: &CorsaxPaths,
    archive_path: &Path,
    target: &HostTarget,
) -> Result<InstalledPlugin, String> {
    let file = File::open(archive_path).map_err(|error| {
        format!(
            "failed to open plugin package {}: {error}",
            archive_path.display()
        )
    })?;
    let mut archive = ZipArchive::new(file).map_err(|error| {
        format!(
            "failed to read plugin package {}: {error}",
            archive_path.display()
        )
    })?;

    let manifest_index = validate_archive_entries(&mut archive, archive_path)?;
    let manifest = read_archive_manifest(&mut archive, manifest_index, archive_path)?;
    validate_manifest(&manifest, target)?;
    let binary_relative = validate_relative_path(&manifest.binary, "manifest binary")?;

    fs::create_dir_all(&paths.plugins_dir).map_err(|error| {
        format!(
            "failed to create plugins directory {}: {error}",
            paths.plugins_dir.display()
        )
    })?;
    let root = fs::canonicalize(&paths.plugins_dir).map_err(|error| {
        format!(
            "failed to resolve plugins directory {}: {error}",
            paths.plugins_dir.display()
        )
    })?;
    if !root.is_dir() {
        return Err(format!(
            "plugins directory {} is not a directory",
            paths.plugins_dir.display()
        ));
    }

    let destination = root.join(&manifest.id);
    let existing = destination_state(&destination, &root)?;

    let staging = unique_temp_dir(&root, ".corsax-cxp-staging")?;
    let _staging_guard = CleanupDir::new(&staging);
    extract_archive(&mut archive, archive_path, &staging)?;

    let binary_path = validate_extracted_binary(&staging, &binary_relative)?;
    set_binary_permissions(&binary_path)?;
    normalize_manifest_for_host(&staging, &manifest)?;
    validate_plugin_folder(&staging).map_err(|error| {
        format!(
            "invalid plugin bundle extracted from {}: {error}",
            archive_path.display()
        )
    })?;

    // Ensure persistent plugin data exists without overwriting existing files.
    fs::create_dir_all(paths.plugin_data_dir(&manifest.id)).map_err(|error| {
        format!(
            "failed to create plugin data directory {}: {error}",
            paths.plugin_data_dir(&manifest.id).display()
        )
    })?;

    if existing {
        let backup = unique_temp_path(&root, ".corsax-cxp-backup")?;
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
                    "failed to install plugin package into {}: {error}",
                    destination.display()
                ),
                Err(restore_error) => format!(
                    "failed to install plugin package into {}: {error}; failed to restore previous plugin from {}: {restore_error}",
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
                "failed to install plugin package into {}: {error}",
                destination.display()
            )
        })?;
    }

    Ok(InstalledPlugin {
        id: manifest.id,
        path: destination,
    })
}

/// Updates an installed plugin from a `.cxp` archive for the current host.
///
/// Only `plugins/<plugin_id>/` is replaced; `data/<plugin_id>/` and keyring
/// secrets are preserved. A fresh id is installed normally.
///
/// # Errors
///
/// Returns the same errors as [`install`].
pub fn update(paths: &CorsaxPaths, archive_path: &Path) -> Result<InstalledPlugin, String> {
    install(paths, archive_path)
}

/// Updates an installed plugin from a `.cxp` archive for an explicit target.
///
/// # Errors
///
/// Returns the same errors as [`install_for_target`].
pub fn update_for_target(
    paths: &CorsaxPaths,
    archive_path: &Path,
    target: &HostTarget,
) -> Result<InstalledPlugin, String> {
    install_for_target(paths, archive_path, target)
}

/// Removes an installed plugin bundle and optionally its persistent data and
/// keyring secrets.
///
/// The runtime folder `plugins/<plugin_id>/` is always removed. When
/// `delete_data` is `false`, `data/<plugin_id>/` and keyring secrets are left
/// untouched. When `delete_data` is `true`, both the data folder and all
/// keyring entries for the plugin are removed.
///
/// # Errors
///
/// Returns a message when the plugin id is unsafe, a managed path is a symlink
/// or unexpected file type, or removing the bundle, data, or secrets fails.
pub fn remove(
    paths: &CorsaxPaths,
    plugin_id: &str,
    delete_data: bool,
    secret_store: &dyn SecretStore,
) -> Result<(), String> {
    ensure_safe_plugin_id(plugin_id)?;

    remove_managed_dir(&paths.plugin_dir(plugin_id), "plugin folder")?;
    if delete_data {
        remove_managed_dir(&paths.plugin_data_dir(plugin_id), "plugin data directory")?;
        secret_store.delete_plugin(plugin_id)?;
    }
    Ok(())
}

fn validate_archive_entries(
    archive: &mut ZipArchive<File>,
    archive_path: &Path,
) -> Result<usize, String> {
    let mut manifest_index = None;
    for index in 0..archive.len() {
        let entry = archive.by_index(index).map_err(|error| {
            format!(
                "failed to read entry {index} in {}: {error}",
                archive_path.display()
            )
        })?;
        let raw_name = entry.name().map_err(|error| {
            format!(
                "invalid entry name in plugin package {}: {error}",
                archive_path.display()
            )
        })?;
        let relative = validate_relative_path(&raw_name, "archive entry")?;
        ensure_supported_entry(&entry, &raw_name)?;
        if relative == Path::new("manifest.json") {
            if manifest_index.is_some() {
                return Err(format!(
                    "plugin package {} contains more than one manifest.json",
                    archive_path.display()
                ));
            }
            manifest_index = Some(index);
        }
    }
    manifest_index.ok_or_else(|| {
        format!(
            "plugin package {} is missing manifest.json",
            archive_path.display()
        )
    })
}

fn ensure_supported_entry<R: Read + ?Sized>(
    entry: &zip::read::ZipFile<'_, R>,
    name: &str,
) -> Result<(), String> {
    if entry.is_symlink() {
        return Err(format!(
            "plugin package entry {name:?} is a symlink, which is not allowed"
        ));
    }
    if let Some(mode) = entry.unix_mode() {
        let file_type = mode & 0o170000;
        let allowed = if entry.is_dir() {
            matches!(file_type, 0 | 0o040000)
        } else {
            matches!(file_type, 0 | 0o100000)
        };
        if !allowed {
            return Err(format!(
                "plugin package entry {name:?} has an unsupported file type"
            ));
        }
    }
    Ok(())
}

fn read_archive_manifest(
    archive: &mut ZipArchive<File>,
    manifest_index: usize,
    archive_path: &Path,
) -> Result<CxpManifest, String> {
    let mut entry = archive.by_index(manifest_index).map_err(|error| {
        format!(
            "failed to read manifest.json from {}: {error}",
            archive_path.display()
        )
    })?;
    if entry.is_dir() {
        return Err(format!(
            "plugin package {} has a directory named manifest.json",
            archive_path.display()
        ));
    }
    let mut bytes = Vec::new();
    entry.read_to_end(&mut bytes).map_err(|error| {
        format!(
            "failed to read manifest.json from {}: {error}",
            archive_path.display()
        )
    })?;
    serde_json::from_slice(&bytes).map_err(|error| {
        format!(
            "invalid manifest.json in {}: {error}",
            archive_path.display()
        )
    })
}

fn validate_manifest(manifest: &CxpManifest, target: &HostTarget) -> Result<(), String> {
    if !is_safe_plugin_id(&manifest.id)
        || manifest.id.contains("..")
        || manifest.id.chars().any(char::is_whitespace)
    {
        return Err(format!(
            "invalid plugin manifest id {:?}: must be a safe folder name without spaces or path traversal",
            manifest.id
        ));
    }
    if manifest.name.trim().is_empty() {
        return Err("invalid plugin manifest: name must not be empty".to_owned());
    }
    if manifest.version.trim().is_empty() {
        return Err("invalid plugin manifest: version must not be empty".to_owned());
    }
    if manifest.protocol_version == 0 {
        return Err(
            "invalid plugin manifest: protocol_version must be greater than zero".to_owned(),
        );
    }
    if manifest.platform.trim().is_empty() {
        return Err("invalid plugin manifest: platform must not be empty".to_owned());
    }
    if manifest.arch.trim().is_empty() {
        return Err("invalid plugin manifest: arch must not be empty".to_owned());
    }
    if manifest.binary.trim().is_empty() {
        return Err("invalid plugin manifest: binary must not be empty".to_owned());
    }
    if manifest.binary.ends_with('/') {
        return Err(format!(
            "manifest binary {:?} must name a file",
            manifest.binary
        ));
    }
    validate_relative_path(&manifest.binary, "manifest binary")?;

    if !manifest
        .platform
        .trim()
        .eq_ignore_ascii_case(target.platform.trim())
    {
        return Err(format!(
            "plugin package platform `{}` does not match host platform `{}`",
            manifest.platform, target.platform
        ));
    }
    if !manifest
        .arch
        .trim()
        .eq_ignore_ascii_case(target.arch.trim())
    {
        return Err(format!(
            "plugin package arch `{}` does not match host arch `{}`",
            manifest.arch, target.arch
        ));
    }
    Ok(())
}

fn validate_relative_path(value: &str, label: &str) -> Result<PathBuf, String> {
    if value.is_empty()
        || value.starts_with('/')
        || value.starts_with('\\')
        || value.contains('\\')
        || value.contains('\0')
    {
        return Err(format!("{label} {:?} must be a safe relative path", value));
    }
    let trimmed = value.strip_suffix('/').unwrap_or(value);
    if trimmed.is_empty() {
        return Err(format!("{label} {:?} must be a safe relative path", value));
    }
    let mut path = PathBuf::new();
    for component in trimmed.split('/') {
        if component.is_empty() || matches!(component, "." | "..") || component.contains(':') {
            return Err(format!(
                "{label} {:?} must not escape the plugin folder",
                value
            ));
        }
        path.push(component);
    }
    if path.as_os_str().is_empty() {
        return Err(format!("{label} {:?} must be a safe relative path", value));
    }
    Ok(path)
}

fn extract_archive(
    archive: &mut ZipArchive<File>,
    archive_path: &Path,
    staging: &Path,
) -> Result<(), String> {
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|error| {
            format!(
                "failed to read entry {index} in {}: {error}",
                archive_path.display()
            )
        })?;
        let raw_name = entry.name().map_err(|error| {
            format!(
                "invalid entry name in plugin package {}: {error}",
                archive_path.display()
            )
        })?;
        ensure_supported_entry(&entry, &raw_name)?;
        let relative = validate_relative_path(&raw_name, "archive entry")?;
        let target = staging.join(&relative);
        if !target.starts_with(staging) {
            return Err(format!(
                "plugin package entry {raw_name:?} resolves outside the plugin folder"
            ));
        }

        if entry.is_dir() {
            fs::create_dir_all(&target).map_err(|error| {
                format!(
                    "failed to create plugin directory {}: {error}",
                    target.display()
                )
            })?;
            set_entry_permissions(&target, entry.unix_mode(), true)?;
            continue;
        }

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "failed to create plugin directory {}: {error}",
                    parent.display()
                )
            })?;
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        let mut output = options.open(&target).map_err(|error| {
            format!("failed to create plugin file {}: {error}", target.display())
        })?;
        io::copy(&mut entry, &mut output).map_err(|error| {
            format!(
                "failed to extract plugin file {}: {error}",
                target.display()
            )
        })?;
        drop(output);
        set_entry_permissions(&target, entry.unix_mode(), false)?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_entry_permissions(
    path: &Path,
    unix_mode: Option<u32>,
    directory: bool,
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let default_mode = if directory { 0o755 } else { 0o644 };
    let owner_bits = if directory { 0o700 } else { 0o600 };
    let mode = (unix_mode.unwrap_or(default_mode) & 0o777) | owner_bits;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|error| {
        format!(
            "failed to set permissions on plugin file {}: {error}",
            path.display()
        )
    })
}

#[cfg(not(unix))]
fn set_entry_permissions(
    _path: &Path,
    _unix_mode: Option<u32>,
    _directory: bool,
) -> Result<(), String> {
    Ok(())
}

fn validate_extracted_binary(staging: &Path, binary_relative: &Path) -> Result<PathBuf, String> {
    let candidate = staging.join(binary_relative);
    let metadata = fs::symlink_metadata(&candidate).map_err(|error| {
        format!(
            "plugin package binary {:?} is missing or unreadable: {error}",
            binary_relative.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "plugin package binary {:?} must be a regular file",
            binary_relative.display()
        ));
    }
    let resolved = fs::canonicalize(&candidate).map_err(|error| {
        format!(
            "failed to resolve plugin package binary {}: {error}",
            candidate.display()
        )
    })?;
    let canonical_staging = fs::canonicalize(staging).map_err(|error| {
        format!(
            "failed to resolve plugin staging directory {}: {error}",
            staging.display()
        )
    })?;
    if !resolved.starts_with(&canonical_staging) {
        return Err(format!(
            "plugin package binary {:?} resolves outside the plugin folder",
            binary_relative.display()
        ));
    }
    Ok(resolved)
}

#[cfg(unix)]
fn set_binary_permissions(binary_path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(binary_path, fs::Permissions::from_mode(0o755)).map_err(|error| {
        format!(
            "failed to mark plugin binary {} executable: {error}",
            binary_path.display()
        )
    })
}

#[cfg(not(unix))]
fn set_binary_permissions(_binary_path: &Path) -> Result<(), String> {
    Ok(())
}

fn normalize_manifest_for_host(staging: &Path, manifest: &CxpManifest) -> Result<(), String> {
    let manifest_path = staging.join("manifest.json");
    let bytes = fs::read(&manifest_path).map_err(|error| {
        format!(
            "failed to read extracted manifest {}: {error}",
            manifest_path.display()
        )
    })?;
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
        format!(
            "invalid extracted manifest.json in {}: {error}",
            manifest_path.display()
        )
    })?;
    let Some(object) = value.as_object_mut() else {
        return Err(format!(
            "invalid extracted manifest.json in {}: expected a JSON object",
            manifest_path.display()
        ));
    };

    let mut changed = false;
    if !object.contains_key("sdk_version") {
        object.insert(
            "sdk_version".to_owned(),
            serde_json::Value::from(manifest.protocol_version),
        );
        changed = true;
    }
    if !object.contains_key("entrypoint") {
        object.insert(
            "entrypoint".to_owned(),
            serde_json::Value::String(manifest.binary.clone()),
        );
        changed = true;
    }
    if changed {
        let serialized = serde_json::to_vec_pretty(&value).map_err(|error| {
            format!(
                "failed to serialize normalized manifest {}: {error}",
                manifest_path.display()
            )
        })?;
        fs::write(&manifest_path, serialized).map_err(|error| {
            format!(
                "failed to update extracted manifest {}: {error}",
                manifest_path.display()
            )
        })?;
    }
    Ok(())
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

fn remove_managed_dir(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "refusing to remove {label} {} because it is a symlink",
                    path.display()
                ));
            }
            if !metadata.is_dir() {
                return Err(format!("{label} {} is not a directory", path.display()));
            }
            fs::remove_dir_all(path)
                .map_err(|error| format!("failed to remove {label} {}: {error}", path.display()))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "failed to inspect {label} {}: {error}",
            path.display()
        )),
    }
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

#[cfg(test)]
mod tests {
    use std::env;
    use std::io::Write;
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
            let path =
                env::temp_dir().join(format!("corsax-cxp-test-{}-{index}", std::process::id()));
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
        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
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
        let error =
            install_for_target(&paths, &missing_binary, &target()).expect_err("missing binary");
        assert!(error.contains("binary"), "{error}");
        assert_eq!(
            fs::read(paths.plugin_dir(id).join("bin/plugin")).expect("read v1 binary"),
            b"v1-binary"
        );
        let loaded =
            corsax_core::load_plugin_manifest(paths.plugin_dir(id)).expect("load v1 manifest");
        assert_eq!(loaded.version, "1.0.0");
        assert_eq!(dir_entries(&paths.plugins_dir()), vec![id.to_owned()]);

        // Invalid ids are rejected without creating a destination.
        for bad_id in ["../escape", "", "bad id", "a/b", "a..b"] {
            let bad_manifest = serde_json::to_vec(&manifest(bad_id, "1.0.0", "testos", "testarch"))
                .expect("manifest");
            let archive = build_archive(
                &temp.path().join("bad-id.cxp"),
                &valid_entries(&bad_manifest, b"binary"),
            );
            let error =
                install_for_target(&paths, &archive, &target()).expect_err("invalid plugin id");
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
        let loaded =
            corsax_core::load_plugin_manifest(&updated.path).expect("load updated manifest");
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
        let manifest_bytes = serde_json::to_vec(&manifest(id, "1.0.0", &host.platform, &host.arch))
            .expect("manifest");
        let archive = build_archive(
            &temp.path().join("current.cxp"),
            &valid_entries(&manifest_bytes, b"binary"),
        );
        let installed = install(&paths, &archive).expect("install for current host");
        assert_eq!(installed.id, id);
    }
}
