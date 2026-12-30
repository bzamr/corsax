//! Filesystem safety, copying, and temporary-path helpers for plugin management.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use corsax_core::is_safe_plugin_id;

use crate::config::PLUGIN_CONFIG_FILE;

pub(crate) fn ensure_safe_plugin_id(plugin_id: &str) -> Result<(), String> {
    if !is_safe_plugin_id(plugin_id) {
        return Err("plugin id is not a safe plugin folder name".to_owned());
    }
    let mut components = Path::new(plugin_id).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err("plugin id is not a safe plugin folder name".to_owned()),
    }
}

pub(crate) fn destination_state(destination: &Path, root: &Path) -> Result<bool, String> {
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

pub(super) fn resolve_installed_plugin_dir(
    root: &Path,
    plugin_id: &str,
) -> Result<PathBuf, String> {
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

pub(super) fn preserve_existing_config(
    existing_dir: &Path,
    staging_dir: &Path,
) -> Result<(), String> {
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

pub(super) fn copy_plugin_contents(source_dir: &Path, staging_dir: &Path) -> Result<(), String> {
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

pub(crate) struct CleanupDir(PathBuf);

impl CleanupDir {
    pub(crate) fn new(path: &Path) -> Self {
        Self(path.to_path_buf())
    }
}

impl Drop for CleanupDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn unique_temp_dir(root: &Path, prefix: &str) -> Result<PathBuf, String> {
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

pub(crate) fn unique_temp_path(root: &Path, prefix: &str) -> Result<PathBuf, String> {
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

pub(super) fn write_config_atomically(target: &Path, bytes: &[u8]) -> Result<(), String> {
    corsax_storage::atomic_file::write_atomic(target, bytes, "config")
}
