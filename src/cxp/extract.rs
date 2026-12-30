//! Safe extraction and normalization of a validated `.cxp` archive.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use zip::ZipArchive;

use super::CxpManifest;
use super::archive::{ensure_supported_entry, validate_relative_path};

pub(super) fn extract_archive(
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

pub(super) fn validate_extracted_binary(
    staging: &Path,
    binary_relative: &Path,
) -> Result<PathBuf, String> {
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
pub(super) fn set_binary_permissions(binary_path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(binary_path, fs::Permissions::from_mode(0o755)).map_err(|error| {
        format!(
            "failed to mark plugin binary {} executable: {error}",
            binary_path.display()
        )
    })
}

#[cfg(not(unix))]
pub(super) fn set_binary_permissions(_binary_path: &Path) -> Result<(), String> {
    Ok(())
}

pub(super) fn normalize_manifest_for_host(
    staging: &Path,
    manifest: &CxpManifest,
) -> Result<(), String> {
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
