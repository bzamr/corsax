//! Validation and manifest reading for `.cxp` archives.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use corsax_core::is_safe_plugin_id;
use zip::ZipArchive;

use super::{CxpManifest, HostTarget};

pub(super) fn validate_archive_entries(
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

pub(super) fn ensure_supported_entry<R: Read + ?Sized>(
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

pub(super) fn read_archive_manifest(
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

pub(super) fn validate_manifest(manifest: &CxpManifest, target: &HostTarget) -> Result<(), String> {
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

pub(super) fn validate_relative_path(value: &str, label: &str) -> Result<PathBuf, String> {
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
