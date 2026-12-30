//! `.cxp` plugin package installation, update, and removal.
//!
//! A `.cxp` file is a ZIP archive containing a plugin runtime bundle for a
//! single `platform`/`arch` pair. Installation validates the archive manifest
//! and every entry name before extracting into a staging directory inside
//! `plugins/`, then swaps the staged bundle into place atomically. Persistent
//! data under `data/<plugin_id>/` and OS keyring secrets are never touched by
//! install or update; removal only deletes them when explicitly requested.

use std::fs::{self, File};
use std::io;
use std::path::Path;

use corsax_core::validate_plugin_folder;
use serde::Deserialize;
use zip::ZipArchive;

use crate::plugins::InstalledPlugin;
use corsax_storage::paths::CorsaxPaths;
use corsax_storage::secret_store::SecretStore;

mod archive;
mod extract;

use crate::plugins::filesystem::{
    CleanupDir, destination_state, ensure_safe_plugin_id, unique_temp_dir, unique_temp_path,
};
use archive::{
    read_archive_manifest, validate_archive_entries, validate_manifest, validate_relative_path,
};
use extract::{
    extract_archive, normalize_manifest_for_host, set_binary_permissions, validate_extracted_binary,
};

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

#[cfg(test)]
mod tests;
