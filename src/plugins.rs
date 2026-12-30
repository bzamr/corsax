//! Synchronous management of the managed plugin folder layout.
//!
//! Managed plugins live in `<plugins_root>/<plugin_id>/` with their
//! `manifest.json`, entrypoint executable, and optional `config.json`.
//! Operations in this module are pure filesystem work: they never launch a
//! plugin or touch the network.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use corsax_core::validate_plugin_folder;

use crate::config::{PLUGIN_CONFIG_FILE, parse_plugin_config_bytes};

pub(crate) mod filesystem;

use filesystem::{
    CleanupDir, copy_plugin_contents, destination_state, ensure_safe_plugin_id,
    preserve_existing_config, resolve_installed_plugin_dir, unique_temp_dir, unique_temp_path,
    write_config_atomically,
};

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

#[cfg(all(test, unix))]
mod tests;
