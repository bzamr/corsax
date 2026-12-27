//! Loading, validation, and resolution of a plugin folder.

use std::fs;
use std::path::{Component, Path, PathBuf};

use corsax_plugin_sdk::{Manifest, is_safe_plugin_id};

use crate::error::HostError;

/// A validated plugin folder ready to launch.
#[derive(Debug)]
pub(crate) struct LoadedPlugin {
    pub(crate) plugin_dir: PathBuf,
    pub(crate) manifest: Manifest,
    pub(crate) entrypoint: PathBuf,
}

/// Loads and validates a plugin manifest without launching the plugin.
///
/// The entrypoint is deliberately left for `PluginHost::load` and
/// [`validate_plugin_folder`], which also check that it is a safe, usable
/// executable. Discovery can therefore use the manifest schema without
/// executing or requiring a plugin binary. The manifest entry must be a
/// regular, non-symlink file inside the canonical plugin folder.
///
/// # Errors
///
/// Returns [`HostError`] when the folder or manifest cannot be read, the JSON
/// does not match the manifest schema, or required fields are empty or unsafe.
pub fn load_plugin_manifest(plugin_dir: impl AsRef<Path>) -> Result<Manifest, HostError> {
    let plugin_dir = canonicalize_plugin_dir(plugin_dir.as_ref())?;
    read_manifest(&plugin_dir)
}

/// Validates a plugin folder, including its trusted executable entrypoint,
/// without launching the plugin or creating any sockets.
///
/// The manifest must match [`load_plugin_manifest`] and the entrypoint must be
/// a relative path that resolves to a regular, executable file inside the
/// canonical plugin folder. This is the same validation used by
/// [`crate::PluginHost::load`], exposed for host-side pre-install checks.
///
/// # Errors
///
/// Returns [`HostError`] when the folder or manifest is invalid, or the
/// entrypoint escapes the plugin folder, is missing, is not a regular file, or
/// is not executable on Unix.
pub fn validate_plugin_folder(plugin_dir: impl AsRef<Path>) -> Result<Manifest, HostError> {
    load_plugin(plugin_dir.as_ref()).map(|loaded| loaded.manifest)
}

pub(crate) fn load_plugin(plugin_dir: &Path) -> Result<LoadedPlugin, HostError> {
    let plugin_dir = canonicalize_plugin_dir(plugin_dir)?;
    let manifest = read_manifest(&plugin_dir)?;
    let entrypoint = resolve_entrypoint(&plugin_dir, &manifest.entrypoint)?;

    Ok(LoadedPlugin {
        plugin_dir,
        manifest,
        entrypoint,
    })
}

fn canonicalize_plugin_dir(plugin_dir: &Path) -> Result<PathBuf, HostError> {
    fs::canonicalize(plugin_dir).map_err(|source| HostError::PluginDirectory {
        path: plugin_dir.to_owned(),
        source,
    })
}

fn read_manifest(plugin_dir: &Path) -> Result<Manifest, HostError> {
    let manifest_path = plugin_dir.join("manifest.json");
    let metadata =
        fs::symlink_metadata(&manifest_path).map_err(|source| HostError::ManifestRead {
            path: manifest_path.clone(),
            source,
        })?;
    if metadata.file_type().is_symlink() {
        return Err(invalid_manifest(
            &manifest_path,
            "manifest.json must not be a symlink",
        ));
    }
    if !metadata.is_file() {
        return Err(invalid_manifest(
            &manifest_path,
            "manifest.json must be a regular file",
        ));
    }

    // Check the resolved location as well as the directory entry so a manifest
    // cannot be swapped to a location outside the canonical plugin folder.
    let resolved_manifest =
        fs::canonicalize(&manifest_path).map_err(|source| HostError::ManifestRead {
            path: manifest_path.clone(),
            source,
        })?;
    if resolved_manifest.parent() != Some(plugin_dir) {
        return Err(invalid_manifest(
            &manifest_path,
            "manifest.json must stay inside the plugin folder",
        ));
    }
    let contents =
        fs::read_to_string(&resolved_manifest).map_err(|source| HostError::ManifestRead {
            path: manifest_path.clone(),
            source,
        })?;
    let manifest: Manifest =
        serde_json::from_str(&contents).map_err(|source| HostError::InvalidManifest {
            path: manifest_path.clone(),
            reason: source.to_string(),
        })?;

    validate_manifest(&manifest, &manifest_path)?;
    Ok(manifest)
}

fn validate_manifest(manifest: &Manifest, manifest_path: &Path) -> Result<(), HostError> {
    if !is_safe_plugin_id(&manifest.id) {
        return Err(invalid_manifest(
            manifest_path,
            "id must satisfy the portable plugin-id contract",
        ));
    }
    if manifest.name.trim().is_empty() {
        return Err(invalid_manifest(manifest_path, "name must not be empty"));
    }
    if manifest.version.trim().is_empty() {
        return Err(invalid_manifest(manifest_path, "version must not be empty"));
    }
    if manifest.entrypoint.trim().is_empty() {
        return Err(invalid_manifest(
            manifest_path,
            "entrypoint must not be empty",
        ));
    }
    Ok(())
}

fn resolve_entrypoint(plugin_dir: &Path, entrypoint: &str) -> Result<PathBuf, HostError> {
    let relative = Path::new(entrypoint);
    let unresolved = plugin_dir.join(relative);

    if relative.is_absolute() {
        return Err(invalid_entrypoint(
            &unresolved,
            "entrypoint must be relative to the plugin folder",
        ));
    }
    if relative.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(invalid_entrypoint(
            &unresolved,
            "entrypoint must not escape the plugin folder",
        ));
    }

    let resolved =
        fs::canonicalize(&unresolved).map_err(|source| HostError::InvalidEntrypoint {
            path: unresolved.clone(),
            reason: format!("cannot resolve entrypoint: {source}"),
        })?;
    if !resolved.starts_with(plugin_dir) {
        return Err(invalid_entrypoint(
            &resolved,
            "entrypoint must not escape the plugin folder",
        ));
    }

    let metadata = fs::metadata(&resolved).map_err(|source| HostError::InvalidEntrypoint {
        path: resolved.clone(),
        reason: format!("cannot inspect entrypoint: {source}"),
    })?;
    if !metadata.is_file() {
        return Err(invalid_entrypoint(
            &resolved,
            "entrypoint must be a regular file",
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(invalid_entrypoint(
                &resolved,
                "entrypoint must be executable",
            ));
        }
    }

    Ok(resolved)
}

fn invalid_manifest(path: &Path, reason: &str) -> HostError {
    HostError::InvalidManifest {
        path: path.to_owned(),
        reason: reason.to_owned(),
    }
}

fn invalid_entrypoint(path: &Path, reason: &str) -> HostError {
    HostError::InvalidEntrypoint {
        path: path.to_owned(),
        reason: reason.to_owned(),
    }
}
