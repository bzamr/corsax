//! Loading, validation, and resolution of a plugin folder.

use std::fs;
use std::path::{Component, Path, PathBuf};

use corsax_plugin_sdk::Manifest;

use crate::error::HostError;

/// A validated plugin folder ready to launch.
#[derive(Debug)]
pub(crate) struct LoadedPlugin {
    pub(crate) plugin_dir: PathBuf,
    pub(crate) manifest: Manifest,
    pub(crate) entrypoint: PathBuf,
}

pub(crate) fn load_plugin(plugin_dir: &Path) -> Result<LoadedPlugin, HostError> {
    let plugin_dir = fs::canonicalize(plugin_dir).map_err(|source| HostError::PluginDirectory {
        path: plugin_dir.to_owned(),
        source,
    })?;

    let manifest_path = plugin_dir.join("manifest.json");
    let contents =
        fs::read_to_string(&manifest_path).map_err(|source| HostError::ManifestRead {
            path: manifest_path.clone(),
            source,
        })?;
    let manifest: Manifest =
        serde_json::from_str(&contents).map_err(|source| HostError::InvalidManifest {
            path: manifest_path.clone(),
            reason: source.to_string(),
        })?;

    validate_manifest(&manifest, &manifest_path)?;
    let entrypoint = resolve_entrypoint(&plugin_dir, &manifest.entrypoint)?;

    Ok(LoadedPlugin {
        plugin_dir,
        manifest,
        entrypoint,
    })
}

fn validate_manifest(manifest: &Manifest, manifest_path: &Path) -> Result<(), HostError> {
    if manifest.id.trim().is_empty() {
        return Err(invalid_manifest(manifest_path, "id must not be empty"));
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
