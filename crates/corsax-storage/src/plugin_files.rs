//! Imported plugin files stored below `data/<plugin_id>/files/`.
//!
//! File values in `config.json` are names relative to the plugin's `files/`
//! directory. These helpers sanitize filenames, keep every operation inside
//! that directory, preserve unrelated collisions, and remove replaced files.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use corsax_core::is_safe_plugin_id;

use crate::paths::CorsaxPaths;

/// Maximum number of numeric suffixes tried when a filename is taken.
const MAX_COLLISION_ATTEMPTS: usize = 10_000;

/// Copies a user-selected file into `data/<plugin_id>/files/`.
///
/// `source_path` must be an existing regular, non-symlink file. Directory
/// components are stripped from its filename, and the sanitized filename must
/// be one safe portable component. If that name is already used by an unrelated
/// file, a numeric suffix such as `name-1.ext` is chosen instead of clobbering
/// it; reusing the `previous_relative_name` slot is allowed.
///
/// When `previous_relative_name` names a different file, that previous file is
/// removed from the plugin's `files/` directory after the new copy succeeds.
/// Missing previous files are ignored. Returns the new relative filename to
/// store in `data/<plugin_id>/config.json`.
///
/// # Errors
///
/// Returns a path-based message when the plugin id, source file, or previous
/// filename is invalid, the copy fails, or a stale path is not a removable file.
pub fn import_plugin_file(
    paths: &CorsaxPaths,
    plugin_id: &str,
    source_path: &Path,
    previous_relative_name: Option<&str>,
) -> Result<String, String> {
    ensure_safe_plugin_id(plugin_id)?;
    if let Some(previous) = previous_relative_name {
        validate_relative_name(previous)?;
    }

    let source_metadata = fs::symlink_metadata(source_path).map_err(|error| {
        format!(
            "failed to inspect source file {}: {error}",
            source_path.display()
        )
    })?;
    if source_metadata.file_type().is_symlink() {
        return Err(format!(
            "source file {} must not be a symlink",
            source_path.display()
        ));
    }
    if !source_metadata.is_file() {
        return Err(format!(
            "source file {} must be a regular file",
            source_path.display()
        ));
    }

    let original_name = source_file_name(source_path)?;
    let files_dir = checked_plugin_files_dir(paths, plugin_id, true)?;
    let target_name = choose_target_name(&files_dir, &original_name, previous_relative_name)?;
    copy_file_into(&files_dir, source_path, &target_name)?;

    if let Some(previous) = previous_relative_name
        && previous != target_name
    {
        let stale = contained_path(&files_dir, previous)?;
        remove_file_if_present(&stale)?;
    }
    Ok(target_name)
}

/// Resolves a relative plugin filename to its safe absolute path.
///
/// The filename must be one portable relative component and must stay directly
/// inside `data/<plugin_id>/files/`. This works whether or not the file exists.
///
/// # Errors
///
/// Returns a path-based message when the plugin id or filename is unsafe or the
/// managed directory is a symlink or not a directory.
pub fn resolve_plugin_file(
    paths: &CorsaxPaths,
    plugin_id: &str,
    relative_name: &str,
) -> Result<PathBuf, String> {
    ensure_safe_plugin_id(plugin_id)?;
    validate_relative_name(relative_name)?;
    let files_dir = checked_plugin_files_dir(paths, plugin_id, false)?;
    contained_path(&files_dir, relative_name)
}

/// Deletes one plugin file after verifying it stays inside the plugin
/// `files/` directory. Missing files are treated as already deleted.
///
/// # Errors
///
/// Returns a path-based message when the plugin id or filename is unsafe, the
/// managed directory is unsafe, or the file exists but cannot be removed.
pub fn delete_plugin_file(
    paths: &CorsaxPaths,
    plugin_id: &str,
    relative_name: &str,
) -> Result<(), String> {
    ensure_safe_plugin_id(plugin_id)?;
    validate_relative_name(relative_name)?;
    let files_dir = checked_plugin_files_dir(paths, plugin_id, false)?;
    let target = contained_path(&files_dir, relative_name)?;
    remove_file_if_present(&target)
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

fn validate_relative_name(relative_name: &str) -> Result<(), String> {
    if relative_name.is_empty() {
        return Err("plugin file name must not be empty".to_owned());
    }
    if !is_safe_plugin_id(relative_name) {
        return Err(format!(
            "plugin file name {relative_name:?} is not a safe relative file name"
        ));
    }
    let mut components = Path::new(relative_name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(format!(
            "plugin file name {relative_name:?} must be a single relative name"
        )),
    }
}

fn source_file_name(source_path: &Path) -> Result<String, String> {
    let name = source_path
        .file_name()
        .ok_or_else(|| format!("source file {} has no file name", source_path.display()))?;
    let name = name.to_str().ok_or_else(|| {
        format!(
            "source file {} has a file name that is not valid UTF-8",
            source_path.display()
        )
    })?;
    validate_relative_name(name)?;
    Ok(name.to_owned())
}

fn checked_plugin_files_dir(
    paths: &CorsaxPaths,
    plugin_id: &str,
    create: bool,
) -> Result<PathBuf, String> {
    let data_dir = paths.data_dir();
    let plugin_data_dir = paths.plugin_data_dir(plugin_id);
    let files_dir = paths.plugin_files_dir(plugin_id);
    check_directory_component(&data_dir, "data directory")?;
    check_directory_component(&plugin_data_dir, "plugin data directory")?;
    check_directory_component(&files_dir, "plugin files directory")?;

    if create {
        fs::create_dir_all(&files_dir).map_err(|error| {
            format!(
                "failed to create plugin files directory {}: {error}",
                files_dir.display()
            )
        })?;
        check_directory_component(&plugin_data_dir, "plugin data directory")?;
        check_directory_component(&files_dir, "plugin files directory")?;
    }
    Ok(files_dir)
}

fn check_directory_component(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(format!("{label} {} must not be a symlink", path.display()))
        }
        Ok(metadata) if !metadata.is_dir() => {
            Err(format!("{label} {} is not a directory", path.display()))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "failed to inspect {label} {}: {error}",
            path.display()
        )),
    }
}

fn contained_path(files_dir: &Path, relative_name: &str) -> Result<PathBuf, String> {
    validate_relative_name(relative_name)?;
    let candidate = files_dir.join(relative_name);
    if candidate.parent() != Some(files_dir) || !candidate.starts_with(files_dir) {
        return Err(format!(
            "plugin file {relative_name:?} resolves outside {}",
            files_dir.display()
        ));
    }
    Ok(candidate)
}

fn choose_target_name(
    files_dir: &Path,
    original: &str,
    previous: Option<&str>,
) -> Result<String, String> {
    if candidate_available(files_dir, original, previous)? {
        return Ok(original.to_owned());
    }
    for index in 1..=MAX_COLLISION_ATTEMPTS {
        let candidate = suffixed_name(original, index);
        validate_relative_name(&candidate)?;
        if candidate_available(files_dir, &candidate, previous)? {
            return Ok(candidate);
        }
    }
    Err(format!(
        "failed to find an unused plugin file name for {original}"
    ))
}

fn candidate_available(
    files_dir: &Path,
    candidate: &str,
    previous: Option<&str>,
) -> Result<bool, String> {
    let target = contained_path(files_dir, candidate)?;
    match fs::symlink_metadata(&target) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(format!(
            "failed to inspect plugin file {}: {error}",
            target.display()
        )),
        Ok(metadata) if metadata.is_dir() => {
            if previous == Some(candidate) {
                Err(format!("plugin file {} is a directory", target.display()))
            } else {
                Ok(false)
            }
        }
        Ok(_) => Ok(previous == Some(candidate)),
    }
}

fn suffixed_name(original: &str, index: usize) -> String {
    let path = Path::new(original);
    let stem = path.file_stem().and_then(OsStr::to_str).unwrap_or(original);
    match path.extension().and_then(OsStr::to_str) {
        Some(extension) => format!("{stem}-{index}.{extension}"),
        None => format!("{stem}-{index}"),
    }
}

fn copy_file_into(files_dir: &Path, source_path: &Path, target_name: &str) -> Result<(), String> {
    let target = contained_path(files_dir, target_name)?;
    let (temp_path, mut temp_file) = create_temp_file(files_dir)?;
    let _cleanup = TempFileGuard(&temp_path);

    let mut source = File::open(source_path).map_err(|error| {
        format!(
            "failed to open source file {}: {error}",
            source_path.display()
        )
    })?;
    io::copy(&mut source, &mut temp_file).map_err(|error| {
        format!(
            "failed to copy source file {}: {error}",
            source_path.display()
        )
    })?;
    temp_file.sync_all().map_err(|error| {
        format!(
            "failed to sync imported plugin file {}: {error}",
            temp_path.display()
        )
    })?;
    drop(temp_file);

    fs::rename(&temp_path, &target).map_err(|error| {
        format!(
            "failed to move imported plugin file into {}: {error}",
            target.display()
        )
    })?;
    Ok(())
}

fn create_temp_file(files_dir: &Path) -> Result<(PathBuf, File), String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate =
            files_dir.join(format!(".corsax-import-{}-{index}.tmp", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(crate::atomic_file::PRIVATE_FILE_MODE);
        }
        match options.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "failed to create temporary imported file {}: {error}",
                    candidate.display()
                ));
            }
        }
    }
}

struct TempFileGuard<'a>(&'a Path);

impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

fn remove_file_if_present(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.is_dir() {
                return Err(format!(
                    "refusing to delete plugin directory {}",
                    path.display()
                ));
            }
            fs::remove_file(path).map_err(|error| {
                format!("failed to delete plugin file {}: {error}", path.display())
            })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "failed to inspect plugin file {}: {error}",
            path.display()
        )),
    }
}

#[cfg(test)]
mod tests;
