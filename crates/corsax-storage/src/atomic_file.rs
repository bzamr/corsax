//! Shared atomic file writer for crash-safe JSON persistence.
//!
//! Files are written to a temporary sibling in the same directory, flushed and
//! synced, then renamed over the target so a crash cannot leave a half-written
//! `settings.json` or `config.json`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Mode used for private JSON files on Unix.
pub(crate) const PRIVATE_FILE_MODE: u32 = 0o600;

/// Atomically writes `bytes` to `path` with user-only permissions.
///
/// `kind` names the file in error messages (for example `settings` or `config`)
/// and never includes file contents.
///
/// # Errors
///
/// Returns a path-based message when the parent directory cannot be created,
/// the temporary file cannot be written and synced, or the rename fails.
pub fn write_atomic(path: &Path, bytes: &[u8], kind: &str) -> Result<(), String> {
    write_atomic_with_mode(path, bytes, kind, PRIVATE_FILE_MODE)
}

/// Atomically writes `bytes` to `path` using `mode` for the new file on Unix.
///
/// # Errors
///
/// Returns a path-based message when the parent directory cannot be created,
/// the temporary file cannot be written and synced, or the rename fails.
pub(crate) fn write_atomic_with_mode(
    path: &Path,
    bytes: &[u8],
    kind: &str,
    mode: u32,
) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| {
        format!(
            "failed to create {} directory {}: {error}",
            kind,
            parent.display()
        )
    })?;

    let (temp, mut file) = create_temp_file(path, kind, mode)?;
    let write_result = (|| -> Result<(), String> {
        file.write_all(bytes).map_err(|error| {
            format!(
                "failed to write temporary {kind} file {}: {error}",
                temp.display()
            )
        })?;
        file.flush().map_err(|error| {
            format!(
                "failed to flush temporary {kind} file {}: {error}",
                temp.display()
            )
        })?;
        file.sync_all().map_err(|error| {
            format!(
                "failed to sync temporary {kind} file {}: {error}",
                temp.display()
            )
        })
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(format!(
            "failed to replace {kind} file {}: {error}",
            path.display()
        ));
    }
    Ok(())
}

fn create_temp_file(path: &Path, kind: &str, mode: u32) -> Result<(PathBuf, fs::File), String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut name = path.as_os_str().to_os_string();
        name.push(format!(".tmp.{}.{index}", std::process::id()));
        let temp = PathBuf::from(name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        match options.open(&temp) {
            Ok(file) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    file.set_permissions(fs::Permissions::from_mode(mode))
                        .map_err(|error| {
                            let _ = fs::remove_file(&temp);
                            format!(
                                "failed to set permissions on temporary {kind} file {}: {error}",
                                temp.display()
                            )
                        })?;
                }
                return Ok((temp, file));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "failed to create temporary {kind} file {}: {error}",
                    temp.display()
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests;
