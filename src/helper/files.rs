//! Private staging-directory and file-writing helpers for helper installation.

use std::env;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::NetdBinary;

const MAX_STAGING_ATTEMPTS: u64 = 128;

fn create_new_file(path: &Path, mode: u32) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|error| format!("failed to create {}: {error}", path.display()))
}

fn finalize_file(path: &Path, mode: u32) -> Result<(), String> {
    fs::set_permissions(path, Permissions::from_mode(mode))
        .map_err(|error| format!("failed to set permissions on {}: {error}", path.display()))
}

pub(super) fn write_new_file(path: &Path, mode: u32, contents: &[u8]) -> Result<(), String> {
    let mut file = create_new_file(path, mode)?;
    file.write_all(contents)
        .map_err(|error| format!("failed to write {}: {error}", path.display()))?;
    drop(file);
    finalize_file(path, mode)
}

pub(super) fn write_netd_binary(path: &Path, binary: &NetdBinary) -> Result<(), String> {
    let mut output = create_new_file(path, 0o755)?;
    match binary {
        #[cfg(corsax_bundled_netd)]
        NetdBinary::Embedded(bytes) => output
            .write_all(bytes)
            .map_err(|error| format!("failed to write {}: {error}", path.display()))?,
        NetdBinary::File(source) => {
            let mut input = File::open(source).map_err(|error| {
                format!(
                    "failed to open corsax-netd binary {}: {error}",
                    source.display()
                )
            })?;
            io::copy(&mut input, &mut output)
                .map_err(|error| format!("failed to stage {}: {error}", source.display()))?;
        }
    }
    drop(output);
    finalize_file(path, 0o755)
}

pub(super) struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    pub(super) fn create() -> Result<Self, String> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let base = env::temp_dir();
        for _ in 0..MAX_STAGING_ATTEMPTS {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("corsax-helper-{}-{id}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let staging = Self { path };
                    fs::set_permissions(&staging.path, Permissions::from_mode(0o700)).map_err(
                        |error| {
                            format!(
                                "failed to set private permissions on staging directory {}: {error}",
                                staging.path.display()
                            )
                        },
                    )?;
                    return Ok(staging);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(format!(
                        "failed to create staging directory in {}: {error}",
                        base.display()
                    ));
                }
            }
        }
        Err(format!(
            "could not allocate a staging directory in {}",
            base.display()
        ))
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            eprintln!(
                "corsax-helper: failed to remove staging directory {}: {error}",
                self.path.display()
            );
        }
    }
}
