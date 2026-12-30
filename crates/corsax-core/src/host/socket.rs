//! Control-socket paths, permissions, connection acceptance, and cleanup guards.

use std::env;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use crate::error::HostError;

use super::shared::Shared;
use super::{ACCEPT_POLL_INTERVAL, LOG_TARGET};

static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(super) struct SocketFile {
    pub(super) path: PathBuf,
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        remove_socket_file(&self.path);
    }
}

pub(super) fn bind_listener(path: &Path) -> Result<UnixListener, HostError> {
    let listener = UnixListener::bind(path).map_err(|source| HostError::Socket {
        path: path.to_owned(),
        source,
    })?;
    if let Err(source) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(path);
        return Err(HostError::Socket {
            path: path.to_owned(),
            source,
        });
    }
    Ok(listener)
}

pub(super) fn remove_socket_file(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => tracing::debug!(target: LOG_TARGET, "removed control socket {}", path.display()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => tracing::warn!(
            target: LOG_TARGET,
            "failed to remove control socket {}: {error}",
            path.display()
        ),
    }
}

pub(super) fn next_socket_path() -> PathBuf {
    let directory = runtime_directory();
    loop {
        let index = SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = directory.join(format!("corsax-{}-{index}.sock", std::process::id()));
        if !path.exists() {
            return path;
        }
    }
}

pub(super) fn accept_connection(
    listener: &UnixListener,
    shared: &Shared,
    deadline: Instant,
) -> Result<UnixStream, HostError> {
    loop {
        match listener.accept() {
            Ok((stream, _address)) => return Ok(stream),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if let Some(reason) = shared.exit_reason() {
                    return Err(HostError::Disconnected {
                        reason: format!("plugin exited before connecting: {reason}"),
                    });
                }
                if Instant::now() >= deadline {
                    return Err(HostError::Timeout {
                        operation: "socket connection",
                    });
                }
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(HostError::Io {
                    context: "accepting plugin control connection",
                    source,
                });
            }
        }
    }
}

fn runtime_directory() -> PathBuf {
    if let Some(directory) = env::var_os("XDG_RUNTIME_DIR") {
        let path = PathBuf::from(directory);
        if path.is_absolute() && path.is_dir() {
            return path;
        }
    }
    let temp = env::temp_dir();
    if temp.is_absolute() && temp.is_dir() {
        return temp;
    }
    match fs::canonicalize(&temp) {
        Ok(resolved) if resolved.is_dir() => resolved,
        _ => PathBuf::from("/tmp"),
    }
}
