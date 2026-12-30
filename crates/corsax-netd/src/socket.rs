//! Unix socket creation, ownership, and signal/poll adapters.

use std::ffi::{CString, OsString};
use std::fs;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use crate::DaemonError;

pub(crate) const SOCKET_MODE: libc::mode_t = 0o660;
const SOCKET_CREATE_UMASK: libc::mode_t = 0o077;

pub(crate) struct SocketGuard(pub(crate) PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_file(&self.0)
            && err.kind() != io::ErrorKind::NotFound
        {
            eprintln!("corsax-netd: failed to remove socket: {err}");
        }
    }
}

struct TempSocketGuard {
    path: PathBuf,
    armed: bool,
}

impl TempSocketGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempSocketGuard {
    fn drop(&mut self) {
        if self.armed
            && let Err(err) = fs::remove_file(&self.path)
            && err.kind() != io::ErrorKind::NotFound
        {
            eprintln!("corsax-netd: failed to remove temporary socket: {err}");
        }
    }
}

struct UmaskGuard {
    previous: libc::mode_t,
}

impl UmaskGuard {
    fn restrictive() -> Self {
        // SAFETY: umask(2) has no memory-safety preconditions. The daemon is
        // single-threaded during startup, so changing the process umask cannot
        // race with another thread creating files.
        let previous = unsafe { libc::umask(SOCKET_CREATE_UMASK) };
        Self { previous }
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // SAFETY: restores a value previously returned by umask(2).
        unsafe {
            libc::umask(self.previous);
        }
    }
}

pub(crate) fn socket_temp_path(path: &Path) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(format!(".tmp.{}", std::process::id()));
    PathBuf::from(name)
}

/// Maps configured client credentials to the socket ownership to apply.
///
/// `None` means no credential was configured, so the socket stays root-owned.
/// `u32::MAX` is `(uid_t)-1` / `(gid_t)-1`, which leaves that half unchanged.
pub(crate) fn socket_owner_ids(
    client_uid: Option<u32>,
    client_gid: Option<u32>,
) -> Option<(u32, u32)> {
    if client_uid.is_none() && client_gid.is_none() {
        return None;
    }
    Some((
        client_uid.unwrap_or(u32::MAX),
        client_gid.unwrap_or(u32::MAX),
    ))
}

pub(crate) fn bind_socket(
    path: &Path,
    client_uid: Option<u32>,
    client_gid: Option<u32>,
    require_socket_group: bool,
) -> Result<UnixListener, DaemonError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }

    // Never clobber a live listener or a non-socket path; remove only a stale
    // socket entry. A root daemon started with a mistyped `--socket` must not
    // unlink a regular file or symlink.
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                return Err(DaemonError::Message(format!(
                    "{} exists and is not a socket",
                    path.display()
                )));
            }
            if UnixStream::connect(path).is_ok() {
                return Err(DaemonError::Message(format!(
                    "another listener is already active at {}",
                    path.display()
                )));
            }
            fs::remove_file(path)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    // Linux refuses bind(2) onto an existing path, and fchmod/fchown on a bound
    // AF_UNIX fd affect the sockfs inode rather than the path inode. Bind in the
    // same directory under a restrictive umask, apply the final ownership and
    // mode to that temporary inode, then atomically rename it onto the public
    // path. The public path therefore never exists with permissive mode or the
    // wrong owner/group, eliminating the bind()->chmod()/chown() race.
    let temp_path = socket_temp_path(path);
    match fs::symlink_metadata(&temp_path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            fs::remove_file(&temp_path)?;
        }
        Ok(_) => {
            return Err(DaemonError::Message(format!(
                "{} exists and is not a socket",
                temp_path.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let mut temp_guard = TempSocketGuard::new(temp_path.clone());
    let listener = {
        let _umask = UmaskGuard::restrictive();
        UnixListener::bind(&temp_path)?
    };

    let temp_c = CString::new(temp_path.as_os_str().as_encoded_bytes())
        .map_err(|_| DaemonError::Message("socket path contains NUL".to_owned()))?;
    if let Some((uid, gid)) = socket_owner_ids(client_uid, client_gid) {
        // SAFETY: `temp_c` is a valid NUL-terminated path to the socket we just
        // bound; `u32::MAX` is (uid_t)/(gid_t)-1, leaving that id unchanged.
        let rc = unsafe { libc::chown(temp_c.as_ptr(), uid, gid) };
        if rc != 0 {
            let error = io::Error::last_os_error();
            if require_socket_group {
                // A named group is a system-service contract: never publish a
                // root:root socket when the requested group could not be applied.
                return Err(DaemonError::Message(format!(
                    "failed to set socket group ownership on {}: {error}",
                    path.display()
                )));
            }
            eprintln!(
                "corsax-netd: warning: chown to uid {client_uid:?} gid {client_gid:?} \
                 failed ({error}); unmapped id in userns is tolerated"
            );
        }
    }
    // SAFETY: `temp_c` is a valid NUL-terminated path to the socket we just bound.
    let rc = unsafe { libc::chmod(temp_c.as_ptr(), SOCKET_MODE) };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }

    let path_c = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| DaemonError::Message("socket path contains NUL".to_owned()))?;
    // SAFETY: both paths are valid NUL-terminated strings. `RENAME_NOREPLACE`
    // makes a concurrent bind surface as an error instead of being clobbered.
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            temp_c.as_ptr(),
            libc::AT_FDCWD,
            path_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    temp_guard.disarm();
    Ok(listener)
}
