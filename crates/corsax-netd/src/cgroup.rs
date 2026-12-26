//! Cgroup v2 bypass session management for marked plugin sockets.
//!
//! The daemon creates a dedicated directory in the unified cgroup v2 hierarchy
//! (default `/sys/fs/cgroup/corsax-netd`), attaches the socket-mark program
//! from [`crate::bpf`] with `BPF_LINK_CREATE`, and moves the plugin process into
//! the cgroup. The link fd stays open for the session lifetime; dropping it
//! detaches the program. Teardown drops the link, moves every process back to
//! the root cgroup, and removes the directory.

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::bpf;
use crate::protocol::BypassMark;

/// Root of the unified cgroup v2 hierarchy.
pub const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";
/// Name of the daemon-owned cgroup directory.
pub const CGROUP_DIR_NAME: &str = "corsax-netd";

const CGROUP_CONTROLLERS: &str = "cgroup.controllers";
const CGROUP_PROCS: &str = "cgroup.procs";

/// An attached cgroup v2 bypass session holding the `BPF_LINK_CREATE` fd.
#[derive(Debug)]
pub struct CgroupSession {
    root: PathBuf,
    dir: PathBuf,
    link: Option<OwnedFd>,
    armed: bool,
}

impl CgroupSession {
    /// Creates the cgroup, attaches the socket-mark program, and moves the
    /// plugin PID into it.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if cgroup v2 is unavailable, the directory
    /// cannot be prepared, `BPF_PROG_LOAD`/`BPF_LINK_CREATE` fails, or the
    /// plugin PID cannot be moved into `cgroup.procs`. Any partial setup is
    /// rolled back before returning.
    pub fn acquire(mark: BypassMark, plugin_pid: u32) -> io::Result<Self> {
        let root = Path::new(CGROUP_V2_ROOT);
        Self::acquire_with(
            root,
            CGROUP_DIR_NAME,
            mark,
            plugin_pid,
            |mark, cgroup_fd| {
                let program = bpf::load_cgroup_sock_program(mark)?;
                bpf::link_cgroup_sock(program.as_fd(), cgroup_fd.as_fd())
            },
        )
    }

    /// Returns the daemon-owned cgroup directory path.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.dir
    }

    /// Detaches the program, moves processes back to the root cgroup, and
    /// removes the cgroup directory.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if moving processes back or removing the
    /// directory fails. The link fd is dropped before any filesystem cleanup
    /// is attempted, so no new sockets are marked during teardown.
    pub fn release(mut self) -> io::Result<()> {
        self.armed = false;
        drop(self.link.take());
        release_cgroup_dir(&self.root, &self.dir)
    }

    fn acquire_with<F>(
        root: &Path,
        name: &str,
        mark: BypassMark,
        plugin_pid: u32,
        attach: F,
    ) -> io::Result<Self>
    where
        F: FnOnce(BypassMark, &OwnedFd) -> io::Result<OwnedFd>,
    {
        ensure_cgroup_v2_root(root)?;
        let dir = root.join(name);
        clear_existing_dir(root, &dir)?;
        fs::create_dir(&dir)?;

        let dir_fd = match open_cgroup_dir(&dir) {
            Ok(fd) => fd,
            Err(err) => return Err(rollback_with_error(root, &dir, err)),
        };
        let link = match attach(mark, &dir_fd) {
            Ok(link) => link,
            Err(err) => {
                drop(dir_fd);
                return Err(rollback_with_error(root, &dir, err));
            }
        };
        drop(dir_fd);
        if let Err(err) = write_pid(&dir.join(CGROUP_PROCS), plugin_pid) {
            drop(link);
            return Err(rollback_with_error(root, &dir, err));
        }
        Ok(Self {
            root: root.to_path_buf(),
            dir,
            link: Some(link),
            armed: true,
        })
    }
}

impl Drop for CgroupSession {
    fn drop(&mut self) {
        if self.armed {
            drop(self.link.take());
            let _ = release_cgroup_dir(&self.root, &self.dir);
        }
    }
}

/// Removes the daemon-owned cgroup directory left by a previous daemon run.
///
/// Processes still recorded in the cgroup are moved back to the root cgroup
/// before the directory is removed. A missing directory is treated as clean.
///
/// # Errors
/// Returns an [`io::Error`] if the stale directory is not a directory, a
/// process cannot be moved back to the root cgroup, or the directory cannot
/// be removed.
pub fn release_stale() -> io::Result<()> {
    release_stale_at(Path::new(CGROUP_V2_ROOT))
}

fn release_stale_at(root: &Path) -> io::Result<()> {
    release_cgroup_dir(root, &root.join(CGROUP_DIR_NAME))
}

fn ensure_cgroup_v2_root(root: &Path) -> io::Result<()> {
    let controllers = root.join(CGROUP_CONTROLLERS);
    let procs = root.join(CGROUP_PROCS);
    let mounted = fs::metadata(&controllers).is_ok_and(|meta| meta.is_file())
        && fs::metadata(&procs).is_ok_and(|meta| meta.is_file());
    if mounted {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("cgroup v2 is not mounted at {}", root.display()),
        ))
    }
}

fn clear_existing_dir(root: &Path, dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) => {
            if !metadata.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "cgroup path {} exists and is not a directory",
                        dir.display()
                    ),
                ));
            }
            release_cgroup_dir(root, dir)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn open_cgroup_dir(dir: &Path) -> io::Result<OwnedFd> {
    let path = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cgroup path contains NUL"))?;
    // SAFETY: `path` is a valid NUL-terminated path to the directory created
    // above; `open` returns a new owned descriptor or -1.
    let raw = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `open` returned a new owned descriptor (or -1, checked above).
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn write_pid_value(writer: &mut impl Write, pid: u32) -> io::Result<()> {
    let text = format!("{pid}\n");
    writer.write_all(text.as_bytes())
}

fn write_pid(procs: &Path, pid: u32) -> io::Result<()> {
    let mut file = OpenOptions::new().append(true).open(procs)?;
    write_pid_value(&mut file, pid)
}

fn parse_proc_ids(content: &str) -> io::Result<Vec<u32>> {
    let mut pids = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let pid = line.parse::<u32>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid pid {line:?} in cgroup.procs"),
            )
        })?;
        if pid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zero pid in cgroup.procs",
            ));
        }
        pids.push(pid);
    }
    Ok(pids)
}

fn transfer_procs(source: &Path, target: &Path) -> io::Result<()> {
    let content = match fs::read_to_string(source) {
        Ok(content) => content,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for pid in parse_proc_ids(&content)? {
        match write_pid(target, pid) {
            Ok(()) => {}
            // The process exited between reading and moving it; it no longer
            // belongs to the cgroup, so there is nothing left to migrate.
            Err(err) if err.raw_os_error() == Some(libc::ESRCH) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn release_cgroup_dir(root: &Path, dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) if !metadata.file_type().is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cgroup path {} is not a directory", dir.display()),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    }
    transfer_procs(&dir.join(CGROUP_PROCS), &root.join(CGROUP_PROCS))?;
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn rollback_with_error(root: &Path, dir: &Path, primary: io::Error) -> io::Error {
    match release_cgroup_dir(root, dir) {
        Ok(()) => primary,
        Err(rollback) => io::Error::new(
            primary.kind(),
            format!("{primary}; cgroup rollback failed: {rollback}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    fn test_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "corsax-netd-cgroup-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create test root");
        fs::write(root.join(CGROUP_CONTROLLERS), b"cpu\n").expect("controllers");
        fs::write(root.join(CGROUP_PROCS), b"").expect("root procs");
        root
    }

    fn sample_mark() -> BypassMark {
        BypassMark::new(0x00c0_ffee).expect("valid mark")
    }

    /// Emulates `cgroup.procs`: each write is parsed as one integer, so a
    /// trailing newline-only write is rejected with `EINVAL` just like kernfs.
    struct AtomicProcWriter {
        pids: Vec<u32>,
        write_calls: usize,
    }

    impl Write for AtomicProcWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.write_calls += 1;
            let text = std::str::from_utf8(buf)
                .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?
                .trim();
            let pid = text
                .parse::<u32>()
                .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
            if pid == 0 {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            self.pids.push(pid);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_pid_value_uses_one_complete_write() {
        let mut writer = AtomicProcWriter {
            pids: Vec::new(),
            write_calls: 0,
        };
        write_pid_value(&mut writer, 4242).expect("single complete write must be accepted");
        assert_eq!(writer.write_calls, 1);
        assert_eq!(writer.pids, vec![4242]);
    }

    #[test]
    fn acquire_rejects_missing_cgroup_v2_root() {
        let root = test_root("not-mounted").join("empty");
        fs::create_dir_all(&root).expect("create empty root");
        let err = CgroupSession::acquire_with(
            &root,
            CGROUP_DIR_NAME,
            sample_mark(),
            42,
            |_, _| -> io::Result<OwnedFd> { panic!("attach must not run") },
        )
        .expect_err("cgroup v2 must be required");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(!root.join(CGROUP_DIR_NAME).exists());
        let _ = fs::remove_dir_all(root.parent().expect("parent"));
    }

    #[test]
    fn acquire_moves_pid_and_release_closes_link_and_removes_dir() {
        let root = test_root("acquire");
        let dir = root.join(CGROUP_DIR_NAME);
        let mark = sample_mark();
        let (read_end, write_end) = UnixStream::pair().expect("socketpair");

        let session = CgroupSession::acquire_with(
            &root,
            CGROUP_DIR_NAME,
            mark,
            4242,
            |attached_mark, _cgroup_fd| {
                assert_eq!(attached_mark, mark);
                // Emulate the kernel materializing cgroup.procs on mkdir.
                fs::write(dir.join(CGROUP_PROCS), b"").expect("create fake procs");
                Ok(write_end.into())
            },
        )
        .expect("acquire");
        assert_eq!(session.directory(), dir);
        assert_eq!(
            fs::read_to_string(dir.join(CGROUP_PROCS)).expect("read procs"),
            "4242\n"
        );

        // Regular temp directories do not ignore virtual cgroup control files
        // during rmdir, so drop the simulation file after checking its content.
        fs::remove_file(dir.join(CGROUP_PROCS)).expect("remove fake procs");
        session.release().expect("release");
        assert!(!dir.exists());

        let mut read_end = read_end;
        let mut byte = [0u8; 1];
        assert_eq!(read_end.read(&mut byte).expect("read EOF"), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn acquire_clears_stale_empty_directory() {
        let root = test_root("stale-dir");
        let dir = root.join(CGROUP_DIR_NAME);
        fs::create_dir(&dir).expect("stale dir");
        let (read_end, write_end) = UnixStream::pair().expect("socketpair");

        let session =
            CgroupSession::acquire_with(&root, CGROUP_DIR_NAME, sample_mark(), 99, |_, _| {
                fs::write(dir.join(CGROUP_PROCS), b"").expect("create fake procs");
                Ok(write_end.into())
            })
            .expect("acquire over stale dir");
        assert_eq!(
            fs::read_to_string(dir.join(CGROUP_PROCS)).expect("read procs"),
            "99\n"
        );
        fs::remove_file(dir.join(CGROUP_PROCS)).expect("remove fake procs");
        session.release().expect("release");
        drop(read_end);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn acquire_rolls_back_when_attach_fails() {
        let root = test_root("attach-fail");
        let dir = root.join(CGROUP_DIR_NAME);
        let err = CgroupSession::acquire_with(&root, CGROUP_DIR_NAME, sample_mark(), 42, |_, _| {
            Err(io::Error::from_raw_os_error(libc::EPERM))
        })
        .expect_err("attach must fail");
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
        assert!(!dir.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn acquire_rolls_back_and_drops_link_when_pid_move_fails() {
        let root = test_root("move-fail");
        let dir = root.join(CGROUP_DIR_NAME);
        let (read_end, write_end) = UnixStream::pair().expect("socketpair");
        let err = CgroupSession::acquire_with(&root, CGROUP_DIR_NAME, sample_mark(), 42, |_, _| {
            Ok(write_end.into())
        })
        .expect_err("missing cgroup.procs must fail pid move");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(!dir.exists());

        let mut read_end = read_end;
        let mut byte = [0u8; 1];
        assert_eq!(read_end.read(&mut byte).expect("read EOF"), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn transfer_procs_moves_snapshot_to_root() {
        let root = test_root("transfer");
        fs::write(root.join(CGROUP_PROCS), b"5\n").expect("existing root procs");
        let dir = root.join(CGROUP_DIR_NAME);
        fs::create_dir(&dir).expect("dir");
        fs::write(dir.join(CGROUP_PROCS), b"101\n102\n").expect("child procs");
        transfer_procs(&dir.join(CGROUP_PROCS), &root.join(CGROUP_PROCS)).expect("transfer");
        assert_eq!(
            fs::read_to_string(root.join(CGROUP_PROCS)).expect("root procs"),
            "5\n101\n102\n"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn transfer_procs_ignores_missing_source_and_rejects_bad_pids() {
        let root = test_root("bad-procs");
        transfer_procs(
            &root.join(CGROUP_DIR_NAME).join(CGROUP_PROCS),
            &root.join(CGROUP_PROCS),
        )
        .expect("missing source is clean");
        assert!(parse_proc_ids("123\nnot-a-pid\n").is_err());
        assert!(parse_proc_ids("0\n").is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn release_cgroup_dir_is_idempotent_and_removes_empty_dir() {
        let root = test_root("release");
        let dir = root.join(CGROUP_DIR_NAME);
        release_cgroup_dir(&root, &dir).expect("missing dir is clean");
        fs::create_dir(&dir).expect("dir");
        release_cgroup_dir(&root, &dir).expect("remove empty dir");
        assert!(!dir.exists());
        release_cgroup_dir(&root, &dir).expect("second release is clean");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn release_cgroup_dir_refuses_non_directory() {
        let root = test_root("not-dir");
        let path = root.join(CGROUP_DIR_NAME);
        fs::write(&path, b"keep me").expect("regular file");
        let err = release_cgroup_dir(&root, &path).expect_err("must refuse file");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fs::read(&path).expect("file kept"), b"keep me");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn release_stale_at_removes_only_daemon_dir() {
        let root = test_root("stale-release");
        let dir = root.join(CGROUP_DIR_NAME);
        fs::create_dir(&dir).expect("stale dir");
        release_stale_at(&root).expect("stale release");
        assert!(!dir.exists());
        assert!(root.exists(), "root cgroup must survive");
        release_stale_at(&root).expect("idempotent stale release");
        let _ = fs::remove_dir_all(&root);
    }
}
