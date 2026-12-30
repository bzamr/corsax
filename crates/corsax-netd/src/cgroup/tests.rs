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

    let session = CgroupSession::acquire_with(&root, CGROUP_DIR_NAME, sample_mark(), 99, |_, _| {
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
