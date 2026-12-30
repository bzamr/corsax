use std::env;
use std::ffi::CStr;
use std::fs;
use std::io;
use std::mem;
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::ptr;

use crate::config::{ClientGid, Config, ConfigAction};
use crate::identity::{
    INITIAL_NSS_BUFFER_LEN, grow_nss_buffer, peer_group_memberships, resolve_group_name,
};
use crate::socket::{SOCKET_MODE, bind_socket, socket_owner_ids, socket_temp_path};

fn parse_client_gid(raw: &str) -> ClientGid {
    let args = vec!["--client-gid".to_owned(), raw.to_owned()];
    match Config::parse_from(args).expect("valid client gid arguments") {
        ConfigAction::Run(config) => config.client_gid.expect("client gid was supplied"),
        ConfigAction::Help => panic!("unexpected help action"),
    }
}

fn test_dir(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!(
        "corsax-netd-main-test-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test dir");
    dir
}

#[test]
fn socket_owner_ids_map_client_credentials() {
    assert_eq!(socket_owner_ids(None, None), None);
    assert_eq!(socket_owner_ids(Some(1000), None), Some((1000, u32::MAX)));
    assert_eq!(socket_owner_ids(None, Some(1000)), Some((u32::MAX, 1000)));
    assert_eq!(socket_owner_ids(Some(1000), Some(1001)), Some((1000, 1001)));
}

#[test]
fn client_gid_accepts_numeric_ids_and_group_names() {
    assert_eq!(parse_client_gid("1000"), ClientGid::Id(1000));
    assert!(!parse_client_gid("1000").requires_socket_owner());
    assert_eq!(
        parse_client_gid("corsax"),
        ClientGid::Name("corsax".to_owned())
    );
    assert!(parse_client_gid("corsax").requires_socket_owner());
}

#[test]
fn group_names_resolve_to_the_system_gid() {
    // SAFETY: getgid(2) has no memory-safety preconditions.
    let gid = unsafe { libc::getgid() };
    let name = group_name_for_gid(gid).expect("current group must have a name");
    assert_eq!(
        resolve_group_name(&name).expect("current group resolves"),
        gid
    );
}

#[test]
fn unknown_group_names_are_rejected() {
    let error = resolve_group_name("corsax-group-that-does-not-exist")
        .expect_err("unknown group must fail");
    assert!(error.to_string().contains("unknown group"), "{error}");
}

#[test]
fn peer_group_lookup_includes_the_effective_group() {
    // SAFETY: getuid(2) and getgid(2) have no memory-safety preconditions.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let groups = peer_group_memberships(uid, gid).expect("current user groups");
    assert!(groups.contains(&gid), "groups: {groups:?}");
}

#[test]
fn unknown_peer_uid_fails_closed() {
    assert!(peer_group_memberships(u32::MAX, 0).is_err());
}

#[test]
fn bind_socket_refuses_regular_file() {
    let dir = test_dir("regular");
    let path = dir.join("netd.sock");
    fs::write(&path, b"keep me").expect("write file");

    let err = bind_socket(&path, None, None, false).expect_err("must refuse regular file");
    assert!(err.to_string().contains("not a socket"), "error: {err}");
    assert_eq!(fs::read(&path).expect("file still present"), b"keep me");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bind_socket_refuses_symlink() {
    let dir = test_dir("symlink");
    let target = dir.join("target");
    fs::write(&target, b"target").expect("write target");
    let path = dir.join("netd.sock");
    symlink(&target, &path).expect("create symlink");

    let err = bind_socket(&path, None, None, false).expect_err("must refuse symlink");
    assert!(err.to_string().contains("not a socket"), "error: {err}");
    assert!(
        fs::symlink_metadata(&path)
            .expect("symlink present")
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&target).expect("target present"), b"target");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bind_socket_refuses_non_socket_temp_path() {
    let dir = test_dir("temp-regular");
    let path = dir.join("netd.sock");
    let temp = socket_temp_path(&path);
    fs::write(&temp, b"keep temp").expect("write temp file");

    let err = bind_socket(&path, None, None, false).expect_err("must refuse temp file");
    assert!(err.to_string().contains("not a socket"), "error: {err}");
    assert_eq!(fs::read(&temp).expect("temp still present"), b"keep temp");
    assert!(!path.exists(), "public socket must not be created");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bind_socket_replaces_stale_socket() {
    let dir = test_dir("stale");
    let path = dir.join("netd.sock");
    drop(UnixListener::bind(&path).expect("bind stale socket"));
    assert!(
        fs::symlink_metadata(&path)
            .expect("stale socket present")
            .file_type()
            .is_socket()
    );

    let listener = bind_socket(&path, None, None, false).expect("replace stale socket");
    let metadata = fs::symlink_metadata(&path).expect("new socket metadata");
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, SOCKET_MODE);
    drop(listener);
    let _ = fs::remove_dir_all(&dir);
}

fn group_name_for_gid(gid: libc::gid_t) -> io::Result<String> {
    let mut buffer = vec![0_u8; INITIAL_NSS_BUFFER_LEN];
    loop {
        // SAFETY: `group` is a plain C result struct; zero is a valid initial
        // value. The buffer and result pointer remain valid for this call.
        let mut entry: libc::group = unsafe { mem::zeroed() };
        let mut result = ptr::null_mut();
        // SAFETY: all output pointers and the buffer length are valid here.
        let rc = unsafe {
            libc::getgrgid_r(
                gid,
                &mut entry,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            grow_nss_buffer(&mut buffer)?;
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if result.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("group gid {gid} not found"),
            ));
        }
        // SAFETY: a successful lookup returns a valid entry and `gr_name` is
        // checked before reading its NUL-terminated string.
        let entry = unsafe { &*result };
        if entry.gr_name.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("group gid {gid} has no name"),
            ));
        }
        return Ok(unsafe { CStr::from_ptr(entry.gr_name) }
            .to_string_lossy()
            .into_owned());
    }
}
