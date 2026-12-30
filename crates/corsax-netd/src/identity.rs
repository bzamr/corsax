//! Reentrant NSS lookups used for peer and socket-group authorization.

use std::ffi::{CStr, CString};
use std::io;
use std::mem;
use std::ptr;

use crate::DaemonError;

const INITIAL_PEER_GROUPS: usize = 32;
const MAX_PEER_GROUPS: usize = 1024;
pub(crate) const INITIAL_NSS_BUFFER_LEN: usize = 16 * 1024;
const MAX_NSS_BUFFER_LEN: usize = 1024 * 1024;

pub(crate) fn grow_nss_buffer(buffer: &mut Vec<u8>) -> io::Result<()> {
    let new_len = buffer.len().saturating_mul(2).min(MAX_NSS_BUFFER_LEN);
    if new_len == buffer.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NSS response exceeds the owned buffer limit",
        ));
    }
    buffer.resize(new_len, 0);
    Ok(())
}

/// Looks up a uid with caller-owned NSS storage and copies the result out.
fn passwd_for_uid(uid: u32) -> io::Result<(CString, libc::gid_t)> {
    let mut buffer = vec![0_u8; INITIAL_NSS_BUFFER_LEN];
    loop {
        // SAFETY: `passwd` is a plain C result struct; zero is a valid initial
        // value. The buffer and result pointer remain valid for this call.
        let mut entry: libc::passwd = unsafe { mem::zeroed() };
        let mut result = ptr::null_mut();
        // SAFETY: `entry`, `buffer`, and `result` are valid writable pointers;
        // `buffer.len()` is the exact writable byte count.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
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
                format!("user uid {uid} not found"),
            ));
        }
        // SAFETY: a successful reentrant lookup returns a valid entry owned by
        // `entry`/the buffer. Copy all used fields before dropping the buffer.
        let passwd = unsafe { &*result };
        if passwd.pw_name.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("user uid {uid} has no name"),
            ));
        }
        // SAFETY: `pw_name` was checked for null and is NUL-terminated by NSS.
        let username = unsafe { CStr::from_ptr(passwd.pw_name) }
            .to_bytes()
            .to_vec();
        let username = CString::new(username)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "username contains NUL"))?;
        return Ok((username, passwd.pw_gid));
    }
}

/// Resolves a peer account's groups without changing process credentials.
///
/// The passwd name and primary gid are owned Rust values before the group
/// lookup, so no static NSS result is shared with another thread.
pub(crate) fn peer_group_memberships(uid: u32, effective_gid: u32) -> io::Result<Vec<u32>> {
    let (username, primary_gid) = passwd_for_uid(uid)?;
    let mut groups = vec![0 as libc::gid_t; INITIAL_PEER_GROUPS];
    let mut count = groups.len() as libc::c_int;
    loop {
        // SAFETY: `username` is NUL-terminated, `groups` has room for `count`
        // gid_t entries, and `count` is a valid writable integer pointer.
        let result = unsafe {
            libc::getgrouplist(
                username.as_ptr(),
                primary_gid,
                groups.as_mut_ptr(),
                &mut count,
            )
        };
        if count < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "group lookup returned a negative group count",
            ));
        }
        let required = count as usize;
        if required > groups.len() {
            if required > MAX_PEER_GROUPS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer has too many groups",
                ));
            }
            groups.resize(required, 0);
            count = required as libc::c_int;
            continue;
        }
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        groups.truncate(required);
        if !groups.contains(&effective_gid) {
            groups.push(effective_gid);
        }
        return Ok(groups);
    }
}

/// Looks up a group name with caller-owned NSS storage.
fn group_for_name(name: &CStr) -> io::Result<libc::gid_t> {
    let mut buffer = vec![0_u8; INITIAL_NSS_BUFFER_LEN];
    loop {
        // SAFETY: `group` is a plain C result struct; zero is a valid initial
        // value. The buffer and result pointer remain valid for this call.
        let mut entry: libc::group = unsafe { mem::zeroed() };
        let mut result = ptr::null_mut();
        // SAFETY: `name` is NUL-terminated; all output pointers and the buffer
        // length are valid for this call.
        let rc = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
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
                format!("group {name:?} not found"),
            ));
        }
        // SAFETY: a successful lookup returns a valid entry; copy the gid before
        // the owned buffer is released.
        return Ok(unsafe { (*result).gr_gid });
    }
}

pub(crate) fn resolve_group_name(name: &str) -> Result<u32, DaemonError> {
    let name_c = CString::new(name)
        .map_err(|_| DaemonError::Message(format!("group name contains a NUL byte: {name:?}")))?;
    group_for_name(&name_c).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            DaemonError::Message(format!("unknown group {name:?}"))
        } else {
            DaemonError::Message(format!("failed to resolve group {name:?}: {error}"))
        }
    })
}
