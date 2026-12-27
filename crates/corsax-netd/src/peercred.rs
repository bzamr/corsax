//! `SO_PEERCRED` verification for accepted Unix domain socket connections.

use std::collections::BTreeSet;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

/// Peer process credentials reported by the kernel via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    /// Peer process id.
    pub pid: i32,
    /// Peer effective user id.
    pub uid: u32,
    /// Peer effective group id.
    pub gid: u32,
}

/// Failure to obtain or authorize peer credentials.
#[derive(Debug, thiserror::Error)]
pub enum PeerCredError {
    /// `getsockopt(SO_PEERCRED)` failed.
    #[error("getsockopt(SO_PEERCRED) failed: {0}")]
    GetSockOpt(#[from] io::Error),
    /// The kernel returned an unexpected `ucred` size.
    #[error("unexpected SO_PEERCRED size {0}")]
    UnexpectedLength(u32),
    /// The kernel reported a non-positive peer pid.
    #[error("invalid peer pid {0}")]
    InvalidPid(i32),
    /// The peer's uid and gid are both absent from the allowlist.
    #[error("peer credential denied (uid={uid}, gid={gid})")]
    Denied {
        /// Rejected peer uid.
        uid: u32,
        /// Rejected peer gid.
        gid: u32,
    },
}

/// Explicit allowlist of peer uids and gids; empty sets mean default deny.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedPeers {
    uids: BTreeSet<u32>,
    gids: BTreeSet<u32>,
}

impl AllowedPeers {
    /// Creates an empty allowlist that denies every peer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an allowed uid.
    pub fn allow_uid(&mut self, uid: u32) {
        self.uids.insert(uid);
    }

    /// Adds an allowed gid.
    pub fn allow_gid(&mut self, gid: u32) {
        self.gids.insert(gid);
    }

    /// Authorizes `cred` against this allowlist.
    ///
    /// # Errors
    /// Returns [`PeerCredError::Denied`] unless the peer's uid or gid is listed.
    pub fn authorize(&self, cred: &PeerCred) -> Result<(), PeerCredError> {
        check_peer_cred(self, cred)
    }

    /// Authorizes a peer using its uid, effective gid, or supplementary groups.
    ///
    /// # Errors
    /// Returns [`PeerCredError::Denied`] when none of the supplied identities
    /// or group memberships are in the allowlist.
    pub fn authorize_with_groups(
        &self,
        cred: &PeerCred,
        groups: &[u32],
    ) -> Result<(), PeerCredError> {
        if self.uids.contains(&cred.uid)
            || self.gids.contains(&cred.gid)
            || groups.iter().any(|gid| self.gids.contains(gid))
        {
            Ok(())
        } else {
            Err(PeerCredError::Denied {
                uid: cred.uid,
                gid: cred.gid,
            })
        }
    }
}

/// Pure authorization policy: a peer is accepted if its uid or gid is listed.
///
/// An empty allowlist denies all peers, so a daemon must explicitly configure
/// the identities it trusts (root-only by default if no flags are passed).
///
/// # Errors
/// Returns [`PeerCredError::Denied`] with the rejected uid and gid.
pub fn check_peer_cred(allowed: &AllowedPeers, cred: &PeerCred) -> Result<(), PeerCredError> {
    if allowed.uids.contains(&cred.uid) || allowed.gids.contains(&cred.gid) {
        Ok(())
    } else {
        Err(PeerCredError::Denied {
            uid: cred.uid,
            gid: cred.gid,
        })
    }
}

/// Reads the kernel-reported credentials of a connected UDS peer.
///
/// # Errors
/// Returns [`PeerCredError::GetSockOpt`], [`PeerCredError::UnexpectedLength`],
/// or [`PeerCredError::InvalidPid`] if the socket or kernel response is invalid.
#[cfg(target_os = "linux")]
pub fn peer_cred(stream: &UnixStream) -> Result<PeerCred, PeerCredError> {
    // SAFETY: `libc::ucred` is a plain C struct; zeroing is a valid initial
    // state and getsockopt overwrites it on success.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = u32::try_from(std::mem::size_of::<libc::ucred>()).expect("ucred size fits u32");
    // SAFETY: `stream` is a valid connected UDS fd; `cred` is a correctly aligned
    // and initialized `libc::ucred`; `len` is its exact size, so getsockopt cannot
    // write out of bounds.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(PeerCredError::GetSockOpt(io::Error::last_os_error()));
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(PeerCredError::UnexpectedLength(len));
    }
    if cred.pid <= 0 {
        return Err(PeerCredError::InvalidPid(cred.pid));
    }
    Ok(PeerCred {
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred(uid: u32, gid: u32) -> PeerCred {
        PeerCred {
            pid: 4242,
            uid,
            gid,
        }
    }

    #[test]
    fn default_deny_and_explicit_allowlist() {
        let mut allowed = AllowedPeers::new();
        assert!(matches!(
            check_peer_cred(&allowed, &cred(0, 0)),
            Err(PeerCredError::Denied { uid: 0, gid: 0 })
        ));

        allowed.allow_uid(1000);
        assert!(check_peer_cred(&allowed, &cred(1000, 9999)).is_ok());
        assert!(matches!(
            check_peer_cred(&allowed, &cred(1001, 9999)),
            Err(PeerCredError::Denied {
                uid: 1001,
                gid: 9999
            })
        ));

        allowed.allow_gid(500);
        assert!(check_peer_cred(&allowed, &cred(1001, 500)).is_ok());
        assert!(allowed.authorize(&cred(1000, 0)).is_ok());
        assert!(allowed.authorize(&cred(2000, 600)).is_err());
    }

    #[test]
    fn supplementary_group_membership_is_authorized() {
        let mut allowed = AllowedPeers::new();
        allowed.allow_gid(500);
        let peer = cred(1001, 9999);

        assert!(allowed.authorize_with_groups(&peer, &[500]).is_ok());
        assert!(allowed.authorize_with_groups(&peer, &[600]).is_err());
        assert!(allowed.authorize_with_groups(&peer, &[]).is_err());

        allowed.allow_uid(1001);
        assert!(allowed.authorize_with_groups(&peer, &[]).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn peer_cred_matches_current_process() {
        let (_client, server) = UnixStream::pair().expect("uds pair");
        let actual = peer_cred(&server).expect("SO_PEERCRED");
        // SAFETY: getpid(2), getuid(2), and getgid(2) have no preconditions.
        let (pid, uid, gid) = unsafe { (libc::getpid(), libc::getuid(), libc::getgid()) };
        assert_eq!(actual.pid, pid);
        assert_eq!(actual.uid, uid);
        assert_eq!(actual.gid, gid);

        let mut allowed = AllowedPeers::new();
        assert!(matches!(
            allowed.authorize(&actual),
            Err(PeerCredError::Denied { .. })
        ));
        allowed.allow_uid(actual.uid);
        assert!(allowed.authorize(&actual).is_ok());
    }
}
