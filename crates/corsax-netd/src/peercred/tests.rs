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
