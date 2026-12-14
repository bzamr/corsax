//! Peer authorization: `SO_PEERCRED` verification of every
//! connecting client before it is served any request.

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use corsax_net::{ERROR_CODE_UNAUTHORIZED, recv_message};
use tracing::{debug, error, warn};

use super::NetdDaemon;
use super::dispatch::{error_response, send_response};

/// How long an unauthorized peer may idle before its connection is
/// dropped without an answer. Authorized peers have no read
/// timeout: a client may hold its connection (and its TUN) open
/// for the whole tunnel session.
const UNAUTHORIZED_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Credentials of a connected Unix-socket peer, from `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeerCredentials {
    /// Peer process id.
    pid: i32,
    /// Peer user id.
    uid: u32,
    /// Peer group id.
    gid: u32,
}

/// Reads the peer credentials of `stream` with `SO_PEERCRED`.
///
/// # Errors
///
/// Returns a description when the kernel refuses the query; the
/// caller treats any failure as unauthorized.
fn peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, String> {
    let fd = stream.as_fd();
    let credentials = nix::sys::socket::getsockopt(&fd, nix::sys::socket::sockopt::PeerCredentials)
        .map_err(|error| format!("SO_PEERCRED failed: {error}"))?;
    Ok(PeerCredentials {
        pid: credentials.pid(),
        uid: credentials.uid(),
        gid: credentials.gid(),
    })
}

/// Verifies the peer of `stream` against the daemon's allowed uid
/// with `SO_PEERCRED`.
///
/// Returns `true` for an authorized peer. For anyone else this
/// logs loudly, delivers one `unauthorized` error response when the
/// peer sends a request (bounded by
/// [`UNAUTHORIZED_READ_TIMEOUT`], so a synchronous client reliably
/// receives the error instead of a reset racing its first send),
/// and returns `false`.
pub(super) fn authorize_peer(daemon: &NetdDaemon, stream: &UnixStream, owner: u64) -> bool {
    let peer = match peer_credentials(stream) {
        Ok(peer) => peer,
        Err(detail) => {
            error!(%detail, "rejecting netd connection whose SO_PEERCRED could not be read");
            if !send_response(
                stream,
                &error_response(
                    ERROR_CODE_UNAUTHORIZED,
                    "could not verify peer credentials".to_owned(),
                ),
                None,
            ) {
                debug!("failed to deliver netd unauthorized response");
            }
            return false;
        }
    };
    if peer.uid != daemon.allowed_uid {
        // Loud by design: an unauthorized peer is either a
        // misconfigured launcher or an attack on the socket.
        error!(
            pid = peer.pid,
            uid = peer.uid,
            gid = peer.gid,
            allowed_uid = daemon.allowed_uid,
            "rejecting unauthorized netd peer"
        );
        if let Err(error) = stream.set_read_timeout(Some(UNAUTHORIZED_READ_TIMEOUT)) {
            warn!(%error, "failed to bound unauthorized netd read");
        }
        if let Ok((payload, _fds)) = recv_message(stream)
            && !payload.is_empty()
            && !send_response(
                stream,
                &error_response(
                    ERROR_CODE_UNAUTHORIZED,
                    format!(
                        "peer uid {} is not authorized for corsax-netd (allowed uid {})",
                        peer.uid, daemon.allowed_uid
                    ),
                ),
                None,
            )
        {
            debug!("failed to deliver netd unauthorized response");
        }
        return false;
    }
    debug!(
        pid = peer.pid,
        uid = peer.uid,
        gid = peer.gid,
        owner,
        "netd peer authorized"
    );
    true
}
