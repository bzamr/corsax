//! Single-client daemon event loop and TUN session ownership.

use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use corsax_netd::{
    AllowedPeers, CleanupMode, LinuxSystem, ProtocolError, Request, Response, ResponseErrorCode,
    StateError, StateRecord, SystemOps, TeardownPolicy, ensure_no_trailing_bytes, peer_cred,
    read_state, remove_state, send_fd, write_atomic,
};

use crate::DaemonError;
use crate::config::{ClientGid, Config};
use crate::identity::peer_group_memberships;
use crate::signals::{install_signals, poll_ready, signal_pending};
use crate::socket::bind_socket;

const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct Daemon {
    listener: UnixListener,
    signals: OwnedFd,
    allowed: AllowedPeers,
    group_auth_enabled: bool,
    system: LinuxSystem,
    state_path: PathBuf,
}

impl Daemon {
    pub(crate) fn new(config: &Config) -> Result<Self, DaemonError> {
        let client_gid = config
            .client_gid
            .as_ref()
            .map(ClientGid::resolve)
            .transpose()?;
        let require_socket_group = config
            .client_gid
            .as_ref()
            .is_some_and(ClientGid::requires_socket_owner);
        let listener = bind_socket(
            &config.socket_path,
            config.client_uid,
            client_gid,
            require_socket_group,
        )?;
        let signals = install_signals()?;
        let daemon = Self {
            listener,
            signals,
            allowed: config.allowed_peers(client_gid),
            group_auth_enabled: client_gid.is_some(),
            system: LinuxSystem::new(),
            state_path: config.state_path.clone(),
        };
        daemon.recover_stale_state();
        Ok(daemon)
    }

    fn recover_stale_state(&self) {
        match read_state(&self.state_path) {
            Ok(Some(state)) => {
                eprintln!(
                    "corsax-netd: recovering stale state for {} (table {})",
                    state.ifname, state.table_id
                );
                if let Err(err) = self.system.cleanup(&state, CleanupMode::Full) {
                    eprintln!("corsax-netd: stale cleanup reported: {err}; keeping stale state");
                } else if let Err(err) = remove_state(&self.state_path) {
                    eprintln!("corsax-netd: failed to remove stale state: {err}");
                }
            }
            Ok(None) => {}
            Err(StateError::Corrupt(err)) => {
                eprintln!(
                    "corsax-netd: warning: corrupt state file ({err}); \
                     leaving system rules and TUN untouched"
                );
            }
            Err(err) => {
                eprintln!("corsax-netd: warning: cannot read state file: {err}");
            }
        }
    }

    pub(crate) fn run(&self) -> Result<(), DaemonError> {
        let mut active: Option<Session<'_>> = None;
        loop {
            let listener_fd = self.listener.as_raw_fd();
            let mut fds = vec![self.signals.as_raw_fd(), listener_fd];
            if let Some(session) = &active {
                fds.push(session.stream.as_raw_fd());
            }
            let ready = poll_ready(&fds, -1)?;
            if ready[0] && signal_pending(self.signals.as_raw_fd())? {
                eprintln!("corsax-netd: termination signal received");
                break;
            }
            if ready[1] {
                let (mut stream, _) = self.listener.accept()?;
                if !self.authorize_peer(&mut stream) {
                    continue;
                }
                if active.is_some() {
                    if let Err(err) = Response::Error(ResponseErrorCode::Busy).write_to(&mut stream)
                    {
                        eprintln!("corsax-netd: busy response failed: {err}");
                    }
                    continue;
                }
                active = self.setup_session(stream);
                continue;
            }
            if active.is_some() && ready.get(2).copied().unwrap_or(false) {
                let mut buf = [0u8; 1];
                let disconnect = match active
                    .as_mut()
                    .expect("active session checked")
                    .stream
                    .read(&mut buf)
                {
                    Ok(0) => true,
                    Ok(_) => {
                        eprintln!("corsax-netd: unexpected bytes from client");
                        true
                    }
                    Err(_) => true,
                };
                if disconnect {
                    active = None;
                }
            }
        }
        Ok(())
    }

    fn authorize_peer(&self, stream: &mut UnixStream) -> bool {
        let cred = match peer_cred(stream) {
            Ok(cred) => cred,
            Err(err) => {
                eprintln!("corsax-netd: SO_PEERCRED failed: {err}");
                Self::reject_peer(stream);
                return false;
            }
        };
        match self.allowed.authorize(&cred) {
            Ok(()) => return true,
            Err(err) if !self.group_auth_enabled => {
                eprintln!("corsax-netd: denied peer: {err}");
                Self::reject_peer(stream);
                return false;
            }
            Err(_) => {}
        }
        match peer_group_memberships(cred.uid, cred.gid) {
            Ok(groups) => match self.allowed.authorize_with_groups(&cred, &groups) {
                Ok(()) => true,
                Err(err) => {
                    eprintln!("corsax-netd: denied peer: {err}");
                    Self::reject_peer(stream);
                    false
                }
            },
            Err(err) => {
                eprintln!(
                    "corsax-netd: group membership lookup failed for uid {}: {err}",
                    cred.uid
                );
                Self::reject_peer(stream);
                false
            }
        }
    }

    fn reject_peer(stream: &mut UnixStream) {
        let _ = Response::Error(ResponseErrorCode::Unauthorized).write_to(stream);
    }

    fn setup_session(&self, mut stream: UnixStream) -> Option<Session<'_>> {
        if let Err(err) = stream.set_read_timeout(Some(REQUEST_READ_TIMEOUT)) {
            eprintln!("corsax-netd: set_read_timeout failed: {err}");
            let _ = Response::Error(ResponseErrorCode::InvalidRequest).write_to(&mut stream);
            return None;
        }
        let request = match Request::read_from(&mut stream) {
            Ok(request) => request,
            Err(err) => {
                eprintln!("corsax-netd: invalid request: {err}");
                let code = match err {
                    ProtocolError::UnsupportedVersion(_) => ResponseErrorCode::UnsupportedVersion,
                    _ => ResponseErrorCode::InvalidRequest,
                };
                let _ = Response::Error(code).write_to(&mut stream);
                return None;
            }
        };
        if let Err(err) = ensure_no_trailing_bytes(&stream) {
            eprintln!("corsax-netd: rejected trailing bytes: {err}");
            let _ = Response::Error(ResponseErrorCode::InvalidRequest).write_to(&mut stream);
            return None;
        }

        let tun_fd = match self.system.create_tun(&request) {
            Ok(fd) => fd,
            Err(err) => {
                eprintln!("corsax-netd: create_tun failed: {err}");
                let _ = Response::Error(ResponseErrorCode::SystemFailure).write_to(&mut stream);
                return None;
            }
        };
        let state = StateRecord {
            ifname: request.ifname.clone(),
            table_id: request.table_id,
            priorities: request.priorities,
            fwmark: request.bypass_mark,
            bypass: Some(request.bypass),
            pid: std::process::id(),
            teardown_policy: TeardownPolicy::CleanAll,
        };
        // From this point on, the guard guarantees cleanup on every exit path.
        let mut session = Session {
            stream,
            tun_fd,
            state: state.clone(),
            state_path: &self.state_path,
            system: &self.system,
            policy_applied: false,
            state_written: false,
        };
        if let Err(err) = self.system.apply_policy(&request, &session.tun_fd) {
            eprintln!("corsax-netd: apply_policy failed: {err}");
            let _ = Response::Error(ResponseErrorCode::SystemFailure).write_to(&mut session.stream);
            return None;
        }
        session.policy_applied = true;
        if let Err(err) = write_atomic(&self.state_path, &state) {
            eprintln!("corsax-netd: write_atomic failed: {err}");
            let _ = Response::Error(ResponseErrorCode::SystemFailure).write_to(&mut session.stream);
            return None;
        }
        session.state_written = true;
        if let Err(err) = Response::Ok.write_to(&mut session.stream) {
            eprintln!("corsax-netd: Response::Ok failed: {err}");
            return None;
        }
        if let Err(err) = send_fd(&session.stream, session.tun_fd.as_raw_fd()) {
            eprintln!("corsax-netd: send_fd failed: {err}");
            return None;
        }
        eprintln!(
            "corsax-netd: session active ({} table {} priorities {}/{}/{})",
            state.ifname,
            state.table_id,
            state.priorities.high,
            state.priorities.mid,
            state.priorities.low
        );
        Some(session)
    }
}

/// Owns one active session's client stream, TUN fd, and cleanup obligation.
struct Session<'a> {
    stream: UnixStream,
    tun_fd: OwnedFd,
    state: StateRecord,
    state_path: &'a Path,
    system: &'a dyn SystemOps,
    policy_applied: bool,
    state_written: bool,
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        let mode = if self.policy_applied {
            CleanupMode::Full
        } else {
            CleanupMode::Partial
        };
        let cleaned = match self.system.cleanup(&self.state, mode) {
            Ok(()) => true,
            Err(err) => {
                eprintln!("corsax-netd: cleanup failed: {err}");
                false
            }
        };
        if self.state_written {
            if cleaned {
                if let Err(err) = remove_state(self.state_path) {
                    eprintln!("corsax-netd: remove_state failed: {err}");
                }
            } else {
                eprintln!("corsax-netd: cleanup failed; keeping state file for recovery");
            }
        }
        eprintln!("corsax-netd: session torn down");
    }
}
