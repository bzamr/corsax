//! `corsax-netd`: hardened Linux root helper for TUN mode.
//!
//! Owns the TUN device, direct-netlink policy routing, and optional cgroup v2
//! eBPF socket-mark setup for one client at a time, passing the raw TUN fd over
//! a `SO_PEERCRED`-authorized Unix stream socket via `SCM_RIGHTS`. Every
//! teardown path removes daemon-owned resources immediately.

use std::env;
use std::ffi::{CStr, CString, OsString};
use std::fs;
use std::io::{self, Read};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::ptr;
use std::time::Duration;

use corsax_netd::{
    AllowedPeers, CleanupMode, DEFAULT_STATE_PATH, FdPassError, LinuxSystem, PeerCredError,
    ProtocolError, Request, Response, ResponseErrorCode, StateError, StateRecord, SystemError,
    SystemOps, TeardownPolicy, ensure_no_trailing_bytes, peer_cred, read_state, remove_state,
    send_fd, write_atomic,
};

const DEFAULT_SOCKET_PATH: &str = "/run/corsax-netd/netd.sock";
const SOCKET_MODE: libc::mode_t = 0o660;
/// Restrictive umask used while binding the temporary socket inode so it is
/// never group- or world-accessible before ownership and final mode are set.
const SOCKET_CREATE_UMASK: libc::mode_t = 0o077;
const SIGNALFD_BUFFER_LEN: usize = 1024;
/// Upper bound on reading one request from an authorized client. A peer that
/// connects and stalls must not block the single-threaded event loop or delay
/// signal-driven shutdown indefinitely.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);
const INITIAL_PEER_GROUPS: usize = 32;
const MAX_PEER_GROUPS: usize = 1024;
const INITIAL_NSS_BUFFER_LEN: usize = 16 * 1024;
const MAX_NSS_BUFFER_LEN: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
enum DaemonError {
    #[error("i/o failed: {0}")]
    Io(#[from] io::Error),
    #[error("protocol failed: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("system operation failed: {0}")]
    System(#[from] SystemError),
    #[error("state operation failed: {0}")]
    State(#[from] StateError),
    #[error("fd passing failed: {0}")]
    Fd(#[from] FdPassError),
    #[error("peer credential error: {0}")]
    Peer(#[from] PeerCredError),
    #[error("{0}")]
    Message(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClientGid {
    Id(u32),
    Name(String),
}

impl ClientGid {
    fn resolve(&self) -> Result<u32, DaemonError> {
        match self {
            Self::Id(gid) => Ok(*gid),
            Self::Name(name) => resolve_group_name(name),
        }
    }

    fn requires_socket_owner(&self) -> bool {
        matches!(self, Self::Name(_))
    }
}

struct Config {
    socket_path: PathBuf,
    state_path: PathBuf,
    client_uid: Option<u32>,
    client_gid: Option<ClientGid>,
}

enum ConfigAction {
    Run(Config),
    Help,
}

impl Config {
    fn parse() -> Result<ConfigAction, DaemonError> {
        Self::parse_from(env::args().skip(1))
    }

    fn parse_from(args: impl IntoIterator<Item = String>) -> Result<ConfigAction, DaemonError> {
        let mut socket_path = PathBuf::from(DEFAULT_SOCKET_PATH);
        let mut state_path = PathBuf::from(DEFAULT_STATE_PATH);
        let mut client_uid = None;
        let mut client_gid = None;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let mut value = || -> Result<String, DaemonError> {
                args.next()
                    .ok_or_else(|| DaemonError::Message(format!("missing value for {arg}")))
            };
            match arg.as_str() {
                "--socket" => socket_path = PathBuf::from(value()?),
                "--state" => state_path = PathBuf::from(value()?),
                "--client-uid" => {
                    client_uid = Some(value()?.parse().map_err(|_| {
                        DaemonError::Message("--client-uid must be a u32".to_owned())
                    })?);
                }
                "--client-gid" => {
                    let raw = value()?;
                    client_gid = Some(match raw.parse::<u32>() {
                        Ok(gid) => ClientGid::Id(gid),
                        Err(_) => ClientGid::Name(raw),
                    });
                }
                "--help" | "-h" => {
                    println!(
                        "usage: corsax-netd [--socket PATH] [--state PATH] \
                         [--client-uid UID] [--client-gid GID|GROUP]\n\
                         \n\
                         defaults: --socket /run/corsax-netd/netd.sock, \
                         --state /run/corsax-netd/state.json\n\
                         --client-uid/--client-gid authorize matching peers and \
                         set socket owner/group respectively;\n\
                         --client-gid also accepts a group name;\n\
                         with neither flag only root (uid 0) is authorized"
                    );
                    return Ok(ConfigAction::Help);
                }
                other => {
                    return Err(DaemonError::Message(format!("unknown argument {other:?}")));
                }
            }
        }
        Ok(ConfigAction::Run(Self {
            socket_path,
            state_path,
            client_uid,
            client_gid,
        }))
    }

    fn allowed_peers(&self, client_gid: Option<u32>) -> AllowedPeers {
        let mut allowed = AllowedPeers::new();
        if let Some(uid) = self.client_uid {
            allowed.allow_uid(uid);
        }
        if let Some(gid) = client_gid {
            allowed.allow_gid(gid);
        }
        if self.client_uid.is_none() && client_gid.is_none() {
            allowed.allow_uid(0);
        }
        allowed
    }
}

struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_file(&self.0)
            && err.kind() != io::ErrorKind::NotFound
        {
            eprintln!("corsax-netd: failed to remove socket: {err}");
        }
    }
}

struct Daemon {
    listener: UnixListener,
    signals: OwnedFd,
    allowed: AllowedPeers,
    group_auth_enabled: bool,
    system: LinuxSystem,
    state_path: PathBuf,
}

impl Daemon {
    fn new(config: &Config) -> Result<Self, DaemonError> {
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

    fn run(&self) -> Result<(), DaemonError> {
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

fn socket_temp_path(path: &Path) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(format!(".tmp.{}", std::process::id()));
    PathBuf::from(name)
}

fn grow_nss_buffer(buffer: &mut Vec<u8>) -> io::Result<()> {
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
fn peer_group_memberships(uid: u32, effective_gid: u32) -> io::Result<Vec<u32>> {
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

fn resolve_group_name(name: &str) -> Result<u32, DaemonError> {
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

#[cfg(test)]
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

/// Maps configured client credentials to the socket ownership to apply.
///
/// `None` means no credential was configured, so the socket stays root-owned.
/// `u32::MAX` is `(uid_t)-1` / `(gid_t)-1`, which leaves that half unchanged.
fn socket_owner_ids(client_uid: Option<u32>, client_gid: Option<u32>) -> Option<(u32, u32)> {
    if client_uid.is_none() && client_gid.is_none() {
        return None;
    }
    Some((
        client_uid.unwrap_or(u32::MAX),
        client_gid.unwrap_or(u32::MAX),
    ))
}

fn bind_socket(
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

fn install_signals() -> Result<OwnedFd, DaemonError> {
    // SAFETY: `libc::sigset_t` is a plain C struct; zeroing is a valid initial
    // state and sigemptyset overwrites it before use.
    let mut mask: libc::sigset_t = unsafe { mem::zeroed() };
    // SAFETY: `mask` is a valid, writable sigset_t; sigemptyset/sigaddset only
    // modify it, and pthread_sigmask blocks SIGTERM/SIGINT for this process.
    unsafe {
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGTERM);
        libc::sigaddset(&mut mask, libc::SIGINT);
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &mask, ptr::null_mut());
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc).into());
        }
        let fd = libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: signalfd returned a new owned file descriptor (or -1, checked).
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn poll_ready(fds: &[RawFd], timeout: i32) -> io::Result<Vec<bool>> {
    let mut pollfds: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    loop {
        // SAFETY: `pollfds` is a valid array of `pollfds.len()` initialized
        // pollfd entries; poll writes only revents within that array.
        let rc =
            unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, timeout) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(pollfds.iter().map(|entry| entry.revents != 0).collect());
    }
}

fn signal_pending(fd: RawFd) -> io::Result<bool> {
    let mut buffer = [0u8; SIGNALFD_BUFFER_LEN];
    loop {
        // SAFETY: `buffer` is a valid writable byte slice of
        // `SIGNALFD_BUFFER_LEN` bytes; read will not write past its end.
        let n = unsafe { libc::read(fd, buffer.as_mut_ptr().cast::<libc::c_void>(), buffer.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(false);
            }
            return Err(err);
        }
        return Ok(n > 0);
    }
}

fn main() -> ExitCode {
    let config = match Config::parse() {
        Ok(ConfigAction::Run(config)) => config,
        Ok(ConfigAction::Help) => return ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("corsax-netd: {err}");
            return ExitCode::FAILURE;
        }
    };
    let daemon = match Daemon::new(&config) {
        Ok(daemon) => daemon,
        Err(err) => {
            eprintln!("corsax-netd: startup failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let _socket_guard = SocketGuard(config.socket_path);
    match daemon.run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("corsax-netd: daemon error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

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
}
