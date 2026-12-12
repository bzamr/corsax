//! The `corsax-netd` Unix-socket server.
//!
//! [`NetdDaemon`] binds one Unix domain socket with restrictive
//! permissions, verifies every connecting peer with `SO_PEERCRED`
//! before serving it any request, and dispatches the shared
//! [`corsax_net`] IPC protocol to a [`TunBackend`]:
//!
//! * `OpenTun` creates the single active TUN and passes its
//!   descriptor back with `SCM_RIGHTS`;
//! * `CloseTun` tears it down (only the connection that opened it
//!   may), rolling routes back through the backend session;
//! * `ProtectSocket` stamps `SO_MARK` on the passed socket;
//! * `Status` reports the active configuration.
//!
//! Rollback is guaranteed on every exit path, not just `CloseTun`:
//! when the owning client disconnects (cleanly or not), when the
//! daemon is asked to shut down, or when a session is dropped after
//! a failed setup, the backend session's teardown runs and routes
//! are restored. Connections are handled on blocking threads (the
//! protocol is one synchronous request at a time and `SCM_RIGHTS`
//! needs blocking `recvmsg`/`sendmsg`); the accept loop itself is
//! async so [`NetdDaemon::run`] composes with signal handling in
//! the binary.

use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use corsax_net::{
    ERROR_CODE_ALREADY_ACTIVE, ERROR_CODE_BACKEND_ERROR, ERROR_CODE_INVALID_CONFIG,
    ERROR_CODE_INVALID_REQUEST, ERROR_CODE_NOT_ACTIVE, ERROR_CODE_SHUTTING_DOWN,
    ERROR_CODE_UNAUTHORIZED, NetdError, NetdRequest, NetdResponse, NetdStatus, TunSetupConfig,
    decode_frame, encode_frame, recv_message, send_message,
};
use thiserror::Error;
use tokio::net::UnixListener;
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::backend::{BackendError, LinuxBackend, MockBackend, TunBackend, TunSession};

/// Default mode of the daemon socket: owner and group read/write.
///
/// The group write bit matters when the daemon runs as root for a
/// desktop user in its own group: that user must be able to
/// `connect` to the socket, while `SO_PEERCRED` (not the file mode)
/// is what actually authorizes requests.
pub const DEFAULT_SOCKET_MODE: u32 = 0o660;
/// How long an unauthorized peer may idle before its connection is
/// dropped without an answer. Authorized peers have no read
/// timeout: a client may hold its connection (and its TUN) open
/// for the whole tunnel session.
const UNAUTHORIZED_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Pause after a failed `accept` so a persistent error (for
/// example file-descriptor exhaustion) cannot spin the loop.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(10);
/// How long shutdown waits for handler threads to finish after
/// their streams are shut down. Handlers blocked in `recvmsg` wake
/// immediately; a handler inside a backend call is bounded by the
/// backend's own command timeouts, which this exceeds.
const HANDLER_JOIN_TIMEOUT: Duration = Duration::from_secs(15);

/// Why binding or running the daemon failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum NetdDaemonError {
    /// The socket path exists but removing it is unsafe.
    #[error("socket path {path} exists and is not a socket; refusing to remove it")]
    RefusingNonSocket {
        /// Offending socket path.
        path: PathBuf,
    },
    /// Another live daemon is already listening on the socket path.
    #[error("another corsax-netd instance is already listening on {path}")]
    SocketInUse {
        /// Socket path that is already serving.
        path: PathBuf,
    },
    /// Preparing the socket path (parent directory or stale-socket
    /// removal) failed.
    #[error("failed to prepare netd socket {path}: {source}")]
    PrepareSocket {
        /// Socket path being prepared.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Binding the listener failed.
    #[error("failed to bind netd socket {path}: {source}")]
    Bind {
        /// Socket path that was bound.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Applying the socket mode failed.
    #[error("failed to set mode on netd socket {path}: {source}")]
    SetSocketMode {
        /// Socket path whose mode was set.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The primary group of the allowed uid could not be
    /// determined, so a client running as that uid could not
    /// connect to the (group-restricted) socket.
    #[error(
        "cannot determine the primary gid of allowed uid {allowed_uid}; pass --allowed-gid explicitly"
    )]
    MissingSocketGid {
        /// Uid whose primary gid was needed.
        allowed_uid: u32,
    },
    /// Setting the socket's group failed.
    #[error("failed to chgrp netd socket {path} to gid {gid}: {source}")]
    ChownSocket {
        /// Socket path whose group was set.
        path: PathBuf,
        /// Group that was applied.
        gid: u32,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// A backend constructor failed (for example no `ip` binary).
    #[error("backend error: {0}")]
    Backend(#[from] BackendError),
}

/// Lifecycle of the single TUN slot.
///
/// Occupancy is reserved *before* any backend side effect and
/// released only after teardown completes, so a concurrent opener
/// can never install a second device (and a loser's rollback can
/// never delete the winner's identically-keyed routes), and an
/// opener can never publish while a close is still removing
/// routes. Every transition happens under the state lock; backend
/// calls always happen outside it, in a state that already
/// excludes competitors.
#[derive(Default)]
enum TunState {
    /// No TUN, and none being created or torn down.
    #[default]
    Empty,
    /// A connection is inside backend `open_tun`.
    Opening {
        /// Connection token of the opener.
        owner: u64,
        /// Config being applied (for `Status`).
        config: TunSetupConfig,
    },
    /// The session is live and its descriptor was handed out.
    Active {
        /// Connection token of the owner.
        owner: u64,
        /// Backend session owning the device and its routes.
        session: Box<dyn TunSession>,
    },
    /// A session was taken for teardown, which is still running.
    Closing {
        /// Connection token of the owner.
        owner: u64,
        /// Config of the closing TUN (for `Status`).
        config: TunSetupConfig,
    },
}

/// Mutable daemon state under one lock.
#[derive(Default)]
struct DaemonState {
    /// State of the single TUN slot.
    tun: TunState,
    /// Set once shutdown begins: no session may publish as active
    /// afterwards, and new opens are refused.
    shutting_down: bool,
}

/// State shared between the accept loop, shutdown, and handlers.
#[derive(Default)]
struct SharedState {
    /// TUN slot state.
    state: Mutex<DaemonState>,
    /// Monotonic counter minting per-connection owner tokens.
    next_owner: AtomicU64,
    /// Cloned handler streams by owner token, so shutdown can wake
    /// threads blocked in `recvmsg` via `shutdown(2)`.
    handler_streams: Mutex<Vec<(u64, UnixStream)>>,
}

impl SharedState {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, DaemonState> {
        self.state.lock().expect("netd state lock poisoned")
    }

    fn lock_handler_streams(&self) -> std::sync::MutexGuard<'_, Vec<(u64, UnixStream)>> {
        self.handler_streams
            .lock()
            .expect("netd handler stream lock poisoned")
    }

    /// Registers a cloned handler stream for shutdown wake-up.
    fn register_handler_stream(&self, owner: u64, stream: UnixStream) {
        self.lock_handler_streams().push((owner, stream));
    }

    /// Removes the handler stream registered for `owner`.
    fn unregister_handler_stream(&self, owner: u64) {
        self.lock_handler_streams().retain(|(id, _)| *id != owner);
    }

    /// Shuts down every registered handler stream, waking any
    /// thread blocked reading or writing on it.
    fn shutdown_handler_streams(&self) {
        let streams = self.lock_handler_streams();
        for (_owner, stream) in streams.iter() {
            if let Err(error) = stream.shutdown(std::net::Shutdown::Both) {
                debug!(%error, "failed to shut down handler stream during daemon shutdown");
            }
        }
    }
}

/// Unregisters a handler stream on drop, including panic unwinds,
/// so shutdown never wakes (or leaks) streams of dead handlers.
struct HandlerStreamGuard<'a> {
    /// Shared state holding the registration.
    shared: &'a SharedState,
    /// Connection token of the handler.
    owner: u64,
}

impl Drop for HandlerStreamGuard<'_> {
    fn drop(&mut self) {
        self.shared.unregister_handler_stream(self.owner);
    }
}

/// Privileged `corsax-netd` daemon; see the module documentation.
#[non_exhaustive]
pub struct NetdDaemon {
    socket_path: PathBuf,
    allowed_uid: u32,
    allowed_gid: Option<u32>,
    socket_mode: u32,
    backend: Arc<dyn TunBackend>,
    shared: Arc<SharedState>,
}

impl std::fmt::Debug for NetdDaemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetdDaemon")
            .field("socket_path", &self.socket_path)
            .field("allowed_uid", &self.allowed_uid)
            .field("allowed_gid", &self.allowed_gid)
            .field("socket_mode", &self.socket_mode)
            .finish_non_exhaustive()
    }
}

impl NetdDaemon {
    /// Creates a daemon serving `socket_path` for clients running
    /// as `allowed_uid`, backed by `backend`, with
    /// [`DEFAULT_SOCKET_MODE`].
    #[must_use]
    pub fn new(
        socket_path: impl AsRef<Path>,
        allowed_uid: u32,
        backend: Arc<dyn TunBackend>,
    ) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            allowed_uid,
            allowed_gid: None,
            socket_mode: DEFAULT_SOCKET_MODE,
            backend,
            shared: Arc::new(SharedState::default()),
        }
    }

    /// Creates a production daemon with the [`LinuxBackend`],
    /// resolving `ip` from the usual absolute locations with a
    /// `PATH` fallback (see [`LinuxBackend::new`]).
    #[must_use]
    pub fn linux(socket_path: impl AsRef<Path>, allowed_uid: u32) -> Self {
        Self::new(socket_path, allowed_uid, Arc::new(LinuxBackend::new()))
    }

    /// Creates a production daemon, failing closed when no
    /// absolute `ip` executable exists (see
    /// [`LinuxBackend::try_new`]). The binary uses this.
    ///
    /// # Errors
    ///
    /// Returns [`NetdDaemonError::Backend`] wrapping
    /// [`BackendError::IpNotFound`] when no usable `ip` exists.
    pub fn try_linux(
        socket_path: impl AsRef<Path>,
        allowed_uid: u32,
    ) -> Result<Self, NetdDaemonError> {
        Ok(Self::new(
            socket_path,
            allowed_uid,
            Arc::new(LinuxBackend::try_new()?),
        ))
    }

    /// Creates a daemon on the [`MockBackend`] and returns it with
    /// the mock handle, for unprivileged tests.
    #[must_use]
    pub fn with_mock_backend(
        socket_path: impl AsRef<Path>,
        allowed_uid: u32,
    ) -> (Self, MockBackend) {
        let backend = MockBackend::new();
        let daemon = Self::new(socket_path, allowed_uid, Arc::new(backend.clone()));
        (daemon, backend)
    }

    /// Sets the mode applied to the socket file after binding.
    pub fn set_socket_mode(&mut self, mode: u32) {
        self.socket_mode = mode;
    }

    /// Sets the gid applied to the socket file after binding, so a
    /// client running as the allowed uid (typically a different
    /// uid than the daemon's) can connect at all. When unset, the
    /// primary gid of the allowed uid is looked up at startup.
    pub fn set_allowed_gid(&mut self, gid: Option<u32>) {
        self.allowed_gid = gid;
    }

    /// Returns the explicitly configured socket gid, if any.
    #[must_use]
    pub fn allowed_gid(&self) -> Option<u32> {
        self.allowed_gid
    }

    /// Returns the socket path this daemon serves.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns the uid of clients this daemon authorizes.
    #[must_use]
    pub fn allowed_uid(&self) -> u32 {
        self.allowed_uid
    }

    /// Binds the socket and serves until `shutdown` flips to
    /// `true` (or its sender is dropped), then rolls back any
    /// active TUN, removes the socket file, and returns.
    ///
    /// A stale socket left by a crashed previous instance is
    /// removed after proving nothing is listening on it; a live
    /// instance or a non-socket file at the path is a loud startup
    /// error instead.
    ///
    /// # Errors
    ///
    /// Returns [`NetdDaemonError`] when the socket path cannot be
    /// prepared, is already serving, cannot be bound, or cannot be
    /// chmodded. Per-connection failures are logged and answered
    /// to the peer; they do not fail the daemon.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<(), NetdDaemonError> {
        let daemon = Arc::new(self);
        let (listener, identity) = bind_listener(&daemon)?;

        let mut handlers = tokio::task::JoinSet::new();
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                // `changed()` (unlike `wait_for`) yields no lock
                // guard, keeping this future `Send` for `tokio::spawn`.
                // A dropped sender also lands here, which the same
                // shutdown path handles.
                _changed = shutdown.changed() => {
                    debug!("netd shutdown requested");
                    break;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer_addr)) => {
                            let owner = daemon
                                .shared
                                .next_owner
                                .fetch_add(1, Ordering::SeqCst);
                            let handler_daemon = Arc::clone(&daemon);
                            match stream.into_std() {
                                Ok(std_stream) => {
                                    // Tokio streams are non-blocking;
                                    // handlers use blocking recvmsg, so
                                    // restore blocking mode or every
                                    // idle wait becomes a spurious EAGAIN.
                                    match std_stream.set_nonblocking(false) {
                                        Ok(()) => {
                                            // Track a clone so shutdown
                                            // can wake the handler with
                                            // `shutdown(2)`; without a
                                            // clone the handler still
                                            // runs, just cannot be
                                            // force-woken.
                                            match std_stream.try_clone() {
                                                Ok(clone_stream) => {
                                                    handler_daemon
                                                        .shared
                                                        .register_handler_stream(
                                                            owner,
                                                            clone_stream,
                                                        );
                                                }
                                                Err(error) => {
                                                    warn!(%error, "failed to clone netd handler stream for shutdown wake-up");
                                                }
                                            }
                                            handlers.spawn_blocking(move || {
                                                handle_connection(
                                                    &handler_daemon,
                                                    &std_stream,
                                                    owner,
                                                );
                                            });
                                        }
                                        Err(error) => {
                                            warn!(%error, "failed to restore blocking mode on accepted netd connection");
                                        }
                                    }
                                }
                                Err(error) => {
                                    warn!(%error, "failed to convert accepted netd connection to a blocking stream");
                                }
                            }
                        }
                        Err(error) => {
                            warn!(%error, "netd accept failed; retrying shortly");
                            tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                        }
                    }
                }
            }
        }

        // Mark shutdown and roll back the active session, wake
        // every blocked handler, then join them (bounded) so no
        // handler can publish or answer after `run` returns. An
        // opener still inside the backend sees `shutting_down` at
        // publish time and rolls its own session back.
        rollback_active(&daemon.shared);
        daemon.shared.shutdown_handler_streams();
        let joined = tokio::time::timeout(HANDLER_JOIN_TIMEOUT, async {
            while handlers.join_next().await.is_some() {}
        })
        .await;
        if joined.is_err() {
            warn!("timed out waiting for netd handlers to finish during shutdown; detaching them");
            drop(handlers);
        }
        drop(listener);
        remove_socket_file(&daemon.socket_path, Some(identity));
        info!("corsax-netd stopped");
        Ok(())
    }
}

/// Prepares the socket path, binds the listener, and applies
/// group ownership and mode, returning the listener with the
/// bound file's `(dev, ino)` identity for later cleanup.
///
/// # Errors
///
/// Returns [`NetdDaemonError`] for every startup failure; the
/// partially bound socket file is removed on the way out.
fn bind_listener(daemon: &NetdDaemon) -> Result<(UnixListener, (u64, u64)), NetdDaemonError> {
    prepare_socket_path(&daemon.socket_path)?;
    if let Some(parent) = daemon.socket_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        // A directory we create gets an explicit permissive
        // mode: the socket's own mode (plus `SO_PEERCRED`) is
        // the gate, but the client still needs to traverse here.
        std::fs::create_dir_all(parent).map_err(|source| NetdDaemonError::PrepareSocket {
            path: daemon.socket_path.clone(),
            source,
        })?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).map_err(
            |source| NetdDaemonError::PrepareSocket {
                path: daemon.socket_path.clone(),
                source,
            },
        )?;
    }
    let listener =
        UnixListener::bind(&daemon.socket_path).map_err(|source| NetdDaemonError::Bind {
            path: daemon.socket_path.clone(),
            source,
        })?;
    // Record which file is ours: later cleanup unlinks only
    // this identity, never whatever happens to sit at the path.
    let identity = match socket_identity(&daemon.socket_path) {
        Ok(identity) => identity,
        Err(source) => {
            remove_socket_file(&daemon.socket_path, None);
            return Err(NetdDaemonError::PrepareSocket {
                path: daemon.socket_path.clone(),
                source,
            });
        }
    };
    let passwd_contents = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let socket_gid = match resolve_socket_gid(
        daemon.allowed_uid,
        daemon.allowed_gid,
        nix::unistd::geteuid().as_raw(),
        &passwd_contents,
    ) {
        Ok(gid) => gid,
        Err(error) => {
            remove_socket_file(&daemon.socket_path, Some(identity));
            return Err(error);
        }
    };
    if let Some(gid) = socket_gid
        && let Err(source) = std::os::unix::fs::chown(&daemon.socket_path, None, Some(gid))
    {
        remove_socket_file(&daemon.socket_path, Some(identity));
        return Err(NetdDaemonError::ChownSocket {
            path: daemon.socket_path.clone(),
            gid,
            source,
        });
    }
    if let Err(source) = std::fs::set_permissions(
        &daemon.socket_path,
        std::fs::Permissions::from_mode(daemon.socket_mode),
    ) {
        remove_socket_file(&daemon.socket_path, Some(identity));
        return Err(NetdDaemonError::SetSocketMode {
            path: daemon.socket_path.clone(),
            source,
        });
    }
    info!(
        socket = %daemon.socket_path.display(),
        allowed_uid = daemon.allowed_uid,
        socket_gid = ?socket_gid,
        socket_mode = format_args!("{:o}", daemon.socket_mode),
        "corsax-netd listening"
    );
    Ok((listener, identity))
}

/// Returns the primary gid for `uid` from `/etc/passwd` contents,
/// if the uid is listed there.
fn parse_passwd_primary_gid(passwd_contents: &str, uid: u32) -> Option<u32> {
    passwd_contents.lines().find_map(|line| {
        let mut fields = line.split(':');
        let _name = fields.next()?;
        let _password = fields.next()?;
        let entry_uid: u32 = fields.next()?.parse().ok()?;
        if entry_uid != uid {
            return None;
        }
        fields.next()?.parse().ok()
    })
}

/// Resolves the gid to chgrp the socket to.
///
/// An explicit gid wins. Otherwise the allowed uid's primary gid
/// is used — except when the allowed uid is the daemon's own
/// effective uid, where owner access already suffices and no
/// group is needed (`None`).
///
/// # Errors
///
/// Returns [`NetdDaemonError::MissingSocketGid`] when the daemon
/// runs as a different uid and no gid can be determined: the
/// client would get `EACCES` on connect before `SO_PEERCRED`
/// could ever authorize it, so starting would be pointless.
fn resolve_socket_gid(
    allowed_uid: u32,
    explicit_gid: Option<u32>,
    effective_uid: u32,
    passwd_contents: &str,
) -> Result<Option<u32>, NetdDaemonError> {
    if let Some(gid) = explicit_gid {
        return Ok(Some(gid));
    }
    if let Some(gid) = parse_passwd_primary_gid(passwd_contents, allowed_uid) {
        return Ok(Some(gid));
    }
    if allowed_uid == effective_uid {
        return Ok(None);
    }
    Err(NetdDaemonError::MissingSocketGid { allowed_uid })
}

/// Returns the `(dev, ino)` identity of the file at `path`, used
/// to unlink only the socket file this daemon bound.
fn socket_identity(path: &Path) -> io::Result<(u64, u64)> {
    let metadata = std::fs::metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Removes a stale socket file at `path`, refusing anything else.
///
/// A socket file with nothing listening on it (connection
/// refused) is stale and removed. A socket that accepts a
/// connection belongs
/// to a live daemon and is never hijacked. A non-socket file is
/// never deleted.
///
/// # Errors
///
/// Returns [`NetdDaemonError::SocketInUse`] for a live daemon,
/// [`NetdDaemonError::RefusingNonSocket`] for a non-socket file,
/// and [`NetdDaemonError::PrepareSocket`] for other I/O failures.
fn prepare_socket_path(path: &Path) -> Result<(), NetdDaemonError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(NetdDaemonError::PrepareSocket {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if !metadata.file_type().is_socket() {
        return Err(NetdDaemonError::RefusingNonSocket {
            path: path.to_path_buf(),
        });
    }
    match UnixStream::connect(path) {
        Ok(_) => Err(NetdDaemonError::SocketInUse {
            path: path.to_path_buf(),
        }),
        // Only a refused connection proves nobody is listening.
        // Any other error (backlog-full `EAGAIN` on a live daemon,
        // `EACCES`, ...) must not be treated as "stale".
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
            std::fs::remove_file(path).map_err(|source| NetdDaemonError::PrepareSocket {
                path: path.to_path_buf(),
                source,
            })
        }
        Err(source) => Err(NetdDaemonError::PrepareSocket {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Best-effort socket-file removal, warning on failure (other
/// than the file already being gone).
///
/// When `identity` is given, the file is removed only if it is
/// still the exact file recorded at bind time; a replaced path is
/// left alone.
fn remove_socket_file(path: &Path, identity: Option<(u64, u64)>) {
    if let Some(expected) = identity {
        match socket_identity(path) {
            Ok(actual) if actual == expected => {}
            Ok(_) => {
                warn!(
                    socket = %path.display(),
                    "netd socket file was replaced; leaving it in place"
                );
                return;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Err(error) => {
                warn!(%error, socket = %path.display(), "failed to stat netd socket file before removal; leaving it in place");
                return;
            }
        }
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            warn!(%error, socket = %path.display(), "failed to remove netd socket file on shutdown");
        }
    }
}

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

/// Builds an `Error` response with a stable code.
fn error_response(code: &str, message: String) -> NetdResponse {
    NetdResponse::Error {
        code: code.to_owned(),
        message,
    }
}

/// Maps a backend failure to its wire error response.
fn backend_error_response(error: &BackendError) -> NetdResponse {
    match error {
        BackendError::InvalidConfig { .. } => {
            error_response(ERROR_CODE_INVALID_CONFIG, format!("{error}"))
        }
        _ => error_response(ERROR_CODE_BACKEND_ERROR, format!("{error}")),
    }
}

/// Sends one response frame, optionally with a descriptor.
///
/// Returns `false` when the send failed and the connection should
/// be closed after the usual rollback bookkeeping.
fn send_response(
    stream: &UnixStream,
    response: &NetdResponse,
    fd: Option<std::os::fd::BorrowedFd<'_>>,
) -> bool {
    let frame = match encode_frame(response) {
        Ok(frame) => frame,
        Err(error) => {
            warn!(%error, "failed to encode netd response");
            return false;
        }
    };
    match send_message(stream, &frame, fd) {
        Ok(()) => true,
        Err(error) => {
            warn!(%error, "failed to send netd response");
            false
        }
    }
}

/// Moves an `Active` slot into `Closing` and returns its session
/// for teardown outside the lock.
///
/// When `owner` is `Some`, only that connection's session is taken.
/// Returns the previous owner token with the session.
fn begin_teardown(shared: &SharedState, owner: Option<u64>) -> Option<(u64, Box<dyn TunSession>)> {
    let mut state = shared.lock_state();
    let active_owner = match &state.tun {
        TunState::Active {
            owner: active_owner,
            ..
        } => Some(*active_owner),
        _ => None,
    }?;
    if owner.is_some_and(|want| want != active_owner) {
        return None;
    }
    let TunState::Active { owner, session } = std::mem::replace(&mut state.tun, TunState::Empty)
    else {
        return None;
    };
    let config = session.config().clone();
    state.tun = TunState::Closing { owner, config };
    Some((owner, session))
}

/// Releases a `Closing` slot owned by `owner` back to `Empty` after
/// its teardown finished.
fn finish_teardown(shared: &SharedState, owner: u64) {
    let mut state = shared.lock_state();
    if matches!(&state.tun, TunState::Closing { owner: closing_owner, .. } if *closing_owner == owner)
    {
        state.tun = TunState::Empty;
    }
}

/// Releases an `Opening` reservation owned by `owner` back to
/// `Empty` (used when opening fails before publishing).
fn finish_opening(shared: &SharedState, owner: u64) {
    let mut state = shared.lock_state();
    if matches!(&state.tun, TunState::Opening { owner: opening_owner, .. } if *opening_owner == owner)
    {
        state.tun = TunState::Empty;
    }
}

/// Marks shutdown, then tears down the active session, if any, and
/// logs the outcome. A session still being opened is left to its
/// opener, which sees `shutting_down` at publish time and rolls
/// back itself.
fn rollback_active(shared: &SharedState) {
    {
        let mut state = shared.lock_state();
        state.shutting_down = true;
    }
    if let Some((owner, mut session)) = begin_teardown(shared, None) {
        if let Err(error) = session.teardown() {
            warn!(%error, "failed to roll back active TUN during cleanup");
        }
        finish_teardown(shared, owner);
    }
}

/// Tears down the active session only when `owner` owns it.
fn rollback_owned(shared: &SharedState, owner: u64) {
    if let Some((_, mut session)) = begin_teardown(shared, Some(owner)) {
        if let Err(error) = session.teardown() {
            warn!(%error, "failed to roll back TUN after client disconnect");
        }
        finish_teardown(shared, owner);
    }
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
fn authorize_peer(daemon: &NetdDaemon, stream: &UnixStream, owner: u64) -> bool {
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

/// Serves one connection on a blocking thread until the peer
/// disconnects, is unauthorized, or breaks the protocol.
fn handle_connection(daemon: &Arc<NetdDaemon>, stream: &UnixStream, owner: u64) {
    // Bound for the whole handler (named, not `let _`): unregisters
    // the shutdown-wake stream on every exit path, panic included.
    let _stream_guard = HandlerStreamGuard {
        shared: &daemon.shared,
        owner,
    };
    if !authorize_peer(daemon, stream, owner) {
        return;
    }

    loop {
        let (payload, fds) = match recv_message(stream) {
            Ok(message) => message,
            Err(error) => {
                warn!(%error, owner, "netd read failed; closing connection");
                break;
            }
        };
        if payload.is_empty() {
            debug!(owner, "netd client disconnected");
            break;
        }
        let request: NetdRequest = match decode_frame(&payload) {
            Ok(request) => request,
            Err(error) => {
                warn!(%error, owner, "netd request could not be decoded; closing connection");
                if !send_response(
                    stream,
                    &error_response(
                        ERROR_CODE_INVALID_REQUEST,
                        format!("malformed request: {error}"),
                    ),
                    None,
                ) {
                    debug!("failed to deliver netd malformed-request response");
                }
                break;
            }
        };
        // Descriptor contract: exactly one for ProtectSocket, none
        // for everything else. Offenders are answered and their
        // descriptors closed, but the connection stays in sync
        // because the whole frame was consumed.
        let fd_violation = match &request {
            NetdRequest::ProtectSocket { .. } if fds.len() != 1 => Some(format!(
                "protect_socket carried {} descriptor(s), expected exactly 1",
                fds.len()
            )),
            NetdRequest::ProtectSocket { .. } => None,
            _ if !fds.is_empty() => Some(format!(
                "request carried {} unexpected descriptor(s)",
                fds.len()
            )),
            _ => None,
        };
        if let Some(reason) = fd_violation {
            drop(fds);
            if !send_response(
                stream,
                &error_response(ERROR_CODE_INVALID_REQUEST, reason),
                None,
            ) {
                break;
            }
            continue;
        }

        let (response, response_fd) = dispatch(daemon, owner, &request, &fds);
        let keep_open = send_response(stream, &response, response_fd.as_ref().map(AsFd::as_fd));
        if !keep_open {
            break;
        }
    }

    // A disconnecting owner must not leak its TUN or routes.
    rollback_owned(&daemon.shared, owner);
}

/// Executes one decoded request and builds its response.
///
/// `response_fd` carries a dup of the TUN descriptor for a
/// successful `OpenTun`; it is sent by the caller and then dropped.
fn dispatch(
    daemon: &NetdDaemon,
    owner: u64,
    request: &NetdRequest,
    fds: &[std::os::fd::OwnedFd],
) -> (NetdResponse, Option<std::os::fd::OwnedFd>) {
    match request {
        NetdRequest::OpenTun { config } => dispatch_open(daemon, owner, config),
        NetdRequest::CloseTun => dispatch_close(daemon, owner),
        NetdRequest::ProtectSocket { fwmark } => {
            let response = dispatch_protect(daemon, *fwmark, fds);
            (response, None)
        }
        NetdRequest::Status => {
            let status = {
                let state = daemon.shared.lock_state();
                match &state.tun {
                    TunState::Empty => NetdStatus::inactive(),
                    TunState::Opening { config, .. } | TunState::Closing { config, .. } => {
                        NetdStatus::from_config(config)
                    }
                    TunState::Active { session, .. } => NetdStatus::from_config(session.config()),
                }
            };
            (NetdResponse::Status { status }, None)
        }
        _ => (
            error_response(
                ERROR_CODE_INVALID_REQUEST,
                "request kind is not supported by this daemon version".to_owned(),
            ),
            None,
        ),
    }
}

/// Handles `OpenTun`: exclusive single active TUN, owned by the
/// requesting connection.
fn dispatch_open(
    daemon: &NetdDaemon,
    owner: u64,
    config: &TunSetupConfig,
) -> (NetdResponse, Option<std::os::fd::OwnedFd>) {
    if let Err(error) = config.validate() {
        let reason = match &error {
            NetdError::InvalidConfig { reason } => reason.clone(),
            other => format!("{other}"),
        };
        return (error_response(ERROR_CODE_INVALID_CONFIG, reason), None);
    }
    // Reserve the slot before any backend side effect. From here
    // the slot is `Opening` until this handler publishes, fails, or
    // rolls back, so concurrent openers are refused before they
    // can create a competing device whose rollback would delete
    // this session's identically-keyed routes.
    {
        let mut state = daemon.shared.lock_state();
        if state.shutting_down {
            return (
                error_response(
                    ERROR_CODE_SHUTTING_DOWN,
                    "daemon is shutting down".to_owned(),
                ),
                None,
            );
        }
        if !matches!(state.tun, TunState::Empty) {
            return (
                error_response(
                    ERROR_CODE_ALREADY_ACTIVE,
                    "a TUN is already active (or opening/closing); close it before opening another"
                        .to_owned(),
                ),
                None,
            );
        }
        state.tun = TunState::Opening {
            owner,
            config: config.clone(),
        };
    }
    let mut session = match daemon.backend.open_tun(config) {
        Ok(session) => session,
        Err(error) => {
            finish_opening(&daemon.shared, owner);
            return (backend_error_response(&error), None);
        }
    };
    // Dup the descriptor for the reply while the session is still
    // local, then publish it under the reservation.
    let reply_fd = match session.tun_fd().try_clone_to_owned() {
        Ok(fd) => fd,
        Err(source) => {
            let error = BackendError::Io { source };
            if let Err(rollback) = session.teardown() {
                warn!(%error, %rollback, "failed to dup TUN descriptor and roll back");
            }
            finish_opening(&daemon.shared, owner);
            return (backend_error_response(&error), None);
        }
    };
    let mut unpublished = Some(session);
    let publish_error = {
        let mut state = daemon.shared.lock_state();
        let reserved = matches!(&state.tun, TunState::Opening { owner: opening_owner, .. } if *opening_owner == owner);
        if reserved && !state.shutting_down {
            // `take` keeps the session available for rollback when
            // publishing is refused below.
            let published = unpublished
                .take()
                .expect("session is present until publish");
            state.tun = TunState::Active {
                owner,
                session: published,
            };
            None
        } else {
            if reserved {
                state.tun = TunState::Empty;
            }
            Some(if state.shutting_down {
                error_response(
                    ERROR_CODE_SHUTTING_DOWN,
                    "daemon is shutting down".to_owned(),
                )
            } else {
                error_response(
                    ERROR_CODE_ALREADY_ACTIVE,
                    "a TUN is already active; close it before opening another".to_owned(),
                )
            })
        }
    };
    if let Some(response) = publish_error {
        // Publishing was refused (shutdown raced the open), so the
        // session is still local: roll it back without ever
        // answering success.
        if let Some(mut session) = unpublished
            && let Err(error) = session.teardown()
        {
            warn!(%error, "failed to roll back unpublished TUN session");
        }
        return (response, None);
    }
    (
        NetdResponse::TunOpened {
            interface_name: config.interface_name.clone(),
        },
        Some(reply_fd),
    )
}

/// Handles `CloseTun`: only the owning connection may close.
///
/// The slot moves to `Closing` before teardown starts and back to
/// `Empty` only after it finishes, so an opener cannot install a
/// new TUN while the old teardown is still deleting routes.
fn dispatch_close(daemon: &NetdDaemon, owner: u64) -> (NetdResponse, Option<std::os::fd::OwnedFd>) {
    {
        let state = daemon.shared.lock_state();
        let refusal = match &state.tun {
            TunState::Empty | TunState::Opening { .. } => Some(error_response(
                ERROR_CODE_NOT_ACTIVE,
                "no TUN is active".to_owned(),
            )),
            TunState::Closing { .. } => Some(error_response(
                ERROR_CODE_ALREADY_ACTIVE,
                "the TUN is already closing".to_owned(),
            )),
            TunState::Active {
                owner: active_owner,
                ..
            } if *active_owner != owner => Some(error_response(
                ERROR_CODE_UNAUTHORIZED,
                "the active TUN is owned by another connection".to_owned(),
            )),
            TunState::Active { .. } => None,
        };
        if let Some(response) = refusal {
            return (response, None);
        }
    }
    let Some((_, mut session)) = begin_teardown(&daemon.shared, Some(owner)) else {
        return (
            error_response(ERROR_CODE_NOT_ACTIVE, "no TUN is active".to_owned()),
            None,
        );
    };
    let response = match session.teardown() {
        Ok(()) => NetdResponse::TunClosed,
        Err(error) => {
            warn!(%error, "TUN teardown reported an error on close_tun");
            backend_error_response(&error)
        }
    };
    finish_teardown(&daemon.shared, owner);
    (response, None)
}

/// Handles `ProtectSocket` with the one descriptor the caller
/// verified is attached.
fn dispatch_protect(
    daemon: &NetdDaemon,
    fwmark: u32,
    fds: &[std::os::fd::OwnedFd],
) -> NetdResponse {
    if fwmark == 0 {
        return error_response(
            ERROR_CODE_INVALID_CONFIG,
            "fwmark must not be zero".to_owned(),
        );
    }
    let Some(fd) = fds.first() else {
        return error_response(
            ERROR_CODE_INVALID_REQUEST,
            "protect_socket carried no descriptor".to_owned(),
        );
    };
    match daemon.backend.protect_socket(fd.as_fd(), fwmark) {
        Ok(()) => NetdResponse::SocketProtected { fwmark },
        Err(error) => backend_error_response(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD_FIXTURE: &str = "root:x:0:0:root:/root:/bin/bash\n\
         baygoosh:x:1000:1000:Bay:/home/baygoosh:/bin/bash\n\
         nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";

    #[test]
    fn passwd_primary_gid_lookup_reads_the_gid_field() {
        assert_eq!(parse_passwd_primary_gid(PASSWD_FIXTURE, 1000), Some(1000));
        assert_eq!(parse_passwd_primary_gid(PASSWD_FIXTURE, 65534), Some(65534));
        assert_eq!(parse_passwd_primary_gid(PASSWD_FIXTURE, 4242), None);
        assert_eq!(parse_passwd_primary_gid("", 1000), None);
        assert_eq!(
            parse_passwd_primary_gid("broken:x:notanumber:1000:::\n", 1000),
            None
        );
    }

    #[test]
    fn socket_gid_resolution_prefers_explicit_then_passwd_then_same_uid() {
        // Explicit gid always wins.
        assert_eq!(
            resolve_socket_gid(1000, Some(2000), 0, PASSWD_FIXTURE)
                .expect("explicit gid should resolve"),
            Some(2000)
        );
        // Passwd primary gid for a foreign allowed uid (root daemon).
        assert_eq!(
            resolve_socket_gid(1000, None, 0, PASSWD_FIXTURE).expect("passwd gid should resolve"),
            Some(1000)
        );
        // Same-uid daemon needs no group at all.
        assert_eq!(
            resolve_socket_gid(1000, None, 1000, "").expect("same uid should resolve"),
            None
        );
        // Foreign uid with no passwd entry and no explicit gid:
        // the client could never connect, so refuse to start.
        let error = resolve_socket_gid(4242, None, 0, PASSWD_FIXTURE)
            .expect_err("unknown foreign uid should be refused");
        assert!(
            matches!(
                error,
                NetdDaemonError::MissingSocketGid { allowed_uid: 4242 }
            ),
            "expected MissingSocketGid, got {error:?}"
        );
    }
}
