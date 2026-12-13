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
//! * `Status` reports the active configuration;
//! * `SetDns` hot-swaps the always-on DNS server's configuration
//!   and upstream path (see below).
//!
//! When configured with [`NetdDaemon::set_dns_hosting`], the daemon
//! also binds a `corsax_dns::DnsServer` at startup — in
//! [`corsax_dns::DnsUpstreamPath::Direct`] mode — and keeps it
//! running across TUN open/close cycles. An authorized client
//! switches it to `Socks5` while the tunnel is up; whenever the TUN
//! is successfully closed or its owning client disconnects
//! (tearing it down), the daemon automatically reverts the path
//! to `Direct`, so system DNS never deadlocks on a closed SOCKS5
//! port. Direct upstream DNS sockets are stamped with the active
//! TUN's `fwmark` through a [`corsax_dns::SocketHook`] while the
//! TUN captures the default route, keeping lookups out of the
//! tunnel. (`QUIC`/`DoQ` upstream sockets are owned by `quinn` inside
//! `corsax-dns` and never pass through that hook, so `DoQ` lookups
//! cannot be marked this way.)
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

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use corsax_dns::{
    DnsConfig, DnsError, DnsMode, DnsRoutingState, DnsServer, DnsServerHandle, DnsServerOptions,
    SocketHook,
};
use corsax_net::{
    DnsUpstreamPath as NetdDnsUpstreamPath, ERROR_CODE_ALREADY_ACTIVE, ERROR_CODE_BACKEND_ERROR,
    ERROR_CODE_DNS_IN_USE, ERROR_CODE_DNS_NOT_ENABLED, ERROR_CODE_INVALID_CONFIG,
    ERROR_CODE_INVALID_REQUEST, ERROR_CODE_NOT_ACTIVE, ERROR_CODE_SHUTTING_DOWN,
    ERROR_CODE_UNAUTHORIZED, NetdDnsStatus, NetdError, NetdRequest, NetdResponse, NetdStatus,
    TunSetupConfig, decode_frame, encode_frame, recv_message, send_message,
};
use thiserror::Error;
use tokio::net::UnixListener;
use tokio::net::{TcpSocket, UdpSocket};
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
/// How often the accept loop wakes just to check whether the
/// hosted DNS server task has ended unexpectedly.
const DNS_LIVENESS_POLL_INTERVAL: Duration = Duration::from_secs(1);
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
    /// The DNS config file could not be read.
    #[error("failed to read DNS config file {path}: {source}")]
    DnsConfigRead {
        /// File that was read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The DNS config file did not contain a valid `DnsConfig`.
    #[error("failed to parse DNS config file {path}: {source}")]
    DnsConfigParse {
        /// File that was parsed.
        path: PathBuf,
        /// JSON error.
        #[source]
        source: serde_json::Error,
    },
    /// The hosted DNS server could not bind its listener.
    #[error("failed to start hosted DNS server on {addr}: {source}")]
    DnsBind {
        /// Address the DNS server was asked to bind.
        addr: SocketAddr,
        /// Why binding or initial validation failed.
        #[source]
        source: DnsError,
    },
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
    /// Connection that last applied a `Socks5` DNS upstream path,
    /// if the current path is `Socks5`. Its disconnect reverts the
    /// path to `Direct`, exactly like a TUN-owner disconnect.
    dns_socks_owner: Option<u64>,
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
    /// Handle of the hosted DNS server, once bound at startup;
    /// `None` when DNS hosting is disabled (or not yet bound).
    dns_handle: Mutex<Option<DnsServerHandle>>,
    /// `fwmark` the DNS socket hook stamps on upstream sockets:
    /// the active TUN's mark while it captures the default route,
    /// and `0` (no marking) otherwise.
    dns_fwmark: Arc<AtomicU32>,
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

impl SharedState {
    fn lock_dns_handle(&self) -> std::sync::MutexGuard<'_, Option<DnsServerHandle>> {
        self.dns_handle
            .lock()
            .expect("netd DNS handle lock poisoned")
    }

    /// Returns the hosted DNS handle, if DNS hosting is bound.
    fn dns_handle(&self) -> Option<DnsServerHandle> {
        self.lock_dns_handle().clone()
    }
}

/// [`SocketHook`] stamping the active TUN's `fwmark` on upstream
/// DNS sockets, so `Direct` lookups bypass the TUN through the
/// preserved-default table instead of looping into it.
///
/// The mark comes from a shared cell the daemon updates on TUN
/// publish/teardown: zero while no TUN captures the default route
/// (marking is then unnecessary and the hook is a no-op), the
/// TUN's `fwmark` otherwise. Application goes through the TUN
/// backend's `protect_socket`, so production gets a real
/// `setsockopt(SO_MARK)` and the mock backend records the mark
/// without privilege. The hook also fires for the (loopback)
/// SOCKS5 proxy socket; the local routing table precedes the
/// fwmark rule for loopback destinations, so marking it is
/// harmless. It never fires for `DoQ`: `QUIC` sockets are owned by
/// `quinn` inside `corsax-dns`, so `DoQ` lookups stay unmarked
/// (protect them at the routing layer instead).
#[derive(Clone)]
struct FwmarkSocketHook {
    /// Backend applying the mark.
    backend: Arc<dyn TunBackend>,
    /// Active `fwmark` cell (0 = inactive).
    fwmark: Arc<AtomicU32>,
}

impl FwmarkSocketHook {
    /// Stamps the active mark on `fd`, when one is active.
    ///
    /// # Errors
    ///
    /// Returns an I/O error wrapping the backend's refusal; the
    /// DNS server then fails the upstream attempt closed rather
    /// than sending over an unprotected socket.
    fn apply_mark(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        let fwmark = self.fwmark.load(Ordering::SeqCst);
        if fwmark == 0 {
            return Ok(());
        }
        self.backend
            .protect_socket(fd, fwmark)
            .map_err(io::Error::other)
    }
}

impl fmt::Debug for FwmarkSocketHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FwmarkSocketHook")
            .field("fwmark", &self.fwmark.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl SocketHook for FwmarkSocketHook {
    fn on_udp_socket(&self, socket: &UdpSocket) -> io::Result<()> {
        self.apply_mark(socket.as_fd())
    }

    fn on_tcp_socket(&self, socket: &TcpSocket) -> io::Result<()> {
        self.apply_mark(socket.as_fd())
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

/// Requested always-on DNS hosting, applied when [`NetdDaemon::run`]
/// binds the DNS server before its first accept.
#[derive(Debug)]
struct DnsHosting {
    /// Addresses to bind the DNS server on (UDP and TCP each).
    listen_addrs: Vec<SocketAddr>,
    /// Initial resolver configuration, applied over `Direct`.
    config: DnsConfig,
    /// Server options (ports, timeouts, optional socket hook). When
    /// no hook is supplied the daemon installs its fwmark hook.
    options: DnsServerOptions,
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
    dns_hosting: Option<DnsHosting>,
}

impl std::fmt::Debug for NetdDaemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetdDaemon")
            .field("socket_path", &self.socket_path)
            .field("allowed_uid", &self.allowed_uid)
            .field("allowed_gid", &self.allowed_gid)
            .field("socket_mode", &self.socket_mode)
            .field("dns_hosting", &self.dns_hosting)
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
            dns_hosting: None,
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

    /// Requests always-on DNS hosting: when [`NetdDaemon::run`]
    /// starts, it binds a DNS server on `listen_addr` with
    /// `config` over the `Direct` upstream path and keeps it
    /// running across TUN open/close cycles. `SetDns` requests
    /// later hot-swap the config and path. Without this call (the
    /// default, and the behavior of existing invocations) DNS
    /// hosting stays disabled and `SetDns` is refused with
    /// `dns_not_enabled`.
    ///
    /// `options` carries the server ports and timeouts; production
    /// callers pass [`DnsServerOptions::default`] (plain DNS on
    /// port 53). When `options.socket_hook` is `None`, the daemon
    /// installs its fwmark hook, which stamps the active TUN's
    /// `fwmark` on upstream sockets while the TUN captures the
    /// default route. A caller-supplied hook replaces it entirely.
    ///
    /// Binding a privileged port (below 1024) additionally needs
    /// `CAP_NET_BIND_SERVICE`; see
    /// `contrib/systemd/corsax-netd.service`.
    pub fn set_dns_hosting(
        &mut self,
        listen_addr: SocketAddr,
        config: DnsConfig,
        options: DnsServerOptions,
    ) {
        self.set_dns_hosting_addrs([listen_addr], config, options);
    }

    /// Like [`NetdDaemon::set_dns_hosting`], but binds every address
    /// in `listen_addrs` (for example loopback on both IPv4 and
    /// IPv6: `127.0.0.1:53` and `[::1]:53`).
    ///
    /// Every listener shares one routing state and one response
    /// cache: a `SetDns` hot-swap applies to all of them at once.
    /// The first address is the one reported as the primary
    /// `listen_addr` in `Status`; when more than one is bound the
    /// snapshot also carries the full list.
    ///
    /// An empty `listen_addrs` disables DNS hosting entirely (the
    /// same state as never calling this), mirroring the CLI, where
    /// omitting every `--dns-listen` leaves hosting off.
    pub fn set_dns_hosting_addrs(
        &mut self,
        listen_addrs: impl IntoIterator<Item = SocketAddr>,
        config: DnsConfig,
        options: DnsServerOptions,
    ) {
        let listen_addrs: Vec<SocketAddr> = listen_addrs.into_iter().collect();
        if listen_addrs.is_empty() {
            warn!("set_dns_hosting_addrs called with no listen addresses; DNS hosting disabled");
            self.dns_hosting = None;
            return;
        }
        self.dns_hosting = Some(DnsHosting {
            listen_addrs,
            config,
            options,
        });
    }

    /// Returns the first requested DNS listen address, if DNS
    /// hosting was enabled with [`NetdDaemon::set_dns_hosting`] or
    /// [`NetdDaemon::set_dns_hosting_addrs`]. The address a `0`
    /// port was actually bound to is reported by `Status` once the
    /// daemon is running.
    #[must_use]
    pub fn dns_listen_addr(&self) -> Option<SocketAddr> {
        self.dns_listen_addrs()
            .and_then(|addrs| addrs.first().copied())
    }

    /// Returns every requested DNS listen address, if DNS hosting
    /// was enabled.
    #[must_use]
    pub fn dns_listen_addrs(&self) -> Option<&[SocketAddr]> {
        self.dns_hosting
            .as_ref()
            .map(|hosting| hosting.listen_addrs.as_slice())
    }

    /// Returns a snapshot of the hosted DNS server's current
    /// state, for `Status` responses.
    fn dns_status_snapshot(&self) -> Option<NetdDnsStatus> {
        self.shared.dns_handle().map(|handle| {
            // One watch snapshot for both fields: separate
            // `config()`/`upstream_path()` borrows could pair a
            // config with a path that never coexisted.
            let state = handle.state();
            let mut status = NetdDnsStatus::new(
                handle.local_addr(),
                state.config,
                backend_path_to_wire(state.upstream_path),
            );
            let addrs = handle.local_addrs();
            if addrs.len() > 1 {
                status = status.with_listen_addrs(addrs.to_vec());
            }
            status
        })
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
    /// chmodded, or when DNS hosting was requested but the DNS
    /// server cannot bind or its initial config is invalid.
    /// Per-connection failures are logged and answered to the
    /// peer; they do not fail the daemon.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<(), NetdDaemonError> {
        let daemon = Arc::new(self);

        // Bind hosted DNS before the control socket: a daemon
        // that cannot start DNS (bad address, invalid initial
        // config) must fail loudly instead of serving TUN
        // requests with no resolver behind them. The server then
        // runs for the daemon's whole lifetime, across TUN
        // open/close cycles, in Direct mode until SetDns says
        // otherwise.
        let (mut dns_shutdown_tx, mut dns_task) = start_dns_hosting(&daemon).await?;

        let (listener, identity) = match bind_listener(&daemon) {
            Ok(bound) => bound,
            Err(error) => {
                // Nothing was served yet, but the DNS server is
                // already bound and running: stop it before
                // reporting the startup failure.
                stop_dns_server(&mut dns_shutdown_tx, &mut dns_task).await;
                return Err(error);
            }
        };

        let mut handlers = tokio::task::JoinSet::new();
        loop {
            if *shutdown.borrow() {
                break;
            }
            reap_finished_dns_server(&daemon, &mut dns_shutdown_tx, &mut dns_task).await;
            tokio::select! {
                // `changed()` (unlike `wait_for`) yields no lock
                // guard, keeping this future `Send` for `tokio::spawn`.
                // A dropped sender also lands here, which the same
                // shutdown path handles.
                _changed = shutdown.changed() => {
                    debug!("netd shutdown requested");
                    break;
                }
                // Periodic wake-up so the liveness check above
                // runs even on an otherwise idle daemon.
                _tick = tokio::time::sleep(DNS_LIVENESS_POLL_INTERVAL) => {}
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
        // Handlers are joined (or detached past their bound — a
        // detached handler's late SetDns then fails against the
        // stopped server): stop the hosted DNS server and await
        // it, so its listeners are released before `run` returns.
        stop_dns_server(&mut dns_shutdown_tx, &mut dns_task).await;
        drop(listener);
        remove_socket_file(&daemon.socket_path, Some(identity));
        info!("corsax-netd stopped");
        Ok(())
    }
}

/// Converts a wire upstream path into the DNS server's path type.
///
/// Everything that is not `Socks5` — `Direct`, plus any unknown
/// future wire variant (which a current client cannot produce:
/// serde rejects unknown tags first) — falls back to the
/// always-safe direct path rather than guessing.
fn wire_path_to_backend(path: NetdDnsUpstreamPath) -> corsax_dns::DnsUpstreamPath {
    match path {
        NetdDnsUpstreamPath::Socks5(addr) => corsax_dns::DnsUpstreamPath::Socks5(addr),
        _ => corsax_dns::DnsUpstreamPath::Direct,
    }
}

/// Converts the DNS server's path type into its wire mirror.
///
/// A future backend path with no wire representation is reported
/// as `Direct`; current backends have no such path.
fn backend_path_to_wire(path: corsax_dns::DnsUpstreamPath) -> NetdDnsUpstreamPath {
    match path {
        corsax_dns::DnsUpstreamPath::Socks5(addr) => NetdDnsUpstreamPath::Socks5(addr),
        _ => NetdDnsUpstreamPath::Direct,
    }
}

/// Signals the hosted DNS server (if running) to shut down and
/// awaits its task, bounded by [`HANDLER_JOIN_TIMEOUT`]; failures
/// are logged, never propagated, because callers are already on
/// shutdown or startup-failure paths.
async fn stop_dns_server(
    shutdown_tx: &mut Option<watch::Sender<bool>>,
    task: &mut Option<tokio::task::JoinHandle<Result<(), DnsError>>>,
) {
    if let Some(shutdown_tx) = shutdown_tx.take()
        && let Err(error) = shutdown_tx.send(true)
    {
        debug!(%error, "hosted DNS server was already stopping");
    }
    if let Some(task) = task.take() {
        match tokio::time::timeout(HANDLER_JOIN_TIMEOUT, task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => {
                warn!(%error, "hosted DNS server stopped with an error");
            }
            Ok(Err(error)) => {
                warn!(%error, "hosted DNS server task failed to join");
            }
            Err(_elapsed) => {
                warn!("timed out waiting for hosted DNS server to stop; detaching it");
            }
        }
    }
}

/// Reaps the hosted DNS server task if it ended unexpectedly
/// while the daemon keeps serving: logs loudly, clears the
/// recorded handle so `Status` stops reporting the dead server
/// as live, and awaits the task so its outcome is logged. A
/// no-op while the task is still running (or absent).
async fn reap_finished_dns_server(
    daemon: &NetdDaemon,
    shutdown_tx: &mut Option<watch::Sender<bool>>,
    task: &mut Option<tokio::task::JoinHandle<Result<(), DnsError>>>,
) {
    if task
        .as_ref()
        .is_some_and(tokio::task::JoinHandle::is_finished)
    {
        error!("hosted DNS server ended unexpectedly; clearing its handle");
        *daemon.shared.lock_dns_handle() = None;
        stop_dns_server(shutdown_tx, task).await;
    }
}

/// Binds the hosted DNS server (when requested) in `Direct` mode
/// with the initial config, records its handle for handlers, and
/// spawns its run task, returning the shutdown sender and task
/// for [`stop_dns_server`]. With DNS hosting disabled both are
/// `None`.
///
/// # Errors
///
/// Returns [`NetdDaemonError::DnsBind`] when the listener cannot
/// be bound or the initial config fails the DNS server's
/// validation.
async fn start_dns_hosting(
    daemon: &NetdDaemon,
) -> Result<
    (
        Option<watch::Sender<bool>>,
        Option<tokio::task::JoinHandle<Result<(), DnsError>>>,
    ),
    NetdDaemonError,
> {
    let Some(hosting) = &daemon.dns_hosting else {
        return Ok((None, None));
    };
    // `set_dns_hosting_addrs` never stores an empty list, but stay
    // total here regardless: hosting with no listener is disabled.
    let Some(first_listen_addr) = hosting.listen_addrs.first().copied() else {
        return Ok((None, None));
    };
    for listen_addr in &hosting.listen_addrs {
        if !listen_addr.ip().is_loopback() {
            warn!(
                dns_listen = %listen_addr,
                "hosting DNS on a non-loopback address exposes an unauthenticated DNS forwarder there"
            );
        }
    }
    let mut options = hosting.options.clone();
    if options.socket_hook.is_none() {
        options.socket_hook = Some(Arc::new(FwmarkSocketHook {
            backend: Arc::clone(&daemon.backend),
            fwmark: Arc::clone(&daemon.shared.dns_fwmark),
        }));
    } else {
        warn!(
            "a caller-supplied DNS socket hook replaces the daemon's fwmark hook; \
             Direct upstream DNS sockets will not be SO_MARKed for loop prevention"
        );
    }
    let server = DnsServer::bind_all(
        hosting.listen_addrs.iter().copied(),
        DnsRoutingState::new(hosting.config.clone(), corsax_dns::DnsUpstreamPath::Direct),
        options,
    )
    .await
    .map_err(|source| {
        // Report the address that actually failed to bind; validation
        // failures carry no address, so name the first requested one.
        let addr = match &source {
            DnsError::Bind { addr, .. } => *addr,
            _ => first_listen_addr,
        };
        NetdDaemonError::DnsBind { addr, source }
    })?;
    let handle = server.handle();
    info!(
        dns_listen = %handle.local_addr(),
        dns_listen_addrs = ?handle.local_addrs(),
        "corsax-netd hosted DNS listening in Direct mode"
    );
    *daemon.shared.lock_dns_handle() = Some(handle);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(server.run(shutdown_rx));
    Ok((Some(shutdown_tx), Some(task)))
}

/// Returns the safe default DNS configuration used when
/// `--dns-listen` is given without `--dns-config`: plain DNS over
/// the `nameserver` addresses from `/etc/resolv.conf` when that
/// file yields any, falling back to Cloudflare's and Google's
/// public resolvers. The result always binds successfully, unlike
/// the domain default (`System` mode), which the DNS server
/// rejects by design.
#[must_use]
pub fn default_dns_config() -> DnsConfig {
    let contents = std::fs::read_to_string("/etc/resolv.conf").ok();
    dns_config_from_resolv_conf(contents.as_deref())
}

/// Builds the default config from optional `resolv.conf` contents;
/// see [`default_dns_config`].
fn dns_config_from_resolv_conf(resolv_conf: Option<&str>) -> DnsConfig {
    let servers = resolv_conf
        .map(parse_resolv_conf_nameservers)
        .filter(|servers| !servers.is_empty())
        .unwrap_or_else(|| {
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            ]
        });
    let mut config = DnsConfig::default();
    config.mode = DnsMode::Plain;
    config.servers = servers;
    config
}

/// Parses `nameserver` addresses from `resolv.conf` contents, in
/// order, with duplicates removed. Comments (`#` and `;`) and all
/// other directives are ignored; unparsable values are skipped.
fn parse_resolv_conf_nameservers(contents: &str) -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = Vec::new();
    for line in contents.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default().trim();
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        if let Some(value) = fields.next()
            && let Ok(addr) = value.parse::<IpAddr>()
            && !servers.contains(&addr)
        {
            servers.push(addr);
        }
    }
    servers
}

/// Loads a [`DnsConfig`] from the JSON file at `path` (the
/// `--dns-config` file format).
///
/// Unknown JSON fields are ignored (`DnsConfig` does not deny
/// them): a misspelled field name therefore fails only when the
/// resulting config is unusable (for example no servers), not at
/// parse time. Double-check field names against `DnsConfig`
/// (`mode`, `servers`, `endpoint`, `enable_ipv6`) when a file
/// behaves unexpectedly.
///
/// # Errors
///
/// Returns [`NetdDaemonError::DnsConfigRead`] when the file cannot
/// be read and [`NetdDaemonError::DnsConfigParse`] when its
/// contents are not a valid `DnsConfig`. Semantic validity (for
/// example no usable servers) is checked when the DNS server
/// binds.
pub fn load_dns_config_file(path: impl AsRef<Path>) -> Result<DnsConfig, NetdDaemonError> {
    let path = path.as_ref();
    let contents =
        std::fs::read_to_string(path).map_err(|source| NetdDaemonError::DnsConfigRead {
            path: path.to_path_buf(),
            source,
        })?;
    serde_json::from_str(&contents).map_err(|source| NetdDaemonError::DnsConfigParse {
        path: path.to_path_buf(),
        source,
    })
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

/// Clears the fwmark cell the DNS socket hook reads, so upstream
/// DNS sockets stop being marked (no TUN captures traffic anymore).
fn clear_dns_fwmark(shared: &SharedState) {
    shared.dns_fwmark.store(0, Ordering::SeqCst);
}

/// Reverts the hosted DNS server's upstream path to `Direct` and
/// forgets which connection applied a `Socks5` path.
///
/// This is the safety fallback that keeps system DNS from
/// deadlocking on a closed SOCKS5 port: it runs whenever the TUN
/// is torn down (close, owner disconnect), because the exit proxy
/// the path points at usually dies with the tunnel. The resolver
/// config is kept — only the path reverts. A failed revert (the
/// just-applied config somehow no longer validates over `Direct`)
/// is logged loudly rather than propagated: the previous path
/// stays in effect and `Status` keeps reporting it truthfully.
///
/// The caller must hold the state lock: clearing the Socks5-owner
/// record and publishing `Direct` are then atomic against
/// `SetDns` (which takes the same lock across its update), so a
/// `Socks5` applied concurrently with a teardown can neither land
/// after the revert (aiming DNS at a dead proxy) nor leave a stale
/// owner record against a `Direct` path. Lock order is state →
/// DNS update lock; no path takes them in reverse.
fn revert_dns_to_direct_locked(shared: &SharedState, state: &mut DaemonState) {
    state.dns_socks_owner = None;
    let Some(handle) = shared.dns_handle() else {
        return;
    };
    if matches!(handle.upstream_path(), corsax_dns::DnsUpstreamPath::Direct) {
        return;
    }
    match handle.set_upstream_path(corsax_dns::DnsUpstreamPath::Direct) {
        Ok(()) => info!("hosted DNS upstream reverted to Direct after TUN teardown"),
        Err(error) => {
            warn!(%error, "failed to revert hosted DNS upstream to Direct after TUN teardown");
        }
    }
}

/// Reverts the hosted path to `Direct`; see
/// [`revert_dns_to_direct_locked`].
fn revert_dns_to_direct(shared: &SharedState) {
    let mut state = shared.lock_state();
    revert_dns_to_direct_locked(shared, &mut state);
}

/// Reverts the hosted path to `Direct` when `owner` was the
/// connection that applied the current `Socks5` path (its
/// disconnect may have taken the proxy down). The check and the
/// revert happen under one state-lock hold.
fn revert_dns_for_socks_owner(shared: &SharedState, owner: u64) {
    let mut state = shared.lock_state();
    if state.dns_socks_owner == Some(owner) {
        revert_dns_to_direct_locked(shared, &mut state);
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
    match begin_teardown(shared, None) {
        Some((owner, mut session)) => {
            if let Err(error) = session.teardown() {
                warn!(%error, "failed to roll back active TUN during cleanup");
            }
            // Teardown first (routes stay live while they are
            // being removed), then stop marking and revert DNS,
            // and only then free the slot: an opener can never
            // publish into the window and have its mark stomped.
            clear_dns_fwmark(shared);
            revert_dns_to_direct(shared);
            finish_teardown(shared, owner);
        }
        None => clear_dns_fwmark(shared),
    }
}

/// Tears down the active session only when `owner` owns it,
/// returning whether a session was taken (torn down above).
fn rollback_owned(shared: &SharedState, owner: u64) -> bool {
    let Some((_, mut session)) = begin_teardown(shared, Some(owner)) else {
        return false;
    };
    let torn_down = match session.teardown() {
        Ok(()) => true,
        Err(error) => {
            warn!(%error, "failed to roll back TUN after client disconnect");
            false
        }
    };
    if torn_down {
        // Still `Closing`, so no new TUN can publish yet: stop
        // marking and revert DNS before the slot is freed.
        clear_dns_fwmark(shared);
        revert_dns_to_direct(shared);
    }
    finish_teardown(shared, owner);
    true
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
    // `rollback_owned` already cleared the fwmark and reverted
    // DNS when it tore the TUN down (see `revert_dns_to_direct`).
    let was_tun_owner = rollback_owned(&daemon.shared, owner);
    if !was_tun_owner {
        // No TUN was ours to tear down, but this connection may
        // have been the one that pointed DNS at its SOCKS5 proxy:
        // going away may have taken that proxy down with it.
        revert_dns_for_socks_owner(&daemon.shared, owner);
    }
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
            let status = status.with_dns(daemon.dns_status_snapshot());
            (NetdResponse::Status { status }, None)
        }
        NetdRequest::SetDns {
            config,
            upstream_path,
        } => (
            dispatch_set_dns(daemon, owner, config, *upstream_path),
            None,
        ),
        _ => (
            error_response(
                ERROR_CODE_INVALID_REQUEST,
                "request kind is not supported by this daemon version".to_owned(),
            ),
            None,
        ),
    }
}

/// Arms the DNS socket hook for a TUN being published as active:
/// while the TUN captures the default route, its `fwmark` is what
/// the hook stamps on Direct upstream DNS sockets so they bypass
/// the tunnel. Called with the state lock held, in the same hold
/// that publishes the TUN, so a Direct query arriving right after
/// publish is already marked (never sent unmarked into the
/// just-installed tunnel) and a shutdown rollback intervening
/// afterwards clears it again. A TUN that does not capture the
/// default route installs no fwmark rule, so its mark is 0.
fn arm_dns_fwmark(daemon: &NetdDaemon, config: &TunSetupConfig) {
    daemon.shared.dns_fwmark.store(
        if config.install_default_route {
            config.fwmark
        } else {
            0
        },
        Ordering::SeqCst,
    );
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
            // Arm the DNS socket hook in the same lock hold that
            // publishes the TUN (see `arm_dns_fwmark`).
            arm_dns_fwmark(daemon, config);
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
    let mut torn_down = false;
    let response = match session.teardown() {
        Ok(()) => {
            torn_down = true;
            NetdResponse::TunClosed
        }
        Err(error) => {
            warn!(%error, "TUN teardown reported an error on close_tun");
            backend_error_response(&error)
        }
    };
    if torn_down {
        // The tunnel (and usually the exit proxy behind it) is
        // gone: stop marking DNS sockets and point DNS back at
        // the direct path before answering, so a resolver query
        // racing this response never hits a dead SOCKS5 port.
        // This happens while the slot is still `Closing`, so a
        // new `OpenTun` cannot publish (and arm its own mark)
        // into the window and then be stomped by this handler.
        clear_dns_fwmark(&daemon.shared);
        revert_dns_to_direct(&daemon.shared);
    }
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

/// Handles `SetDns`: atomically applies a resolver config and an
/// upstream path to the hosted DNS server, which was validated at
/// its peer-credential check before dispatch (the same
/// `SO_PEERCRED` authorization as `OpenTun`/`CloseTun`).
///
/// A rejected config (the DNS server's own validation: `System`
/// mode, no usable servers, a mode the path cannot carry) leaves
/// the running configuration untouched and answers
/// `invalid_config`. A `Socks5` path is owned by the client that
/// applied it: until that connection's TUN closes, another client's
/// `SetDns` is refused with `dns_in_use` — letting it through would
/// re-point the incumbent's hosted DNS (and the newcomer's rollback
/// would then leave the incumbent egressing directly past its
/// still-armed fwmark bypass). The applying connection is remembered
/// while the path is `Socks5` so its disconnect can revert the path
/// (see [`revert_dns_to_direct`]).
fn dispatch_set_dns(
    daemon: &NetdDaemon,
    owner: u64,
    config: &DnsConfig,
    upstream_path: NetdDnsUpstreamPath,
) -> NetdResponse {
    // The state guard is held across the update and the owner
    // bookkeeping: a concurrent TUN-teardown revert (which takes
    // the same lock in `revert_dns_to_direct_locked`) can then
    // neither be overwritten by this update nor leave a stale
    // owner record behind. Early returns drop the guard.
    let mut state = daemon.shared.lock_state();
    if state.shutting_down {
        return error_response(
            ERROR_CODE_SHUTTING_DOWN,
            "daemon is shutting down".to_owned(),
        );
    }
    let Some(handle) = daemon.shared.dns_handle() else {
        // Hosting asked for but no live handle: the DNS task
        // ended and was reaped (handlers only run after a
        // successful bind). Hosting never requested is the
        // operator-facing `dns_not_enabled`.
        return if daemon.dns_hosting.is_some() {
            error_response(
                ERROR_CODE_BACKEND_ERROR,
                "hosted DNS server is no longer running".to_owned(),
            )
        } else {
            error_response(
                ERROR_CODE_DNS_NOT_ENABLED,
                "DNS hosting is not enabled on this daemon (start it with --dns-listen)".to_owned(),
            )
        };
    };
    // Checked before `handle.update_state`, under the same state
    // lock that records the owner, so a concurrent `SetDns` cannot
    // interleave between the check and the assignment. Placed after
    // the handle check so a dead DNS server reports as such rather
    // than as contention.
    if matches!(upstream_path, NetdDnsUpstreamPath::Socks5(_))
        && let Some(current_owner) = state.dns_socks_owner
        && current_owner != owner
    {
        return error_response(
            ERROR_CODE_DNS_IN_USE,
            "hosted DNS is already tunnelled by another corsax-netd client; \
             close that TUN (and its up session) before re-pointing DNS"
                .to_owned(),
        );
    }
    let new_state = DnsRoutingState::new(config.clone(), wire_path_to_backend(upstream_path));
    if let Err(error) = handle.update_state(new_state) {
        return if matches!(error, DnsError::RoutingChannelClosed) {
            error_response(
                ERROR_CODE_BACKEND_ERROR,
                format!("hosted DNS server is no longer running: {error}"),
            )
        } else {
            error_response(
                ERROR_CODE_INVALID_CONFIG,
                format!("invalid DNS configuration: {error}"),
            )
        };
    }
    state.dns_socks_owner = match upstream_path {
        NetdDnsUpstreamPath::Socks5(_) => Some(owner),
        _ => None,
    };
    // One snapshot for the reply (see `dns_status_snapshot`): the
    // client strict-matches both fields against its request.
    let applied = handle.state();
    NetdResponse::DnsUpdated {
        config: applied.config,
        upstream_path: backend_path_to_wire(applied.upstream_path),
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

    #[test]
    fn resolv_conf_nameservers_are_parsed_in_order_with_dedup() {
        let contents = "\
            # a comment\n\
            nameserver 192.0.2.53\n\
            search example.test\n\
            nameserver 2606:4700:4700::1111 # trailing comment\n\
            nameserver 192.0.2.53\n\
            nameserver not-an-ip\n\
            options edns0 ; semicolon comment\n\
            ;full-line semicolon comment\n\
            nameserver\n";
        assert_eq!(
            parse_resolv_conf_nameservers(contents),
            vec![
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
                IpAddr::V6(std::net::Ipv6Addr::new(
                    0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111
                )),
            ]
        );
        assert_eq!(parse_resolv_conf_nameservers(""), Vec::<IpAddr>::new());
        assert_eq!(
            parse_resolv_conf_nameservers("search x.test\n"),
            Vec::<IpAddr>::new()
        );
    }

    #[test]
    fn default_dns_config_uses_resolv_conf_then_public_fallback() {
        let from_file = dns_config_from_resolv_conf(Some("nameserver 192.0.2.53\n"));
        assert_eq!(from_file.mode, DnsMode::Plain);
        assert_eq!(
            from_file.servers,
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]
        );
        assert!(from_file.enable_ipv6);

        for contents in [None, Some(""), Some("search only.test\n")] {
            let fallback = dns_config_from_resolv_conf(contents);
            assert_eq!(fallback.mode, DnsMode::Plain);
            assert_eq!(
                fallback.servers,
                vec![
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                ],
                "contents {contents:?} should fall back to public resolvers"
            );
        }
    }

    #[test]
    fn dns_upstream_path_conversions_round_trip() {
        let socks: SocketAddr = "127.0.0.1:1080".parse().expect("addr parses");
        assert_eq!(
            wire_path_to_backend(NetdDnsUpstreamPath::Direct),
            corsax_dns::DnsUpstreamPath::Direct
        );
        assert_eq!(
            wire_path_to_backend(NetdDnsUpstreamPath::Socks5(socks)),
            corsax_dns::DnsUpstreamPath::Socks5(socks)
        );
        assert_eq!(
            backend_path_to_wire(corsax_dns::DnsUpstreamPath::Direct),
            NetdDnsUpstreamPath::Direct
        );
        assert_eq!(
            backend_path_to_wire(corsax_dns::DnsUpstreamPath::Socks5(socks)),
            NetdDnsUpstreamPath::Socks5(socks)
        );
    }

    /// Counter keeping temporary DNS-config files unique.
    static DNS_CONFIG_COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    #[test]
    fn load_dns_config_file_reads_valid_json_and_reports_bad_files() {
        let ordinal = DNS_CONFIG_COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "corsax-netd-dns-config-{}-{ordinal}.json",
            std::process::id()
        ));
        let write = |contents: &str| {
            std::fs::write(&path, contents).expect("dns config fixture should write");
        };

        write(r#"{"mode":"plain","servers":["192.0.2.53"],"endpoint":null,"enable_ipv6":false}"#);
        let config = load_dns_config_file(&path).expect("valid dns config should load");
        assert_eq!(config.mode, DnsMode::Plain);
        assert_eq!(
            config.servers,
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]
        );
        assert!(!config.enable_ipv6);

        write("this is not json");
        let error = load_dns_config_file(&path).expect_err("garbage should be a parse error");
        assert!(
            matches!(error, NetdDaemonError::DnsConfigParse { .. }),
            "expected DnsConfigParse, got {error:?}"
        );

        let missing = path.with_extension("missing.json");
        let error =
            load_dns_config_file(&missing).expect_err("missing file should be a read error");
        assert!(
            matches!(error, NetdDaemonError::DnsConfigRead { .. }),
            "expected DnsConfigRead, got {error:?}"
        );

        match std::fs::remove_file(&path) {
            Ok(()) | Err(_) => {}
        }
    }
}
