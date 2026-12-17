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

mod auth;
mod dispatch;
mod dns_host;
mod rollback;
mod state;

pub use dns_host::{default_dns_config, load_dns_config_file};

use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use corsax_dns::{DnsConfig, DnsError, DnsServerOptions};
use corsax_net::NetdDnsStatus;
use thiserror::Error;
use tokio::net::UnixListener;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::backend::{BackendError, LinuxBackend, MockBackend, TunBackend};

use dispatch::handle_connection;
use dns_host::{
    DnsHosting, backend_path_to_wire, reap_finished_dns_server, start_dns_hosting, stop_dns_server,
};
use rollback::rollback_active;
use state::SharedState;

/// Default mode of the daemon socket: owner and group read/write.
///
/// The group write bit matters when the daemon runs as root for a
/// desktop user in its own group: that user must be able to
/// `connect` to the socket, while `SO_PEERCRED` (not the file mode)
/// is what actually authorizes requests.
pub const DEFAULT_SOCKET_MODE: u32 = 0o660;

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
pub(super) const HANDLER_JOIN_TIMEOUT: Duration = Duration::from_secs(15);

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
    #[error(
        "failed to chgrp netd socket {path} to gid {gid}: {source} (under systemd, CAP_CHOWN must be in AmbientCapabilities and CapabilityBoundingSet)"
    )]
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
    /// `CAP_NET_BIND_SERVICE`, and the startup socket `chgrp` needs
    /// `CAP_CHOWN` (a systemd bounding set strips it even from
    /// root, which is a startup `EPERM`, not a degraded socket);
    /// see `contrib/systemd/corsax-netd.service`.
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
    /// Starting as root under systemd needs `CAP_CHOWN` in the
    /// unit's capability sets: the socket is `chgrp`ed to the
    /// allowed user's primary gid here, and a bounding set
    /// without it makes that fail with `EPERM` even for root (a
    /// startup error, not a degraded socket). See
    /// `contrib/systemd/corsax-netd.service`.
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
    fn packaged_unit_grants_the_capabilities_the_daemon_needs() {
        // Regression: the unit's CapabilityBoundingSet dropped
        // CAP_CHOWN, so the root daemon died at startup with EPERM
        // chgrp'ing the control socket and crash-looped; the GUI
        // toggle then (correctly) reverted to inactive and neither
        // DNS listener ever stayed up, with or without the VPN.
        //
        // Assertions are section-aware and ignore comments, so a
        // commented-out or wrong-section line cannot false-pass,
        // and capability lists compare token-wise.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contrib/systemd/corsax-netd.service");
        let unit = std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!("packaged unit readable at {}: {error}", path.display())
        });

        // Non-comment lines with backslash continuations joined.
        let mut logical: Vec<String> = Vec::new();
        for raw in unit.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(last) = logical.last_mut()
                && let Some(stripped) = last.strip_suffix('\\')
            {
                let prefix = stripped.to_owned();
                *last = format!("{prefix} {line}");
            } else {
                logical.push(line.to_owned());
            }
        }

        let expected_caps = ["CAP_CHOWN", "CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE"];
        let mut section = "";
        let mut interval = false;
        let mut burst = false;
        let mut ambient = false;
        let mut bounding = false;
        let mut exec_start = String::new();
        for line in &logical {
            if line.starts_with('[') {
                section = line.trim_matches(|c| c == '[' || c == ']');
                continue;
            }
            match (section, line.as_str()) {
                ("Unit", "StartLimitIntervalSec=60s") => interval = true,
                ("Unit", "StartLimitBurst=5") => burst = true,
                ("Service", l) if l.starts_with("AmbientCapabilities=") => {
                    let caps = l
                        .strip_prefix("AmbientCapabilities=")
                        .expect("prefix checked by the match guard");
                    assert_eq!(
                        caps.split_whitespace().collect::<Vec<_>>(),
                        expected_caps.to_vec(),
                        "AmbientCapabilities tokens"
                    );
                    ambient = true;
                }
                ("Service", l) if l.starts_with("CapabilityBoundingSet=") => {
                    let caps = l
                        .strip_prefix("CapabilityBoundingSet=")
                        .expect("prefix checked by the match guard");
                    assert_eq!(
                        caps.split_whitespace().collect::<Vec<_>>(),
                        expected_caps.to_vec(),
                        "CapabilityBoundingSet tokens"
                    );
                    bounding = true;
                }
                ("Service", l) if l.starts_with("ExecStart=") => {
                    exec_start = l.to_owned();
                }
                _ => {}
            }
        }
        assert!(
            interval && burst,
            "[Unit] start limit present (interval={interval}, burst={burst})"
        );
        assert!(
            ambient && bounding,
            "[Service] capability lines present (ambient={ambient}, bounding={bounding})"
        );
        let tokens: Vec<&str> = exec_start.split_whitespace().collect();
        for addr in ["127.0.0.1:53", "[::1]:53"] {
            assert!(
                tokens
                    .windows(2)
                    .any(|pair| pair[0] == "--dns-listen" && pair[1] == addr),
                "ExecStart missing `--dns-listen {addr}`: {exec_start}"
            );
        }
    }
}
