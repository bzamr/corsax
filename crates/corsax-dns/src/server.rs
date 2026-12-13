//! The local DNS server: UDP and TCP listeners on each configured address,
//! forwarding every well-formed query to the currently configured
//! upstreams.
//!
//! Listener addresses never change after [`DnsServer::bind`] /
//! [`DnsServer::bind_all`]: routing changes go through
//! [`DnsServerHandle`], which swaps the [`DnsRoutingState`] snapshot query
//! tasks are forwarded with. That lets an always-on host keep
//! `127.0.0.1:53` (and `[::1]:53`, or any other addresses) bound for its
//! whole lifetime while the VPN comes and goes underneath it. Every
//! listener shares one routing state and one
//! [`DnsCacheConfig`] response cache.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use corsax_domain::DnsConfig;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::cache::{MAX_CACHED_RESPONSE_BYTES, ResponseCache};
use crate::config::{DnsRoutingState, DnsServerOptions, DnsUpstreamPath, validate_state};
use crate::error::DnsError;
use crate::forwarder::Forwarder;
use crate::wire;

/// Maximum UDP datagram size handled on a local listener.
const MAX_UDP_PACKET_BYTES: usize = 4096;
/// Attempts to pair a UDP port with a free TCP twin when port `0` is used.
const SAME_PORT_BIND_ATTEMPTS: usize = 16;
/// Maximum concurrently in-flight UDP queries; excess datagrams drop.
const MAX_CONCURRENT_UDP_QUERIES: usize = 128;
/// Maximum concurrently held local TCP connections; excess accepts close.
const MAX_CONCURRENT_TCP_CONNECTIONS: usize = 128;
/// Backoff after a transient listener error before accepting/receiving again.
const LISTENER_ERROR_BACKOFF: Duration = Duration::from_millis(10);
/// Smallest response a UDP client may be sent (RFC 1035 §2.3.4):
/// classic DNS datagrams cap at 512 bytes without EDNS.
const MIN_UDP_RESPONSE_BYTES: usize = 512;

/// Transport a query arrived on, for bounding cached responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueryTransport {
    /// Local UDP listener: responses are capped by the client's EDNS
    /// UDP payload size (512 bytes without EDNS).
    Udp,
    /// Local TCP listener: length-prefixed messages, no size cap
    /// beyond the framing itself.
    Tcp,
}

impl QueryTransport {
    /// Returns the largest response `query` may be answered with.
    fn max_response_bytes(self, query: &Message) -> usize {
        match self {
            Self::Tcp => MAX_CACHED_RESPONSE_BYTES,
            Self::Udp => query.edns.as_ref().map_or(MIN_UDP_RESPONSE_BYTES, |edns| {
                usize::from(edns.max_payload()).max(MIN_UDP_RESPONSE_BYTES)
            }),
        }
    }
}

/// One bound listener pair: UDP and TCP on the same address.
#[derive(Debug)]
struct BoundListener {
    /// UDP socket answering datagram queries.
    udp_socket: Arc<UdpSocket>,
    /// TCP listener accepting length-prefixed queries.
    tcp_listener: TcpListener,
    /// Address both transports are bound to.
    local_addr: SocketAddr,
}

/// State shared by every listener and every query task.
#[derive(Debug)]
struct SharedQueryContext {
    /// Upstream forwarder (holds the immutable server options).
    forwarder: Forwarder,
    /// Hot-swappable routing snapshots.
    state_rx: watch::Receiver<DnsRoutingState>,
    /// Bounded response cache shared by all listeners.
    cache: Mutex<ResponseCache>,
    /// Whether caching is enabled (mirrors the cache's own check, so
    /// responses are not parsed when they would not be stored).
    cache_enabled: bool,
    /// Total in-flight UDP query bound across listeners.
    udp_permits: Arc<Semaphore>,
    /// Total held local TCP connection bound across listeners.
    tcp_permits: Arc<Semaphore>,
    /// Idle/read/write timeout for local TCP connections.
    tcp_idle_timeout: Duration,
}

/// A bound local DNS server forwarding to hot-reloadable upstreams.
///
/// Bind with [`DnsServer::bind`] (one address) or [`DnsServer::bind_all`]
/// (several, for example dual-stack loopback), grab a [`DnsServerHandle`]
/// for hot-swapping routing state, then drive the listeners with
/// [`DnsServer::run`]. Daemon mode binds `127.0.0.1:53` (privileged);
/// unprivileged callers and tests pass `127.0.0.1:0` and use
/// [`DnsServer::local_addr`] (or [`DnsServer::local_addrs`]) to learn the
/// assigned port.
///
/// Every listener shares the same routing state and the same bounded
/// response cache; a routing update invalidates the cache for all of
/// them at once. The concurrency permits (in-flight UDP queries,
/// held TCP connections) are global across listeners too, so a busy
/// listener can starve another one's slots until its work drains.
///
/// Endpoint semantics per [`corsax_domain::DnsMode`]: connections always
/// go to the configured server IPs at the mode's port (plain `53`, `DoT`
/// `853`, `DoH` `443`, `DoQ` `853`, overridable via [`DnsServerOptions`]).
/// `DnsConfig::endpoint` never triggers a name lookup; for `DoT`/`DoQ` it is
/// `host[:port]` and supplies the TLS authentication name, and for `DoH` it
/// is an `https://host[:port][/path]` `URL` supplying the name and path
/// (default `/dns-query`). With no endpoint, the server IP is used as the
/// TLS name. [`corsax_domain::DnsMode::System`] is rejected — see [`DnsError::SystemModeUnsupported`].
///
/// The listener is an unauthenticated forwarder: it answers whoever can
/// reach it. Bind loopback (`127.0.0.1`, `[::1]`) unless LAN exposure is
/// intended.
///
/// Plain mode always queries upstreams over UDP when direct (including
/// for TCP-ingress queries; over SOCKS5 it uses TCP), and UDP responses
/// larger than the 4096-byte receive buffer truncate — clients then
/// retry over TCP per RFC 7766.
///
/// # Examples
///
/// ```no_run
/// #[tokio::main(flavor = "current_thread")]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     use std::net::IpAddr;
///
///     use corsax_dns::{
///         DnsConfig, DnsMode, DnsRoutingState, DnsServer, DnsServerOptions, DnsUpstreamPath,
///     };
///     use tokio::sync::{Semaphore, watch};
///
///     let mut config = DnsConfig::default();
///     config.mode = DnsMode::Plain;
///     config.servers = vec![IpAddr::from([1, 1, 1, 1])];
///     let state = DnsRoutingState::new(config, DnsUpstreamPath::Direct);
///     let server = DnsServer::bind(
///         "127.0.0.1:0".parse()?,
///         state,
///         DnsServerOptions::default(),
///     )
///     .await?;
///     let handle = server.handle();
///     let (shutdown_tx, shutdown_rx) = watch::channel(false);
///     let task = tokio::spawn(server.run(shutdown_rx));
///     handle.set_upstream_path(DnsUpstreamPath::Socks5("127.0.0.1:1080".parse()?))?;
///     shutdown_tx.send(true)?;
///     task.await??;
///     Ok(())
/// }
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub struct DnsServer {
    listeners: Vec<BoundListener>,
    local_addr: SocketAddr,
    local_addrs: Arc<[SocketAddr]>,
    state_tx: watch::Sender<DnsRoutingState>,
    // Kept alive so `watch::Sender::send` in the handle cannot fail while
    // this server exists; receivers handed to tasks subscribe separately.
    _state_keepalive: watch::Receiver<DnsRoutingState>,
    options: Arc<DnsServerOptions>,
    update_lock: Arc<Mutex<()>>,
}

/// Cloneable handle for hot-swapping a running [`DnsServer`]'s routing state.
///
/// Every update is validated before it is published: a rejected update
/// (for example [`DnsMode::System`](corsax_domain::DnsMode::System), no
/// eligible servers, or `DoQ` over `SOCKS5`) returns an error and leaves the
/// previous routing state untouched. An accepted update also bumps the
/// routing generation, which invalidates every cached response atomically
/// so no pre-switch answer can be served after the switch. Listeners are
/// never rebound.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DnsServerHandle {
    local_addr: SocketAddr,
    local_addrs: Arc<[SocketAddr]>,
    state_tx: watch::Sender<DnsRoutingState>,
    options: Arc<DnsServerOptions>,
    update_lock: Arc<Mutex<()>>,
}

const _: () = {
    const fn assert_send<T: Send>() {}
    const fn assert_sync<T: Sync>() {}
    assert_send::<DnsServer>();
    assert_sync::<DnsServer>();
    assert_send::<DnsServerHandle>();
    assert_sync::<DnsServerHandle>();
};

/// Binds one UDP socket and its TCP twin on `addr`.
///
/// When `addr` has port `0`, the OS-assigned UDP port is reused for TCP
/// so both listeners share one port (retrying briefly if that port turns
/// out taken on TCP). A non-zero port is bound exactly on both transports.
async fn bind_listener(addr: SocketAddr) -> Result<BoundListener, DnsError> {
    let requested_port = addr.port();
    let mut last_tcp_error: Option<io::Error> = None;
    for _ in 0..SAME_PORT_BIND_ATTEMPTS {
        let udp_socket = UdpSocket::bind(addr)
            .await
            .map_err(|source| DnsError::Bind { addr, source })?;
        let local_addr = udp_socket
            .local_addr()
            .map_err(|source| DnsError::Bind { addr, source })?;
        match TcpListener::bind(local_addr).await {
            Ok(tcp_listener) => {
                return Ok(BoundListener {
                    udp_socket: Arc::new(udp_socket),
                    tcp_listener,
                    local_addr,
                });
            }
            Err(source) => {
                if requested_port != 0 {
                    return Err(DnsError::Bind {
                        addr: local_addr,
                        source,
                    });
                }
                last_tcp_error = Some(source);
            }
        }
    }
    Err(DnsError::Bind {
        addr,
        source: last_tcp_error.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrInUse,
                "could not bind UDP and TCP listeners on the same port",
            )
        }),
    })
}

impl DnsServer {
    /// Binds UDP and TCP listeners on `addr` with the initial routing state.
    ///
    /// Shorthand for [`DnsServer::bind_all`] with one address.
    ///
    /// # Errors
    ///
    /// See [`DnsServer::bind_all`].
    pub async fn bind(
        addr: SocketAddr,
        state: DnsRoutingState,
        options: DnsServerOptions,
    ) -> Result<Self, DnsError> {
        Self::bind_all([addr], state, options).await
    }

    /// Binds UDP and TCP listeners on every address in `addrs`.
    ///
    /// Each address gets a UDP socket and a TCP listener on the same port
    /// (for port `0`, every address independently gets an OS-assigned
    /// port). All listeners share the initial routing state and one
    /// response cache; the handle returned by [`DnsServer::handle`] updates
    /// them all. At least one address is required.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::InvalidOptions`] when `addrs` is empty or the
    /// options are inconsistent, [`DnsError::SystemModeUnsupported`],
    /// [`DnsError::NoUsableServers`], [`DnsError::InvalidEndpoint`], or
    /// [`DnsError::UnsupportedUpstreamPath`] when the initial state is
    /// invalid, and [`DnsError::Bind`] when any listener cannot be bound
    /// (previously bound listeners are released as the error propagates).
    pub async fn bind_all(
        addrs: impl IntoIterator<Item = SocketAddr>,
        state: DnsRoutingState,
        options: DnsServerOptions,
    ) -> Result<Self, DnsError> {
        validate_state(&state, &options)?;
        let addrs: Vec<SocketAddr> = addrs.into_iter().collect();
        if addrs.is_empty() {
            return Err(DnsError::InvalidOptions {
                reason: "at least one DNS listen address is required".to_owned(),
            });
        }
        let options = Arc::new(options);
        let mut listeners = Vec::with_capacity(addrs.len());
        for addr in addrs {
            listeners.push(bind_listener(addr).await?);
        }
        let local_addrs: Vec<SocketAddr> = listeners
            .iter()
            .map(|listener| listener.local_addr)
            .collect();
        let Some(local_addr) = local_addrs.first().copied() else {
            return Err(DnsError::InvalidOptions {
                reason: "at least one DNS listen address is required".to_owned(),
            });
        };
        // A fresh server always starts at generation 0, even when the
        // caller hands over a snapshot cloned from a running server's
        // handle (its cache is empty, so no stale generation matters).
        let mut state = state;
        state.generation = 0;
        let (state_tx, state_keepalive) = watch::channel(state);
        debug!(?local_addrs, "DNS server bound (UDP+TCP)");
        Ok(Self {
            listeners,
            local_addr,
            local_addrs: local_addrs.into(),
            state_tx,
            _state_keepalive: state_keepalive,
            options,
            update_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Returns the first address the listeners are bound to, with the
    /// OS-assigned port filled in when `0` was requested.
    ///
    /// With several listeners this is the first address passed to
    /// [`DnsServer::bind_all`]; use [`DnsServer::local_addrs`] for all.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns every bound address, in the order requested, with
    /// OS-assigned ports filled in when `0` was requested.
    #[must_use]
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Returns a handle for hot-swapping routing state while this server runs.
    #[must_use]
    pub fn handle(&self) -> DnsServerHandle {
        DnsServerHandle {
            local_addr: self.local_addr,
            local_addrs: Arc::clone(&self.local_addrs),
            state_tx: self.state_tx.clone(),
            options: Arc::clone(&self.options),
            update_lock: Arc::clone(&self.update_lock),
        }
    }

    /// Serves every listener until shutdown is requested.
    ///
    /// Shutdown is signalled by sending `true` on the watched channel (or
    /// dropping its sender). The listeners are then closed and in-flight
    /// query tasks are aborted; the returned future resolves once they
    /// have stopped. A server that has been shut down cannot be run again
    /// because its listeners are consumed.
    ///
    /// Transient accept/receive errors are logged with a short backoff
    /// and serving continues; per-query upstream failures are answered
    /// with `SERVFAIL` instead of failing the server.
    ///
    /// # Errors
    ///
    /// Returns `Ok(())` once shutdown completes. A listener task that
    /// fails unexpectedly (panics) stops the remaining listeners and
    /// is reported as [`DnsError::Listener`]; transient accept/receive
    /// errors are logged and retried instead (see above).
    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), DnsError> {
        let shared = Arc::new(SharedQueryContext {
            forwarder: Forwarder::new(Arc::clone(&self.options)),
            state_rx: self.state_tx.subscribe(),
            cache: Mutex::new(ResponseCache::new(self.options.cache)),
            cache_enabled: self.options.cache.enabled && self.options.cache.max_entries > 0,
            udp_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_QUERIES)),
            tcp_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_CONNECTIONS)),
            tcp_idle_timeout: self.options.tcp_idle_timeout,
        });
        let mut listeners: JoinSet<()> = JoinSet::new();
        for listener in self.listeners {
            let local_addr = listener.local_addr;
            debug!(%local_addr, "starting DNS listener");
            listeners.spawn(run_listener(
                listener,
                Arc::clone(&shared),
                shutdown_rx.clone(),
            ));
        }
        tokio::select! {
            _shutdown = wait_for_shutdown(&mut shutdown_rx) => {
                debug!("DNS server shutdown");
                // Every listener holds a clone of the same shutdown
                // watch and breaks out itself, aborting and joining
                // its own in-flight queries on the way out. Drain
                // them so that cleanup actually happens instead of
                // aborting the listener futures past it.
                drain_result(&mut listeners).await
            }
            joined = listeners.join_next() => {
                match joined {
                    // A listener only finishes after observing
                    // shutdown, so this branch raced with the one
                    // above: drain the rest the same way.
                    Some(Ok(())) => drain_result(&mut listeners).await,
                    Some(Err(error)) if error.is_cancelled() => {
                        listeners.shutdown().await;
                        Ok(())
                    }
                    Some(Err(error)) => {
                        warn!(%error, "DNS listener task failed; stopping the remaining listeners");
                        listeners.shutdown().await;
                        Err(listener_error(&error))
                    }
                    None => Ok(()),
                }
            }
        }
    }
}

/// Maps a failed listener task onto the public error type. The
/// structured `JoinError` rides in the log line at the failure site;
/// the typed error carries its display text.
fn listener_error(error: &tokio::task::JoinError) -> DnsError {
    DnsError::Listener {
        source: io::Error::other(format!("{error}")),
    }
}

/// Drains after shutdown: joins every remaining listener task,
/// logging (never discarding) failures, and reports the first
/// non-cancellation failure so a panic racing shutdown surfaces the
/// same way whether the shutdown or the join branch won the race.
async fn drain_result(listeners: &mut JoinSet<()>) -> Result<(), DnsError> {
    let mut first_error: Option<tokio::task::JoinError> = None;
    while let Some(joined) = listeners.join_next().await {
        if let Err(error) = joined
            && !error.is_cancelled()
        {
            warn!(%error, "DNS listener task failed during shutdown");
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    first_error.map_or(Ok(()), |error| Err(listener_error(&error)))
}

impl DnsServerHandle {
    /// Returns the first address the server is bound to.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns every address the server is bound to.
    #[must_use]
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Returns the current routing state snapshot.
    #[must_use]
    pub fn state(&self) -> DnsRoutingState {
        self.state_tx.borrow().clone()
    }

    /// Returns the current resolver configuration.
    #[must_use]
    pub fn config(&self) -> DnsConfig {
        self.state_tx.borrow().config.clone()
    }

    /// Returns the current upstream path.
    #[must_use]
    pub fn upstream_path(&self) -> DnsUpstreamPath {
        self.state_tx.borrow().upstream_path
    }

    /// Publishes a new routing state without rebinding listeners.
    ///
    /// The candidate is built by the caller, so callers that derive it
    /// from a [`DnsServerHandle::state`] snapshot must prefer
    /// [`DnsServerHandle::set_config`] /
    /// [`DnsServerHandle::set_upstream_path`] under concurrency: those
    /// serialize read-modify-write internally, while a full-object
    /// publish here can still overwrite a concurrent partial update.
    ///
    /// # Errors
    ///
    /// Returns the validation error for an invalid state (leaving the
    /// current state untouched), or [`DnsError::RoutingChannelClosed`] if
    /// the owning server is gone.
    pub fn update_state(&self, state: DnsRoutingState) -> Result<(), DnsError> {
        let _guard = self.lock_updates();
        self.publish_locked(state)
    }

    /// Replaces only the resolver configuration, keeping the upstream path.
    ///
    /// The read-modify-write is serialized against every other update on
    /// this handle, so a concurrent path switch can never be lost.
    ///
    /// # Errors
    ///
    /// See [`DnsServerHandle::update_state`].
    pub fn set_config(&self, config: DnsConfig) -> Result<(), DnsError> {
        let _guard = self.lock_updates();
        let state = DnsRoutingState::new(config, self.upstream_path());
        self.publish_locked(state)
    }

    /// Replaces only the upstream path, keeping the resolver configuration.
    ///
    /// This is the VPN-up/VPN-down switch: `Direct` while disconnected,
    /// `Socks5(exit_proxy)` while connected so queries cannot leak. The
    /// read-modify-write is serialized against every other update on this
    /// handle, so a concurrent config reload can never resurrect a stale
    /// `Direct` path (or vice versa).
    ///
    /// # Errors
    ///
    /// See [`DnsServerHandle::update_state`].
    pub fn set_upstream_path(&self, upstream_path: DnsUpstreamPath) -> Result<(), DnsError> {
        let _guard = self.lock_updates();
        let mut state = self.state();
        state.upstream_path = upstream_path;
        self.publish_locked(state)
    }

    fn lock_updates(&self) -> std::sync::MutexGuard<'_, ()> {
        self.update_lock
            .lock()
            .expect("DNS routing update lock poisoned")
    }

    /// Validates and publishes `state`. The caller must hold the update lock.
    ///
    /// The published snapshot receives the next routing generation, which
    /// is what invalidates cached answers from the state it replaces.
    fn publish_locked(&self, mut state: DnsRoutingState) -> Result<(), DnsError> {
        validate_state(&state, &self.options)?;
        // Wrapping needs 2^64 accepted updates — unreachable in
        // practice — and still changes the generation, unlike
        // saturating, which would freeze invalidation forever.
        state.generation = self.state_tx.borrow().generation().wrapping_add(1);
        self.state_tx
            .send(state)
            .map_err(|_| DnsError::RoutingChannelClosed)
    }
}

/// Waits until the shutdown watch publishes `true` or its sender drops.
///
/// Built on `changed()` rather than `wait_for` so no `watch::Ref` is ever
/// held across an await, keeping `run`'s future `Send` alongside the
/// listener-backoff branches.
async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) -> bool {
    loop {
        // Check the current value first (`borrow` does not mark the
        // version seen, so no wakeup can be lost in the gap): a receiver
        // cloned after `true` was published must still observe shutdown,
        // where a bare `changed()` would wait for a further publish.
        if *shutdown_rx.borrow() {
            return true;
        }
        match shutdown_rx.changed().await {
            Ok(()) => {}
            Err(_) => return false,
        }
    }
}

/// Drives one listener pair until shutdown, aborting its in-flight
/// queries on the way out.
async fn run_listener(
    listener: BoundListener,
    shared: Arc<SharedQueryContext>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let BoundListener {
        udp_socket,
        tcp_listener,
        local_addr,
    } = listener;
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut buffer = vec![0u8; MAX_UDP_PACKET_BYTES];
    loop {
        tokio::select! {
            received = udp_socket.recv_from(&mut buffer) => {
                match received {
                    Ok((len, peer)) => {
                        let query = buffer[..len].to_vec();
                        // Snapshot at arrival, before spawning: a query
                        // is always routed by the state that was current
                        // when its datagram arrived, never by a state
                        // published while it waited for a task slot. The
                        // snapshot's generation selects the matching
                        // cache entries.
                        let state = shared.state_rx.borrow().clone();
                        match Arc::clone(&shared.udp_permits).try_acquire_owned() {
                            Ok(permit) => {
                                let socket = Arc::clone(&udp_socket);
                                let task_shared = Arc::clone(&shared);
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    if let Some(response) =
                                        handle_query(&query, &state, &task_shared, QueryTransport::Udp).await
                                        && let Err(error) = socket.send_to(&response, peer).await {
                                            debug!(%peer, %error, "failed to send DNS response over UDP");
                                        }
                                });
                            }
                            Err(_) => {
                                debug!(%peer, "dropping DNS UDP query: concurrency bound reached");
                            }
                        }
                    }
                    Err(source) => {
                        warn!(%source, %local_addr, "DNS UDP receive failed; backing off");
                        tokio::time::sleep(LISTENER_ERROR_BACKOFF).await;
                    }
                }
            }
            accepted = tcp_listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        match Arc::clone(&shared.tcp_permits).try_acquire_owned() {
                            Ok(permit) => {
                                debug!(%peer, %local_addr, "accepted local DNS TCP connection");
                                let task_shared = Arc::clone(&shared);
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    handle_tcp_connection(stream, task_shared).await;
                                });
                            }
                            Err(_) => {
                                debug!(%peer, "closing DNS TCP connection: concurrency bound reached");
                            }
                        }
                    }
                    Err(source) => {
                        warn!(%source, %local_addr, "DNS TCP accept failed; backing off");
                        tokio::time::sleep(LISTENER_ERROR_BACKOFF).await;
                    }
                }
            }
            shutdown_requested = wait_for_shutdown(&mut shutdown_rx) => {
                debug!(%local_addr, shutdown_requested, "DNS listener shutdown");
                break;
            }
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = joined
                    && !error.is_cancelled() {
                        warn!(%error, "DNS query task failed");
                    }
            }
        }
    }
    tasks.abort_all();
    while let Some(joined) = tasks.join_next().await {
        if let Err(error) = joined
            && !error.is_cancelled()
        {
            warn!(%error, "DNS query task failed during shutdown");
        }
    }
}

/// Handles one TCP connection: sequential length-prefixed queries until
/// the peer closes, an idle/read timeout fires, or a message cannot be
/// answered at all.
async fn handle_tcp_connection(mut stream: TcpStream, shared: Arc<SharedQueryContext>) {
    loop {
        let message = match timeout(
            shared.tcp_idle_timeout,
            wire::read_length_prefixed(&mut stream),
        )
        .await
        {
            Ok(Ok(Some(message))) => message,
            Ok(Ok(None)) => break,
            Ok(Err(error)) => {
                debug!(%error, "local DNS TCP read failed; closing connection");
                break;
            }
            Err(_elapsed) => {
                debug!("local DNS TCP connection idle too long; closing connection");
                break;
            }
        };
        let state = shared.state_rx.borrow().clone();
        let Some(response) = handle_query(&message, &state, &shared, QueryTransport::Tcp).await
        else {
            debug!("dropping unanswerable local DNS TCP message and closing connection");
            break;
        };
        match timeout(
            shared.tcp_idle_timeout,
            wire::write_length_prefixed(&mut stream, &response),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                debug!(%error, "writing local DNS TCP response failed; closing connection");
                break;
            }
            Err(_elapsed) => {
                debug!("writing local DNS TCP response timed out; closing connection");
                break;
            }
        }
    }
}

/// Answers one raw query: `None` drops it (too short to even name an ID),
/// parse failures get `FORMERR`, and upstream failures get `SERVFAIL`.
///
/// Cacheable queries are served from the shared cache when a fresh entry
/// for the state's routing generation exists; otherwise the upstream
/// response is cached (when cacheable) before being returned unchanged.
async fn handle_query(
    bytes: &[u8],
    state: &DnsRoutingState,
    shared: &SharedQueryContext,
    transport: QueryTransport,
) -> Option<Vec<u8>> {
    if bytes.len() < wire::HEADER_LEN {
        debug!(
            len = bytes.len(),
            "dropping DNS query shorter than a header"
        );
        return None;
    }
    let query = match wire::parse_message(bytes) {
        Ok(query) => query,
        Err(error) => {
            debug!(%error, "rejecting malformed DNS query with FORMERR");
            let id = wire::message_id(bytes).unwrap_or_default();
            return Some(wire::header_only_error(id, ResponseCode::FormErr));
        }
    };
    if query.metadata.message_type != MessageType::Query {
        debug!("rejecting non-query DNS message with FORMERR");
        return Some(wire::error_response(&query, ResponseCode::FormErr));
    }
    if shared.cache_enabled
        && let Some(key) = ResponseCache::key_for(&query, state.generation())
        && let Some(response) = shared
            .cache
            .lock()
            .expect("DNS cache lock poisoned")
            .lookup(
                &key,
                &query,
                Instant::now(),
                transport.max_response_bytes(&query),
            )
    {
        debug!(
            generation = state.generation(),
            "serving DNS response from cache"
        );
        return Some(response);
    }
    match shared.forwarder.forward(state, bytes, &query).await {
        Ok(response) => {
            if shared.cache_enabled
                && let Some(key) = ResponseCache::key_for(&query, state.generation())
                && let Ok(parsed) = wire::parse_message(&response)
            {
                shared
                    .cache
                    .lock()
                    .expect("DNS cache lock poisoned")
                    .insert(key, &parsed, Instant::now());
            }
            // Miss responses are forwarded exactly as the upstream
            // sent them, even when they exceed this client's UDP
            // size limit (pre-existing behavior; the size bound
            // above applies to replayed cache hits). Truncating a
            // miss to a TC response is a separate change.
            Some(response)
        }
        Err(error) => {
            warn!(%error, "all upstream DNS attempts failed; answering SERVFAIL");
            Some(wire::error_response(&query, ResponseCode::ServFail))
        }
    }
}
