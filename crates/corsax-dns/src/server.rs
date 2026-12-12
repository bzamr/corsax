//! The local DNS server: one UDP and one TCP listener on the same port,
//! forwarding every well-formed query to the currently configured
//! upstreams.
//!
//! The listener addresses never change after [`DnsServer::bind`]: routing
//! changes go through [`DnsServerHandle`], which swaps the
//! [`DnsRoutingState`] snapshot queries are forwarded with. That lets an
//! always-on host keep `127.0.0.1:53` (or any other address) bound for its
//! whole lifetime while the VPN comes and goes underneath it.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use corsax_domain::DnsConfig;
use hickory_proto::op::{MessageType, ResponseCode};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::config::{DnsRoutingState, DnsServerOptions, DnsUpstreamPath, validate_state};
use crate::error::DnsError;
use crate::forwarder::Forwarder;
use crate::wire;

/// Maximum UDP datagram size handled on the local listener.
const MAX_UDP_PACKET_BYTES: usize = 4096;
/// Attempts to pair a UDP port with a free TCP twin when port `0` is used.
const SAME_PORT_BIND_ATTEMPTS: usize = 16;
/// Maximum concurrently in-flight UDP queries; excess datagrams drop.
const MAX_CONCURRENT_UDP_QUERIES: usize = 128;
/// Maximum concurrently held local TCP connections; excess accepts close.
const MAX_CONCURRENT_TCP_CONNECTIONS: usize = 128;
/// Backoff after a transient listener error before accepting/receiving again.
const LISTENER_ERROR_BACKOFF: Duration = Duration::from_millis(10);

/// A bound local DNS server forwarding to hot-reloadable upstreams.
///
/// Bind with [`DnsServer::bind`], grab a [`DnsServerHandle`] for
/// hot-swapping routing state, then drive the listeners with
/// [`DnsServer::run`]. Daemon mode binds `127.0.0.1:53` (privileged);
/// unprivileged callers and tests pass `127.0.0.1:0` and use
/// [`DnsServer::local_addr`] to learn the assigned port.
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
/// reach it. Bind loopback (`127.0.0.1`) unless LAN exposure is intended.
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
    udp_socket: Arc<UdpSocket>,
    tcp_listener: TcpListener,
    local_addr: SocketAddr,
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
/// previous routing state untouched. The listeners are never rebound.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DnsServerHandle {
    local_addr: SocketAddr,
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

impl DnsServer {
    /// Binds UDP and TCP listeners on `addr` with the initial routing state.
    ///
    /// When `addr` has port `0`, the OS-assigned UDP port is reused for
    /// TCP so both listeners share one port (retrying briefly if that
    /// port turns out taken on TCP). A non-zero port is bound exactly on
    /// both transports.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::SystemModeUnsupported`],
    /// [`DnsError::NoUsableServers`], [`DnsError::InvalidEndpoint`], or
    /// [`DnsError::InvalidOptions`] when the initial state/options are
    /// invalid, and [`DnsError::Bind`] when either listener cannot be bound.
    pub async fn bind(
        addr: SocketAddr,
        state: DnsRoutingState,
        options: DnsServerOptions,
    ) -> Result<Self, DnsError> {
        validate_state(&state, &options)?;
        let options = Arc::new(options);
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
                    let (state_tx, state_keepalive) = watch::channel(state);
                    debug!(%local_addr, "DNS server bound (UDP+TCP)");
                    return Ok(Self {
                        udp_socket: Arc::new(udp_socket),
                        tcp_listener,
                        local_addr,
                        state_tx,
                        _state_keepalive: state_keepalive,
                        options,
                        update_lock: Arc::new(Mutex::new(())),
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

    /// Returns the actual address both listeners are bound to, with the
    /// OS-assigned port filled in when `0` was requested.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a handle for hot-swapping routing state while this server runs.
    #[must_use]
    pub fn handle(&self) -> DnsServerHandle {
        DnsServerHandle {
            local_addr: self.local_addr,
            state_tx: self.state_tx.clone(),
            options: Arc::clone(&self.options),
            update_lock: Arc::clone(&self.update_lock),
        }
    }

    /// Serves UDP and TCP queries until shutdown is requested.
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
    /// Returns `Ok(())` once shutdown completes. No error is currently
    /// returned: listener errors are logged and retried (see above), so
    /// the `Result` is reserved for future fatal listener failures.
    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), DnsError> {
        let forwarder = Forwarder::new(Arc::clone(&self.options));
        let state_rx = self.state_tx.subscribe();
        let udp_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_QUERIES));
        let tcp_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_CONNECTIONS));
        let mut tasks: JoinSet<()> = JoinSet::new();
        let mut buffer = vec![0u8; MAX_UDP_PACKET_BYTES];
        let outcome = loop {
            tokio::select! {
                received = self.udp_socket.recv_from(&mut buffer) => {
                    match received {
                        Ok((len, peer)) => {
                            let query = buffer[..len].to_vec();
                            // Snapshot at arrival, before spawning: a query
                            // is always routed by the state that was current
                            // when its datagram arrived, never by a state
                            // published while it waited for a task slot.
                            let state = state_rx.borrow().clone();
                            match Arc::clone(&udp_permits).try_acquire_owned() {
                                Ok(permit) => {
                                    let socket = Arc::clone(&self.udp_socket);
                                    let task_forwarder = forwarder.clone();
                                    tasks.spawn(async move {
                                        let _permit = permit;
                                        if let Some(response) =
                                            handle_query(&query, &state, &task_forwarder).await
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
                            warn!(%source, "DNS UDP receive failed; backing off");
                            tokio::time::sleep(LISTENER_ERROR_BACKOFF).await;
                        }
                    }
                }
                accepted = self.tcp_listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            match Arc::clone(&tcp_permits).try_acquire_owned() {
                                Ok(permit) => {
                                    debug!(%peer, "accepted local DNS TCP connection");
                                    let task_state_rx = state_rx.clone();
                                    let task_forwarder = forwarder.clone();
                                    let idle_timeout = self.options.tcp_idle_timeout;
                                    tasks.spawn(async move {
                                        let _permit = permit;
                                        handle_tcp_connection(stream, &task_state_rx, &task_forwarder, idle_timeout).await;
                                    });
                                }
                                Err(_) => {
                                    debug!(%peer, "closing DNS TCP connection: concurrency bound reached");
                                }
                            }
                        }
                        Err(source) => {
                            warn!(%source, "DNS TCP accept failed; backing off");
                            tokio::time::sleep(LISTENER_ERROR_BACKOFF).await;
                        }
                    }
                }
                shutdown_requested = wait_for_shutdown(&mut shutdown_rx) => {
                    debug!(shutdown_requested, "DNS server shutdown");
                    break Ok(());
                }
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(error)) = joined
                        && !error.is_cancelled() {
                            warn!(%error, "DNS query task failed");
                        }
                }
            }
        };

        tasks.abort_all();
        while let Some(joined) = tasks.join_next().await {
            if let Err(error) = joined
                && !error.is_cancelled()
            {
                warn!(%error, "DNS query task failed during shutdown");
            }
        }
        outcome
    }
}

impl DnsServerHandle {
    /// Returns the address the server is bound to.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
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
    fn publish_locked(&self, state: DnsRoutingState) -> Result<(), DnsError> {
        validate_state(&state, &self.options)?;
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

/// Handles one TCP connection: sequential length-prefixed queries until
/// the peer closes, an idle/read timeout fires, or a message cannot be
/// answered at all.
async fn handle_tcp_connection(
    mut stream: TcpStream,
    state_rx: &watch::Receiver<DnsRoutingState>,
    forwarder: &Forwarder,
    idle_timeout: Duration,
) {
    loop {
        let message = match timeout(idle_timeout, wire::read_length_prefixed(&mut stream)).await {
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
        let state = state_rx.borrow().clone();
        let Some(response) = handle_query(&message, &state, forwarder).await else {
            debug!("dropping unanswerable local DNS TCP message and closing connection");
            break;
        };
        match timeout(
            idle_timeout,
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
async fn handle_query(
    bytes: &[u8],
    state: &DnsRoutingState,
    forwarder: &Forwarder,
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
    match forwarder.forward(state, bytes, &query).await {
        Ok(response) => Some(response),
        Err(error) => {
            warn!(%error, "all upstream DNS attempts failed; answering SERVFAIL");
            Some(wire::error_response(&query, ResponseCode::ServFail))
        }
    }
}
