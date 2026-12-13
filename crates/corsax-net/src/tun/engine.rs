//! The single-task `smoltcp` stack and TCP flow state machine.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use smoltcp::iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{
    Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::speedometer::Speedometer;

use super::{
    QueueDevice, QueueInner, RELAY_CHUNK_BYTES, RelayError, TunConfig, TunError, upstream_relay,
};

/// Maximum simultaneous `smoltcp` TCP sockets (listeners plus flows).
pub(crate) const MAX_TCP_SOCKETS: usize = 32;
/// Per-socket rx/tx buffer size in the stack.
pub(crate) const TCP_BUFFER_BYTES: usize = 32 * 1024;
/// Per-flow engine-to-upstream channel capacity, in chunks.
pub(crate) const UPSTREAM_CHANNEL_CAPACITY: usize = 16;
/// Per-flow upstream bytes buffered in the engine beyond this point
/// pause consumption of flow-data events, so a client that stops
/// reading cannot grow `pending_to_client` without bound.
pub(crate) const MAX_PENDING_RX_BYTES: usize = 64 * 1024;

/// Engine-bound event channels for one relay task: control events
/// are never backpressured; data events (with flow EOF ordered
/// behind them) pause while the engine is backpressured.
#[derive(Debug, Clone)]
pub(crate) struct FlowChannels {
    /// Ready/failure events.
    pub(crate) control: mpsc::Sender<InternalEvent>,
    /// Payload and EOF events.
    pub(crate) data: mpsc::Sender<InternalEvent>,
}

/// Event delivered to the engine task by pump and relay tasks.
pub(crate) enum InternalEvent {
    /// A packet pump hit an I/O error and stopped; fatal to the engine.
    PumpFailed(io::Error),
    /// The SOCKS5 tunnel for a flow is established.
    FlowReady(SocketHandle),
    /// Payload bytes arrived from upstream for a flow.
    FlowData(SocketHandle, Vec<u8>),
    /// Upstream reached EOF for a flow.
    FlowEof(SocketHandle),
    /// Establishing or relaying the upstream tunnel failed for a flow.
    FlowFailed(SocketHandle, RelayError),
}

/// Lifecycle of a flow's upstream SOCKS5 tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpstreamState {
    /// Relay task not yet spawned for this flow.
    NotStarted,
    /// Relay task spawned, SOCKS5 handshake still running.
    Connecting,
    /// Handshake complete; payload flows in both directions. The
    /// upstream read half may separately have reached EOF (see
    /// `read_eof`); the write half stays open in that state.
    Connected,
    /// Upstream failed; the client socket is reset.
    Failed,
}

/// Progress of a reset (abort) issued for a failed flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResetState {
    /// No abort issued.
    NotReset,
    /// Abort issued; its reset packet awaits the next egress poll.
    AbortIssued,
    /// A poll has run since the abort, so the reset was emitted and
    /// the socket can be retired.
    AbortPolled,
}

/// One-shot abort signal for a flow's relay task.
///
/// `watch` reception futures hold a lock guard across `.await` and are
/// therefore not `Send`, which relay tasks spawned into a `JoinSet`
/// require; an atomic flag plus `Notify` has no such problem. The wait
/// registers interest before re-checking the flag, so an abort racing
/// the check is never missed.
#[derive(Debug, Default)]
pub(crate) struct FlowAbort {
    signalled: std::sync::atomic::AtomicBool,
    notify: Notify,
}

impl FlowAbort {
    /// Signals the abort and wakes every waiter.
    pub(crate) fn abort(&self) {
        self.signalled
            .store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Waits until aborted.
    pub(crate) async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.signalled.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

/// One terminated TCP flow and its relay state.
pub(crate) struct Flow {
    /// Original destination (the socket's local endpoint).
    dest: SocketAddr,
    /// Client endpoint (the socket's remote endpoint), for logging.
    remote: SocketAddr,
    /// Upstream tunnel lifecycle.
    upstream: UpstreamState,
    /// Reset progress for failed flows.
    reset: ResetState,
    /// Whether the upstream read half reached EOF. Pending bytes then
    /// flush to the client and the client half closes, while the
    /// write half stays open for anything the client still sends.
    read_eof: bool,
    /// Whether the client has sent FIN (recorded from the socket
    /// state, including states reached after our own close on
    /// upstream EOF, where `CloseWait` never reappears).
    peer_fin: bool,
    /// Whether EOF was already forwarded to the upstream task.
    client_eof_sent: bool,
    /// Engine-to-upstream chunk sender; taken to signal client EOF.
    to_upstream: Option<mpsc::Sender<Vec<u8>>>,
    /// Tells the relay task to drop the upstream stream at once when
    /// the flow retires (client reset/closed), instead of lingering
    /// until the upstream closes.
    abort: Option<Arc<FlowAbort>>,
    /// Upstream bytes waiting for space in the socket send buffer.
    pending_to_client: Vec<u8>,
    /// Offset of the first unsent byte in `pending_to_client`.
    pub(crate) pending_pos: usize,
}

impl Flow {
    pub(crate) fn new(dest: SocketAddr, remote: SocketAddr) -> Self {
        Self {
            dest,
            remote,
            upstream: UpstreamState::NotStarted,
            reset: ResetState::NotReset,
            read_eof: false,
            peer_fin: false,
            client_eof_sent: false,
            to_upstream: None,
            abort: None,
            pending_to_client: Vec::new(),
            pending_pos: 0,
        }
    }

    /// Appends upstream bytes to the pending buffer, compacting first
    /// when the buffer is fully drained.
    pub(crate) fn queue_to_client(&mut self, bytes: &[u8]) {
        if self.pending_pos == self.pending_to_client.len() {
            self.pending_to_client.clear();
            self.pending_pos = 0;
        }
        self.pending_to_client.extend_from_slice(bytes);
    }
}

/// A listening socket waiting for a flow, with its last SYN activity
/// for LRU eviction when the socket budget is full.
#[derive(Debug)]
pub(crate) struct Listener {
    /// Socket set handle.
    handle: SocketHandle,
    /// Last time a SYN for this endpoint was sniffed (or it was created).
    last_seen: std::time::Instant,
}

/// The stack-owning engine. Exactly one task owns the interface, socket
/// set, and device; relay tasks communicate over channels so socket
/// state is never shared across tasks.
pub(crate) struct Engine {
    pub(crate) iface: Interface,
    pub(crate) device: QueueDevice,
    pub(crate) sockets: SocketSet<'static>,
    /// Listeners currently waiting for a flow, keyed by endpoint.
    pub(crate) listeners: HashMap<IpListenEndpoint, Listener>,
    /// Live terminated flows by socket handle.
    pub(crate) flows: HashMap<SocketHandle, Flow>,
    pub(crate) flow_tasks: JoinSet<()>,
    pub(crate) upstream_socks_addr: SocketAddr,
    pub(crate) speedometer: Speedometer,
    /// Control events (ready/failure), never backpressured.
    pub(crate) control_tx: mpsc::Sender<InternalEvent>,
    /// Flow-data and flow-EOF events (EOF stays ordered behind data),
    /// paused while any flow is backpressured.
    pub(crate) data_tx: mpsc::Sender<InternalEvent>,
}

impl Engine {
    pub(crate) fn new(
        config: &TunConfig,
        speedometer: Speedometer,
        queues: Arc<QueueInner>,
        control_tx: mpsc::Sender<InternalEvent>,
        data_tx: mpsc::Sender<InternalEvent>,
    ) -> Result<Self, TunError> {
        let mut device = QueueDevice {
            inner: queues,
            mtu: usize::from(config.mtu),
        };
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = random_seed();
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());

        let mut addr_failed = false;
        iface.update_ip_addrs(|addrs| {
            let cidr = IpCidr::new(IpAddress::from(config.ipv4_addr), config.prefix_len);
            addr_failed = addrs.push(cidr).is_err();
        });
        if addr_failed {
            return Err(TunError::InvalidConfig {
                reason: "interface address table rejected the TUN IPv4 address".to_owned(),
            });
        }
        // AnyIP plus a default route via the TUN address makes the
        // stack accept packets addressed to arbitrary destinations
        // (as routed in by the TUN) instead of only its own address.
        iface.set_any_ip(true);
        iface
            .routes_mut()
            .add_default_ipv4_route(config.ipv4_addr)
            .map_err(|_| TunError::InvalidConfig {
                reason: "default route via the TUN address was rejected".to_owned(),
            })?;

        Ok(Self {
            iface,
            device,
            sockets: SocketSet::new(Vec::new()),
            listeners: HashMap::new(),
            flows: HashMap::new(),
            flow_tasks: JoinSet::new(),
            upstream_socks_addr: config.upstream_socks_addr,
            speedometer,
            control_tx,
            data_tx,
        })
    }

    /// Creates listen sockets for destinations seen in queued SYNs.
    pub(crate) fn sniff_new_listeners(&mut self) {
        for endpoint in self.device.inner.syn_destinations() {
            self.ensure_listener(endpoint);
        }
    }

    /// Returns the current number of sockets (listeners plus flows).
    /// Derived from the set on each use; the set is small and bounded.
    pub(crate) fn socket_count(&self) -> usize {
        self.sockets.iter().count()
    }

    /// Whether any flow's upstream-to-client pending buffer is beyond
    /// the high-water mark. While true the engine stops consuming
    /// flow-data events, so relay tasks block on the bounded channel
    /// and stop reading their upstreams instead of the pending buffer
    /// growing by everything the upstream sends.
    pub(crate) fn rx_backpressured(&self) -> bool {
        self.flows
            .values()
            .any(|flow| flow.pending_to_client.len() - flow.pending_pos > MAX_PENDING_RX_BYTES)
    }

    /// Allocates a listen socket for `endpoint` when none is waiting,
    /// touching its last-seen time when one already exists. At the
    /// socket budget the least-recently-seen idle listener is evicted
    /// (and its SYN gate mark dropped) to make room; when every slot
    /// is a live flow the SYN is dropped instead.
    pub(crate) fn ensure_listener(&mut self, endpoint: IpListenEndpoint) {
        if let Some(listener) = self.listeners.get_mut(&endpoint) {
            listener.last_seen = std::time::Instant::now();
            return;
        }
        if self.socket_count() >= MAX_TCP_SOCKETS && !self.evict_oldest_idle_listener() {
            warn!(%endpoint, "dropping TUN SYN: TCP socket limit reached by live flows");
            self.device.inner.unmark_listener_ready(endpoint);
            return;
        }
        let mut socket = TcpSocket::new(
            TcpSocketBuffer::new(vec![0_u8; TCP_BUFFER_BYTES]),
            TcpSocketBuffer::new(vec![0_u8; TCP_BUFFER_BYTES]),
        );
        if let Err(error) = socket.listen(endpoint) {
            warn!(%endpoint, %error, "failed to listen on TUN destination");
            self.device.inner.unmark_listener_ready(endpoint);
            return;
        }
        let handle = self.sockets.add(socket);
        self.listeners.insert(
            endpoint,
            Listener {
                handle,
                last_seen: std::time::Instant::now(),
            },
        );
        self.device.inner.mark_listener_ready(endpoint);
        debug!(%endpoint, "TUN listener created for sniffed destination");
    }

    /// Removes the least-recently-seen listener that is still actually
    /// listening. Returns whether a slot was freed.
    pub(crate) fn evict_oldest_idle_listener(&mut self) -> bool {
        let oldest = self
            .listeners
            .iter()
            .filter(|(_endpoint, listener)| {
                self.sockets
                    .get::<TcpSocket>(listener.handle)
                    .is_listening()
            })
            .min_by_key(|(_endpoint, listener)| listener.last_seen)
            .map(|(endpoint, _listener)| *endpoint);
        let Some(endpoint) = oldest else {
            return false;
        };
        let Some(listener) = self.listeners.remove(&endpoint) else {
            return false;
        };
        self.sockets.remove(listener.handle);
        self.device.inner.unmark_listener_ready(endpoint);
        debug!(%endpoint, "evicted idle TUN listener to free a socket slot");
        true
    }

    /// Applies one event from a relay or pump task.
    pub(crate) fn handle_event(&mut self, event: InternalEvent) {
        match event {
            InternalEvent::PumpFailed(_) => {
                // Handled by the run loop itself; never routed here.
            }
            InternalEvent::FlowReady(handle) => {
                if let Some(flow) = self.flows.get_mut(&handle) {
                    flow.upstream = UpstreamState::Connected;
                }
            }
            InternalEvent::FlowData(handle, bytes) => {
                if let Some(flow) = self.flows.get_mut(&handle)
                    && flow.upstream != UpstreamState::Failed
                {
                    flow.queue_to_client(&bytes);
                }
            }
            InternalEvent::FlowEof(handle) => {
                if let Some(flow) = self.flows.get_mut(&handle)
                    && flow.upstream != UpstreamState::Failed
                {
                    flow.read_eof = true;
                }
            }
            InternalEvent::FlowFailed(handle, error) => {
                if let Some(flow) = self.flows.get_mut(&handle) {
                    warn!(dest = %flow.dest, remote = %flow.remote, %error, "TUN upstream flow failed; resetting client flow");
                    flow.upstream = UpstreamState::Failed;
                }
            }
        }
    }

    /// Moves listeners to flows, spawns relays, transfers payload in
    /// both directions, and retires finished sockets.
    ///
    /// Returns `true` when the caller should poll again immediately
    /// (a reset is waiting for its egress poll).
    pub(crate) fn service_flows(&mut self) -> bool {
        self.sweep_sockets();
        self.spawn_relays();

        let mut immediate = false;
        let handles: Vec<SocketHandle> = self.flows.keys().copied().collect();
        for handle in handles {
            let Some(flow) = self.flows.get_mut(&handle) else {
                continue;
            };
            let socket = self.sockets.get_mut::<TcpSocket>(handle);

            if flow.upstream == UpstreamState::Failed {
                if flow.reset == ResetState::AbortIssued {
                    // A poll ran at the top of this iteration, after the
                    // abort was issued, so the reset has been emitted.
                    flow.reset = ResetState::AbortPolled;
                }
                if socket.state() != TcpState::Closed && flow.reset == ResetState::NotReset {
                    socket.abort();
                    flow.reset = ResetState::AbortIssued;
                    immediate = true;
                }
                continue;
            }
            if socket.state() == TcpState::Closed {
                continue;
            }

            // Record the peer FIN as a fact about the connection, not
            // the current state: when upstream EOF arrived first, the
            // engine already closed its side (FinWait*/LastAck) and
            // `CloseWait` never reappears. `FinWait2` alone means our
            // FIN was ACKed, not that the peer FIN arrived.
            if matches!(
                socket.state(),
                TcpState::CloseWait | TcpState::LastAck | TcpState::Closing | TcpState::TimeWait
            ) {
                flow.peer_fin = true;
            }

            if flow.upstream == UpstreamState::Connected {
                // Only forward EOF once every byte the client sent
                // before its FIN has been handed to the relay; taking
                // the sender while the channel is momentarily full
                // would drop buffered client bytes.
                let drained = Self::move_client_to_upstream(flow, socket);
                if drained && flow.peer_fin && !flow.client_eof_sent {
                    flow.to_upstream.take();
                    flow.client_eof_sent = true;
                }
            }

            Self::move_upstream_to_client(&self.speedometer, flow, socket);

            if flow.read_eof
                && flow.pending_pos >= flow.pending_to_client.len()
                && socket.may_send()
            {
                // Closing moves the socket out of `may_send`, so this
                // runs at most once per flow.
                socket.close();
            }
        }

        self.retire_flows();
        immediate
    }

    /// Reclassifies every socket in the set in one sweep: closed
    /// listeners are removed and replaced, sockets in any active
    /// state with endpoints (`SynReceived` through `CloseWait`) become
    /// flows even if they transited `Established` inside a single poll,
    /// and replacements are allocated for consumed listeners. Flows
    /// already registered are left to `retire_flows`, which owns the
    /// reset-then-remove timing for failed flows.
    pub(crate) fn sweep_sockets(&mut self) {
        struct FreshFlow {
            handle: SocketHandle,
            dest: SocketAddr,
            remote: SocketAddr,
            state: TcpState,
            listen_endpoint: Option<IpListenEndpoint>,
        }

        let mut closed_listeners: Vec<(IpListenEndpoint, SocketHandle)> = Vec::new();
        let mut orphan_closed: Vec<SocketHandle> = Vec::new();
        let mut missing_listeners: Vec<(IpListenEndpoint, SocketHandle)> = Vec::new();
        let mut fresh: Vec<FreshFlow> = Vec::new();

        for (handle, _socket) in self.sockets.iter() {
            if self.flows.contains_key(&handle) {
                continue;
            }
            let listener_endpoint = self
                .listeners
                .iter()
                .find(|(_endpoint, listener)| listener.handle == handle)
                .map(|(endpoint, _listener)| *endpoint);
            let socket = self.sockets.get::<TcpSocket>(handle);
            match socket.state() {
                TcpState::Closed => {
                    if let Some(endpoint) = listener_endpoint {
                        closed_listeners.push((endpoint, handle));
                    } else {
                        orphan_closed.push(handle);
                    }
                }
                TcpState::Listen => {
                    if listener_endpoint.is_none() {
                        missing_listeners.push((socket.listen_endpoint(), handle));
                    }
                }
                state => {
                    if let (Some(local), Some(remote)) =
                        (socket.local_endpoint(), socket.remote_endpoint())
                    {
                        let listen_endpoint = listener_endpoint.or_else(|| {
                            let endpoint = socket.listen_endpoint();
                            if endpoint.port != 0 {
                                Some(endpoint)
                            } else {
                                None
                            }
                        });
                        fresh.push(FreshFlow {
                            handle,
                            dest: SocketAddr::from(local),
                            remote: SocketAddr::from(remote),
                            state,
                            listen_endpoint,
                        });
                    }
                }
            }
        }

        for (endpoint, handle) in missing_listeners {
            // Entry API: an endpoint that somehow already has a
            // listener keeps its original registration untouched.
            self.listeners.entry(endpoint).or_insert_with(|| Listener {
                handle,
                last_seen: std::time::Instant::now(),
            });
            self.device.inner.mark_listener_ready(endpoint);
        }
        for handle in orphan_closed {
            self.sockets.remove(handle);
        }

        let mut replacements: Vec<IpListenEndpoint> = Vec::new();
        for (endpoint, handle) in closed_listeners {
            self.listeners.remove(&endpoint);
            self.sockets.remove(handle);
            self.device.inner.unmark_listener_ready(endpoint);
            replacements.push(endpoint);
            debug!(%endpoint, "TUN listener closed by stack; allocating a replacement");
        }
        for flow in fresh {
            if let Some(endpoint) = flow.listen_endpoint {
                self.listeners.remove(&endpoint);
                replacements.push(endpoint);
            }
            debug!(dest = %flow.dest, remote = %flow.remote, state = %flow.state, "TUN flow registered; terminating into SOCKS5 tunnel");
            self.flows
                .insert(flow.handle, Flow::new(flow.dest, flow.remote));
        }
        for endpoint in replacements {
            self.ensure_listener(endpoint);
        }
    }

    /// Spawns the upstream relay task for newly established flows.
    pub(crate) fn spawn_relays(&mut self) {
        struct SpawnJob {
            handle: SocketHandle,
            dest: SocketAddr,
            from_engine: mpsc::Receiver<Vec<u8>>,
            abort: Arc<FlowAbort>,
        }
        let mut jobs: Vec<SpawnJob> = Vec::new();
        for (handle, flow) in &mut self.flows {
            if flow.upstream != UpstreamState::NotStarted {
                continue;
            }
            let socket = self.sockets.get::<TcpSocket>(*handle);
            // CloseWait counts: a client that sent data and FIN inside
            // one poll batch must still get its tunnel.
            if !matches!(socket.state(), TcpState::Established | TcpState::CloseWait) {
                continue;
            }
            let (to_upstream, from_engine) = mpsc::channel(UPSTREAM_CHANNEL_CAPACITY);
            let abort = Arc::new(FlowAbort::default());
            flow.to_upstream = Some(to_upstream);
            flow.abort = Some(Arc::clone(&abort));
            flow.upstream = UpstreamState::Connecting;
            jobs.push(SpawnJob {
                handle: *handle,
                dest: flow.dest,
                from_engine,
                abort,
            });
        }
        for job in jobs {
            let channels = FlowChannels {
                control: self.control_tx.clone(),
                data: self.data_tx.clone(),
            };
            let upstream = self.upstream_socks_addr;
            let speedometer = self.speedometer.clone();
            self.flow_tasks.spawn(async move {
                upstream_relay(
                    job.handle,
                    job.dest,
                    upstream,
                    job.from_engine,
                    channels,
                    speedometer,
                    job.abort,
                )
                .await;
            });
        }
    }

    /// Copies socket receive bytes toward upstream while the bounded
    /// channel has room, leaving the rest buffered in the socket so TCP
    /// backpressure reaches the client.
    ///
    /// Returns whether the socket receive buffer is now drained, which
    /// callers use to decide when a client FIN may be forwarded as EOF
    /// without dropping buffered bytes.
    pub(crate) fn move_client_to_upstream(flow: &mut Flow, socket: &mut TcpSocket<'_>) -> bool {
        let Some(to_upstream) = &flow.to_upstream else {
            return true;
        };
        while socket.can_recv() && to_upstream.capacity() > 0 {
            let mut buffer = vec![0_u8; RELAY_CHUNK_BYTES];
            match socket.recv_slice(&mut buffer) {
                Ok(count) => {
                    if count == 0 {
                        break;
                    }
                    buffer.truncate(count);
                    if to_upstream.try_send(buffer).is_err() {
                        // The relay task is gone (it reports its own
                        // failure); reset this flow rather than stall.
                        flow.upstream = UpstreamState::Failed;
                        return false;
                    }
                }
                Err(_) => break,
            }
        }
        !socket.can_recv()
    }

    /// Copies queued upstream bytes into the socket send buffer,
    /// counting each byte as `rx` when the stack accepts it.
    pub(crate) fn move_upstream_to_client(
        speedometer: &Speedometer,
        flow: &mut Flow,
        socket: &mut TcpSocket<'_>,
    ) {
        while flow.pending_pos < flow.pending_to_client.len() {
            let pending = &flow.pending_to_client[flow.pending_pos..];
            match socket.send_slice(pending) {
                Ok(count) => {
                    if count == 0 {
                        break;
                    }
                    flow.pending_pos += count;
                    speedometer.record_rx(u64::try_from(count).unwrap_or(u64::MAX));
                }
                Err(_) => break,
            }
        }
        if flow.pending_pos >= flow.pending_to_client.len() {
            flow.pending_to_client.clear();
            flow.pending_pos = 0;
        } else if flow.pending_pos >= RELAY_CHUNK_BYTES {
            // Drop the sent prefix of a long-lived buffer instead of
            // retaining it until the buffer fully drains.
            flow.pending_to_client.drain(..flow.pending_pos);
            flow.pending_pos = 0;
        }
    }

    /// Removes flows whose socket reached `Closed` (after a reset was
    /// polled out, or after a clean FIN exchange).
    pub(crate) fn retire_flows(&mut self) {
        let mut retired: Vec<SocketHandle> = Vec::new();
        for (handle, flow) in &self.flows {
            let state = self.sockets.get::<TcpSocket>(*handle).state();
            let reset_done = flow.reset != ResetState::AbortIssued;
            if state == TcpState::Closed && reset_done {
                retired.push(*handle);
            }
        }
        for handle in retired {
            if let Some(flow) = self.flows.remove(&handle)
                && let Some(abort) = &flow.abort
            {
                abort.abort();
            }
            self.sockets.remove(handle);
            debug!(%handle, "TUN flow retired");
        }
    }
}

/// Derives a non-zero `smoltcp` random seed from OS entropy when
/// available (falling back to the wall clock and process id). The seed
/// only needs to differ per boot to avoid predictable TCP initial
/// sequence numbers.
fn random_seed() -> u64 {
    let mut bytes = [0_u8; 8];
    if getrandom::fill(&mut bytes).is_ok() {
        let seed = u64::from_le_bytes(bytes);
        if seed != 0 {
            return seed;
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or_default(|elapsed| elapsed.as_nanos());
    let seed =
        u64::try_from(nanos).unwrap_or(u64::MAX) ^ u64::from(std::process::id()).rotate_left(32);
    if seed == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        seed
    }
}
