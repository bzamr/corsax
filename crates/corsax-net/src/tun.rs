//! Userspace TUN data plane: `smoltcp` TCP termination relayed over
//! SOCKS5 `CONNECT` to the chain upstream.
//!
//! [`TunForwarder`] owns a [`smoltcp`](https://docs.rs/smoltcp) interface
//! (`Medium::Ip`, IPv4 only) and terminates incoming TCP flows inside the
//! stack. For every established flow it opens a SOCKS5 `CONNECT` tunnel
//! to [`TunConfig::upstream_socks_addr`] for the flow's original
//! destination IP and port, then relays bytes in both directions,
//! counting payload bytes into a shared [`Speedometer`]: bytes read from
//! the TUN side and written upstream as `tx`, bytes read from upstream
//! and written into the stack socket as `rx`. SOCKS5 framing bytes are
//! never counted.
//!
//! # Packet pump shape
//!
//! `smoltcp`'s [`smoltcp::phy::Device`] token API is
//! synchronous, while `tun-rs` and file descriptors are async. The
//! forwarder therefore always drives `smoltcp` over a bounded in-memory
//! queue device (`Medium::Ip`) and adapts each transport to those queues
//! with an async packet pump:
//!
//! * production runs over a `tun-rs` [`tun_rs::AsyncDevice`]
//!   created from [`TunConfig`] ([`TunForwarder::bind`]), adopted from an
//!   existing device ([`TunForwarder::from_async_device`]), or attached
//!   from an owned file descriptor passed by a privileged helper
//!   ([`TunForwarder::from_owned_fd`]);
//! * tests run completely unprivileged over the same queue device via
//!   [`TunForwarder::with_virtual_device`] and its
//!   [`VirtualTunHandle`], without touching host networking.
//!
//! Queues are bounded; under overload the pump drops packets rather than
//! growing memory without limit. TCP retransmission covers the loss for
//! terminated flows.
//!
//! # Deferred to `corsax-netd` (next step)
//!
//! * Privileged TUN creation and handoff: [`TunForwarder::bind`] creates
//!   the device in-process and therefore needs `CAP_NET_ADMIN` today,
//!   which is exactly what the privileged helper exists to avoid. The
//!   helper will create the device and hand its descriptor over
//!   (`from_owned_fd` / `from_async_device`).
//! * System routing and `fwmark` loop prevention: nothing here installs
//!   routes, and the upstream SOCKS5 connections are not yet exempted
//!   from TUN routing, so the helper must mark/block them to stop loops.
//! * UDP-over-SOCKS5: UDP packets arriving on the TUN are dropped.
//! * IPv6: the stack is configured IPv4-only for now.
//!
//! Clean shutdown follows the local proxy server: send `true` on the
//! watched channel (or drop its sender) and [`TunForwarder::run`]
//! aborts active relays and returns.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::os::fd::OwnedFd;

use smoltcp::iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{
    Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use thiserror::Error;
#[cfg(unix)]
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tracing::{debug, warn};

use crate::speedometer::Speedometer;

/// Default TUN interface name used by [`TunConfig::new`].
const DEFAULT_INTERFACE_NAME: &str = "corsax-tun";
/// Default TUN IPv4 address used by [`TunConfig::new`].
const DEFAULT_IPV4_ADDR: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
/// Default prefix length used by [`TunConfig::new`].
const DEFAULT_PREFIX_LEN: u8 = 24;
/// Default MTU used by [`TunConfig::new`].
const DEFAULT_MTU: u16 = 1500;
/// Smallest accepted MTU: the IPv4 minimum packet size.
const MIN_MTU: u16 = 576;
/// Longest tolerated interface name (Linux `IFNAMSIZ` minus the NUL).
const MAX_INTERFACE_NAME_LEN: usize = 15;
/// Maximum queued packets per direction between pump tasks and the stack.
const MAX_QUEUED_PACKETS: usize = 128;
/// Maximum simultaneous `smoltcp` TCP sockets (listeners plus flows).
const MAX_TCP_SOCKETS: usize = 32;
/// Per-socket rx/tx buffer size in the stack.
const TCP_BUFFER_BYTES: usize = 32 * 1024;
/// Bytes buffered per relay step in each direction.
const RELAY_CHUNK_BYTES: usize = 8192;
/// Per-flow engine-to-upstream channel capacity, in chunks.
const UPSTREAM_CHANNEL_CAPACITY: usize = 16;
/// Capacity of the channel carrying flow and pump events to the engine.
const ENGINE_EVENT_CAPACITY: usize = 256;
/// How long a SOCKS5 connect plus handshake may take before the flow is
/// reset. Matches the local proxy upstream timeout.
const SOCKS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on one engine wait, so lost wakeups still make progress
/// within a few milliseconds instead of stalling until a stack timer.
const MAX_ENGINE_WAIT: Duration = Duration::from_millis(5);
/// How long the stack device holds back a SYN whose listener is not
/// registered yet (a pump task queued it after the engine's sniff
/// pass), giving the engine a bounded window to allocate the listener
/// instead of the stack resetting the first SYN of a burst.
const SYN_GATE_HOLD: Duration = Duration::from_millis(50);
/// Per-flow upstream bytes buffered in the engine beyond this point
/// pause consumption of flow-data events, so a client that stops
/// reading cannot grow `pending_to_client` without bound.
const MAX_PENDING_RX_BYTES: usize = 64 * 1024;

/// Why building or running a [`TunForwarder`] failed.
///
/// Per-flow upstream failures (a refused SOCKS5 connection, a rejected
/// `CONNECT`, a dropped upstream) never surface here: they reset only
/// that flow and the forwarder keeps running.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TunError {
    /// A [`TunConfig`] field combination is not usable.
    #[error("invalid TUN configuration: {reason}")]
    InvalidConfig {
        /// Which rule the configuration broke.
        reason: String,
    },
    /// The TUN device could not be created (usually missing privilege).
    #[error("failed to create TUN device {interface_name}: {source}")]
    CreateDevice {
        /// Interface that was asked for.
        interface_name: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Reading or writing packets on the transport failed.
    #[error("TUN packet I/O failed: {source}")]
    Io {
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
}

/// Why one flow's upstream tunnel failed.
///
/// SOCKS5 failures are deliberately not part of the public
/// [`TunError`]: they never escape [`TunForwarder::run`], they only
/// reset the affected flow (and are logged there), so callers cannot
/// act on them beyond what the forwarder already does.
#[derive(Debug, Error)]
enum RelayError {
    /// Connecting to, or exchanging bytes with, the SOCKS5 upstream failed.
    #[error("failed to reach SOCKS5 upstream at {upstream}: {source}")]
    SocksConnect {
        /// SOCKS5 server address that was contacted.
        upstream: SocketAddr,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The SOCKS5 server answered with bytes that are not a valid reply.
    #[error("SOCKS5 handshake with {upstream} failed: {reason}")]
    SocksHandshake {
        /// SOCKS5 server address that was contacted.
        upstream: SocketAddr,
        /// What was wrong with the reply.
        reason: String,
    },
    /// The SOCKS5 server refused the `CONNECT` request.
    #[error("SOCKS5 upstream at {upstream} rejected CONNECT with reply code {reply_code}")]
    SocksRejected {
        /// SOCKS5 server address that was contacted.
        upstream: SocketAddr,
        /// SOCKS5 reply code (`REP`) from the server.
        reply_code: u8,
    },
    /// The flow destination is not an IPv4 address this IPv4-only stack
    /// can relay.
    #[error("unsupported destination {dest} for SOCKS5 CONNECT (IPv4 only)")]
    UnsupportedDestination {
        /// Destination the client asked for.
        dest: SocketAddr,
    },
    /// Relaying payload to or from the upstream failed.
    #[error("upstream relay I/O failed: {source}")]
    Io {
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
}

/// Settings for a [`TunForwarder`].
///
/// Construct with [`TunConfig::new`] or [`Default`], then adjust the
/// public fields. [`TunConfig::validate`] runs at forwarder construction
/// and rejects unusable combinations (over-long interface names, a
/// prefix longer than 32, an MTU below the IPv4 minimum, an unspecified
/// upstream, and similar).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TunConfig {
    /// Name of the TUN interface to create or attach.
    pub interface_name: String,
    /// IPv4 address assigned to the TUN side of the stack.
    pub ipv4_addr: Ipv4Addr,
    /// Prefix length of [`TunConfig::ipv4_addr`], at most 32.
    pub prefix_len: u8,
    /// Maximum transmission unit, in bytes (at least 576).
    pub mtu: u16,
    /// SOCKS5 server every terminated flow is tunnelled to.
    pub upstream_socks_addr: SocketAddr,
}

impl TunConfig {
    /// Creates a config forwarding to `upstream_socks_addr` with the
    /// default interface name, `10.200.0.1/24` TUN address, and 1500 MTU.
    #[must_use]
    pub fn new(upstream_socks_addr: SocketAddr) -> Self {
        Self {
            interface_name: DEFAULT_INTERFACE_NAME.to_owned(),
            ipv4_addr: DEFAULT_IPV4_ADDR,
            prefix_len: DEFAULT_PREFIX_LEN,
            mtu: DEFAULT_MTU,
            upstream_socks_addr,
        }
    }

    /// Checks this config for combinations the forwarder cannot run.
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] describing the first broken
    /// rule.
    pub fn validate(&self) -> Result<(), TunError> {
        let invalid = |reason: String| Err(TunError::InvalidConfig { reason });
        if self.interface_name.is_empty() {
            return invalid("interface name must not be empty".to_owned());
        }
        if self.interface_name.len() > MAX_INTERFACE_NAME_LEN {
            return invalid(format!(
                "interface name {:?} exceeds {MAX_INTERFACE_NAME_LEN} bytes",
                self.interface_name
            ));
        }
        if self
            .interface_name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '\\')
        {
            return invalid(format!(
                "interface name {:?} contains a control character, whitespace, or path separator",
                self.interface_name
            ));
        }
        if self.ipv4_addr.is_unspecified()
            || self.ipv4_addr.is_multicast()
            || self.ipv4_addr.is_broadcast()
        {
            return invalid(format!(
                "TUN IPv4 address {} is not a usable unicast address",
                self.ipv4_addr
            ));
        }
        if self.prefix_len > 32 {
            return invalid(format!("prefix length {} exceeds 32", self.prefix_len));
        }
        if self.mtu < MIN_MTU {
            return invalid(format!(
                "MTU {mtu} is below the IPv4 minimum of {MIN_MTU}",
                mtu = self.mtu
            ));
        }
        if self.upstream_socks_addr.port() == 0 || self.upstream_socks_addr.ip().is_unspecified() {
            return invalid(format!(
                "upstream SOCKS5 address {} has no usable port or address",
                self.upstream_socks_addr
            ));
        }
        Ok(())
    }
}

impl Default for TunConfig {
    /// Returns a config with the default interface, address, and MTU and
    /// an unset loopback upstream. Set `upstream_socks_addr` (and any
    /// other field) before building a forwarder; validation rejects the
    /// placeholder upstream used here.
    fn default() -> Self {
        Self::new(SocketAddr::from(([127, 0, 0, 1], 0)))
    }
}

/// One queued inbound packet with its arrival time (for the SYN gate).
#[derive(Debug)]
struct QueuedPacket {
    /// Raw IPv4 packet bytes.
    bytes: Vec<u8>,
    /// When the packet entered the queue.
    enqueued_at: std::time::Instant,
}

/// All mutable queue state under one lock, so lock ordering is trivial
/// and logging never happens while held.
#[derive(Debug, Default)]
struct QueueState {
    /// Packets travelling from the transport into the stack.
    rx: VecDeque<QueuedPacket>,
    /// Packets travelling from the stack out to the transport.
    tx: VecDeque<Vec<u8>>,
    /// Destinations with a registered listener, for the SYN gate.
    ready_listeners: std::collections::HashSet<IpListenEndpoint>,
    /// Set once the engine has stopped, so peer waits can end.
    closed: bool,
}

/// Shared packet queues between the stack device and its pump tasks (or,
/// for the virtual transport, the peer handle).
#[derive(Debug)]
struct QueueInner {
    state: std::sync::Mutex<QueueState>,
    /// Signalled whenever `rx` gains a packet.
    rx_notify: Notify,
    /// Signalled whenever `tx` gains a packet or the queues close.
    tx_notify: Notify,
}

impl QueueInner {
    fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(QueueState::default()),
            rx_notify: Notify::new(),
            tx_notify: Notify::new(),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.state.lock().expect("TUN queue lock poisoned")
    }

    /// Queues an inbound packet for the stack, dropping it (with a
    /// warning) when the bounded queue is full or already closed.
    ///
    /// Returns whether the packet was queued.
    fn push_rx(&self, packet: Vec<u8>) -> bool {
        let dropped = {
            let mut state = self.lock_state();
            if state.closed || state.rx.len() >= MAX_QUEUED_PACKETS {
                Some((state.rx.len(), state.closed))
            } else {
                state.rx.push_back(QueuedPacket {
                    bytes: packet,
                    enqueued_at: std::time::Instant::now(),
                });
                None
            }
        };
        if let Some((queued, closed)) = dropped {
            warn!(
                queued,
                closed, "dropping inbound TUN packet: queue full or closed"
            );
            return false;
        }
        // `notify_one` stores a permit when nobody is waiting yet, so a
        // packet queued just before the engine waits is not missed.
        self.rx_notify.notify_one();
        true
    }

    /// Queues an outbound packet from the stack to the transport. The
    /// device contract has no failure return, so overflow drops are
    /// logged and the send is treated as consumed.
    fn push_tx(&self, packet: Vec<u8>) {
        let dropped = {
            let mut state = self.lock_state();
            if state.tx.len() >= MAX_QUEUED_PACKETS {
                Some(state.tx.len())
            } else {
                state.tx.push_back(packet);
                None
            }
        };
        if let Some(queued) = dropped {
            warn!(queued, "dropping outbound TUN packet: queue full");
            return;
        }
        self.tx_notify.notify_one();
    }

    /// Pops the next inbound packet for the stack, holding back a SYN
    /// whose listener is not registered yet for at most
    /// [`SYN_GATE_HOLD`] (see its documentation). Older SYNs are
    /// released to the stack, which resets them if still unlistened.
    fn pop_rx_for_stack(&self) -> Option<Vec<u8>> {
        let mut state = self.lock_state();
        let front = state.rx.front()?;
        if let Some(endpoint) = syn_destination(&front.bytes)
            && !state.ready_listeners.contains(&endpoint)
            && front.enqueued_at.elapsed() < SYN_GATE_HOLD
        {
            return None;
        }
        state.rx.pop_front().map(|packet| packet.bytes)
    }

    fn pop_tx(&self) -> Option<Vec<u8>> {
        self.lock_state().tx.pop_front()
    }

    fn queued_tx(&self) -> usize {
        self.lock_state().tx.len()
    }

    fn is_closed(&self) -> bool {
        self.lock_state().closed
    }

    /// Marks the queues closed and wakes every waiter.
    fn close(&self) {
        self.lock_state().closed = true;
        self.rx_notify.notify_waiters();
        self.tx_notify.notify_waiters();
    }

    /// Records that a listener for `endpoint` exists, releasing the
    /// SYN gate for packets to it.
    fn mark_listener_ready(&self, endpoint: IpListenEndpoint) {
        self.lock_state().ready_listeners.insert(endpoint);
    }

    /// Drops the ready mark for `endpoint` (listener gone or replaced
    /// listeners could not be allocated).
    fn unmark_listener_ready(&self, endpoint: IpListenEndpoint) {
        self.lock_state().ready_listeners.remove(&endpoint);
    }

    /// Destination endpoints of queued TCP SYNs without ACK, used only
    /// as a routing hint for creating listen sockets; the stack itself
    /// revalidates every packet.
    fn syn_destinations(&self) -> Vec<IpListenEndpoint> {
        let state = self.lock_state();
        state
            .rx
            .iter()
            .filter_map(|packet| syn_destination(&packet.bytes))
            .collect()
    }
}

/// Closes the queues when dropped, so `run` error and cancellation
/// paths wake virtual-device peers instead of leaving them hanging.
struct QueueCloseGuard(Arc<QueueInner>);

impl Drop for QueueCloseGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Peeks a raw IPv4/TCP packet for the SYN-without-ACK shape and returns
/// its destination endpoint. No checksum validation: this is only a
/// hint for allocating a listen socket, and `smoltcp` remains the
/// authority on packet validity.
fn syn_destination(packet: &[u8]) -> Option<IpListenEndpoint> {
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len + 20 {
        return None;
    }
    if packet[9] != 6 {
        return None;
    }
    let flags = packet[header_len + 13];
    if flags & SYN == 0 || flags & ACK != 0 {
        return None;
    }
    let port = u16::from_be_bytes([packet[header_len + 2], packet[header_len + 3]]);
    if port == 0 {
        return None;
    }
    // The destination address sits at a fixed offset in the IPv4 header,
    // unlike the port, which follows the variable-length IP header.
    let addr = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast() {
        return None;
    }
    Some(IpListenEndpoint {
        addr: Some(IpAddress::from(addr)),
        port,
    })
}

/// `smoltcp` device over [`QueueInner`]: receive pops the inbound queue,
/// transmit points at the outbound queue.
#[derive(Debug)]
struct QueueDevice {
    inner: Arc<QueueInner>,
    mtu: usize,
}

impl Device for QueueDevice {
    type RxToken<'a> = QueueRxToken;
    type TxToken<'a> = QueueTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.inner.pop_rx_for_stack()?;
        Some((QueueRxToken { packet }, QueueTxToken { inner: &self.inner }))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(QueueTxToken { inner: &self.inner })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Receive token carrying one already-queued packet.
struct QueueRxToken {
    packet: Vec<u8>,
}

impl smoltcp::phy::RxToken for QueueRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

/// Transmit token appending the produced packet to the outbound queue.
struct QueueTxToken<'a> {
    inner: &'a QueueInner,
}

impl smoltcp::phy::TxToken for QueueTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0_u8; len];
        let result = f(&mut buffer);
        self.inner.push_tx(buffer);
        result
    }
}

/// The packet transport feeding a [`TunForwarder`]'s queues.
enum Transport {
    /// Production path over a `tun-rs` async device.
    Tun(Arc<tun_rs::AsyncDevice>),
    /// Production handoff path over an adopted descriptor.
    #[cfg(unix)]
    Fd(Arc<AsyncFd<File>>),
    /// Tests: the [`VirtualTunHandle`] peer feeds the queues directly.
    Virtual,
}

impl Transport {
    fn kind_name(&self) -> &'static str {
        match self {
            Self::Tun(_) => "tun-rs async device",
            #[cfg(unix)]
            Self::Fd(_) => "adopted file descriptor",
            Self::Virtual => "virtual in-memory device",
        }
    }
}

/// Peer end of a virtual TUN device, for unprivileged tests.
///
/// Packets handed to [`VirtualTunHandle::inject_inbound`] travel into
/// the forwarder's stack exactly as packets read from a TUN device
/// would; packets the stack emits are collected with
/// [`VirtualTunHandle::take_outbound`]. Tests typically back a second
/// `smoltcp` stack with these two methods, so a full TCP handshake
/// runs through the real stack code on both sides.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct VirtualTunHandle {
    inner: Arc<QueueInner>,
    mtu: usize,
}

impl VirtualTunHandle {
    /// Returns the MTU packets are expected to stay within.
    #[must_use]
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Queues `packet` as if read from the TUN device (toward the stack).
    ///
    /// Returns `false` without queueing when the bounded queue is full
    /// or the forwarder has stopped.
    ///
    /// # Panics
    ///
    /// Panics if the queue lock has been poisoned by a panicked task.
    #[must_use]
    pub fn inject_inbound(&self, packet: &[u8]) -> bool {
        self.inner.push_rx(packet.to_vec())
    }

    /// Takes the next packet emitted by the stack toward the TUN
    /// device, waiting for one when the outbound queue is empty.
    /// Returns `None` once the forwarder has stopped and the queue is
    /// drained. Clones of the handle compete: each packet is delivered
    /// to exactly one waiter.
    ///
    /// # Panics
    ///
    /// Panics if the queue lock has been poisoned by a panicked task.
    pub async fn take_outbound(&self) -> Option<Vec<u8>> {
        loop {
            if let Some(packet) = self.inner.pop_tx() {
                return Some(packet);
            }
            if self.inner.is_closed() {
                return None;
            }
            self.inner.tx_notify.notified().await;
        }
    }

    /// Takes the next outbound packet without waiting.
    ///
    /// # Panics
    ///
    /// Panics if the queue lock has been poisoned by a panicked task.
    #[must_use]
    pub fn try_take_outbound(&self) -> Option<Vec<u8>> {
        self.inner.pop_tx()
    }

    /// Returns how many outbound packets are currently queued.
    ///
    /// # Panics
    ///
    /// Panics if the queue lock has been poisoned by a panicked pump
    /// task.
    #[must_use]
    pub fn queued_outbound(&self) -> usize {
        self.inner.queued_tx()
    }
}

/// Userspace TUN forwarder terminating TCP flows into SOCKS5 tunnels.
///
/// Bind with [`TunForwarder::bind`] (creates the TUN device, needs
/// privilege), [`TunForwarder::from_async_device`] or
/// [`TunForwarder::from_owned_fd`] (adopt a device a privileged helper
/// created), or [`TunForwarder::with_virtual_device`] (unprivileged
/// tests). Then drive it with [`TunForwarder::run`], passing a [`watch`]
/// receiver to request shutdown; sending `true` (or dropping the sender)
/// aborts active relays and returns cleanly.
///
/// # Examples
///
/// ```no_run
/// #[tokio::main(flavor = "current_thread")]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     use std::net::SocketAddr;
///
///     use corsax_net::{TunConfig, TunForwarder};
///     use tokio::sync::watch;
///
///     let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
///     let forwarder = TunForwarder::bind(TunConfig::new(upstream))?;
///     let (shutdown_tx, shutdown_rx) = watch::channel(false);
///     let task = tokio::spawn(forwarder.run(shutdown_rx));
///     shutdown_tx.send(true)?;
///     task.await??;
///     Ok(())
/// }
/// ```
#[non_exhaustive]
pub struct TunForwarder {
    config: TunConfig,
    speedometer: Speedometer,
    queues: Arc<QueueInner>,
    transport: Transport,
}

impl fmt::Debug for TunForwarder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunForwarder")
            .field("config", &self.config)
            .field("speedometer", &self.speedometer)
            .field("queues", &self.queues)
            .field("transport", &self.transport.kind_name())
            .finish()
    }
}

impl TunForwarder {
    /// Creates the TUN device described by `config` (requires privilege
    /// such as `CAP_NET_ADMIN` on Linux) with a fresh [`Speedometer`].
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config and
    /// [`TunError::CreateDevice`] when the device cannot be created.
    pub fn bind(config: TunConfig) -> Result<Self, TunError> {
        Self::bind_with_speedometer(config, Speedometer::new())
    }

    /// Creates the TUN device described by `config`, counting relayed
    /// bytes into `speedometer`.
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config and
    /// [`TunError::CreateDevice`] when the device cannot be created.
    pub fn bind_with_speedometer(
        config: TunConfig,
        speedometer: Speedometer,
    ) -> Result<Self, TunError> {
        config.validate()?;
        let device = tun_rs::DeviceBuilder::new()
            .name(config.interface_name.clone())
            .ipv4(config.ipv4_addr, config.prefix_len, None)
            .mtu(config.mtu)
            .build_async()
            .map_err(|source| TunError::CreateDevice {
                interface_name: config.interface_name.clone(),
                source,
            })?;
        debug!(
            interface = %config.interface_name,
            ipv4_addr = %config.ipv4_addr,
            prefix_len = config.prefix_len,
            mtu = config.mtu,
            upstream_socks_addr = %config.upstream_socks_addr,
            "TUN device created"
        );
        Ok(Self {
            queues: Arc::new(QueueInner::new()),
            config,
            speedometer,
            transport: Transport::Tun(Arc::new(device)),
        })
    }

    /// Adopts an already-created `tun-rs` async device, for example one
    /// a privileged helper built from a handed-over descriptor, with a
    /// fresh [`Speedometer`]. See
    /// [`TunForwarder::from_async_device_with_speedometer`].
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config.
    pub fn from_async_device(
        device: tun_rs::AsyncDevice,
        config: TunConfig,
    ) -> Result<Self, TunError> {
        Self::from_async_device_with_speedometer(device, config, Speedometer::new())
    }

    /// Adopts an already-created `tun-rs` async device, counting
    /// relayed bytes into `speedometer`. The device must already carry
    /// `config`'s address and MTU; adopting it involves no `unsafe` in
    /// this crate because the workspace forbids `unsafe` code outright.
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config.
    pub fn from_async_device_with_speedometer(
        device: tun_rs::AsyncDevice,
        config: TunConfig,
        speedometer: Speedometer,
    ) -> Result<Self, TunError> {
        config.validate()?;
        Ok(Self {
            queues: Arc::new(QueueInner::new()),
            config,
            speedometer,
            transport: Transport::Tun(Arc::new(device)),
        })
    }

    /// Attaches to a TUN descriptor handed over by a privileged helper
    /// (the future `corsax-netd` shape, Unix only) with a fresh
    /// [`Speedometer`]. See
    /// [`TunForwarder::from_owned_fd_with_speedometer`].
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config and
    /// [`TunError::Io`] when the descriptor cannot be prepared.
    #[cfg(unix)]
    pub fn from_owned_fd(fd: OwnedFd, config: TunConfig) -> Result<Self, TunError> {
        Self::from_owned_fd_with_speedometer(fd, config, Speedometer::new())
    }

    /// Attaches to a TUN descriptor handed over by a privileged helper
    /// (the future `corsax-netd` shape, Unix only), counting relayed
    /// bytes into `speedometer`. The descriptor must refer to an L3
    /// TUN device opened with `IFF_NO_PI`; it is switched to
    /// non-blocking mode here (consuming it makes that safe and
    /// intended) and stays owned through the returned forwarder,
    /// closing when the forwarder is dropped after
    /// [`TunForwarder::run`] ends.
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config and
    /// [`TunError::Io`] when the descriptor cannot be prepared or
    /// registered with the async runtime.
    #[cfg(unix)]
    #[expect(
        deprecated,
        reason = "AsyncFd::new is deprecated for lack of I/O safety in the generic case; \
                  an owned File cannot have its descriptor swapped while registered, \
                  and the non-deprecated register API is unsafe, which this workspace forbids"
    )]
    pub fn from_owned_fd_with_speedometer(
        fd: OwnedFd,
        config: TunConfig,
        speedometer: Speedometer,
    ) -> Result<Self, TunError> {
        config.validate()?;
        let file = File::from(fd);
        set_fd_nonblocking(&file)?;
        let async_fd = AsyncFd::new(file).map_err(|source| TunError::Io { source })?;
        Ok(Self {
            queues: Arc::new(QueueInner::new()),
            config,
            speedometer,
            transport: Transport::Fd(Arc::new(async_fd)),
        })
    }

    /// Builds a forwarder over an in-memory virtual TUN device with a
    /// fresh [`Speedometer`] (reachable via
    /// [`TunForwarder::speedometer`]) and returns it with the peer
    /// [`VirtualTunHandle`]. See
    /// [`TunForwarder::with_virtual_device_with_speedometer`].
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config.
    pub fn with_virtual_device(config: TunConfig) -> Result<(Self, VirtualTunHandle), TunError> {
        Self::with_virtual_device_with_speedometer(config, Speedometer::new())
    }

    /// Builds a forwarder over an in-memory virtual TUN device,
    /// counting relayed bytes into `speedometer`, and returns it with
    /// the peer [`VirtualTunHandle`]. This path needs no privilege and
    /// never touches host networking; it exists for tests and
    /// simulation.
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config.
    pub fn with_virtual_device_with_speedometer(
        config: TunConfig,
        speedometer: Speedometer,
    ) -> Result<(Self, VirtualTunHandle), TunError> {
        config.validate()?;
        let queues = Arc::new(QueueInner::new());
        let handle = VirtualTunHandle {
            inner: Arc::clone(&queues),
            mtu: usize::from(config.mtu),
        };
        Ok((
            Self {
                queues,
                config,
                speedometer,
                transport: Transport::Virtual,
            },
            handle,
        ))
    }

    /// Returns the configuration this forwarder was built with.
    #[must_use]
    pub fn config(&self) -> &TunConfig {
        &self.config
    }

    /// Returns the SOCKS5 upstream every flow is tunnelled to.
    #[must_use]
    pub fn upstream_socks_addr(&self) -> SocketAddr {
        self.config.upstream_socks_addr
    }

    /// Returns the meter counting payload bytes relayed by this
    /// forwarder.
    #[must_use]
    pub fn speedometer(&self) -> &Speedometer {
        &self.speedometer
    }

    /// Runs the packet pump and TCP termination until shutdown.
    ///
    /// Shutdown is signalled by sending `true` on the watched channel
    /// (or dropping its sender), matching
    /// [`crate::LocalProxyServer::run`]. Active
    /// relays are aborted, pump tasks stop, and the future resolves. A
    /// forwarder that has been shut down cannot be run again because it
    /// is consumed.
    ///
    /// Per-flow upstream failures reset only that flow (they do not
    /// fail this future); a failed transport read or write fails the
    /// forwarder with [`TunError::Io`].
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] if the config was mutated
    /// into an unusable state after construction (construction already
    /// validates, so this is defensive), [`TunError::Io`] when packet
    /// I/O on the transport fails, and the setup errors from building
    /// the stack interface.
    ///
    /// # Panics
    ///
    /// Panics if a queue lock has been poisoned by a panicked task.
    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), TunError> {
        let Self {
            config,
            speedometer,
            queues,
            transport,
        } = self;
        // Close the queues on drop (including error returns and future
        // cancellation) so peer waits on a virtual device always end.
        let _close_guard = QueueCloseGuard(Arc::clone(&queues));
        config.validate()?;

        // Control events (pump failures, ready/failure) are never
        // gated; only flow-data events (and the EOF that must stay
        // ordered behind them) pause under backpressure, so a stalled
        // client cannot delay other flows' lifecycle events.
        let (control_tx, mut control_rx) = mpsc::channel(ENGINE_EVENT_CAPACITY);
        let (data_tx, mut data_rx) = mpsc::channel(ENGINE_EVENT_CAPACITY);
        // Build the engine before spawning pumps: if stack setup
        // fails, no pump task has touched the queues yet.
        let mut engine = Engine::new(
            &config,
            speedometer,
            Arc::clone(&queues),
            control_tx,
            data_tx,
        )?;
        let mut pumps = JoinSet::new();
        spawn_pumps(
            &transport,
            &queues,
            config.mtu,
            &engine.control_tx,
            &mut pumps,
        );
        let mut outcome: Result<(), TunError> = Ok(());

        'engine: loop {
            let now = Instant::now();
            engine.sniff_new_listeners();
            engine
                .iface
                .poll(now, &mut engine.device, &mut engine.sockets);
            let immediate = engine.service_flows();

            if *shutdown_rx.borrow() {
                debug!("TUN forwarder shutdown requested");
                break 'engine;
            }
            if immediate {
                continue 'engine;
            }

            let wait = engine
                .iface
                .poll_delay(Instant::now(), &engine.sockets)
                .map_or(MAX_ENGINE_WAIT, |delay| {
                    std::time::Duration::from(delay).min(MAX_ENGINE_WAIT)
                });
            // Captured before the select: while backpressured, only
            // flow-data events wait until pending bytes drain into
            // their sockets again; control events stay ungated.
            let backpressured = engine.rx_backpressured();

            tokio::select! {
                changed = shutdown_rx.wait_for(|value| *value) => {
                    if changed.is_ok() {
                        debug!("TUN forwarder shutdown requested");
                    } else {
                        debug!("TUN forwarder shutdown sender dropped");
                    }
                    break 'engine;
                }
                () = queues.rx_notify.notified() => {}
                event = control_rx.recv() => {
                    match event {
                        Some(InternalEvent::PumpFailed(source)) => {
                            outcome = Err(TunError::Io { source });
                            break 'engine;
                        }
                        Some(other) => engine.handle_event(other),
                        None => break 'engine,
                    }
                }
                data_event = data_rx.recv(), if !backpressured => {
                    match data_event {
                        Some(other) => engine.handle_event(other),
                        None => break 'engine,
                    }
                }
                joined = engine.flow_tasks.join_next(), if !engine.flow_tasks.is_empty() => {
                    if let Some(Err(error)) = joined
                        && !error.is_cancelled() {
                            warn!(%error, "TUN upstream relay task failed");
                        }
                }
                () = sleep(wait) => {}
            }
        }

        abort_and_join(pumps, "packet pump").await;
        abort_and_join(engine.flow_tasks, "upstream relay").await;
        queues.close();
        outcome
    }
}

/// Aborts every task in the set and joins them, warning about any
/// that panicked (cancellations are expected here).
async fn abort_and_join(mut tasks: JoinSet<()>, label: &'static str) {
    tasks.abort_all();
    while let Some(joined) = tasks.join_next().await {
        if let Err(error) = joined
            && !error.is_cancelled()
        {
            warn!(%error, task = label, "TUN task failed during shutdown");
        }
    }
}

const _: () = {
    const fn assert_send<T: Send>() {}
    const fn assert_sync<T: Sync>() {}
    assert_send::<TunForwarder>();
    assert_sync::<TunForwarder>();
    assert_send::<VirtualTunHandle>();
    assert_sync::<VirtualTunHandle>();
    assert_send::<TunConfig>();
    assert_sync::<TunError>();
};

/// Engine-bound event channels for one relay task: control events
/// are never backpressured; data events (with flow EOF ordered
/// behind them) pause while the engine is backpressured.
#[derive(Debug, Clone)]
struct FlowChannels {
    /// Ready/failure events.
    control: mpsc::Sender<InternalEvent>,
    /// Payload and EOF events.
    data: mpsc::Sender<InternalEvent>,
}

/// Event delivered to the engine task by pump and relay tasks.
enum InternalEvent {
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
enum UpstreamState {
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
enum ResetState {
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
struct FlowAbort {
    signalled: std::sync::atomic::AtomicBool,
    notify: Notify,
}

impl FlowAbort {
    /// Signals the abort and wakes every waiter.
    fn abort(&self) {
        self.signalled
            .store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Waits until aborted.
    async fn wait(&self) {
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
struct Flow {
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
    pending_pos: usize,
}

impl Flow {
    fn new(dest: SocketAddr, remote: SocketAddr) -> Self {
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
    fn queue_to_client(&mut self, bytes: &[u8]) {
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
struct Listener {
    /// Socket set handle.
    handle: SocketHandle,
    /// Last time a SYN for this endpoint was sniffed (or it was created).
    last_seen: std::time::Instant,
}

/// The stack-owning engine. Exactly one task owns the interface, socket
/// set, and device; relay tasks communicate over channels so socket
/// state is never shared across tasks.
struct Engine {
    iface: Interface,
    device: QueueDevice,
    sockets: SocketSet<'static>,
    /// Listeners currently waiting for a flow, keyed by endpoint.
    listeners: HashMap<IpListenEndpoint, Listener>,
    /// Live terminated flows by socket handle.
    flows: HashMap<SocketHandle, Flow>,
    flow_tasks: JoinSet<()>,
    upstream_socks_addr: SocketAddr,
    speedometer: Speedometer,
    /// Control events (ready/failure), never backpressured.
    control_tx: mpsc::Sender<InternalEvent>,
    /// Flow-data and flow-EOF events (EOF stays ordered behind data),
    /// paused while any flow is backpressured.
    data_tx: mpsc::Sender<InternalEvent>,
}

impl Engine {
    fn new(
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
    fn sniff_new_listeners(&mut self) {
        for endpoint in self.device.inner.syn_destinations() {
            self.ensure_listener(endpoint);
        }
    }

    /// Returns the current number of sockets (listeners plus flows).
    /// Derived from the set on each use; the set is small and bounded.
    fn socket_count(&self) -> usize {
        self.sockets.iter().count()
    }

    /// Whether any flow's upstream-to-client pending buffer is beyond
    /// the high-water mark. While true the engine stops consuming
    /// flow-data events, so relay tasks block on the bounded channel
    /// and stop reading their upstreams instead of the pending buffer
    /// growing by everything the upstream sends.
    fn rx_backpressured(&self) -> bool {
        self.flows
            .values()
            .any(|flow| flow.pending_to_client.len() - flow.pending_pos > MAX_PENDING_RX_BYTES)
    }

    /// Allocates a listen socket for `endpoint` when none is waiting,
    /// touching its last-seen time when one already exists. At the
    /// socket budget the least-recently-seen idle listener is evicted
    /// (and its SYN gate mark dropped) to make room; when every slot
    /// is a live flow the SYN is dropped instead.
    fn ensure_listener(&mut self, endpoint: IpListenEndpoint) {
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
    fn evict_oldest_idle_listener(&mut self) -> bool {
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
    fn handle_event(&mut self, event: InternalEvent) {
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
    fn service_flows(&mut self) -> bool {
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
    fn sweep_sockets(&mut self) {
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
    fn spawn_relays(&mut self) {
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
    fn move_client_to_upstream(flow: &mut Flow, socket: &mut TcpSocket<'_>) -> bool {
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
    fn move_upstream_to_client(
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
    fn retire_flows(&mut self) {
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

/// Sets `O_NONBLOCK` on an owned TUN descriptor via the safe `nix`
/// `fcntl` wrapper (this workspace forbids `unsafe`, and safe `std`
/// exposes no setter for arbitrary files). All other status flags are
/// preserved.
#[cfg(unix)]
fn set_fd_nonblocking(file: &File) -> Result<(), TunError> {
    use nix::fcntl::{FcntlArg, OFlag};
    let io_error = |error: nix::errno::Errno| TunError::Io {
        source: io::Error::from_raw_os_error(error as i32),
    };
    let flags = nix::fcntl::fcntl(file, FcntlArg::F_GETFL).map_err(io_error)?;
    let mut oflags = OFlag::from_bits_retain(flags);
    if !oflags.contains(OFlag::O_NONBLOCK) {
        oflags |= OFlag::O_NONBLOCK;
        nix::fcntl::fcntl(file, FcntlArg::F_SETFL(oflags)).map_err(io_error)?;
    }
    Ok(())
}

/// Spawns the pump tasks moving packets between the transport and the
/// queues. The virtual transport needs none.
fn spawn_pumps(
    transport: &Transport,
    queues: &Arc<QueueInner>,
    mtu: u16,
    events_tx: &mpsc::Sender<InternalEvent>,
    pumps: &mut JoinSet<()>,
) {
    match transport {
        Transport::Tun(device) => {
            let device_rx = Arc::clone(device);
            let queues_rx = Arc::clone(queues);
            let events_rx = events_tx.clone();
            pumps.spawn(async move {
                pump_tun_rx(device_rx, queues_rx, events_rx, mtu).await;
            });
            let device_tx = Arc::clone(device);
            let queues_tx = Arc::clone(queues);
            let events_tx = events_tx.clone();
            pumps.spawn(async move {
                pump_tun_tx(device_tx, queues_tx, events_tx).await;
            });
        }
        #[cfg(unix)]
        Transport::Fd(fd) => {
            let fd_rx = Arc::clone(fd);
            let queues_rx = Arc::clone(queues);
            let events_rx = events_tx.clone();
            pumps.spawn(async move {
                pump_fd_rx(fd_rx, queues_rx, events_rx, mtu).await;
            });
            let fd_tx = Arc::clone(fd);
            let queues_tx = Arc::clone(queues);
            let events_tx = events_tx.clone();
            pumps.spawn(async move {
                pump_fd_tx(fd_tx, queues_tx, events_tx).await;
            });
        }
        Transport::Virtual => {}
    }
}

/// Reports a pump failure to the engine; returns whether it was sent.
async fn report_pump_failure(events_tx: &mpsc::Sender<InternalEvent>, source: io::Error) -> bool {
    events_tx
        .send(InternalEvent::PumpFailed(source))
        .await
        .is_ok()
}

/// Reads TUN packets into the inbound queue until the device fails.
async fn pump_tun_rx(
    device: Arc<tun_rs::AsyncDevice>,
    queues: Arc<QueueInner>,
    events_tx: mpsc::Sender<InternalEvent>,
    mtu: u16,
) -> bool {
    let mut buffer = vec![0_u8; usize::from(mtu)];
    loop {
        match device.recv(&mut buffer).await {
            Ok(0) => {
                let source = io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TUN device returned a zero-length packet",
                );
                return report_pump_failure(&events_tx, source).await;
            }
            Ok(count) => {
                queues.push_rx(buffer[..count].to_vec());
            }
            Err(source) => return report_pump_failure(&events_tx, source).await,
        }
    }
}

/// Writes queued packets to the TUN device until it fails or the
/// engine closes the queues.
async fn pump_tun_tx(
    device: Arc<tun_rs::AsyncDevice>,
    queues: Arc<QueueInner>,
    events_tx: mpsc::Sender<InternalEvent>,
) -> bool {
    loop {
        let Some(packet) = wait_for_tx(&queues).await else {
            return true;
        };
        // TUN writes are packet-framed: a short write must fail loudly
        // instead of re-sending the tail as a corrupt extra packet.
        loop {
            match device.send(&packet).await {
                Ok(count) if count == packet.len() => break,
                Ok(count) => {
                    let source = io::Error::other(format!(
                        "TUN device accepted {count} of {} packet bytes",
                        packet.len()
                    ));
                    return report_pump_failure(&events_tx, source).await;
                }
                Err(ref source) if source.kind() == io::ErrorKind::Interrupted => {}
                Err(source) => return report_pump_failure(&events_tx, source).await,
            }
        }
    }
}

/// Reads packets from an adopted descriptor into the inbound queue.
#[cfg(unix)]
async fn pump_fd_rx(
    fd: Arc<AsyncFd<File>>,
    queues: Arc<QueueInner>,
    events_tx: mpsc::Sender<InternalEvent>,
    mtu: u16,
) -> bool {
    let mut buffer = vec![0_u8; usize::from(mtu)];
    loop {
        let mut guard = match fd.readable().await {
            Ok(guard) => guard,
            Err(source) => return report_pump_failure(&events_tx, source).await,
        };
        loop {
            match guard.try_io(|async_fd| {
                let mut file_ref = async_fd.get_ref();
                std::io::Read::read(&mut file_ref, &mut buffer)
            }) {
                Ok(Ok(0)) => {
                    let source = io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "adopted TUN descriptor reached EOF",
                    );
                    return report_pump_failure(&events_tx, source).await;
                }
                Ok(Ok(count)) => {
                    guard.clear_ready();
                    queues.push_rx(buffer[..count].to_vec());
                    break;
                }
                Ok(Err(ref source)) if source.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(source)) => return report_pump_failure(&events_tx, source).await,
                Err(_would_block) => break,
            }
        }
    }
}

/// Writes queued packets to an adopted descriptor.
#[cfg(unix)]
async fn pump_fd_tx(
    fd: Arc<AsyncFd<File>>,
    queues: Arc<QueueInner>,
    events_tx: mpsc::Sender<InternalEvent>,
) -> bool {
    loop {
        let Some(packet) = wait_for_tx(&queues).await else {
            return true;
        };
        let mut written = 0_usize;
        while written < packet.len() {
            let mut guard = match fd.writable().await {
                Ok(guard) => guard,
                Err(source) => return report_pump_failure(&events_tx, source).await,
            };
            loop {
                match guard.try_io(|async_fd| {
                    let mut file_ref = async_fd.get_ref();
                    std::io::Write::write(&mut file_ref, &packet[written..])
                }) {
                    Ok(Ok(count)) if count == packet.len() - written => {
                        guard.clear_ready();
                        written += count;
                        break;
                    }
                    Ok(Ok(count)) => {
                        // Packet-framed descriptor: never re-send a tail.
                        let source = io::Error::other(format!(
                            "adopted TUN descriptor accepted {count} of {} packet bytes",
                            packet.len() - written
                        ));
                        return report_pump_failure(&events_tx, source).await;
                    }
                    Ok(Err(ref source)) if source.kind() == io::ErrorKind::Interrupted => {}
                    Ok(Err(source)) => return report_pump_failure(&events_tx, source).await,
                    Err(_would_block) => break,
                }
            }
        }
    }
}

/// Waits for the next outbound packet, or `None` once queues closed and
/// drained.
async fn wait_for_tx(queues: &QueueInner) -> Option<Vec<u8>> {
    loop {
        if let Some(packet) = queues.pop_tx() {
            return Some(packet);
        }
        if queues.is_closed() {
            return None;
        }
        queues.tx_notify.notified().await;
    }
}

/// Establishes the SOCKS5 tunnel for one flow and relays payload in
/// both directions until either side ends, fails, or the engine aborts
/// the flow. The stream is split into owned halves driven concurrently
/// ([`relay_writer`] and [`relay_reader`] under `tokio::join!`), so a
/// blocked write in one direction never stalls reads in the other, and
/// each direction ends independently (half-close). Terminal failures
/// are reported as events; this task never panics the forwarder.
async fn upstream_relay(
    handle: SocketHandle,
    dest: SocketAddr,
    upstream_socks_addr: SocketAddr,
    from_engine: mpsc::Receiver<Vec<u8>>,
    channels: FlowChannels,
    speedometer: Speedometer,
    abort: Arc<FlowAbort>,
) {
    let control_tx = channels.control.clone();
    let connect = async {
        let mut stream = TcpStream::connect(upstream_socks_addr)
            .await
            .map_err(|source| RelayError::SocksConnect {
                upstream: upstream_socks_addr,
                source,
            })?;
        socks5_connect(&mut stream, upstream_socks_addr, dest).await?;
        Ok::<TcpStream, RelayError>(stream)
    };
    let stream = match timeout(SOCKS_CONNECT_TIMEOUT, connect).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            send_flow_failed(&control_tx, handle, error).await;
            return;
        }
        Err(_elapsed) => {
            let error = RelayError::SocksConnect {
                upstream: upstream_socks_addr,
                source: io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 connect timed out"),
            };
            send_flow_failed(&control_tx, handle, error).await;
            return;
        }
    };
    if let Err(error) = stream.set_nodelay(true) {
        debug!(%error, upstream = %upstream_socks_addr, "failed to set TCP_NODELAY on SOCKS5 upstream");
    }

    if control_tx
        .send(InternalEvent::FlowReady(handle))
        .await
        .is_err()
    {
        return;
    }

    let (read_half, write_half) = stream.into_split();
    let writer_events = control_tx.clone();
    let writer_abort = Arc::clone(&abort);
    let reader_abort = Arc::clone(&abort);
    let relay_both = async move {
        tokio::join!(
            relay_writer(
                write_half,
                from_engine,
                writer_events,
                handle,
                speedometer,
                writer_abort,
            ),
            relay_reader(read_half, channels, handle, reader_abort),
        );
    };
    tokio::select! {
        () = relay_both => {}
        () = abort.wait() => {
            debug!(%handle, %dest, "TUN upstream relay aborted by engine");
        }
    }
}

/// Writes engine chunks to the upstream write half until the engine
/// signals client EOF (channel close), the write fails, or the flow
/// is aborted.
async fn relay_writer(
    mut write_half: tokio::net::tcp::OwnedWriteHalf,
    mut from_engine: mpsc::Receiver<Vec<u8>>,
    events_tx: mpsc::Sender<InternalEvent>,
    handle: SocketHandle,
    speedometer: Speedometer,
    abort: Arc<FlowAbort>,
) {
    loop {
        tokio::select! {
            chunk = from_engine.recv() => {
                if let Some(bytes) = chunk {
                    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                    match write_half.write_all(&bytes).await {
                        Ok(()) => speedometer.record_tx(len),
                        Err(source) => {
                            send_flow_failed(&events_tx, handle, RelayError::Io { source }).await;
                            return;
                        }
                    }
                } else {
                    // The engine forwarded the client's FIN.
                    match write_half.shutdown().await {
                        Ok(()) => return,
                        Err(source) => {
                            send_flow_failed(&events_tx, handle, RelayError::Io { source }).await;
                            return;
                        }
                    }
                }
            }
            () = abort.wait() => return,
        }
    }
}

/// Reads payload from the upstream read half to the engine until EOF,
/// failure, or flow abort.
async fn relay_reader(
    mut read_half: tokio::net::tcp::OwnedReadHalf,
    channels: FlowChannels,
    handle: SocketHandle,
    abort: Arc<FlowAbort>,
) {
    let mut buffer = vec![0_u8; RELAY_CHUNK_BYTES];
    loop {
        tokio::select! {
            read = read_half.read(&mut buffer) => {
                match read {
                    Ok(0) => {
                        // EOF travels on the data channel so it can
                        // never overtake payload events from this flow
                        // that are still queued there.
                        if channels
                            .data
                            .send(InternalEvent::FlowEof(handle))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        return;
                    }
                    Ok(count) => {
                        let bytes = buffer[..count].to_vec();
                        if channels
                            .data
                            .send(InternalEvent::FlowData(handle, bytes))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(source) => {
                        send_flow_failed(&channels.control, handle, RelayError::Io { source })
                            .await;
                        return;
                    }
                }
            }
            () = abort.wait() => return,
        }
    }
}

/// Reports a flow failure to the engine, ignoring a closed channel
/// (the engine is already gone).
async fn send_flow_failed(
    events_tx: &mpsc::Sender<InternalEvent>,
    handle: SocketHandle,
    error: RelayError,
) {
    if events_tx
        .send(InternalEvent::FlowFailed(handle, error))
        .await
        .is_err()
    {
        debug!(%handle, "engine gone while reporting TUN flow failure");
    }
}

/// Runs the SOCKS5 no-auth greeting and one `CONNECT` against `dest` on
/// an already-connected stream. Only the exact greeting and reply bytes
/// are read, so relayed payload that arrives in the same segment as the
/// reply is left for the relay loop.
async fn socks5_connect<S>(
    stream: &mut S,
    upstream: SocketAddr,
    dest: SocketAddr,
) -> Result<(), RelayError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let dest_ip = match dest.ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => return Err(RelayError::UnsupportedDestination { dest }),
    };
    let io_error = |source: io::Error| RelayError::SocksConnect { upstream, source };
    let handshake_error = |reason: String| RelayError::SocksHandshake { upstream, reason };

    stream.write_all(&[5, 1, 0]).await.map_err(io_error)?;
    let mut greeting = [0_u8; 2];
    stream.read_exact(&mut greeting).await.map_err(io_error)?;
    if greeting[0] != 5 || greeting[1] != 0 {
        return Err(handshake_error(format!(
            "unexpected SOCKS5 greeting version {} with method {}",
            greeting[0], greeting[1]
        )));
    }

    let mut request = Vec::with_capacity(10);
    request.extend_from_slice(&[5, 1, 0, 1]);
    request.extend_from_slice(&dest_ip.octets());
    request.extend_from_slice(&dest.port().to_be_bytes());
    stream.write_all(&request).await.map_err(io_error)?;

    let mut reply = [0_u8; 4];
    stream.read_exact(&mut reply).await.map_err(io_error)?;
    if reply[0] != 5 {
        return Err(handshake_error(format!(
            "unexpected SOCKS5 reply version {}",
            reply[0]
        )));
    }
    if reply[1] != 0 {
        return Err(RelayError::SocksRejected {
            upstream,
            reply_code: reply[1],
        });
    }
    // Consume the bound address exactly; its value is not needed here.
    let bound_len = match reply[3] {
        1 => 6,
        3 => {
            let mut len_byte = [0_u8; 1];
            stream.read_exact(&mut len_byte).await.map_err(io_error)?;
            usize::from(len_byte[0]) + 2
        }
        4 => 18,
        atyp => {
            return Err(handshake_error(format!(
                "SOCKS5 reply used unknown address type {atyp}"
            )));
        }
    };
    let mut bound = vec![0_u8; bound_len];
    stream.read_exact(&mut bound).await.map_err(io_error)?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> TunConfig {
        TunConfig::new(SocketAddr::from(([127, 0, 0, 1], 1080)))
    }

    #[test]
    fn default_config_is_usable_after_setting_upstream() {
        let config = TunConfig {
            upstream_socks_addr: SocketAddr::from(([127, 0, 0, 1], 1080)),
            ..Default::default()
        };
        config.validate().expect("defaulted config should validate");
        assert_eq!(config.prefix_len, 24);
        assert_eq!(config.mtu, 1500);
    }

    #[test]
    fn validate_rejects_unusable_configs() {
        let cases: [fn(&mut TunConfig); 8] = [
            |config| config.interface_name.clear(),
            |config| config.interface_name = "x".repeat(16),
            |config| config.interface_name = "bad name".to_owned(),
            |config| config.ipv4_addr = Ipv4Addr::UNSPECIFIED,
            |config| config.ipv4_addr = Ipv4Addr::new(224, 0, 0, 1),
            |config| config.prefix_len = 33,
            |config| config.mtu = 100,
            |config| {
                config.upstream_socks_addr = SocketAddr::from(([127, 0, 0, 1], 0));
            },
        ];
        for (index, mutate) in cases.iter().enumerate() {
            let mut config = test_config();
            mutate(&mut config);
            let error = config
                .validate()
                .expect_err("mutated config should be rejected");
            assert!(
                matches!(error, TunError::InvalidConfig { .. }),
                "case {index}: expected InvalidConfig, got {error:?}"
            );
        }
    }

    #[test]
    fn syn_peek_extracts_destination_and_ignores_non_syn() {
        let mut packet = vec![0_u8; 40];
        packet[0] = 0x45; // IPv4, 20-byte header
        packet[9] = 6; // TCP
        packet[20 + 2] = 0x1f;
        packet[20 + 3] = 0x90; // port 8080
        packet[20 + 13] = 0x02; // SYN
        packet[16] = 93;
        packet[17] = 184;
        packet[18] = 216;
        packet[19] = 34;
        let dest = syn_destination(&packet).expect("SYN should yield a destination");
        assert_eq!(dest.port, 8080);
        assert_eq!(
            dest.addr,
            Some(IpAddress::from(Ipv4Addr::new(93, 184, 216, 34)))
        );

        packet[20 + 13] = 0x12; // SYN+ACK is a response, not a new flow
        assert!(
            syn_destination(&packet).is_none(),
            "SYN+ACK must be ignored"
        );
        packet[20 + 13] = 0x10; // pure ACK
        assert!(syn_destination(&packet).is_none(), "ACK must be ignored");
        assert!(
            syn_destination(&packet[..10]).is_none(),
            "short packet must be ignored"
        );
    }

    #[test]
    fn syn_peek_handles_ip_options_header() {
        // IHL 6 (24-byte IP header with options): the TCP header moves
        // but the destination address stays at offset 16.
        let mut packet = vec![0_u8; 44];
        packet[0] = 0x46;
        packet[9] = 6;
        packet[24 + 3] = 80;
        packet[24 + 13] = 0x02;
        packet[16] = 10;
        packet[19] = 9;
        let dest =
            syn_destination(&packet).expect("SYN behind IP options should yield a destination");
        assert_eq!(dest.port, 80);
        assert_eq!(dest.addr, Some(IpAddress::from(Ipv4Addr::new(10, 0, 0, 9))));
    }

    #[test]
    fn syn_gate_holds_unready_syn_until_ready_or_stale() {
        let inner = QueueInner::new();
        let mut packet = vec![0_u8; 40];
        packet[0] = 0x45;
        packet[9] = 6;
        packet[20 + 2] = 0x01;
        packet[20 + 3] = 0xbb; // port 443
        packet[20 + 13] = 0x02;
        packet[16] = 93;
        packet[17] = 184;
        packet[18] = 216;
        packet[19] = 34;

        assert!(inner.push_rx(packet.clone()));
        assert!(
            inner.pop_rx_for_stack().is_none(),
            "unready SYN must be held for the listener to appear"
        );

        let endpoint = syn_destination(&packet).expect("packet is a SYN");
        inner.mark_listener_ready(endpoint);
        assert_eq!(
            inner.pop_rx_for_stack(),
            Some(packet.clone()),
            "ready SYN must be released to the stack"
        );

        // A stale SYN whose listener never appeared is released so it
        // cannot poison the queue head forever; the stack resets it.
        assert!(inner.push_rx(packet.clone()));
        {
            let mut state = inner.lock_state();
            state.ready_listeners.clear();
            if let Some(front) = state.rx.front_mut() {
                front.enqueued_at = std::time::Instant::now()
                    .checked_sub(SYN_GATE_HOLD + Duration::from_millis(1))
                    .expect("test instant subtraction should not underflow");
            }
        }
        assert_eq!(
            inner.pop_rx_for_stack(),
            Some(packet),
            "stale SYN must be released to the stack"
        );
    }

    #[test]
    fn rx_backpressure_tracks_pending_bytes_past_high_water() {
        let (control_tx, _control_rx) = mpsc::channel(1);
        let (data_tx, _data_rx) = mpsc::channel(1);
        let mut engine = Engine::new(
            &test_config(),
            Speedometer::new(),
            Arc::new(QueueInner::new()),
            control_tx,
            data_tx,
        )
        .expect("engine should build");
        assert!(
            !engine.rx_backpressured(),
            "empty pending must not press back"
        );

        let dest = SocketAddr::from(([93, 184, 216, 34], 443));
        let remote = SocketAddr::from(([10, 200, 0, 2], 40_000));
        let mut flow = Flow::new(dest, remote);
        flow.queue_to_client(&vec![0_u8; MAX_PENDING_RX_BYTES + 1]);
        flow.pending_pos = 1; // exactly MAX_PENDING_RX_BYTES remain
        engine.flows.insert(SocketHandle::default(), flow);
        assert!(
            !engine.rx_backpressured(),
            "remaining bytes at the high-water mark must not press back yet"
        );

        let flow = engine
            .flows
            .get_mut(&SocketHandle::default())
            .expect("flow inserted");
        flow.pending_pos = 0;
        assert!(
            engine.rx_backpressured(),
            "remaining bytes past the high-water mark must press back"
        );
    }

    #[tokio::test]
    async fn socks5_connect_success_preserves_coalesced_payload() {
        use tokio::io::duplex;

        let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
        let dest = SocketAddr::from(([93, 184, 216, 34], 443));
        let (mut client, mut server) = duplex(64);
        let serve = tokio::spawn(async move {
            let mut greeting = [0_u8; 3];
            server
                .read_exact(&mut greeting)
                .await
                .expect("server reads greeting");
            assert_eq!(greeting, [5, 1, 0]);
            server
                .write_all(&[5, 0])
                .await
                .expect("server writes greeting");
            let mut request = [0_u8; 10];
            server
                .read_exact(&mut request)
                .await
                .expect("server reads request");
            assert_eq!(request, [5, 1, 0, 1, 93, 184, 216, 34, 0x01, 0xbb]);
            // Reply and first relay payload in a single write.
            server
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80, b'h', b'i'])
                .await
                .expect("server writes reply and payload");
        });

        socks5_connect(&mut client, upstream, dest)
            .await
            .expect("connect should succeed");
        let mut payload = [0_u8; 2];
        client
            .read_exact(&mut payload)
            .await
            .expect("payload should be readable after connect");
        assert_eq!(
            &payload, b"hi",
            "coalesced payload must be preserved for relay"
        );
        serve.await.expect("server task should not panic");
    }

    #[tokio::test]
    async fn socks5_connect_reply_variants() {
        use tokio::io::duplex;

        #[derive(Debug, Clone, Copy)]
        enum Expect {
            Ok,
            Rejected(u8),
            Handshake,
        }

        let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
        let dest = SocketAddr::from(([93, 184, 216, 34], 443));
        let cases: &[(&[u8], Expect)] = &[
            (&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80], Expect::Ok),
            (&[5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 80], Expect::Ok),
            (
                &[
                    5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 80,
                ],
                Expect::Ok,
            ),
            (&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0], Expect::Rejected(5)),
            (&[5, 0, 0, 9, 0, 0], Expect::Handshake),
        ];

        for (index, (reply, expect)) in cases.iter().enumerate() {
            let (mut client, mut server) = duplex(64);
            let reply = *reply;
            let serve = tokio::spawn(async move {
                let mut greeting = [0_u8; 3];
                server
                    .read_exact(&mut greeting)
                    .await
                    .expect("server reads greeting");
                server
                    .write_all(&[5, 0])
                    .await
                    .expect("server writes greeting");
                let mut request = [0_u8; 10];
                server
                    .read_exact(&mut request)
                    .await
                    .expect("server reads request");
                server.write_all(reply).await.expect("server writes reply");
            });
            let result = socks5_connect(&mut client, upstream, dest).await;
            serve.await.expect("server task should not panic");
            match expect {
                Expect::Ok => assert!(result.is_ok(), "case {index}: expected Ok, got {result:?}"),
                Expect::Rejected(code) => assert!(
                    matches!(result, Err(RelayError::SocksRejected { reply_code, .. }) if reply_code == *code),
                    "case {index}: expected Rejected({code}), got {result:?}"
                ),
                Expect::Handshake => assert!(
                    matches!(result, Err(RelayError::SocksHandshake { .. })),
                    "case {index}: expected Handshake, got {result:?}"
                ),
            }
        }
    }

    #[tokio::test]
    async fn socks5_connect_rejects_bad_greeting_truncated_and_ipv6() {
        use tokio::io::duplex;

        let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
        let dest = SocketAddr::from(([93, 184, 216, 34], 443));

        // Greeting method rejection.
        let (mut client, mut server) = duplex(64);
        let serve = tokio::spawn(async move {
            let mut greeting = [0_u8; 3];
            server
                .read_exact(&mut greeting)
                .await
                .expect("server reads greeting");
            server
                .write_all(&[5, 2])
                .await
                .expect("server writes greeting refusal");
        });
        let result = socks5_connect(&mut client, upstream, dest).await;
        serve.await.expect("server task should not panic");
        assert!(
            matches!(result, Err(RelayError::SocksHandshake { .. })),
            "non-zero greeting method must fail the handshake, got {result:?}"
        );

        let (mut client, mut server) = duplex(64);
        let serve = tokio::spawn(async move {
            let mut greeting = [0_u8; 3];
            server
                .read_exact(&mut greeting)
                .await
                .expect("server reads greeting");
            server
                .write_all(&[5, 0])
                .await
                .expect("server writes greeting");
            let mut request = [0_u8; 10];
            server
                .read_exact(&mut request)
                .await
                .expect("server reads request");
            server
                .write_all(&[5, 0])
                .await
                .expect("server writes truncated reply");
        });
        let result = socks5_connect(&mut client, upstream, dest).await;
        serve.await.expect("server task should not panic");
        assert!(
            matches!(result, Err(RelayError::SocksConnect { .. })),
            "truncated reply must fail as a connect error, got {result:?}"
        );

        // IPv6 destinations are rejected before any I/O.
        let (mut client, _server) = duplex(64);
        let dest_v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        let result = socks5_connect(&mut client, upstream, dest_v6).await;
        assert!(
            matches!(result, Err(RelayError::UnsupportedDestination { .. })),
            "IPv6 destination must be rejected, got {result:?}"
        );
    }
}
