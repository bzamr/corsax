//! Bounded packet queues and the `smoltcp` device feeding the TUN engine.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use std::fs::File;

use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::time::Instant;
use smoltcp::wire::{IpAddress, IpListenEndpoint};
#[cfg(unix)]
use tokio::io::unix::AsyncFd;
use tokio::sync::Notify;
use tracing::warn;

/// Maximum queued packets per direction between pump tasks and the stack.
const MAX_QUEUED_PACKETS: usize = 128;
/// How long the stack device holds back a SYN whose listener is not
/// registered yet (a pump task queued it after the engine's sniff
/// pass), giving the engine a bounded window to allocate the listener
/// instead of the stack resetting the first SYN of a burst.
pub(crate) const SYN_GATE_HOLD: Duration = Duration::from_millis(50);

/// One queued inbound packet with its arrival time (for the SYN gate).
#[derive(Debug)]
pub(crate) struct QueuedPacket {
    /// Raw IPv4 packet bytes.
    bytes: Vec<u8>,
    /// When the packet entered the queue.
    pub(crate) enqueued_at: std::time::Instant,
}

/// All mutable queue state under one lock, so lock ordering is trivial
/// and logging never happens while held.
#[derive(Debug, Default)]
pub(crate) struct QueueState {
    /// Packets travelling from the transport into the stack.
    pub(crate) rx: VecDeque<QueuedPacket>,
    /// Packets travelling from the stack out to the transport.
    tx: VecDeque<Vec<u8>>,
    /// Destinations with a registered listener, for the SYN gate.
    pub(crate) ready_listeners: std::collections::HashSet<IpListenEndpoint>,
    /// Set once the engine has stopped, so peer waits can end.
    closed: bool,
}

/// Shared packet queues between the stack device and its pump tasks (or,
/// for the virtual transport, the peer handle).
#[derive(Debug)]
pub(crate) struct QueueInner {
    state: std::sync::Mutex<QueueState>,
    /// Signalled whenever `rx` gains a packet.
    pub(crate) rx_notify: Notify,
    /// Signalled whenever `tx` gains a packet or the queues close.
    pub(crate) tx_notify: Notify,
}

impl QueueInner {
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(QueueState::default()),
            rx_notify: Notify::new(),
            tx_notify: Notify::new(),
        }
    }

    pub(crate) fn lock_state(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.state.lock().expect("TUN queue lock poisoned")
    }

    /// Queues an inbound packet for the stack, dropping it (with a
    /// warning) when the bounded queue is full or already closed.
    ///
    /// Returns whether the packet was queued.
    pub(crate) fn push_rx(&self, packet: Vec<u8>) -> bool {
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
    pub(crate) fn push_tx(&self, packet: Vec<u8>) {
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
    pub(crate) fn pop_rx_for_stack(&self) -> Option<Vec<u8>> {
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

    pub(crate) fn pop_tx(&self) -> Option<Vec<u8>> {
        self.lock_state().tx.pop_front()
    }

    pub(crate) fn queued_tx(&self) -> usize {
        self.lock_state().tx.len()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.lock_state().closed
    }

    /// Marks the queues closed and wakes every waiter.
    pub(crate) fn close(&self) {
        self.lock_state().closed = true;
        self.rx_notify.notify_waiters();
        self.tx_notify.notify_waiters();
    }

    /// Records that a listener for `endpoint` exists, releasing the
    /// SYN gate for packets to it.
    pub(crate) fn mark_listener_ready(&self, endpoint: IpListenEndpoint) {
        self.lock_state().ready_listeners.insert(endpoint);
    }

    /// Drops the ready mark for `endpoint` (listener gone or replaced
    /// listeners could not be allocated).
    pub(crate) fn unmark_listener_ready(&self, endpoint: IpListenEndpoint) {
        self.lock_state().ready_listeners.remove(&endpoint);
    }

    /// Destination endpoints of queued TCP SYNs without ACK, used only
    /// as a routing hint for creating listen sockets; the stack itself
    /// revalidates every packet.
    pub(crate) fn syn_destinations(&self) -> Vec<IpListenEndpoint> {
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
pub(crate) struct QueueCloseGuard(pub(crate) Arc<QueueInner>);

impl Drop for QueueCloseGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Peeks a raw IPv4/TCP packet for the SYN-without-ACK shape and returns
/// its destination endpoint. No checksum validation: this is only a
/// hint for allocating a listen socket, and `smoltcp` remains the
/// authority on packet validity.
pub(crate) fn syn_destination(packet: &[u8]) -> Option<IpListenEndpoint> {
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
pub(crate) struct QueueDevice {
    pub(crate) inner: Arc<QueueInner>,
    pub(crate) mtu: usize,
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
pub(crate) struct QueueRxToken {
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
pub(crate) struct QueueTxToken<'a> {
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

/// The packet transport feeding a [`TunForwarder`](crate::TunForwarder)'s queues.
pub(crate) enum Transport {
    /// Production path over a `tun-rs` async device.
    Tun(Arc<tun_rs::AsyncDevice>),
    /// Production handoff path over an adopted descriptor.
    #[cfg(unix)]
    Fd(Arc<AsyncFd<File>>),
    /// Tests: the [`VirtualTunHandle`](crate::VirtualTunHandle) peer feeds the queues directly.
    Virtual,
}

impl Transport {
    pub(crate) fn kind_name(&self) -> &'static str {
        match self {
            Self::Tun(_) => "tun-rs async device",
            #[cfg(unix)]
            Self::Fd(_) => "adopted file descriptor",
            Self::Virtual => "virtual in-memory device",
        }
    }
}
