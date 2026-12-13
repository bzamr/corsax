//! Unprivileged virtual TUN peer used by tests and simulation.

use std::sync::Arc;

use super::QueueInner;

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
    pub(crate) inner: Arc<QueueInner>,
    pub(crate) mtu: usize,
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
