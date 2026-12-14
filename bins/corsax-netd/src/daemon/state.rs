//! Shared daemon state: the single-TUN-slot lifecycle and the
//! registries shared between the accept loop, shutdown, and
//! per-connection handlers.

use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU32, AtomicU64};
use std::sync::{Arc, Mutex};

use corsax_dns::DnsServerHandle;
use corsax_net::TunSetupConfig;
use tracing::debug;

use crate::backend::TunSession;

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
pub(super) enum TunState {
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
pub(super) struct DaemonState {
    /// State of the single TUN slot.
    pub(super) tun: TunState,
    /// Set once shutdown begins: no session may publish as active
    /// afterwards, and new opens are refused.
    pub(super) shutting_down: bool,
    /// Connection that last applied a `Socks5` DNS upstream path,
    /// if the current path is `Socks5`. Its disconnect reverts the
    /// path to `Direct`, exactly like a TUN-owner disconnect.
    pub(super) dns_socks_owner: Option<u64>,
}

/// State shared between the accept loop, shutdown, and handlers.
#[derive(Default)]
pub(super) struct SharedState {
    /// TUN slot state.
    pub(super) state: Mutex<DaemonState>,
    /// Monotonic counter minting per-connection owner tokens.
    pub(super) next_owner: AtomicU64,
    /// Cloned handler streams by owner token, so shutdown can wake
    /// threads blocked in `recvmsg` via `shutdown(2)`.
    pub(super) handler_streams: Mutex<Vec<(u64, UnixStream)>>,
    /// Handle of the hosted DNS server, once bound at startup;
    /// `None` when DNS hosting is disabled (or not yet bound).
    pub(super) dns_handle: Mutex<Option<DnsServerHandle>>,
    /// `fwmark` the DNS socket hook stamps on upstream sockets:
    /// the active TUN's mark while it captures the default route,
    /// and `0` (no marking) otherwise.
    pub(super) dns_fwmark: Arc<AtomicU32>,
}

impl SharedState {
    pub(super) fn lock_state(&self) -> std::sync::MutexGuard<'_, DaemonState> {
        self.state.lock().expect("netd state lock poisoned")
    }

    fn lock_handler_streams(&self) -> std::sync::MutexGuard<'_, Vec<(u64, UnixStream)>> {
        self.handler_streams
            .lock()
            .expect("netd handler stream lock poisoned")
    }

    /// Registers a cloned handler stream for shutdown wake-up.
    pub(super) fn register_handler_stream(&self, owner: u64, stream: UnixStream) {
        self.lock_handler_streams().push((owner, stream));
    }

    /// Removes the handler stream registered for `owner`.
    fn unregister_handler_stream(&self, owner: u64) {
        self.lock_handler_streams().retain(|(id, _)| *id != owner);
    }

    /// Shuts down every registered handler stream, waking any
    /// thread blocked reading or writing on it.
    pub(super) fn shutdown_handler_streams(&self) {
        let streams = self.lock_handler_streams();
        for (_owner, stream) in streams.iter() {
            if let Err(error) = stream.shutdown(std::net::Shutdown::Both) {
                debug!(%error, "failed to shut down handler stream during daemon shutdown");
            }
        }
    }
}

impl SharedState {
    pub(super) fn lock_dns_handle(&self) -> std::sync::MutexGuard<'_, Option<DnsServerHandle>> {
        self.dns_handle
            .lock()
            .expect("netd DNS handle lock poisoned")
    }

    /// Returns the hosted DNS handle, if DNS hosting is bound.
    pub(super) fn dns_handle(&self) -> Option<DnsServerHandle> {
        self.lock_dns_handle().clone()
    }
}

/// Unregisters a handler stream on drop, including panic unwinds,
/// so shutdown never wakes (or leaks) streams of dead handlers.
pub(super) struct HandlerStreamGuard<'a> {
    /// Shared state holding the registration.
    pub(super) shared: &'a SharedState,
    /// Connection token of the handler.
    pub(super) owner: u64,
}

impl Drop for HandlerStreamGuard<'_> {
    fn drop(&mut self) {
        self.shared.unregister_handler_stream(self.owner);
    }
}
