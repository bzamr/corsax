//! In-memory mock TUN backend; records events and touches no host
//! networking.

use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

use corsax_net::TunSetupConfig;
use tracing::warn;

use super::{BackendError, TunBackend, TunSession};

/// One recorded mock-backend event, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MockEvent {
    /// A TUN was opened with this config.
    Opened(TunSetupConfig),
    /// A TUN session was torn down (explicit close or rollback).
    Closed(String),
    /// A socket was protected with this `fwmark`.
    SocketProtected(u32),
}

/// Shared recording state behind every [`MockBackend`] clone.
#[derive(Debug, Default)]
struct MockState {
    /// Ordered event log.
    events: Mutex<Vec<MockEvent>>,
    /// Config of the currently open mock session, if any.
    active: Mutex<Option<TunSetupConfig>>,
}

impl MockState {
    fn record(&self, event: MockEvent) {
        // Recovering paths (session teardown, including from
        // `Drop`) must never panic on a poisoned lock, so recording
        // recovers the inner data instead of propagating poison.
        // Public snapshots (`events`, `active_config`) stay strict
        // and document their panic instead.
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
    }

    fn clear_active_if_matches(&self, config: &TunSetupConfig) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if active.as_ref() == Some(config) {
            *active = None;
        }
    }
}

/// In-memory backend for unprivileged tests; see the module docs.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct MockBackend {
    state: Arc<MockState>,
}

impl MockBackend {
    /// Creates an empty mock backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns every recorded event, in order.
    ///
    /// # Panics
    ///
    /// Panics if the mock state lock has been poisoned.
    #[must_use]
    pub fn events(&self) -> Vec<MockEvent> {
        self.state
            .events
            .lock()
            .expect("mock backend lock poisoned")
            .clone()
    }

    /// Returns how many TUNs were opened.
    #[must_use]
    pub fn open_count(&self) -> usize {
        self.events()
            .iter()
            .filter(|event| matches!(event, MockEvent::Opened(_)))
            .count()
    }

    /// Returns how many TUN sessions were torn down.
    #[must_use]
    pub fn close_count(&self) -> usize {
        self.events()
            .iter()
            .filter(|event| matches!(event, MockEvent::Closed(_)))
            .count()
    }

    /// Returns every `fwmark` passed to `protect_socket`, in order.
    #[must_use]
    pub fn protected_marks(&self) -> Vec<u32> {
        self.events()
            .into_iter()
            .filter_map(|event| match event {
                MockEvent::SocketProtected(mark) => Some(mark),
                _ => None,
            })
            .collect()
    }

    /// Returns the config of the currently open session, if any.
    ///
    /// # Panics
    ///
    /// Panics if the mock state lock has been poisoned.
    #[must_use]
    pub fn active_config(&self) -> Option<TunSetupConfig> {
        self.state
            .active
            .lock()
            .expect("mock backend lock poisoned")
            .clone()
    }
}

impl TunBackend for MockBackend {
    fn open_tun(&self, config: &TunSetupConfig) -> Result<Box<dyn TunSession>, BackendError> {
        config.validate()?;
        let (stream, _peer) = UnixStream::pair().map_err(|source| BackendError::Io { source })?;
        self.state.record(MockEvent::Opened(config.clone()));
        *self
            .state
            .active
            .lock()
            .expect("mock backend lock poisoned") = Some(config.clone());
        Ok(Box::new(MockSession {
            state: Arc::clone(&self.state),
            config: config.clone(),
            stream,
            closed: false,
        }))
    }

    fn protect_socket(&self, fd: BorrowedFd<'_>, fwmark: u32) -> Result<(), BackendError> {
        if fwmark == 0 {
            return Err(BackendError::InvalidConfig {
                reason: "fwmark must not be zero".to_owned(),
            });
        }
        // The descriptor only has to be valid; recording the mark
        // is the mock's whole job (applying it needs privilege).
        nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFD).map_err(|error| {
            BackendError::ProtectSocket {
                detail: format!("passed descriptor is not valid: {error}"),
            }
        })?;
        self.state.record(MockEvent::SocketProtected(fwmark));
        Ok(())
    }
}

/// Mock session handing out one end of a Unix socketpair.
#[derive(Debug)]
struct MockSession {
    /// Shared recording state.
    state: Arc<MockState>,
    /// Config this session was opened with.
    config: TunSetupConfig,
    /// Harmless pollable stand-in descriptor handed to the client.
    stream: UnixStream,
    /// Whether teardown already ran.
    closed: bool,
}

impl TunSession for MockSession {
    fn config(&self) -> &TunSetupConfig {
        &self.config
    }

    fn tun_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }

    fn teardown(&mut self) -> Result<(), BackendError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        self.state
            .record(MockEvent::Closed(self.config.interface_name.clone()));
        self.state.clear_active_if_matches(&self.config);
        Ok(())
    }
}

impl Drop for MockSession {
    fn drop(&mut self) {
        // Rollback on drop (disconnect without CloseTun): the mock
        // teardown cannot fail, but stay explicit about the outcome.
        if !self.closed
            && let Err(error) = self.teardown()
        {
            warn!(%error, "mock TUN rollback failed during drop");
        }
    }
}
