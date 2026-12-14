//! TUN and routing backends for `corsax-netd`.
//!
//! The daemon logic in [`crate::daemon`] never touches the kernel
//! network stack directly. It asks a [`TunBackend`] to open a TUN
//! device (returning a [`TunSession`] that owns the device and every
//! route installed for it) and to stamp `SO_MARK` on sockets the
//! client passes over. Two backends implement the trait:
//!
//! * [`LinuxBackend`] is the production path: it creates the device
//!   with `tun-rs` and installs policy routing with the `ip` binary
//!   (invoked as an argv array, never through a shell, and only
//!   after [`corsax_net::TunSetupConfig`] validation). Closing the session —
//!   explicitly, after a client disconnect, or on daemon shutdown —
//!   restores the pre-existing default route, removes the `fwmark`
//!   rule and bypass routes, and destroys the device.
//! * [`MockBackend`] is an in-memory fake for unprivileged tests: it
//!   hands out one end of a Unix socketpair as a harmless, pollable
//!   stand-in descriptor (so `TunForwarder::from_owned_fd` accepts
//!   it), records every open/close/mark, and touches no host
//!   networking.

mod linux;
mod mock;

pub use linux::LinuxBackend;
pub use mock::{MockBackend, MockEvent};

use std::io;
use std::os::fd::BorrowedFd;

use corsax_net::{NetdError, TunSetupConfig};
use thiserror::Error;

/// Why a backend operation failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BackendError {
    /// The setup config failed validation.
    #[error("invalid TUN setup: {reason}")]
    InvalidConfig {
        /// Which rule the configuration broke.
        reason: String,
    },
    /// The TUN device could not be created.
    #[error("failed to create TUN device {interface_name}: {source}")]
    CreateTun {
        /// Interface that was asked for.
        interface_name: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// An external routing command (`ip ...`) failed.
    #[error("routing command failed ({command}): {detail}")]
    Command {
        /// Command line that was run, for diagnostics.
        command: String,
        /// Trimmed stderr or exit status from the command.
        detail: String,
    },
    /// Applying `SO_MARK` to a socket failed.
    #[error("failed to apply SO_MARK to socket: {detail}")]
    ProtectSocket {
        /// Kernel error detail.
        detail: String,
    },
    /// Backend I/O failed for another reason.
    #[error("backend I/O failed: {source}")]
    Io {
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// No usable absolute `ip` executable could be found; a
    /// privileged daemon must not fall back to a `PATH` lookup it
    /// does not control.
    #[error("iproute2 `ip` binary not found: {detail}")]
    IpNotFound {
        /// Where it was looked for.
        detail: String,
    },
}

impl From<NetdError> for BackendError {
    fn from(error: NetdError) -> Self {
        match error {
            NetdError::InvalidConfig { reason } => Self::InvalidConfig { reason },
            other => Self::InvalidConfig {
                reason: format!("{other}"),
            },
        }
    }
}

/// A live TUN session: the device plus every route installed for it.
///
/// `teardown` is idempotent, and dropping a session without an
/// explicit teardown rolls back best-effort, so client disconnects
/// and daemon shutdown cannot leak routes. Implementations must
/// never panic in `Drop`.
pub trait TunSession: Send {
    /// Returns the config this session was created from.
    fn config(&self) -> &TunSetupConfig;

    /// Returns the TUN descriptor to hand to the client via
    /// `SCM_RIGHTS`. The session stays alive (and the interface with
    /// it) until teardown, regardless of the client's copy.
    ///
    /// # Panics
    ///
    /// Implementations may panic when called after `teardown` has
    /// destroyed the device; callers must only pass live sessions.
    fn tun_fd(&self) -> BorrowedFd<'_>;

    /// Removes installed routes and destroys the device.
    ///
    /// Calling it again after success is a no-op. After a failure
    /// only the steps that could not be removed remain, so a retry
    /// re-attempts exactly those.
    ///
    /// # Errors
    ///
    /// Returns the first rollback failure encountered; remaining
    /// rollback steps are still attempted.
    fn teardown(&mut self) -> Result<(), BackendError>;
}

/// Creates TUN devices and stamps socket marks.
///
/// The production implementation is [`LinuxBackend`]; tests use
/// [`MockBackend`]. The trait is object-safe: the daemon holds one
/// `Arc<dyn TunBackend>` for its whole lifetime.
pub trait TunBackend: Send + Sync {
    /// Creates the TUN device and routes for `config`.
    ///
    /// On failure nothing is left installed: partial setup is
    /// rolled back before the error is returned.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::InvalidConfig`] for an unusable
    /// config, [`BackendError::CreateTun`] when the device cannot
    /// be created, and [`BackendError::Command`] when a routing
    /// command fails.
    fn open_tun(&self, config: &TunSetupConfig) -> Result<Box<dyn TunSession>, BackendError>;

    /// Applies `SO_MARK` with `fwmark` to the socket behind `fd`.
    ///
    /// The default implementation is the production behavior (a
    /// real `setsockopt`); the mock backend overrides it to record
    /// the mark without needing privilege.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::ProtectSocket`] when the kernel
    /// refuses the mark (for example a non-socket descriptor or
    /// missing `CAP_NET_ADMIN` in production).
    fn protect_socket(&self, fd: BorrowedFd<'_>, fwmark: u32) -> Result<(), BackendError> {
        apply_socket_mark(fd, fwmark)
    }
}

/// Applies `SO_MARK` with `fwmark` to the socket behind `fd`.
///
/// # Errors
///
/// Returns [`BackendError::InvalidConfig`] for a zero `fwmark`
/// and [`BackendError::ProtectSocket`] when `setsockopt` fails.
pub fn apply_socket_mark(fd: BorrowedFd<'_>, fwmark: u32) -> Result<(), BackendError> {
    if fwmark == 0 {
        return Err(BackendError::InvalidConfig {
            reason: "fwmark must not be zero".to_owned(),
        });
    }
    nix::sys::socket::setsockopt(&fd, nix::sys::socket::sockopt::Mark, &fwmark).map_err(|error| {
        BackendError::ProtectSocket {
            detail: format!("{error}"),
        }
    })
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;

    use super::*;

    #[test]
    fn apply_socket_mark_rejects_zero_and_non_sockets() {
        let file = std::fs::File::open("/dev/null").expect("/dev/null should open");
        assert!(matches!(
            apply_socket_mark(file.as_fd(), 0),
            Err(BackendError::InvalidConfig { .. })
        ));
        assert!(matches!(
            apply_socket_mark(file.as_fd(), 0xCA05),
            Err(BackendError::ProtectSocket { .. })
        ));
    }
}
