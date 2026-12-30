//! Narrow system seam for TUN creation, policy application, and cleanup.
//!
//! [`crate::linux::LinuxSystem`] supplies the real `tun-rs`, direct-netlink,
//! and cgroup v2/eBPF implementation behind it, keeping this crate's protocol,
//! validation, and state logic testable without root privileges.

use std::io;
use std::os::fd::OwnedFd;

use crate::protocol::Request;
use crate::state::StateRecord;

/// Which policy resources are known to belong to the daemon during cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupMode {
    /// Policy application did not complete. Remove only resources proven
    /// daemon-owned (matching rules and the exact IPv4 route); the IPv6
    /// unreachable route may never have been installed.
    Partial,
    /// Policy was applied successfully. Remove every daemon-owned policy
    /// resource, including the IPv6 unreachable route.
    Full,
}

/// Failure from a privileged system operation.
#[derive(Debug, thiserror::Error)]
pub enum SystemError {
    /// TUN device creation failed.
    #[error("tun creation failed: {0}")]
    Tun(#[source] io::Error),
    /// Netlink policy routing application failed.
    #[error("netlink policy application failed: {0}")]
    Netlink(#[source] io::Error),
    /// Cgroup v2 bypass setup failed or is unavailable.
    #[error("cgroup v2 bypass failed: {0}")]
    Cgroup(#[source] io::Error),
    /// Cleanup of daemon-owned resources failed.
    #[error("cleanup failed: {0}")]
    Cleanup(#[source] io::Error),
    /// Underlying I/O failed.
    #[error("system i/o failed: {0}")]
    Io(#[from] io::Error),
}

/// Privileged operations delegated to the platform implementation.
pub trait SystemOps {
    /// Creates the TUN device described by `request` and returns its raw fd.
    ///
    /// # Errors
    /// Returns [`SystemError::Tun`] on failure.
    fn create_tun(&self, request: &Request) -> Result<OwnedFd, SystemError>;

    /// Applies the `CgroupV2` socket-mark bypass (when selected), three-tier
    /// policy routing, and custom table routes.
    ///
    /// # Errors
    /// Returns [`SystemError::Cgroup`] if cgroup v2/BPF setup fails and
    /// [`SystemError::Netlink`] if policy application fails. Any partial setup
    /// created by this call is rolled back before returning an error.
    fn apply_policy(&self, request: &Request, tun_fd: &OwnedFd) -> Result<(), SystemError>;

    /// Removes daemon-owned rules, custom table routes, the TUN link, and any
    /// cgroup v2 bypass resources.
    ///
    /// `mode` controls whether the IPv6 unreachable route is removed.
    ///
    /// # Errors
    /// Returns [`SystemError::Cleanup`] on failure.
    fn cleanup(&self, state: &StateRecord, mode: CleanupMode) -> Result<(), SystemError>;
}

#[cfg(test)]
mod tests;
