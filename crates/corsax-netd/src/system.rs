//! Narrow system seam for TUN creation, policy application, and cleanup.
//!
//! Phase 1 defines the trait only; Phase 2 supplies the real `tun-rs` and
//! direct-netlink implementation behind it, keeping this crate's protocol,
//! validation, and state logic testable without root privileges.

use std::io;
use std::os::fd::OwnedFd;

use crate::protocol::Request;
use crate::state::StateRecord;

// Phase 2 builds the TUN device with tun-rs (default features disabled, so no
// CLI-based address management). Keep the dependency linked at compile time.
const _: Option<tun_rs::DeviceImpl> = None;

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

    /// Applies the three-tier policy routing and custom table routes.
    ///
    /// # Errors
    /// Returns [`SystemError::Netlink`] on failure.
    fn apply_policy(&self, request: &Request, tun_fd: &OwnedFd) -> Result<(), SystemError>;

    /// Removes daemon-owned rules, custom table routes, and the TUN link.
    ///
    /// `mode` controls whether the IPv6 unreachable route is removed.
    ///
    /// # Errors
    /// Returns [`SystemError::Cleanup`] on failure.
    fn cleanup(&self, state: &StateRecord, mode: CleanupMode) -> Result<(), SystemError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Test-only mock proving the seam is object-safe and usable without root.
    #[derive(Default)]
    struct MockSystem {
        calls: Mutex<Vec<&'static str>>,
    }

    impl SystemOps for MockSystem {
        fn create_tun(&self, _request: &Request) -> Result<OwnedFd, SystemError> {
            self.calls.lock().expect("lock poisoned").push("create_tun");
            let null = std::fs::File::open("/dev/null").expect("open /dev/null");
            Ok(null.into())
        }

        fn apply_policy(&self, _request: &Request, _tun_fd: &OwnedFd) -> Result<(), SystemError> {
            self.calls
                .lock()
                .expect("lock poisoned")
                .push("apply_policy");
            Ok(())
        }

        fn cleanup(&self, _state: &StateRecord, _mode: CleanupMode) -> Result<(), SystemError> {
            self.calls.lock().expect("lock poisoned").push("cleanup");
            Ok(())
        }
    }

    #[test]
    fn seam_is_object_safe_and_callable() {
        use crate::protocol::{
            BypassMark, IfName, Ipv4Prefix, Priorities, Priority, RequestCommand, TableId,
        };
        use crate::state::TeardownPolicy;
        use std::net::Ipv4Addr;

        let system: &dyn SystemOps = &MockSystem::default();
        let request = Request {
            command: RequestCommand::CreateTun,
            table_id: TableId::new(520).expect("valid table"),
            bypass_mark: BypassMark::new(1).expect("valid mark"),
            ifname: IfName::new("corsax0").expect("valid ifname"),
            priorities: Priorities::from_base(Priority::new(1000).expect("valid priority"))
                .expect("valid tiers"),
            tun_prefix: Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 1), 24).expect("valid prefix"),
        };
        let state = StateRecord {
            ifname: request.ifname.clone(),
            table_id: request.table_id,
            priorities: request.priorities,
            fwmark: request.bypass_mark,
            pid: 1,
            teardown_policy: TeardownPolicy::CleanAll,
        };
        let fd = system.create_tun(&request).expect("mock create_tun");
        system
            .apply_policy(&request, &fd)
            .expect("mock apply_policy");
        system
            .cleanup(&state, CleanupMode::Full)
            .expect("mock cleanup");
    }

    #[test]
    fn system_error_preserves_io_source() {
        use std::error::Error as _;

        let err = SystemError::Netlink(io::Error::from_raw_os_error(libc::EEXIST));
        let source = err
            .source()
            .and_then(|source| source.downcast_ref::<io::Error>());
        assert_eq!(source.and_then(io::Error::raw_os_error), Some(libc::EEXIST));
    }

    #[test]
    fn tun_rs_without_default_features_is_usable_by_phase_2() {
        // Verify the declared tun-rs version/features expose the builder API
        // needed in Phase 2 without creating a device or invoking CLI tools.
        let builder = tun_rs::DeviceBuilder::default().name("corsax0");
        let _: &tun_rs::DeviceBuilder = &builder;
    }
}
