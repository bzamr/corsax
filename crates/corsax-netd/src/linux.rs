//! Linux `SystemOps` implementation backed by `tun-rs`, direct netlink, and
//! cgroup v2 eBPF socket marking.

use std::io;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::sync::Mutex;

use tun_rs::{DeviceBuilder, Layer};

use crate::cgroup::CgroupSession;
use crate::netlink::Netlink;
use crate::protocol::{BypassSelector, Request};
use crate::state::StateRecord;
use crate::system::{CleanupMode, SystemError, SystemOps};

/// Creates the TUN device, configures policy via netlink, and owns any active
/// cgroup v2 bypass session.
#[derive(Debug, Default)]
pub struct LinuxSystem {
    cgroup: Mutex<Option<CgroupSession>>,
}

impl LinuxSystem {
    /// Creates the Linux system implementation.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cgroup: Mutex::new(None),
        }
    }

    fn apply_netlink(&self, request: &Request, tun_fd: &OwnedFd) -> io::Result<()> {
        // `tun_fd` keeps the TUN link alive while netlink resolves its name.
        let _ = tun_fd;
        let mut netlink = Netlink::new()?;
        let index = netlink
            .link_index(request.ifname.as_str())?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("TUN link {} not found", request.ifname),
                )
            })?;
        netlink.set_link_up(index)?;
        netlink.add_ipv4_address(index, request.tun_prefix)?;
        netlink.apply_policy(
            request.priorities,
            request.table_id,
            request.bypass,
            request.bypass_mark,
            index,
        )
    }

    fn cleanup_cgroup(&self, state: &StateRecord) -> io::Result<()> {
        let session = self.cgroup.lock().expect("lock poisoned").take();
        if let Some(session) = session {
            return session.release();
        }
        if matches!(state.bypass_selector(), BypassSelector::CgroupV2 { .. }) {
            return crate::cgroup::release_stale();
        }
        Ok(())
    }
}

impl SystemOps for LinuxSystem {
    fn create_tun(&self, request: &Request) -> Result<OwnedFd, SystemError> {
        // With tun-rs default features disabled, this only opens /dev/net/tun
        // and issues TUNSETIFF with IFF_TUN | IFF_NO_PI; no CLI is spawned.
        let device = DeviceBuilder::new()
            .name(request.ifname.as_str())
            .layer(Layer::L3)
            .with(|builder| {
                builder.packet_information(false);
            })
            .build_sync()
            .map_err(SystemError::Tun)?;
        let raw_fd = device.into_raw_fd();
        // SAFETY: `build_sync` returned an owned, open TUN descriptor and
        // `into_raw_fd` transferred ownership to this function.
        Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
    }

    fn apply_policy(&self, request: &Request, tun_fd: &OwnedFd) -> Result<(), SystemError> {
        request.validate().map_err(|err| {
            SystemError::Netlink(io::Error::new(io::ErrorKind::InvalidInput, err))
        })?;
        if self.cgroup.lock().expect("lock poisoned").is_some() {
            return Err(SystemError::Cgroup(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a cgroup v2 bypass session is already active",
            )));
        }

        let cgroup_session = match request.bypass {
            BypassSelector::CgroupV2 { plugin_pid } => Some(
                CgroupSession::acquire(request.bypass_mark, plugin_pid)
                    .map_err(SystemError::Cgroup)?,
            ),
            BypassSelector::Fwmark(_) | BypassSelector::UidRange { .. } => None,
        };

        match self.apply_netlink(request, tun_fd) {
            Ok(()) => {
                if let Some(session) = cgroup_session {
                    *self.cgroup.lock().expect("lock poisoned") = Some(session);
                }
                Ok(())
            }
            Err(err) => {
                if let Some(session) = cgroup_session
                    && let Err(rollback_err) = session.release()
                {
                    return Err(SystemError::Netlink(io::Error::new(
                        err.kind(),
                        format!(
                            "netlink policy application failed: {err}; \
                             cgroup v2 rollback failed: {rollback_err}"
                        ),
                    )));
                }
                Err(SystemError::Netlink(err))
            }
        }
    }

    fn cleanup(&self, state: &StateRecord, mode: CleanupMode) -> Result<(), SystemError> {
        let cgroup_result = self.cleanup_cgroup(state);
        let netlink_result = (|| -> io::Result<()> {
            let mut netlink = Netlink::new()?;
            netlink.remove_policy(
                state.ifname.as_str(),
                state.priorities,
                state.table_id,
                state.bypass_selector(),
                state.fwmark,
                mode,
            )?;
            netlink.delete_link(state.ifname.as_str())
        })();
        match (cgroup_result, netlink_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(err), Ok(())) | (Ok(()), Err(err)) => Err(SystemError::Cleanup(err)),
            (Err(cgroup_err), Err(netlink_err)) => Err(SystemError::Cleanup(io::Error::new(
                netlink_err.kind(),
                format!(
                    "cgroup cleanup failed: {cgroup_err}; \
                         netlink cleanup failed: {netlink_err}"
                ),
            ))),
        }
    }
}
