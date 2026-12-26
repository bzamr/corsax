//! Linux `SystemOps` implementation backed by `tun-rs` and direct netlink.

use std::io;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};

use tun_rs::{DeviceBuilder, Layer};

use crate::netlink::Netlink;
use crate::protocol::Request;
use crate::state::StateRecord;
use crate::system::{CleanupMode, SystemError, SystemOps};

/// Creates the TUN device with `tun-rs` and configures policy via netlink.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxSystem;

impl LinuxSystem {
    /// Creates the Linux system implementation.
    #[must_use]
    pub const fn new() -> Self {
        Self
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
        // `tun_fd` keeps the TUN link alive while netlink resolves its name.
        let _ = tun_fd;
        let mut netlink = Netlink::new().map_err(SystemError::Netlink)?;
        let index = netlink
            .link_index(request.ifname.as_str())
            .map_err(SystemError::Netlink)?
            .ok_or_else(|| {
                SystemError::Netlink(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("TUN link {} not found", request.ifname),
                ))
            })?;
        netlink.set_link_up(index).map_err(SystemError::Netlink)?;
        netlink
            .add_ipv4_address(index, request.tun_prefix)
            .map_err(SystemError::Netlink)?;
        netlink
            .apply_policy(
                request.priorities,
                request.table_id,
                request.bypass_mark,
                index,
            )
            .map_err(SystemError::Netlink)
    }

    fn cleanup(&self, state: &StateRecord, mode: CleanupMode) -> Result<(), SystemError> {
        let mut netlink = Netlink::new().map_err(SystemError::Cleanup)?;
        netlink
            .remove_policy(
                state.ifname.as_str(),
                state.priorities,
                state.table_id,
                state.fwmark,
                mode,
            )
            .map_err(SystemError::Cleanup)?;
        netlink
            .delete_link(state.ifname.as_str())
            .map_err(SystemError::Cleanup)
    }
}
