//! Unprivileged TUN → SOCKS5 forwarding data plane.
//!
//! The Linux implementation wraps a raw TUN descriptor received from
//! `corsax-netd` with `tun-rs`, feeds IP packets through `ipstack-geph` on a
//! dedicated tokio runtime thread, and relays accepted TCP and UDP flows to the
//! active plugin's local SOCKS5 endpoint. Other platforms expose a stub that
//! reports the feature as unsupported until their TUN fd seam is implemented.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod socks5;

#[cfg(not(target_os = "linux"))]
#[expect(
    dead_code,
    reason = "the non-Linux forwarder stub preserves the platform seam until implemented"
)]
mod unsupported;

#[cfg(target_os = "linux")]
pub(crate) use linux::TunForwarder;
