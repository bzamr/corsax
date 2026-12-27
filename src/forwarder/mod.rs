//! Unprivileged TUN → SOCKS5 forwarding data plane.
//!
//! The Linux and Android implementation wraps a raw TUN descriptor with
//! `tun-rs`, feeds IP packets through `ipstack-geph` on a dedicated tokio
//! runtime thread, and relays accepted TCP and UDP flows to the active plugin's
//! local SOCKS5 endpoint. On Linux the descriptor comes from `corsax-netd`; on
//! Android it comes from the main APK's `VpnService`. Other platforms expose a
//! stub that reports the feature as unsupported until their TUN fd seam is
//! implemented.

#[cfg(any(target_os = "linux", target_os = "android"))]
mod socks5;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod tun;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[expect(
    dead_code,
    reason = "the non-Linux/Android forwarder stub preserves the platform seam until implemented"
)]
mod unsupported;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use tun::TunForwarder;
