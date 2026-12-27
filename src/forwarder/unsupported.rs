//! Unsupported-platform stub for the TUN → SOCKS5 forwarder.

use std::net::SocketAddr;

/// Owned TUN descriptor for platforms without a TUN raw-fd handoff yet.
#[cfg(unix)]
pub(crate) type TunDescriptor = std::os::fd::OwnedFd;
/// Owned TUN descriptor for platforms without a TUN raw-fd handoff yet.
#[cfg(windows)]
pub(crate) type TunDescriptor = std::os::windows::io::OwnedHandle;

/// Failure to start the TUN forwarder.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ForwarderError {
    /// The platform has no TUN → SOCKS5 data plane implementation.
    #[error("TUN forwarding is only supported on Linux and Android")]
    UnsupportedPlatform,
}

/// Stub forwarder that refuses to start on unsupported platforms.
#[derive(Debug)]
pub(crate) struct TunForwarder;

impl TunForwarder {
    /// Reports that TUN forwarding is unavailable on this platform.
    ///
    /// # Errors
    /// Always returns [`ForwarderError::UnsupportedPlatform`].
    pub(crate) fn start(
        _tun_fd: TunDescriptor,
        _socks5_addr: SocketAddr,
    ) -> Result<Self, ForwarderError> {
        Err(ForwarderError::UnsupportedPlatform)
    }

    /// Does nothing because the stub never starts worker threads.
    pub(crate) fn shutdown(self) {}
}
