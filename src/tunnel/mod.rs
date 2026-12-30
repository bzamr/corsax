//! `corsax-netd` client and tun-mode session ordering.
//!
//! Tun mode follows a strict order so the plugin's VPN sockets inherit the
//! netd-created cgroup v2 bypass mark: launch the plugin, request the TUN
//! descriptor from netd with the plugin PID, start the plugin while it is in
//! the marked cgroup, then start the unprivileged TUN → SOCKS5 forwarder. The
//! netd UDS stream is owned by [`TunnelSession`] for the tunnel lifetime;
//! shutting down or dropping the session closes the stream so netd tears down
//! its TUN device, policy rules, routing table, and state.

/// Default Unix socket exposed by `corsax-netd`.
pub(crate) const DEFAULT_NETD_SOCKET: &str = "/run/corsax-netd/netd.sock";

/// Started data plane that can be shut down before the netd stream closes.
#[cfg(target_os = "linux")]
pub(crate) trait DataPlane: std::fmt::Debug {
    /// Stops the data plane and joins its workers.
    fn shutdown(self: Box<Self>);

    /// Returns the shared byte counters for this data plane, if it exposes any.
    fn traffic_counters(&self) -> corsax_telemetry::TrafficCounters {
        corsax_telemetry::TrafficCounters::new()
    }
}

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub(crate) use linux::TunnelSession;

#[cfg(all(test, target_os = "linux"))]
pub(crate) use linux::ForwarderStart;
