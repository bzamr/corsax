//! Linux tun-mode session ordering and `corsax-netd` client.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use corsax_core::{PluginHost, StartParams};
use corsax_netd::{
    BypassMark, BypassSelector, IfName, Ipv4Prefix, Priorities, Priority, Request, RequestCommand,
    Response, ResponseErrorCode, TableId, recv_fd,
};

use crate::forwarder::TunForwarder;
use crate::netd::ConnectionError;

use super::DataPlane;

/// TUN interface name requested from `corsax-netd`.
const TUN_IFNAME: &str = "corsax0";
/// Custom routing table id for the TUN default route.
const ROUTING_TABLE_ID: u32 = 520;
/// Base priority for the three policy routing tiers.
const ROUTE_PRIORITY_BASE: u32 = 1000;
/// Fwmark applied to plugin sockets by netd's cgroup v2 eBPF program.
const BYPASS_FWMARK: u32 = 0x00c0_ffee;
/// IPv4 address assigned to the TUN interface.
const TUN_PREFIX_ADDR: Ipv4Addr = Ipv4Addr::new(10, 20, 30, 1);
/// Prefix length assigned to the TUN interface.
const TUN_PREFIX_LEN: u8 = 24;

impl DataPlane for TunForwarder {
    fn shutdown(self: Box<Self>) {
        (*self).shutdown();
    }

    fn traffic_counters(&self) -> corsax_telemetry::TrafficCounters {
        TunForwarder::traffic_counters(self)
    }
}

/// Test-only alias for an injectable forwarder starter.
#[cfg(test)]
pub(crate) type ForwarderStart =
    Box<dyn FnOnce(OwnedFd, SocketAddr) -> Result<Box<dyn DataPlane>, String> + Send>;

/// Active tun-mode session owning the forwarder and the netd client stream.
pub(crate) struct TunnelSession {
    // Declared before `netd_stream` so implicit drop also stops the data plane
    // before closing the netd UDS stream.
    data_plane: Box<dyn DataPlane>,
    netd_stream: UnixStream,
}

impl fmt::Debug for TunnelSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TunnelSession")
            .field("data_plane", &self.data_plane)
            .field("netd_stream", &self.netd_stream)
            .finish()
    }
}

impl TunnelSession {
    /// Creates the TUN through netd, starts the plugin in the marked cgroup,
    /// and starts the forwarder to the plugin's SOCKS5 endpoint.
    ///
    /// The caller must have loaded and launched `host`. `host.start` runs after
    /// netd has placed the plugin PID in the marked cgroup so the plugin's VPN
    /// sockets inherit the bypass mark.
    ///
    /// # Errors
    ///
    /// Returns a message when the plugin has no PID, netd is unreachable or
    /// rejects the request, the plugin fails to start, its SOCKS5 address is
    /// invalid, or the forwarder cannot start.
    pub(crate) fn connect_at(
        host: &mut PluginHost,
        start_params: StartParams,
        socket_path: &Path,
    ) -> Result<(Self, String), ConnectionError> {
        Self::connect_with(host, start_params, socket_path, start_forwarder)
    }

    pub(crate) fn connect_with(
        host: &mut PluginHost,
        start_params: StartParams,
        socket_path: &Path,
        start_forwarder: impl FnOnce(OwnedFd, SocketAddr) -> Result<Box<dyn DataPlane>, String>,
    ) -> Result<(Self, String), ConnectionError> {
        establish(host, start_params, socket_path, start_forwarder)
    }

    /// Returns the shared byte counters for the active data plane.
    pub(crate) fn traffic_counters(&self) -> corsax_telemetry::TrafficCounters {
        self.data_plane.traffic_counters()
    }

    /// Stops the data plane, then closes the netd stream so netd tears down
    /// the TUN device, policy rules, routing table, and state.
    pub(crate) fn shutdown(self) {
        let Self {
            data_plane,
            netd_stream,
        } = self;
        data_plane.shutdown();
        drop(netd_stream);
    }
}

fn establish(
    host: &mut PluginHost,
    start_params: StartParams,
    socket_path: &Path,
    start_forwarder: impl FnOnce(OwnedFd, SocketAddr) -> Result<Box<dyn DataPlane>, String>,
) -> Result<(TunnelSession, String), ConnectionError> {
    let plugin_pid = host
        .pid()
        .ok_or_else(|| "plugin host has no process id; launch it before TUN setup".to_owned())?;
    let (netd_stream, tun_fd) = open_tun(socket_path, plugin_pid)?;
    let result = host
        .start(start_params)
        .map_err(|error| format!("plugin start failed after TUN creation: {error}"))?;
    let socks5_addr = result.socks5_addr.parse::<SocketAddr>().map_err(|error| {
        format!(
            "plugin returned invalid SOCKS5 address {:?}: {error}",
            result.socks5_addr
        )
    })?;
    let data_plane = start_forwarder(tun_fd, socks5_addr)?;
    Ok((
        TunnelSession {
            data_plane,
            netd_stream,
        },
        result.socks5_addr,
    ))
}

fn start_forwarder(tun_fd: OwnedFd, socks5_addr: SocketAddr) -> Result<Box<dyn DataPlane>, String> {
    TunForwarder::start(tun_fd, socks5_addr)
        .map(|forwarder| Box::new(forwarder) as Box<dyn DataPlane>)
        .map_err(|error| format!("failed to start TUN forwarder: {error}"))
}

fn build_create_tun_request(plugin_pid: u32) -> Result<Request, String> {
    let bypass_mark = BypassMark::new(BYPASS_FWMARK).map_err(|error| error.to_string())?;
    let bypass = BypassSelector::cgroup_v2(plugin_pid).map_err(|error| error.to_string())?;
    let priority = Priority::new(ROUTE_PRIORITY_BASE).map_err(|error| error.to_string())?;
    let priorities = Priorities::from_base(priority).map_err(|error| error.to_string())?;
    Ok(Request {
        command: RequestCommand::CreateTun,
        table_id: TableId::new(ROUTING_TABLE_ID).map_err(|error| error.to_string())?,
        bypass_mark,
        ifname: IfName::new(TUN_IFNAME).map_err(|error| error.to_string())?,
        priorities,
        tun_prefix: Ipv4Prefix::new(TUN_PREFIX_ADDR, TUN_PREFIX_LEN)
            .map_err(|error| error.to_string())?,
        bypass,
    })
}

fn open_tun(socket_path: &Path, plugin_pid: u32) -> Result<(UnixStream, OwnedFd), ConnectionError> {
    let request = build_create_tun_request(plugin_pid).map_err(ConnectionError::message)?;
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|error| ConnectionError::netd_connect(socket_path, error))?;
    request
        .write_to(&mut stream)
        .map_err(|error| format!("failed to send TUN request to corsax-netd: {error}"))?;
    let response = Response::read_from(&mut stream)
        .map_err(|error| format!("failed to read corsax-netd response: {error}"))?;
    match response {
        Response::Ok => {}
        Response::Error(code) => {
            return Err(ConnectionError::message(format!(
                "corsax-netd refused TUN creation: {} ({code:?})",
                describe_response_error(code)
            )));
        }
    }
    let raw_fd = recv_fd(&stream)
        .map_err(|error| format!("failed to receive TUN fd from corsax-netd: {error}"))?;
    // SAFETY: `recv_fd` returns a freshly installed descriptor owned by us.
    let tun_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    Ok((stream, tun_fd))
}

fn describe_response_error(code: ResponseErrorCode) -> &'static str {
    match code {
        ResponseErrorCode::Unauthorized => "peer credentials are not authorized",
        ResponseErrorCode::InvalidRequest => "request was rejected as invalid",
        ResponseErrorCode::UnsupportedVersion => "protocol version is not supported",
        ResponseErrorCode::Busy => "another tunnel session is already active",
        ResponseErrorCode::SystemFailure => {
            "TUN or policy setup failed on the host (check corsax-netd logs)"
        }
    }
}

#[cfg(test)]
#[path = "linux/tests.rs"]
mod tests;
