//! TUN session ordering and connection teardown adapters.

#[cfg(target_os = "linux")]
use std::path::PathBuf;

#[cfg(all(unix, not(target_os = "android")))]
use crate::netd::ConnectionError;
#[cfg(all(unix, target_os = "linux"))]
use crate::tunnel::{DEFAULT_NETD_SOCKET, TunnelSession};
#[cfg(all(unix, not(target_os = "android")))]
use corsax_core::StartParams;

use super::ActiveConnection;
#[cfg(all(unix, not(target_os = "android")))]
use super::{Host, WorkerSettings};

#[cfg(all(target_os = "linux", test))]
fn connect_tun(
    host: &mut Host,
    start_params: StartParams,
    settings: &mut WorkerSettings,
) -> Result<(TunnelSession, String), ConnectionError> {
    let socket_path = settings
        .test_net
        .as_ref()
        .map(|test_net| test_net.netd_socket.clone())
        .or_else(|| settings.netd_socket.clone())
        .unwrap_or_else(|| PathBuf::from(DEFAULT_NETD_SOCKET));
    let forwarder_start = settings
        .test_net
        .as_mut()
        .and_then(|test_net| test_net.forwarder_start.take());
    match forwarder_start {
        Some(starter) => TunnelSession::connect_with(host, start_params, &socket_path, starter),
        None => TunnelSession::connect_at(host, start_params, &socket_path),
    }
}

#[cfg(all(target_os = "linux", not(test)))]
fn connect_tun(
    host: &mut Host,
    start_params: StartParams,
    settings: &mut WorkerSettings,
) -> Result<(TunnelSession, String), ConnectionError> {
    let socket_path = settings
        .netd_socket
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_NETD_SOCKET));
    TunnelSession::connect_at(host, start_params, &socket_path)
}

#[cfg(target_os = "linux")]
pub(super) fn start_tun_connection(
    mut host: Host,
    start_params: StartParams,
    settings: &mut WorkerSettings,
) -> Result<(ActiveConnection, String), ConnectionError> {
    match connect_tun(&mut host, start_params, settings) {
        Ok((tunnel, socks5_addr)) => Ok((
            ActiveConnection {
                host,
                tunnel: Some(tunnel),
            },
            socks5_addr,
        )),
        Err(detail) => {
            if let Err(cleanup_error) = stop_host_value(host) {
                tracing::warn!(
                    target: "corsax",
                    "plugin cleanup after TUN failure failed: {cleanup_error}"
                );
            }
            Err(detail)
        }
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
pub(super) fn start_tun_connection(
    host: Host,
    _start_params: StartParams,
    _settings: &mut WorkerSettings,
) -> Result<(ActiveConnection, String), ConnectionError> {
    let detail = "TUN mode is only supported on Linux with corsax-netd".to_owned();
    if let Err(cleanup_error) = stop_host_value(host) {
        tracing::warn!(
            target: "corsax",
            "plugin cleanup after TUN failure failed: {cleanup_error}"
        );
    }
    Err(ConnectionError::message(detail))
}

#[cfg(all(unix, not(target_os = "android")))]
pub(super) fn stop_host_value(mut host: Host) -> Result<(), String> {
    let result = host.stop().map(|_| ()).map_err(|error| error.to_string());
    drop(host);
    result
}

/// Tears down a connection in order: data plane forwarder, netd stream (which
/// triggers netd cleanup), then the plugin host.
#[cfg(all(unix, not(target_os = "android")))]
pub(super) fn stop_connection(active: &mut Option<ActiveConnection>) -> Result<(), String> {
    let Some(connection) = active.take() else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    let ActiveConnection { mut host, tunnel } = connection;
    #[cfg(not(target_os = "linux"))]
    let ActiveConnection { mut host } = connection;
    #[cfg(target_os = "linux")]
    if let Some(tunnel) = tunnel {
        tunnel.shutdown();
    }
    let result = host.stop().map(|_| ()).map_err(|error| error.to_string());
    drop(host);
    result
}

#[cfg(target_os = "android")]
pub(super) fn stop_connection(active: &mut Option<ActiveConnection>) -> Result<(), String> {
    let Some(connection) = active.take() else {
        return Ok(());
    };
    let ActiveConnection {
        mut host, tunnel, ..
    } = connection;
    let mut first_error = None;
    // 1. Send `stop` to the plugin without unbinding yet.
    if let Err(error) = host.stop() {
        let message = error.to_string();
        tracing::warn!(target: "corsax", "Android plugin stop failed: {message}");
        first_error.get_or_insert(message);
    }
    // 2. Close the TUN forwarder/fd, then stop `CorsaxVpnService`.
    if let Some(session) = tunnel {
        session.shutdown();
    }
    // 3. Unbind the plugin APK service cleanly.
    if let Err(error) = host.unbind() {
        tracing::warn!(target: "corsax", "Android plugin unbind failed: {error}");
        first_error.get_or_insert(error);
    }
    drop(host);
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

#[cfg(not(unix))]
pub(super) fn stop_connection(active: &mut Option<ActiveConnection>) -> Result<(), String> {
    active.take();
    Ok(())
}
