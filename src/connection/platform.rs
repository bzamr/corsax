//! Platform-specific plugin connection establishment and persistence.

use std::path::PathBuf;
#[cfg(target_os = "android")]
use std::time::Instant;

#[cfg(all(unix, not(target_os = "android")))]
use super::session::{start_tun_connection, stop_host_value};
#[cfg(target_os = "android")]
use crate::android::{AndroidPluginHost, AndroidVpnSession};
#[cfg(unix)]
use crate::config::load_config_for_plugin_paths;
use crate::netd::ConnectionError;
#[cfg(target_os = "linux")]
use crate::tunnel::TunnelSession;
#[cfg(target_os = "android")]
use corsax_core::StartParams;
#[cfg(all(unix, not(target_os = "android")))]
use corsax_core::{PluginHost, StartParams};
#[cfg(all(unix, not(target_os = "android")))]
use corsax_storage::logging::LogLevel;
use corsax_storage::mode::RouteMode;
use corsax_storage::settings::{load_settings, save_settings};
use corsax_storage::state::{PersistedState, save_state};
#[cfg(any(unix, target_os = "android"))]
use corsax_telemetry::TrafficCounters;

use super::{ActiveConnection, ConnectionDetails, WorkerSettings};

#[cfg(all(unix, not(target_os = "android")))]
pub(super) fn connect(
    settings: &mut WorkerSettings,
) -> Result<(ActiveConnection, ConnectionDetails), ConnectionError> {
    let path = settings
        .plugin_override
        .clone()
        .or_else(|| settings.plugin_path.clone())
        .ok_or_else(|| {
            "no plugin configured; install a plugin or pass --plugin <path>".to_owned()
        })?;
    let mut host = PluginHost::load(&path).map_err(|error| error.to_string())?;
    let logs = settings.logs.clone();
    host.set_log_hook(move |plugin_id, level, message| {
        logs.log_plugin(plugin_id, LogLevel::from(level), message);
    });
    let plugin_id = host.manifest().id.clone();
    let data_config = data_config_path(settings, &plugin_id);
    let config = load_config_for_plugin_paths(
        host.plugin_dir(),
        data_config.as_deref(),
        settings.config.as_ref(),
    )?;
    let mode = settings.effective_mode();
    let hello = match host.launch() {
        Ok(hello) => hello,
        Err(error) => {
            let detail = error.to_string();
            if let Err(cleanup_error) = stop_host_value(host) {
                tracing::warn!(
                    target: "corsax",
                    "plugin cleanup after launch failure failed: {cleanup_error}"
                );
            }
            return Err(ConnectionError::message(detail));
        }
    };
    let protocol_name = hello.protocol_name;
    let plugin_name = Some(host.manifest().name.clone());
    let start_params = StartParams {
        config,
        ..StartParams::default()
    };
    let (connection, socks5_addr) = match mode {
        RouteMode::ProxyOnly => {
            let result = match host.start(start_params) {
                Ok(result) => result,
                Err(error) => {
                    let detail = error.to_string();
                    if let Err(cleanup_error) = stop_host_value(host) {
                        tracing::warn!(
                            target: "corsax",
                            "plugin cleanup after start failure failed: {cleanup_error}"
                        );
                    }
                    return Err(ConnectionError::message(detail));
                }
            };
            #[cfg(target_os = "linux")]
            let connection = ActiveConnection { host, tunnel: None };
            #[cfg(not(target_os = "linux"))]
            let connection = ActiveConnection { host };
            (connection, result.socks5_addr)
        }
        RouteMode::Tun => start_tun_connection(host, start_params, settings)?,
    };
    settings.selected_plugin_id = Some(plugin_id);
    persist_last_used(settings);
    #[cfg(target_os = "linux")]
    let counters = connection
        .tunnel
        .as_ref()
        .map_or_else(TrafficCounters::new, TunnelSession::traffic_counters);
    #[cfg(not(target_os = "linux"))]
    let counters = TrafficCounters::new();
    Ok((
        connection,
        ConnectionDetails {
            socks5_addr,
            protocol_name,
            plugin_name,
            counters,
        },
    ))
}

pub(super) fn persist_last_used(settings: &WorkerSettings) {
    let mode = settings.effective_mode();
    if let Some(path) = settings.settings_path.as_deref() {
        let mut stored = load_settings(path);
        stored.set_last_used(settings.selected_plugin_id.clone(), mode);
        if let Err(error) = save_settings(path, &stored) {
            tracing::warn!(target: "corsax", "could not persist last-used settings: {error}");
        }
        return;
    }
    let Some(path) = settings.state_path.as_deref() else {
        return;
    };
    let state = PersistedState::new(settings.selected_plugin_id.clone(), mode);
    if let Err(error) = save_state(path, &state) {
        tracing::warn!(target: "corsax", "could not persist last-used state: {error}");
    }
}

#[cfg(unix)]
fn data_config_path(settings: &WorkerSettings, plugin_id: &str) -> Option<PathBuf> {
    let root = settings.settings_path.as_deref()?.parent()?;
    let paths = corsax_storage::paths::CorsaxPaths::new(root);
    Some(paths.plugin_config_file(plugin_id))
}

#[cfg(not(unix))]
pub(super) fn connect(
    settings: &mut WorkerSettings,
) -> Result<(ActiveConnection, ConnectionDetails), ConnectionError> {
    if settings.effective_mode() == RouteMode::Tun {
        return Err(ConnectionError::message(
            "TUN mode is only supported on Linux with corsax-netd",
        ));
    }
    Err(ConnectionError::message(
        "the out-of-process plugin host requires a Unix platform",
    ))
}

#[cfg(target_os = "android")]
pub(super) fn connect(
    settings: &mut WorkerSettings,
) -> Result<(ActiveConnection, ConnectionDetails), ConnectionError> {
    let path = settings
        .plugin_override
        .clone()
        .or_else(|| settings.plugin_path.clone())
        .ok_or_else(|| {
            ConnectionError::message(
                "no plugin configured; install an Android plugin APK and reconnect",
            )
        })?;
    let mode = settings.effective_mode();
    if mode == RouteMode::Tun {
        AndroidVpnSession::request_permission().map_err(ConnectionError::message)?;
    }
    let mut host = match AndroidPluginHost::open(&path) {
        Ok(host) => host,
        Err(error) => {
            if mode == RouteMode::Tun {
                stop_android_vpn_best_effort("after plugin open failure");
            }
            return Err(ConnectionError::message(error.to_string()));
        }
    };
    let plugin_id = host.manifest().id.clone();
    let data_config = data_config_path(settings, &plugin_id);
    let config = match load_config_for_plugin_paths(
        host.plugin_dir(),
        data_config.as_deref(),
        settings.config.as_ref(),
    ) {
        Ok(config) => config,
        Err(error) => {
            cleanup_failed_android_connect(host, mode == RouteMode::Tun);
            return Err(ConnectionError::message(error));
        }
    };
    let hello = match host.launch() {
        Ok(hello) => hello,
        Err(error) => {
            let detail = error.to_string();
            cleanup_failed_android_connect(host, mode == RouteMode::Tun);
            return Err(ConnectionError::message(detail));
        }
    };
    let protocol_name = hello.protocol_name;
    let plugin_name = Some(host.manifest().name.clone());
    let start_params = StartParams {
        config,
        ..StartParams::default()
    };
    let (connection, socks5_addr) = match mode {
        RouteMode::ProxyOnly => match host.start(start_params) {
            Ok(result) => (
                ActiveConnection {
                    host,
                    tunnel: None,
                    last_status_poll: Instant::now(),
                },
                result.socks5_addr,
            ),
            Err(error) => {
                let detail = error.to_string();
                cleanup_failed_android_connect(host, false);
                return Err(ConnectionError::message(detail));
            }
        },
        RouteMode::Tun => {
            let active_plugin_package = host.package_name().to_owned();
            match AndroidVpnSession::start(&mut host, start_params, &active_plugin_package) {
                Ok((session, socks5_addr)) => (
                    ActiveConnection {
                        host,
                        tunnel: Some(session),
                        last_status_poll: Instant::now(),
                    },
                    socks5_addr,
                ),
                Err(detail) => {
                    cleanup_failed_android_connect(host, true);
                    return Err(ConnectionError::message(detail));
                }
            }
        }
    };
    settings.selected_plugin_id = Some(plugin_id);
    persist_last_used(settings);
    let counters = connection
        .tunnel
        .as_ref()
        .map_or_else(TrafficCounters::new, AndroidVpnSession::traffic_counters);
    Ok((
        connection,
        ConnectionDetails {
            socks5_addr,
            protocol_name,
            plugin_name,
            counters,
        },
    ))
}

#[cfg(target_os = "android")]
fn stop_android_vpn_best_effort(context: &str) {
    if let Err(error) = crate::android::jni::stop_vpn() {
        tracing::warn!(
            target: "corsax",
            "failed to stop Android VPN {context}: {error}"
        );
    }
}

#[cfg(target_os = "android")]
fn cleanup_failed_android_connect(mut host: AndroidPluginHost, vpn_mode: bool) {
    if let Err(error) = host.stop() {
        tracing::warn!(
            target: "corsax",
            "Android plugin stop during connect cleanup failed: {error}"
        );
    }
    if vpn_mode {
        stop_android_vpn_best_effort("during connect cleanup");
    }
    if let Err(error) = host.unbind() {
        tracing::warn!(
            target: "corsax",
            "Android plugin unbind during connect cleanup failed: {error}"
        );
    }
    drop(host);
}
