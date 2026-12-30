//! Android `VpnService` TUN session wiring.
//!
//! The session owns the shared `tun-rs` → SOCKS5 forwarder. Starting it
//! requires the plugin to be running so its SOCKS5 endpoint is known; the TUN
//! descriptor comes from the main APK's `CorsaxVpnService` and is owned by the
//! forwarder. Shutdown closes the forwarder (and its TUN descriptor) before
//! asking Java to stop `CorsaxVpnService`.

#![cfg(target_os = "android")]

use std::net::SocketAddr;

use corsax_core::StartParams;

use crate::forwarder::TunForwarder;

use super::host::AndroidPluginHost;
use super::jni;

const LOG_TARGET: &str = "corsax_android";

/// Active Android TUN data plane tied to `CorsaxVpnService`.
pub(crate) struct AndroidVpnSession {
    forwarder: Option<TunForwarder>,
    vpn_active: bool,
}

impl AndroidVpnSession {
    /// Requests `VpnService.prepare(Context)` consent (`RESULT_OK`) with a bound wait.
    pub(crate) fn request_permission() -> Result<(), String> {
        jni::request_vpn_permission()
    }

    /// Starts the plugin tunnel, establishes the VPN TUN, and starts forwarding.
    ///
    /// On failure after the VPN service was started this session stops the VPN
    /// service best-effort; the caller still owns plugin stop/plugin unbind and
    /// performs those in its failure cleanup path.
    pub(crate) fn start(
        host: &mut AndroidPluginHost,
        start_params: StartParams,
        active_plugin_package: &str,
    ) -> Result<(Self, String), String> {
        let result = host
            .start(start_params)
            .map_err(|error| error.to_string())?;
        let socks5_addr = result.socks5_addr.parse::<SocketAddr>().map_err(|error| {
            format!(
                "plugin returned invalid SOCKS5 address {:?}: {error}",
                result.socks5_addr
            )
        })?;

        let tun_fd = match jni::establish_vpn(active_plugin_package) {
            Ok(fd) => fd,
            Err(error) => {
                stop_vpn_best_effort("after VPN establishment failure");
                return Err(format!("failed to establish Android VPN: {error}"));
            }
        };
        let forwarder = match TunForwarder::start(tun_fd, socks5_addr) {
            Ok(forwarder) => forwarder,
            Err(error) => {
                stop_vpn_best_effort("after TUN forwarder startup failure");
                return Err(format!("failed to start TUN forwarder: {error}"));
            }
        };
        Ok((
            Self {
                forwarder: Some(forwarder),
                vpn_active: true,
            },
            result.socks5_addr,
        ))
    }

    /// Returns the shared byte counters for the active TUN forwarder.
    pub(crate) fn traffic_counters(&self) -> corsax_telemetry::TrafficCounters {
        self.forwarder
            .as_ref()
            .map_or_else(corsax_telemetry::TrafficCounters::new, |forwarder| {
                forwarder.traffic_counters()
            })
    }

    /// Stops the data plane, closes the TUN fd, and stops `CorsaxVpnService`.
    pub(crate) fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if let Some(forwarder) = self.forwarder.take() {
            forwarder.shutdown();
        }
        if self.vpn_active {
            self.vpn_active = false;
            stop_vpn_best_effort("during VPN session shutdown");
        }
    }
}

impl Drop for AndroidVpnSession {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn stop_vpn_best_effort(context: &str) {
    if let Err(error) = jni::stop_vpn() {
        tracing::warn!(
            target: LOG_TARGET,
            "failed to stop Android VPN service {context}: {error}"
        );
    }
}
