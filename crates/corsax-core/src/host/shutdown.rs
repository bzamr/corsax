//! Plugin stop, forced-kill, and host cleanup behavior.

use std::sync::atomic::Ordering;
use std::time::Instant;

use corsax_plugin_sdk::{METHOD_STOP, PluginState, StopResult};
use jsonrpc_lite::Params;
use serde_json::Map;

use crate::error::HostError;

use super::process::kill_child_if_running;
use super::{FORCE_KILL_WAIT, LOG_TARGET, PluginHost, STOP_TIMEOUT};

impl PluginHost {
    /// Stops the plugin, force-killing it if it does not exit within three seconds.
    ///
    /// The Host sends a JSON-RPC `stop` request, waits up to three seconds for
    /// the child to exit, sends SIGKILL if needed, and always removes the
    /// socket file. Calling `stop` on an already stopped host is harmless.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if the child could not be force-killed or did not
    /// exit after SIGKILL. The socket file is still removed and the plugin
    /// state becomes `error`.
    pub fn stop(&mut self) -> Result<StopResult, HostError> {
        let Some(mut runtime) = self.runtime.take() else {
            if self.state() != PluginState::Error {
                self.shared.set_state(PluginState::Stopped);
            }
            return Ok(StopResult { ok: true });
        };

        self.shared.shutting_down.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + STOP_TIMEOUT;

        let stop_response = runtime.call(METHOD_STOP, Params::Map(Map::new()), deadline);
        let stop_result = match stop_response {
            Ok(value) => match serde_json::from_value::<StopResult>(value) {
                Ok(result) => Some(result),
                Err(error) => {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "plugin {} returned an invalid stop response: {error}",
                        runtime.plugin_id
                    );
                    None
                }
            },
            Err(error) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    "plugin {} did not complete stop cleanly: {error}",
                    runtime.plugin_id
                );
                None
            }
        };
        runtime.close_writer();

        if !self.shared.wait_for_exit(deadline) {
            let mut kill_error = None;
            match kill_child_if_running(&runtime.child) {
                Ok(true) => tracing::warn!(
                    target: LOG_TARGET,
                    "plugin {} did not exit within {STOP_TIMEOUT:?}; sent SIGKILL",
                    runtime.plugin_id
                ),
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(
                        target: LOG_TARGET,
                        "plugin {}: failed to force-kill process: {error}",
                        runtime.plugin_id
                    );
                    kill_error = Some(error);
                }
            }
            if !self.shared.wait_for_exit(Instant::now() + FORCE_KILL_WAIT) {
                tracing::warn!(
                    target: LOG_TARGET,
                    "plugin {} did not exit after forced kill",
                    runtime.plugin_id
                );
                let error = match kill_error {
                    Some(source) => HostError::Io {
                        context: "force-killing plugin process",
                        source,
                    },
                    None => HostError::Timeout {
                        operation: "plugin shutdown",
                    },
                };
                drop(runtime);
                self.record_error(&error);
                return Err(error);
            }
        }

        drop(runtime);
        self.shared.set_state(PluginState::Stopped);
        Ok(stop_result.unwrap_or(StopResult { ok: true }))
    }
}

impl Drop for PluginHost {
    fn drop(&mut self) {
        if self.runtime.is_some()
            && let Err(error) = self.stop()
        {
            tracing::warn!(
                target: LOG_TARGET,
                "plugin {} cleanup failed: {error}",
                self.manifest.id
            );
        }
    }
}
