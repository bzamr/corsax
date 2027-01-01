//! Android plugin host with the same control surface used by the connection worker.
//!
//! Unlike the Linux host, which spawns a plugin executable and speaks JSON-RPC
//! over a Unix domain socket, this host binds a separate plugin APK service
//! through `CorsaxAndroid` and carries the same JSON-RPC 2.0 envelopes over an
//! Android `Messenger`. `launch` binds and validates `hello`; `stop` sends the
//! plugin `stop` request without unbinding; `unbind`/`Drop` release the Java
//! service binding cleanly.

#![cfg(target_os = "android")]

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use corsax_core::{
    HelloResult, HostError, ListLocationsParams, ListLocationsResult, METHOD_START, Manifest,
    PluginState, SDK_VERSION, StartParams, StartResult, StatusResult, StopResult,
};

use crate::plugin_rpc::{RpcClient, RpcError};

use super::discovery::{self, PluginService};
use super::jni;
use super::transport::AndroidTransport;

/// Timeout for binding the plugin APK service.
const BIND_TIMEOUT_MS: i64 = 5_000;
/// Timeout for the `hello` handshake after binding.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Timeout for a `status` request.
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);
/// Timeout for plugin tunnel establishment in `start`.
const START_TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout for the optional location list request.
const LOCATIONS_TIMEOUT: Duration = Duration::from_secs(10);
/// Timeout for a graceful `stop` request before the host stops tracking the
/// RPC client.
const STOP_TIMEOUT: Duration = Duration::from_secs(3);
const LOG_TARGET: &str = "corsax_android";

/// Host-side owner of one bound Android plugin service and its JSON-RPC client.
pub(crate) struct AndroidPluginHost {
    plugin_dir: PathBuf,
    manifest: Manifest,
    service: PluginService,
    pub(super) client: Option<RpcClient<AndroidTransport>>,
    hello: Option<HelloResult>,
    state: PluginState,
    last_error: Option<String>,
    owns_binding: bool,
}

impl AndroidPluginHost {
    /// Opens a discovered Android plugin from its synthetic plugin folder.
    ///
    /// The folder's final path component is the plugin id and is resolved
    /// against the discovery registry populated by
    /// [`super::discovery::discover_plugins`].
    pub(crate) fn open(plugin_dir: impl AsRef<Path>) -> Result<Self, HostError> {
        let plugin_dir = plugin_dir.as_ref().to_path_buf();
        let plugin_id = plugin_dir
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|id| corsax_core::is_safe_plugin_id(id))
            .ok_or_else(|| directory_error(&plugin_dir, "folder name must be a safe plugin id"))?
            .to_owned();
        let service = discovery::lookup_service(&plugin_id).ok_or_else(|| {
            directory_error(
                &plugin_dir,
                format!("no discovered Android plugin service for {plugin_id}"),
            )
        })?;
        Ok(Self {
            plugin_dir,
            manifest: Manifest {
                id: plugin_id,
                name: service.package_name.clone(),
                version: String::new(),
                sdk_version: SDK_VERSION,
                entrypoint: service.service_class.clone(),
            },
            service,
            client: None,
            hello: None,
            state: PluginState::Stopped,
            last_error: None,
            owns_binding: false,
        })
    }

    /// Returns the current Manifest (refreshed with `hello` values by `launch`).
    pub(crate) fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Returns the synthetic plugin folder `<app_files>/plugins/<plugin_id>`.
    pub(crate) fn plugin_dir(&self) -> &Path {
        &self.plugin_dir
    }

    /// Returns the Android package that owns the bound service.
    pub(crate) fn package_name(&self) -> &str {
        &self.service.package_name
    }

    /// Returns the validated handshake metadata from the latest launch.
    pub(crate) fn hello(&self) -> Option<HelloResult> {
        self.hello.clone()
    }

    /// Returns the current Host-side lifecycle state.
    pub(crate) fn state(&self) -> PluginState {
        self.state
    }

    /// Returns the last recorded error message, if any.
    pub(crate) fn last_error(&self) -> Option<String> {
        self.last_error.clone()
    }

    /// Binds the plugin APK service, validates `hello`, and constructs the Manifest.
    pub(crate) fn launch(&mut self) -> Result<HelloResult, HostError> {
        if self.client.is_some() {
            return Err(HostError::AlreadyLaunched);
        }
        // `bindPlugin` first releases any previous Java binding internally.
        self.owns_binding = false;
        if let Err(message) = jni::bind_plugin(
            &self.service.package_name,
            &self.service.service_class,
            BIND_TIMEOUT_MS,
        ) {
            let error = HostError::Io {
                context: "binding Android plugin service",
                source: io::Error::other(message),
            };
            self.record_error(&error);
            return Err(error);
        }
        self.owns_binding = true;

        let mut client = RpcClient::new(self.manifest.id.clone(), AndroidTransport);
        let hello = match client.hello(Some(&self.manifest.id), HELLO_TIMEOUT) {
            Ok(hello) => hello,
            Err(error) => {
                let error = rpc_to_host_error(error);
                if let Err(unbind_error) = self.unbind() {
                    tracing::warn!(
                        target: LOG_TARGET,
                        plugin = %self.manifest.id,
                        "plugin unbind after hello failure failed: {unbind_error}"
                    );
                }
                self.record_error(&error);
                return Err(error);
            }
        };

        self.manifest = Manifest {
            id: hello.id.clone(),
            name: self.service.package_name.clone(),
            version: hello.version.clone(),
            sdk_version: hello.sdk_version,
            entrypoint: self.service.service_class.clone(),
        };
        self.client = Some(client);
        self.hello = Some(hello.clone());
        self.state = PluginState::Stopped;
        self.last_error = None;
        tracing::info!(
            target: LOG_TARGET,
            "Android plugin {} launched (sdk_version {})",
            self.manifest.id,
            hello.sdk_version
        );
        Ok(hello)
    }

    /// Sends `start` with the supplied configuration and updates state.
    pub(crate) fn start(&mut self, params: StartParams) -> Result<StartResult, HostError> {
        if self.client.is_none() {
            return Err(HostError::NotLaunched);
        }
        let state = self.state;
        if matches!(state, PluginState::Starting | PluginState::Running) {
            return Err(HostError::InvalidState {
                operation: METHOD_START,
                state,
            });
        }
        self.state = PluginState::Starting;
        let result = {
            let Some(client) = self.client.as_mut() else {
                return Err(HostError::NotLaunched);
            };
            client
                .start(params, START_TIMEOUT)
                .map_err(rpc_to_host_error)
        };
        match result {
            Ok(result) => {
                self.state = PluginState::Running;
                self.last_error = None;
                Ok(result)
            }
            Err(error) => {
                self.record_error(&error);
                Err(error)
            }
        }
    }

    /// Requests the optional location list without changing lifecycle state.
    pub(crate) fn list_locations(
        &mut self,
        params: ListLocationsParams,
    ) -> Result<ListLocationsResult, HostError> {
        let client = self.client.as_mut().ok_or(HostError::NotLaunched)?;
        client
            .list_locations(params, LOCATIONS_TIMEOUT)
            .map_err(rpc_to_host_error)
    }

    /// Sends `status` and synchronizes the Host-side state.
    pub(crate) fn status(&mut self) -> Result<StatusResult, HostError> {
        let result = {
            let Some(client) = self.client.as_mut() else {
                return Err(HostError::NotLaunched);
            };
            client.status(STATUS_TIMEOUT).map_err(rpc_to_host_error)
        };
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                self.record_error(&error);
                return Err(error);
            }
        };
        if result.state == PluginState::Error {
            let message = result
                .message
                .clone()
                .unwrap_or_else(|| "plugin reported error state".to_owned());
            self.state = PluginState::Error;
            self.last_error = Some(message);
        } else {
            self.state = result.state;
            self.last_error = None;
        }
        Ok(result)
    }

    /// Periodic monitor helper equal to one `status` poll.
    pub(crate) fn poll_status(&mut self) -> Result<StatusResult, HostError> {
        self.status()
    }

    /// Sends the plugin `stop` request and marks the host stopped.
    ///
    /// The Java service binding is kept until [`AndroidPluginHost::unbind`]
    /// or `Drop` so teardown can order plugin stop, TUN/VPN shutdown, and
    /// unbind separately.
    pub(crate) fn stop(&mut self) -> Result<StopResult, HostError> {
        let Some(mut client) = self.client.take() else {
            if self.state != PluginState::Error {
                self.state = PluginState::Stopped;
            }
            return Ok(StopResult { ok: true });
        };
        if let Err(error) = client.stop(STOP_TIMEOUT) {
            tracing::warn!(
                target: LOG_TARGET,
                plugin = %self.manifest.id,
                "Android plugin stop request did not complete cleanly: {error}"
            );
        }
        self.state = PluginState::Stopped;
        self.last_error = None;
        Ok(StopResult { ok: true })
    }

    /// Idempotently unbinds the Java plugin service and quits its HandlerThread.
    pub(crate) fn unbind(&mut self) -> Result<(), String> {
        self.client = None;
        if !self.owns_binding {
            return Ok(());
        }
        self.owns_binding = false;
        jni::unbind_plugin()
    }

    fn record_error(&mut self, error: &HostError) {
        let message = error.to_string();
        self.state = PluginState::Error;
        self.last_error = Some(message.clone());
        tracing::error!(
            target: LOG_TARGET,
            plugin = %self.manifest.id,
            "{message}"
        );
    }
}

impl Drop for AndroidPluginHost {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            tracing::warn!(
                target: LOG_TARGET,
                plugin = %self.manifest.id,
                "Android plugin cleanup during drop failed: {error}"
            );
        }
        if let Err(error) = self.unbind() {
            tracing::warn!(
                target: LOG_TARGET,
                plugin = %self.manifest.id,
                "Android plugin unbind during drop failed: {error}"
            );
        }
    }
}

fn directory_error(path: &Path, detail: impl Into<String>) -> HostError {
    HostError::PluginDirectory {
        path: path.to_path_buf(),
        source: io::Error::new(io::ErrorKind::NotFound, detail.into()),
    }
}

pub(super) fn rpc_to_host_error(error: RpcError) -> HostError {
    match error {
        RpcError::Timeout { operation } => HostError::Timeout { operation },
        RpcError::Disconnected { reason } => HostError::Disconnected { reason },
        RpcError::Rpc { code, message } => HostError::Rpc { code, message },
        RpcError::Serialize { method, source } => HostError::Serialize { method, source },
        RpcError::InvalidResponse { method, source } => {
            HostError::InvalidResponse { method, source }
        }
        RpcError::SdkVersionMismatch { expected, actual } => {
            HostError::SdkVersionMismatch { expected, actual }
        }
        RpcError::HandshakeMismatch { detail } => HostError::HandshakeMismatch { detail },
        RpcError::Malformed { detail } => HostError::Io {
            context: "parsing plugin JSON-RPC message",
            source: io::Error::other(detail),
        },
        RpcError::Transport { context, message } => HostError::Io {
            context,
            source: io::Error::other(message),
        },
    }
}
