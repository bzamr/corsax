//! Chain orchestration over out-of-process plugin child processes.
//!
//! [`ChainOrchestrator::connect`] validates a [`corsax_domain::ConnectionChain`], reserves
//! one ephemeral `127.0.0.1` port per hop, then starts each hop's plugin
//! process in order. Plugin processes speak line-delimited JSON-RPC 2.0
//! over stdin/stdout using the [`corsax_plugin_sdk`] wire types:
//!
//! - `initialize` carries [`corsax_plugin_sdk::PluginRequest::Initialize`].
//! - `start` carries [`corsax_plugin_sdk::PluginRequest::Start`]; hop `i` receives hop
//!   `i - 1`'s effective listen address as `upstream_socks_addr`. The effective
//!   address is the one from the previous hop's `Ready` notification when the
//!   plugin reported a usable one before its follow-up `health_check`
//!   completed (so a plugin that binds an ephemeral port still chains
//!   correctly); otherwise it is the allocated address the plugin was asked
//!   to listen on, which compliant plugins bind. A `Ready` address is
//!   usable only when it is a loopback address with a nonzero port, or an
//!   unspecified address (rewritten to `127.0.0.1` with the same port):
//!   every chain endpoint stays on loopback, as the allocated addresses
//!   are. Anything else is logged and ignored, falling back to the
//!   allocated address.
//! - `health_check` carries [`corsax_plugin_sdk::PluginRequest::HealthCheck`]
//!   and is sent right after every `start`, so a hop that answered `start`
//!   but is already unresponsive still aborts startup.
//! - `stop` carries [`corsax_plugin_sdk::PluginRequest::Stop`].
//! - `protect_socket` carries [`corsax_plugin_sdk::PluginRequest::ProtectSocket`]
//!   when the Host asks via [`ChainOrchestrator::protect_socket`].
//!
//! # Socket protection
//!
//! The SDK defines `ProtectSocket` only as a Host-to-plugin *request*: there
//! is no plugin-to-Host notification a plugin could emit to ask for socket
//! protection, and the raw descriptor it carries is interpreted in the
//! plugin process's own descriptor table. [`ChainOrchestrator::protect_socket`]
//! forwards such a request to one already-running hop (the Android
//! `VpnService` shape, where the plugin process can call `protect` itself).
//! Marking a plugin-owned socket with the privileged helper's `fwmark`
//! (`NetdClient::protect_socket` in `corsax-net`) is a different seam: the
//! daemon stamps the descriptor handed over by the *Host*, so it needs a
//! host-owned socket, or an `SCM_RIGHTS` channel carrying the plugin's
//! socket into the Host. Neither exists on the stdio JSON-RPC transport
//! today, so hosts that run plugins out-of-process must keep plugin egress
//! out of the TUN by other means (e.g. bypass routes) until that transport
//! lands.
//!
//! Unsolicited plugin output is streamed into the [`EventBus`] as it
//! arrives. Notifications arrive either as a `plugin_notification`
//! notification whose params are a [`corsax_plugin_sdk::PluginNotification`], or directly
//! under their variant name (`ready`, `log`, `telemetry`, `error`); both
//! forms are accepted. Mapping to [`CorsaxEvent`]s: `Log` becomes a log
//! event targeted at the hop, `Ready` becomes an informational log event,
//! `Error` becomes an error log event, and `Telemetry` becomes a
//! [`corsax_domain::TelemetrySnapshot`] whose totals approximate the integral of the
//! reported rates since the connection started.
//!
//! [`ChainOrchestrator::disconnect`] sends `stop` to every hop in reverse
//! order and terminates any process that does not exit.

mod notifications;
mod running_plugin;
mod telemetry;

use std::ffi::OsString;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use corsax_domain::{ConnectionChain, ConnectionChainError, ConnectionState};
use corsax_plugin_sdk::{PluginRequest, PluginResponse};
use serde_json::Value;
use thiserror::Error;
use tokio::net::TcpListener;

use crate::events::{CorsaxEvent, EventBus};

use running_plugin::{RunningPlugin, spawn_plugin};

/// How to launch one hop's plugin process.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct HopCommand {
    /// Executable to run, e.g. the extracted `wireguard` entrypoint.
    pub program: PathBuf,
    /// Command-line arguments passed to `program`.
    pub args: Vec<OsString>,
    /// Extra environment variables set for the child process.
    pub env: Vec<(OsString, OsString)>,
}

impl HopCommand {
    /// Creates a command launching `program` with no arguments or extra
    /// environment.
    #[must_use]
    pub fn new(program: impl AsRef<Path>) -> Self {
        Self {
            program: program.as_ref().to_path_buf(),
            args: Vec::new(),
            env: Vec::new(),
        }
    }
}

/// Why connecting or disconnecting a chain failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum OrchestratorError {
    /// The chain failed domain validation.
    #[error("invalid connection chain: {0}")]
    InvalidChain(#[from] ConnectionChainError),
    /// A connection is already active; disconnect before reconnecting.
    #[error("a connection is already active")]
    AlreadyConnected,
    /// The number of hop commands does not match the number of hops.
    #[error("expected {expected} hop commands but got {got}")]
    CommandCountMismatch {
        /// Number of hops in the chain.
        expected: usize,
        /// Number of hop commands supplied.
        got: usize,
    },
    /// A plugin process could not be spawned.
    #[error("failed to spawn plugin process for hop {hop_id}: {source}")]
    Spawn {
        /// Hop whose process failed to spawn.
        hop_id: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Talking to a plugin process failed at the I/O level.
    #[error("plugin hop {hop_id} i/o error: {source}")]
    Io {
        /// Hop that failed.
        hop_id: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// A plugin request could not be serialised.
    #[error("failed to serialise plugin request for hop {hop_id}: {source}")]
    Serialization {
        /// Hop the request was destined for.
        hop_id: String,
        /// Underlying serialisation error.
        #[source]
        source: serde_json::Error,
    },
    /// A plugin process disappeared before answering a request.
    #[error("plugin process for hop {hop_id} exited unexpectedly")]
    PluginExited {
        /// Hop whose process exited.
        hop_id: String,
    },
    /// The spawned child did not expose piped stdin/stdout.
    #[error("plugin process for hop {hop_id} is missing piped stdio")]
    MissingStdio {
        /// Hop whose process is missing stdio.
        hop_id: String,
    },
    /// A plugin request did not complete within the request timeout.
    #[error("plugin request {method} for hop {hop_id} timed out")]
    RequestTimeout {
        /// Hop the request was destined for.
        hop_id: String,
        /// JSON-RPC method that timed out.
        method: String,
    },
    /// The plugin answered with an error.
    #[error("plugin hop {hop_id} returned error {code}: {message}")]
    PluginError {
        /// Hop that returned the error.
        hop_id: String,
        /// Plugin-specific error code.
        code: i32,
        /// Human-readable error description.
        message: String,
    },
    /// No running hop has the requested hop id.
    #[error("no running plugin hop with id {hop_id}")]
    UnknownHop {
        /// Hop id that matched no running plugin.
        hop_id: String,
    },
    /// No connection is active.
    #[error("no connection is active")]
    NotConnected,
}

/// Owns the running hops of at most one connection at a time.
///
/// [`ChainOrchestrator::connect`] starts a chain and
/// [`ChainOrchestrator::disconnect`] tears it down. Dropping the
/// orchestrator without disconnecting kills every remaining child process
/// (each is spawned with `kill_on_drop(true)`).
#[non_exhaustive]
pub struct ChainOrchestrator {
    event_bus: EventBus,
    data_dir: PathBuf,
    plugins: Vec<RunningPlugin>,
    listen_addrs: Vec<SocketAddr>,
    current_state: ConnectionState,
}

const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<ChainOrchestrator>();
};

impl ChainOrchestrator {
    /// Creates an orchestrator publishing to `event_bus` and giving each
    /// hop a data directory under `data_dir`.
    #[must_use]
    pub fn new(event_bus: EventBus, data_dir: impl AsRef<Path>) -> Self {
        Self {
            event_bus,
            data_dir: data_dir.as_ref().to_path_buf(),
            plugins: Vec::new(),
            listen_addrs: Vec::new(),
            current_state: ConnectionState::Disconnected,
        }
    }

    /// Returns the bus this orchestrator publishes to.
    #[must_use]
    pub fn event_bus(&self) -> &EventBus {
        &self.event_bus
    }

    /// Returns the most recently published connection state.
    #[must_use]
    pub fn state(&self) -> &ConnectionState {
        &self.current_state
    }

    /// Returns `true` while a connection is active.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        !self.plugins.is_empty()
    }

    /// Returns the effective listen address of each hop of the active
    /// connection, in hop order.
    ///
    /// Empty while no connection is active. An address is the one the
    /// hop reported in its `Ready` notification when it sent a usable
    /// one before its follow-up `health_check` completed, and the
    /// allocated address handed to it as its `socks_listen_addr`
    /// otherwise; either way it is the endpoint the next hop receives
    /// as its upstream. Addresses are recorded only after every hop
    /// has started successfully and are cleared on disconnect or on a
    /// failed connection attempt.
    #[must_use]
    pub fn listen_addrs(&self) -> &[SocketAddr] {
        &self.listen_addrs
    }

    /// Returns the exit hop's listen address: the local endpoint of the
    /// active connection that a local proxy forwards traffic to.
    ///
    /// This is the last hop's entry in [`ChainOrchestrator::listen_addrs`],
    /// or `None` while no connection is active.
    #[must_use]
    pub fn exit_listen_addr(&self) -> Option<SocketAddr> {
        self.listen_addrs.last().copied()
    }

    /// Probes every running hop with a `health_check` request, in hop
    /// order.
    ///
    /// A failed probe leaves the published connection state and the
    /// reported listen addresses unchanged; tearing the connection
    /// down afterwards is the caller's decision (see
    /// [`ChainOrchestrator::disconnect`]).
    ///
    /// # Errors
    ///
    /// Returns [`OrchestratorError::NotConnected`] when no connection
    /// is active, or the first hop's failure; hops after a failing hop
    /// are not probed.
    pub async fn health_check(&mut self) -> Result<(), OrchestratorError> {
        if self.plugins.is_empty() {
            return Err(OrchestratorError::NotConnected);
        }
        for plugin in &mut self.plugins {
            plugin.health_check().await?;
        }
        Ok(())
    }

    /// Forwards a `protect_socket` request for raw descriptor `fd` to
    /// the running hop `hop_id`.
    ///
    /// The descriptor is interpreted in that plugin process's own
    /// descriptor table (see the module documentation's socket
    /// protection section): this is the Android `VpnService` shape,
    /// where the plugin process protects its own socket. It does not
    /// mark a host-owned socket with the privileged helper. The caller
    /// must supply a descriptor known to be open in that plugin; the
    /// value is forwarded untouched, and refusing an invalid one is
    /// the plugin's job. A failed request leaves the published
    /// connection state unchanged; tearing the connection down
    /// afterwards is the caller's decision.
    ///
    /// # Errors
    ///
    /// Returns [`OrchestratorError::UnknownHop`] when no running hop
    /// has that id, or the hop's failure to answer the request.
    pub async fn protect_socket(&mut self, hop_id: &str, fd: i32) -> Result<(), OrchestratorError> {
        let plugin = self
            .plugins
            .iter_mut()
            .find(|plugin| plugin.hop_id == hop_id)
            .ok_or_else(|| OrchestratorError::UnknownHop {
                hop_id: hop_id.to_owned(),
            })?;
        plugin.protect_socket(fd).await
    }

    /// Validates `chain` and starts one plugin process per hop.
    ///
    /// `commands` must contain exactly one [`HopCommand`] per hop, in hop
    /// order. Each hop is initialised (`initialize`) and then started
    /// (`start`) with a freshly allocated ephemeral
    /// `127.0.0.1:<port>` listen address, followed by a `health_check`;
    /// hop `i` receives hop `i - 1`'s effective listen address (its
    /// usable `Ready` address when reported before the follow-up
    /// `health_check` completed, else the allocated one) as its
    /// upstream. On any failure, every spawned hop — including the one
    /// that just failed — is stopped again in reverse order before the
    /// error is returned, and no listen addresses are reported for the
    /// rolled-back connection.
    ///
    /// This method is not cancellation-safe: dropping the future
    /// mid-startup leaves already-spawned hops running (state stays
    /// `Connecting`, [`ChainOrchestrator::is_connected`] is true, no
    /// listen addresses are reported). The caller must then
    /// [`disconnect`](ChainOrchestrator::disconnect) — or drop the
    /// orchestrator — before retrying.
    ///
    /// On success the effective addresses are available through
    /// [`ChainOrchestrator::listen_addrs`] and
    /// [`ChainOrchestrator::exit_listen_addr`].
    ///
    /// Publishes [`ConnectionState::Connecting`], then
    /// [`ConnectionState::Connected`] on success. The `exit_ip` and
    /// `country` reported there come from the last hop's `start` response
    /// payload when it provides them, and are empty until the data plane
    /// and diagnostics land.
    ///
    /// # Errors
    ///
    /// Returns [`OrchestratorError::InvalidChain`] when the chain fails
    /// domain validation, [`OrchestratorError::AlreadyConnected`] when a
    /// connection is active, or the hop failure that aborted startup.
    pub async fn connect(
        &mut self,
        chain: &ConnectionChain,
        commands: &[HopCommand],
    ) -> Result<(), OrchestratorError> {
        chain.validate()?;
        if commands.len() != chain.hops.len() {
            return Err(OrchestratorError::CommandCountMismatch {
                expected: chain.hops.len(),
                got: commands.len(),
            });
        }
        if self.is_connected() {
            return Err(OrchestratorError::AlreadyConnected);
        }

        let listen_addrs = allocate_ephemeral_addrs(chain.hops.len())
            .await
            .map_err(|source| OrchestratorError::Io {
                hop_id: chain
                    .hops
                    .first()
                    .map_or_else(String::new, |hop| hop.hop_id.clone()),
                source,
            })?;

        self.set_state(ConnectionState::Connecting);

        match self.start_hops(chain, commands, &listen_addrs).await {
            Ok((payload, effective_addrs)) => {
                self.listen_addrs = effective_addrs;
                let started_at_unix = now_unix_secs();
                self.set_state(ConnectionState::Connected {
                    exit_ip: payload_str(payload.as_ref(), "exit_ip"),
                    country: payload_str(payload.as_ref(), "country"),
                    started_at_unix,
                });
                Ok(())
            }
            Err(error) => {
                let message = error.to_string();
                if let Some(rollback_error) = self.shutdown_running().await {
                    tracing::warn!(
                        error = %rollback_error,
                        "failed to stop a plugin while rolling back a connection"
                    );
                }
                self.set_state(ConnectionState::Error(message));
                Err(error)
            }
        }
    }

    /// Stops every hop in reverse order and terminates processes that do
    /// not exit. Publishes [`ConnectionState::Disconnecting`] followed by
    /// [`ConnectionState::Disconnected`].
    ///
    /// Disconnecting while already disconnected is a no-op.
    ///
    /// # Errors
    ///
    /// Returns the first error encountered while terminating a plugin
    /// process, after every hop has been given the chance to stop.
    pub async fn disconnect(&mut self) -> Result<(), OrchestratorError> {
        if !self.is_connected() {
            return Ok(());
        }
        self.set_state(ConnectionState::Disconnecting);
        let result = self.shutdown_running().await;
        self.set_state(ConnectionState::Disconnected);
        match result {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Records `state` and publishes it to subscribers.
    fn set_state(&mut self, state: ConnectionState) {
        self.current_state = state.clone();
        let _delivered = self.event_bus.publish(CorsaxEvent::StateChanged(state));
    }

    /// Stops and clears every running plugin, returning the first failure.
    async fn shutdown_running(&mut self) -> Option<OrchestratorError> {
        // No connection is active once its plugins are being stopped, so
        // the formerly allocated listen addresses no longer describe a
        // reachable endpoint.
        self.listen_addrs.clear();
        let plugins = std::mem::take(&mut self.plugins);
        let mut first_error = None;
        for plugin in plugins.into_iter().rev() {
            let hop_id = plugin.hop_id.clone();
            if let Err(error) = plugin.shutdown().await {
                tracing::warn!(
                    hop_id = hop_id.as_str(),
                    error = %error,
                    "failed to stop plugin cleanly"
                );
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        first_error
    }

    /// Spawns and starts every hop in order, returning the last hop's
    /// `start` response payload and every hop's effective listen
    /// address.
    ///
    /// Each plugin is recorded in `self.plugins` as soon as it spawns,
    /// before any request is sent to it, so a failure partway through a
    /// hop's startup leaves the failing hop in the list the caller's
    /// rollback stops (in reverse order) instead of being dropped with
    /// only the kill-on-drop fallback.
    async fn start_hops(
        &mut self,
        chain: &ConnectionChain,
        commands: &[HopCommand],
        listen_addrs: &[SocketAddr],
    ) -> Result<(Option<Value>, Vec<SocketAddr>), OrchestratorError> {
        let mut upstream_socks_addr: Option<SocketAddr> = None;
        let mut effective_addrs: Vec<SocketAddr> = Vec::with_capacity(chain.hops.len());
        let mut last_payload: Option<Value> = None;

        for ((hop, command), allocated_addr) in chain
            .hops
            .iter()
            .zip(commands.iter())
            .zip(listen_addrs.iter())
        {
            let allocated_addr = *allocated_addr;

            let (plugin, plugin_data_dir) =
                spawn_plugin(hop, command, &self.data_dir, &self.event_bus).await?;
            self.plugins.push(plugin);
            let plugin =
                self.plugins
                    .last_mut()
                    .ok_or_else(|| OrchestratorError::PluginExited {
                        hop_id: hop.hop_id.clone(),
                    })?;

            let initialize_params = serde_json::to_value(PluginRequest::Initialize {
                data_dir: plugin_data_dir.to_string_lossy().into_owned(),
            })
            .map_err(|source| OrchestratorError::Serialization {
                hop_id: hop.hop_id.clone(),
                source,
            })?;
            plugin.call("initialize", initialize_params).await?;

            // A `Ready` emitted during `initialize` predates this
            // hop's listen socket; only addresses reported from the
            // `start` exchange on are adopted for chaining.
            plugin.discard_ready_addrs();

            let start_params = serde_json::to_value(PluginRequest::Start {
                socks_listen_addr: allocated_addr.to_string(),
                upstream_socks_addr: upstream_socks_addr.map(|addr| addr.to_string()),
                config: hop.params.clone(),
            })
            .map_err(|source| OrchestratorError::Serialization {
                hop_id: hop.hop_id.clone(),
                source,
            })?;
            let start_response = plugin.call("start", start_params).await?;
            last_payload = match start_response {
                PluginResponse::Ok { payload } => payload,
                PluginResponse::Err { code, message } => {
                    return Err(OrchestratorError::PluginError {
                        hop_id: hop.hop_id.clone(),
                        code,
                        message,
                    });
                }
                _ => None,
            };
            plugin.health_check().await?;

            // A usable `Ready` reported during the `start` exchange
            // names the address the plugin actually bound (possibly
            // not the allocated one); without one, the allocated
            // address the plugin was asked to listen on is the chain
            // endpoint — worth a warning, since a plugin that bound a
            // different port without reporting it leaves this endpoint
            // dead for the next hop.
            let effective_addr = if let Some(addr) = plugin.take_ready_addr() {
                addr
            } else {
                tracing::warn!(
                    hop_id = hop.hop_id.as_str(),
                    allocated_addr = %allocated_addr,
                    "plugin hop reported no usable ready address; \
                     chaining on the allocated address"
                );
                allocated_addr
            };
            tracing::debug!(
                hop_id = hop.hop_id.as_str(),
                listen_addr = %effective_addr,
                allocated_addr = %allocated_addr,
                upstream_socks_addr = ?upstream_socks_addr,
                "plugin hop started"
            );
            upstream_socks_addr = Some(effective_addr);
            effective_addrs.push(effective_addr);
        }

        Ok((last_payload, effective_addrs))
    }
}

/// Binds `count` ephemeral loopback listeners at once and returns their
/// addresses. Holding every listener bound simultaneously guarantees the
/// ports are distinct; the listeners are dropped (freeing the ports for
/// the plugins to bind) when this function returns.
async fn allocate_ephemeral_addrs(count: usize) -> io::Result<Vec<SocketAddr>> {
    let mut listeners = Vec::with_capacity(count);
    for _ in 0..count {
        listeners.push(TcpListener::bind("127.0.0.1:0").await?);
    }
    let mut addresses = Vec::with_capacity(count);
    for listener in &listeners {
        addresses.push(listener.local_addr()?);
    }
    Ok(addresses)
}

/// Reads a string field from a plugin response payload, or an empty string
/// when the payload does not provide one.
fn payload_str(payload: Option<&Value>, key: &str) -> String {
    payload
        .and_then(|value| value.get(key))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Current Unix time in seconds, or `0` before the epoch.
fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
