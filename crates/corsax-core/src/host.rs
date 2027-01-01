//! Host implementation for the out-of-process plugin protocol.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use corsax_plugin_sdk::{HelloResult, LogLevel, Manifest, PluginState};

use crate::error::HostError;
use crate::manifest::load_plugin;

mod launch;
mod process;
mod rpc;
mod runtime;
mod settings;
mod shared;
mod shutdown;
mod socket;

use runtime::Runtime;
use shared::Shared;

pub(super) const LOG_TARGET: &str = "corsax_core";

/// Maximum time to wait for the plugin to connect and complete `hello`.
pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum time to wait for the plugin to answer `status`.
pub(super) const STATUS_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum time to wait for a plugin to establish the tunnel in `start`.
pub(super) const START_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum time to wait for a plugin to exit after `stop` before force-killing.
pub(super) const STOP_TIMEOUT: Duration = Duration::from_secs(3);
/// Extra wait after sending SIGKILL so the monitor can reap the process.
pub(super) const FORCE_KILL_WAIT: Duration = Duration::from_secs(1);
/// Grace wait for stdout/stderr forwarders to drain after the child exits.
pub(super) const OUTPUT_DRAIN_TIMEOUT: Duration = Duration::from_millis(100);
/// How often the child monitor checks `try_wait`.
pub(super) const MONITOR_POLL_INTERVAL: Duration = Duration::from_millis(20);
/// How often the launch handshake checks for an accepted connection.
pub(super) const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Observer invoked for plugin `log` notifications and forwarded output.
///
/// The callback receives `(plugin_id, level, message)` on the plugin reader or
/// output-forwarder thread. It must not block and must never persist secrets.
pub type PluginLogHook = Arc<dyn Fn(&str, LogLevel, &str) + Send + Sync>;

/// Host-side owner of one plugin process and its JSON-RPC control connection.
///
/// A host is created with [`PluginHost::load`], launched with
/// [`PluginHost::launch`], and controlled with [`PluginHost::start`],
/// [`PluginHost::status`], and [`PluginHost::stop`]. Dropping a launched host
/// stops the plugin with the same three-second grace period as
/// [`PluginHost::stop`].
pub struct PluginHost {
    pub(in crate::host) plugin_dir: PathBuf,
    pub(in crate::host) manifest: Manifest,
    pub(in crate::host) entrypoint: PathBuf,
    pub(in crate::host) shared: Arc<Shared>,
    pub(in crate::host) runtime: Option<Runtime>,
    pub(in crate::host) log_hook: Option<PluginLogHook>,
    hello: Option<HelloResult>,
}

impl fmt::Debug for PluginHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PluginHost")
            .field("plugin_dir", &self.plugin_dir)
            .field("manifest", &self.manifest)
            .field("entrypoint", &self.entrypoint)
            .field("log_hook", &self.log_hook.is_some())
            .finish_non_exhaustive()
    }
}

impl PluginHost {
    /// Loads and validates one plugin folder without launching it.
    ///
    /// This reads `manifest.json`, validates its fields, and resolves the
    /// entrypoint relative to the plugin folder. The entrypoint must stay
    /// inside the folder and, on Unix, be executable.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] when the folder is missing, the manifest is
    /// invalid, or the entrypoint is unsafe or unusable.
    pub fn load(plugin_dir: impl AsRef<Path>) -> Result<Self, HostError> {
        let loaded = load_plugin(plugin_dir.as_ref())?;
        Ok(Self {
            plugin_dir: loaded.plugin_dir,
            manifest: loaded.manifest,
            entrypoint: loaded.entrypoint,
            shared: Arc::new(Shared::new()),
            runtime: None,
            log_hook: None,
            hello: None,
        })
    }

    /// Sets the optional observer for plugin log events and forwarded output.
    ///
    /// Must be called before [`PluginHost::launch`] for notifications to reach
    /// the observer. Without a hook, logs continue through `tracing` only.
    pub fn set_log_hook(&mut self, hook: impl Fn(&str, LogLevel, &str) + Send + Sync + 'static) {
        self.log_hook = Some(Arc::new(hook));
    }

    /// Returns the validated plugin manifest.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Returns the canonical plugin folder path.
    pub fn plugin_dir(&self) -> &Path {
        &self.plugin_dir
    }

    /// Returns the resolved absolute entrypoint path.
    pub fn entrypoint(&self) -> &Path {
        &self.entrypoint
    }

    /// Returns the OS process id of the launched plugin, if any.
    ///
    /// Returns `None` before [`PluginHost::launch`] succeeds and after
    /// [`PluginHost::stop`] removes the launched runtime.
    ///
    /// # Panics
    /// Panics if the plugin child process lock was poisoned by another thread.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        self.runtime.as_ref().map(|runtime| {
            runtime
                .child
                .lock()
                .expect("plugin child lock poisoned")
                .id()
        })
    }

    /// Returns the validated handshake metadata from the latest launch.
    #[must_use]
    pub fn hello(&self) -> Option<HelloResult> {
        self.hello.clone()
    }

    /// Returns the current Host-side lifecycle state.
    pub fn state(&self) -> PluginState {
        self.shared.state()
    }

    /// Returns the last recorded error message when the state is `error`.
    pub fn last_error(&self) -> Option<String> {
        self.shared.last_error()
    }

    pub(super) fn record_error(&self, error: &HostError) {
        self.shared.set_error(error.to_string());
        tracing::error!(target: LOG_TARGET, "plugin {}: {error}", self.manifest.id);
    }
}
