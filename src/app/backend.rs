//! The seam between the shell and the machinery: one `BackendController`
//! trait with a live implementation wired to `corsax-core`/`corsax-net`/
//! `corsax-dns` and a deterministic mock for headless tests.

use serde_json::Value;

use corsax_domain::{DnsConfig, TunnelMode};

use super::settings::AppSettings;
use super::store::AppStore;

/// Which backend the shell is talking to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BackendKind {
    /// Real plugin processes, proxy/TUN data plane, and diagnostics.
    Live,
    /// Deterministic in-memory stand-in: no processes, sockets, or netd.
    Mock,
}

impl BackendKind {
    /// The short label shown in the top bar.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Live => "Live backend",
            Self::Mock => "Mock backend",
        }
    }
}

/// Why starting, verifying, tearing down, or probing failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BackendError {
    /// A signed `.cxp` bundle or its verifying key was rejected.
    #[error("plugin verification failed: {0}")]
    Verify(#[from] corsax_core::PluginVerifyError),
    /// Reading a bundle, key, or extraction path failed.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// The chain orchestrator reported a failure.
    #[error("chain: {0}")]
    Orchestrator(#[from] corsax_core::OrchestratorError),
    /// The local proxy listener failed.
    #[error("local proxy: {0}")]
    Proxy(#[from] corsax_net::ProxyError),
    /// The TUN forwarder failed.
    #[error("tun: {0}")]
    Tun(#[from] corsax_net::TunError),
    /// The privileged `corsax-netd` helper refused or could not be reached.
    #[cfg(unix)]
    #[error("netd: {0}")]
    Netd(#[from] corsax_net::NetdError),
    /// A diagnostics probe failed.
    #[error("diagnostics: {0}")]
    Diagnostics(#[from] corsax_dns::DiagnosticsError),
    /// Reading the 32-byte verifying key file failed.
    #[error("verifying key {path}: expected 32 bytes, found {found}")]
    KeyFile {
        /// File that was read.
        path: std::path::PathBuf,
        /// Bytes actually present.
        found: usize,
    },
    /// A request was invalid before anything started.
    #[error("{0}")]
    Message(String),
}

/// One hop as the backend launches it: a snapshot taken at connect time,
/// so edits during a live connection never mutate the running chain.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct HopSnapshot {
    /// Draft identity the hop came from.
    pub draft_id: u64,
    /// Display label (plugin id or bundle stem).
    pub label: String,
    /// Path of the `.cxp` bundle.
    pub bundle_path: String,
    /// Path of the publisher verifying key.
    pub pubkey_path: String,
    /// Plugin params parsed from the draft's JSON text.
    pub params: Value,
}

/// Everything a connect needs, snapshotted from the store.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ConnectRequest {
    /// How traffic is exposed after the chain is up.
    pub mode: TunnelMode,
    /// Hops in traversal order.
    pub hops: Vec<HopSnapshot>,
    /// Settings as they were when Connect was pressed.
    pub settings: AppSettings,
    /// Effective listener port resolved at request build: the LAN port
    /// when LAN sharing is on, else the listen port (`0` = ephemeral,
    /// and `0` in TUN mode without LAN sharing, where no listener binds).
    pub listen_port: u16,
}

/// Everything a diagnostics run needs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiagRequest {
    /// Configured DNS, used to pick the probe target server.
    pub dns: DnsConfig,
}

/// The backend seam. Implementations report progress by writing the
/// store's signals (connection, telemetry, logs, hop status, diag
/// lines); they never block the calling handler.
pub trait BackendController: Send + Sync {
    /// Which backend this is.
    fn kind(&self) -> BackendKind;

    /// Starts connecting. The store is already validated by
    /// `AppStore::connect_request`; failures land in the connection
    /// state as `Error`.
    fn connect(&self, store: &AppStore, request: ConnectRequest);

    /// Disconnects, rolling the data plane down before the chain.
    fn disconnect(&self, store: &AppStore);

    /// Verifies one hop draft (signed bundle plus key, live; derived
    /// identity, mock) and writes the result back onto the draft.
    fn verify_hop(&self, store: &AppStore, hop_id: u64);

    /// Runs exit-IP and DNS diagnostics and writes clean result lines
    /// into the store's diag state.
    fn run_diag(&self, store: &AppStore, request: DiagRequest);
}

pub mod live;
pub mod mock;

pub use live::LiveBackend;
pub use mock::MockBackend;
