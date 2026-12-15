//! Deterministic backend for `nsh test`, Rust `Headless` tests, and any
//! non-desktop surface (which cannot host plugins or `corsax-netd`).
//!
//! No processes, sockets, files, or clock surprises: connect and
//! disconnect settle after a short timer, telemetry advances by fixed
//! steps, verification derives the plugin id from the bundle name, and
//! diagnostics answer with documentation-range constants
//! (`203.0.113.7`, TEST-NET-3).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use corsax_domain::{ConnectionState, LogLevel, TelemetrySnapshot};
use nsh_core::prelude::{spawn, timer};

use crate::app::backend::{BackendController, BackendKind, ConnectRequest, DiagRequest};
use crate::app::settings::bundle_stem;
use crate::app::store::AppStore;

/// How long a mocked transition stays in Connecting/Disconnecting.
const TRANSITION: Duration = Duration::from_millis(60);
/// Telemetry tick cadence for the mock hero numbers.
const TICK: Duration = Duration::from_millis(250);
/// Bytes added per tick: exactly `1_000_000 B/s` down, `250_000 B/s` up.
const RX_PER_TICK: u64 = 250_000;
/// Upload bytes added per tick (see `RX_PER_TICK`).
const TX_PER_TICK: u64 = 62_500;
/// The mock exit address (TEST-NET-3, RFC 5737: never routable).
const MOCK_EXIT_IP: &str = "203.0.113.7";

struct MockInner {
    /// Telemetry ticks since connect, for deterministic totals.
    tick: AtomicU64,
    /// Bumped on every connect/disconnect; the ticker loop exits when
    /// its captured generation no longer matches. (The task handle
    /// itself is an nsh `Spawned`, which is not `Send` and therefore
    /// cannot live inside this `Send + Sync` backend.)
    generation: AtomicU64,
}

/// The mock backend. Cheap to clone; all clones share one simulation.
#[derive(Clone)]
#[non_exhaustive]
pub struct MockBackend {
    inner: Arc<MockInner>,
}

impl Default for MockBackend {
    fn default() -> Self {
        Self {
            inner: Arc::new(MockInner {
                tick: AtomicU64::new(0),
                generation: AtomicU64::new(0),
            }),
        }
    }
}

impl MockBackend {
    /// Creates a fresh mock simulation.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Invalidates any running ticker loop and returns the new
    /// generation for the next one to capture.
    fn next_generation(&self) -> u64 {
        self.inner.generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Stops the telemetry ticker, if one is running.
    fn stop_ticker(&self) {
        self.next_generation();
    }
}

impl BackendController for MockBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Mock
    }

    fn connect(&self, store: &AppStore, request: ConnectRequest) {
        let store = *store;
        let backend = self.clone();
        let generation = backend.next_generation();
        backend.inner.tick.store(0, Ordering::SeqCst);
        store.set_connection(ConnectionState::Connecting);
        store.append_log(
            LogLevel::Info,
            "mock",
            format!(
                "connecting {} hop(s) via {:?}",
                request.hops.len(),
                request.mode
            ),
        );
        spawn(async move {
            timer(TRANSITION).await;
            // A disconnect during the transition window bumps the
            // generation; never resurrect Connected over it.
            if backend.inner.generation.load(Ordering::SeqCst) != generation {
                return;
            }
            let started = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs());
            store.set_connection(ConnectionState::Connected {
                exit_ip: MOCK_EXIT_IP.to_owned(),
                country: "NL".to_owned(),
                started_at_unix: started,
            });
            store
                .proxy_addr
                .set(Some(std::net::SocketAddr::from(([127, 0, 0, 1], 1080))));
            store.append_log(
                LogLevel::Info,
                "mock",
                format!("connected; exit {MOCK_EXIT_IP} (mock)"),
            );
            let ticker_store = store;
            let tick_inner = Arc::clone(&backend.inner);
            spawn(async move {
                loop {
                    timer(TICK).await;
                    if tick_inner.generation.load(Ordering::SeqCst) != generation {
                        break;
                    }
                    let tick = tick_inner.tick.fetch_add(1, Ordering::SeqCst) + 1;
                    let mut snapshot = TelemetrySnapshot::default();
                    snapshot.rx_bytes_per_sec = RX_PER_TICK * 4;
                    snapshot.tx_bytes_per_sec = TX_PER_TICK * 4;
                    snapshot.total_rx_bytes = RX_PER_TICK * tick;
                    snapshot.total_tx_bytes = TX_PER_TICK * tick;
                    snapshot.uptime_secs = tick / 4;
                    ticker_store.telemetry.set(snapshot);
                }
            });
        });
    }

    fn disconnect(&self, store: &AppStore) {
        let store = *store;
        self.stop_ticker();
        store.set_connection(ConnectionState::Disconnecting);
        store.append_log(LogLevel::Info, "mock", "disconnecting (mock)");
        spawn(async move {
            timer(TRANSITION).await;
            store.telemetry.set(TelemetrySnapshot::default());
            store.proxy_addr.set(None);
            store.set_connection(ConnectionState::Disconnected);
            store.append_log(LogLevel::Info, "mock", "disconnected (mock)");
        });
    }

    fn verify_hop(&self, store: &AppStore, hop_id: u64) {
        let Some(hop) = store.hop(hop_id) else {
            return;
        };
        let plugin_id = bundle_stem(&hop.bundle_path);
        if plugin_id.is_empty() {
            store.set_hop_status(hop_id, "Set a bundle path first");
            store.append_log(LogLevel::Warn, "mock", "verify skipped: no bundle path");
            return;
        }
        let schema = if hop.schema_json.trim().is_empty() {
            mock_schema(&plugin_id)
        } else {
            hop.schema_json.clone()
        };
        store.finish_hop_verify(hop_id, &plugin_id, &schema, "Verified (mock)");
        store.append_log(
            LogLevel::Info,
            "mock",
            format!("verified {plugin_id} (mock; trust is not checked)"),
        );
    }

    fn run_diag(&self, store: &AppStore, _request: DiagRequest) {
        let store = *store;
        spawn(async move {
            timer(Duration::from_millis(80)).await;
            store.finish_diag(vec![
                format!("Exit IP: {MOCK_EXIT_IP} (12 ms, mock)"),
                "DNS: pass — example.com resolved to 93.184.215.14 (8 ms, mock)".to_owned(),
            ]);
            store.append_log(LogLevel::Info, "diag", "diagnostics finished (mock)");
        });
    }
}

/// The sample `config_schema` the mock reports per plugin id, so the
/// schema-driven fields in the plugins sheet have something to render.
fn mock_schema(plugin_id: &str) -> String {
    let endpoint_desc = match plugin_id {
        "wireguard" => "WireGuard server endpoint host:port",
        "geph5" => "Bridge endpoint host:port",
        _ => "Server endpoint host:port",
    };
    serde_json::json!({
        "type": "object",
        "required": ["endpoint"],
        "properties": {
            "endpoint": { "type": "string", "description": endpoint_desc },
            "retries": { "type": "integer", "description": "Connection retries" }
        }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_schema_names_endpoint() {
        let schema = mock_schema("wireguard");
        assert!(schema.contains("endpoint"));
        assert!(schema.contains("WireGuard"));
    }
}
