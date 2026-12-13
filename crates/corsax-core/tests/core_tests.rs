//! Public-API integration tests for `corsax-core`.
//!
//! The `TrustStore` tests build real signed `.cxp` zip archives in memory.
//! The orchestrator test re-executes this test binary as a mock plugin
//! process (selected by environment variable, see `run_mock_plugin`).

use std::env;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process;
use std::thread;
use std::time::Duration;

use corsax_core::events::{CorsaxEvent, EventBus};
use corsax_core::orchestrator::{ChainOrchestrator, HopCommand, OrchestratorError};
use corsax_core::plugin::{PluginVerifyError, TrustStore};
use corsax_domain::{
    ConnectionChain, ConnectionChainError, ConnectionState, HopConfig, LogEvent, LogLevel,
    TelemetrySnapshot,
};
use corsax_plugin_sdk::{
    CURRENT_MANIFEST_VERSION, JsonRpcError, JsonRpcNotification, JsonRpcRequest, JsonRpcResponse,
    PluginManifest, PluginNotification, PluginRequest, PluginResponse,
};
use ed25519_dalek::{Signer, SigningKey};
use tokio::sync::broadcast;
use zip::CompressionMethod;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Environment variable marking a re-executed test binary as a mock plugin.
const MOCK_PLUGIN_ENV: &str = "CORSAx_MOCK_PLUGIN";
/// Environment variable making the mock plugin fail its `initialize`
/// request (set per hop command, since `initialize` precedes the
/// hop's `start` config).
const MOCK_PLUGIN_FAIL_INITIALIZE_ENV: &str = "CORSAx_MOCK_FAIL_INITIALIZE";
/// Environment variables seeding the mock hop's label and stop log
/// before `start` (for hops that fail before any config arrives).
const MOCK_PLUGIN_HOP_LABEL_ENV: &str = "CORSAx_MOCK_HOP_LABEL";
/// See [`MOCK_PLUGIN_HOP_LABEL_ENV`].
const MOCK_PLUGIN_STOP_LOG_ENV: &str = "CORSAx_MOCK_STOP_LOG";
/// Entrypoint path used by every fixture manifest.
const ENTRYPOINT: &str = "bin/wireguard";
/// Fake entrypoint bytes stored in every fixture bundle.
const ENTRYPOINT_BYTES: &[u8] = b"fake wireguard binary";

// ---------------------------------------------------------------------------
// `.cxp` fixtures
// ---------------------------------------------------------------------------

fn wireguard_manifest() -> PluginManifest {
    let mut manifest = PluginManifest::default();
    "wireguard".clone_into(&mut manifest.id);
    "WireGuard".clone_into(&mut manifest.name);
    "1.2.3".clone_into(&mut manifest.version);
    "MIT".clone_into(&mut manifest.license);
    ENTRYPOINT.clone_into(&mut manifest.entrypoint);
    "x86_64-unknown-linux-gnu".clone_into(&mut manifest.target_triple);
    manifest.config_schema = serde_json::json!({ "type": "object" });
    manifest
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// Builds a `manifest.sig` payload: signer key followed by its signature
/// over `manifest_bytes`.
fn signature_blob(key: &SigningKey, manifest_bytes: &[u8]) -> Vec<u8> {
    let mut blob = Vec::new();
    blob.extend_from_slice(&key.verifying_key().to_bytes());
    blob.extend_from_slice(&key.sign(manifest_bytes).to_bytes());
    blob
}

fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in entries {
        writer
            .start_file(
                *name,
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .expect("zip entry should start");
        writer
            .write_all(bytes)
            .expect("zip entry should be writable");
    }
    writer
        .finish()
        .expect("zip archive should finish")
        .into_inner()
}

fn signed_cxp(manifest: &PluginManifest, signer: &SigningKey) -> Vec<u8> {
    let manifest_bytes = serde_json::to_vec(manifest).expect("manifest fixture should serialise");
    zip_bytes(&[
        ("manifest.json", &manifest_bytes),
        ("manifest.sig", &signature_blob(signer, &manifest_bytes)),
        (ENTRYPOINT, ENTRYPOINT_BYTES),
    ])
}

fn trust_store_for(key: &SigningKey) -> TrustStore {
    let mut store = TrustStore::new();
    store
        .add_trusted_key(key.verifying_key().to_bytes())
        .expect("a generated verifying key should be trusted");
    store
}

// ---------------------------------------------------------------------------
// TrustStore tests
// ---------------------------------------------------------------------------

#[test]
fn valid_signed_cxp_passes_verification() {
    let signer = signing_key(7);
    let manifest = wireguard_manifest();
    let bundle = signed_cxp(&manifest, &signer);
    let store = trust_store_for(&signer);

    assert!(store.official_only, "new trust stores are official-only");
    let verified = store
        .verify_bytes(&bundle)
        .expect("a correctly signed bundle from a trusted key should pass");

    assert_eq!(verified.manifest.id, "wireguard");
    assert_eq!(verified.manifest.manifest_version, CURRENT_MANIFEST_VERSION);
    assert_eq!(verified.signer, signer.verifying_key().to_bytes());
    assert_eq!(verified.entrypoint_bytes, ENTRYPOINT_BYTES);
    assert_ne!(verified.manifest_sha256, [0u8; 32]);
}

#[test]
fn tampered_manifest_fails_signature_verification() {
    let signer = signing_key(7);
    let manifest = wireguard_manifest();
    let signed_bytes = serde_json::to_vec(&manifest).expect("manifest fixture should serialise");
    let blob = signature_blob(&signer, &signed_bytes);

    let mut tampered = manifest.clone();
    tampered.name = "Definitely Not WireGuard".to_owned();
    let tampered_bytes = serde_json::to_vec(&tampered).expect("tampered manifest should serialise");

    let bundle = zip_bytes(&[
        ("manifest.json", &tampered_bytes),
        ("manifest.sig", &blob),
        (ENTRYPOINT, ENTRYPOINT_BYTES),
    ]);

    match trust_store_for(&signer).verify_bytes(&bundle) {
        Err(PluginVerifyError::InvalidSignature) => {}
        other => panic!("tampered manifest should fail signature checks, got {other:?}"),
    }
}

#[test]
fn corrupted_signature_fails_verification() {
    let signer = signing_key(7);
    let manifest = wireguard_manifest();
    let manifest_bytes = serde_json::to_vec(&manifest).expect("manifest fixture should serialise");
    let mut blob = signature_blob(&signer, &manifest_bytes);
    let last = blob.len() - 1;
    blob[last] ^= 0xff;

    let bundle = zip_bytes(&[
        ("manifest.json", &manifest_bytes),
        ("manifest.sig", &blob),
        (ENTRYPOINT, ENTRYPOINT_BYTES),
    ]);

    match trust_store_for(&signer).verify_bytes(&bundle) {
        Err(PluginVerifyError::InvalidSignature) => {}
        other => panic!("corrupted signature should be rejected, got {other:?}"),
    }
}

#[test]
fn unsupported_manifest_version_fails() {
    let signer = signing_key(7);
    let mut manifest = wireguard_manifest();
    manifest.manifest_version = CURRENT_MANIFEST_VERSION + 1;
    let bundle = signed_cxp(&manifest, &signer);

    match trust_store_for(&signer).verify_bytes(&bundle) {
        Err(PluginVerifyError::UnsupportedManifestVersion { found, supported }) => {
            assert_eq!(found, CURRENT_MANIFEST_VERSION + 1);
            assert_eq!(supported, CURRENT_MANIFEST_VERSION);
        }
        other => panic!("unsupported manifest version should be rejected, got {other:?}"),
    }
}

#[test]
fn untrusted_signer_fails_when_official_only() {
    let official = signing_key(7);
    let stranger = signing_key(9);
    let bundle = signed_cxp(&wireguard_manifest(), &stranger);

    let mut store = trust_store_for(&official);
    assert!(store.official_only);
    match store.verify_bytes(&bundle) {
        Err(PluginVerifyError::UntrustedSigner(signer)) => {
            assert_eq!(signer, stranger.verifying_key().to_bytes());
        }
        other => panic!("untrusted signer should be rejected, got {other:?}"),
    }

    // The same validly signed bundle is accepted in community mode.
    store.official_only = false;
    let verified = store
        .verify_bytes(&bundle)
        .expect("community mode should accept a valid signature from any key");
    assert_eq!(verified.signer, stranger.verifying_key().to_bytes());
}

#[test]
fn missing_bundle_files_are_rejected() {
    let signer = signing_key(7);
    let manifest = wireguard_manifest();
    let manifest_bytes = serde_json::to_vec(&manifest).expect("manifest fixture should serialise");
    let blob = signature_blob(&signer, &manifest_bytes);
    let store = trust_store_for(&signer);

    let no_manifest = zip_bytes(&[("manifest.sig", &blob), (ENTRYPOINT, ENTRYPOINT_BYTES)]);
    match store.verify_bytes(&no_manifest) {
        Err(PluginVerifyError::MissingManifest) => {}
        other => panic!("missing manifest should be rejected first, got {other:?}"),
    }

    let no_signature = zip_bytes(&[
        ("manifest.json", &manifest_bytes),
        (ENTRYPOINT, ENTRYPOINT_BYTES),
    ]);
    match store.verify_bytes(&no_signature) {
        Err(PluginVerifyError::MissingSignature) => {}
        other => panic!("missing signature should be rejected, got {other:?}"),
    }

    let no_entrypoint = zip_bytes(&[("manifest.json", &manifest_bytes), ("manifest.sig", &blob)]);
    match store.verify_bytes(&no_entrypoint) {
        Err(PluginVerifyError::MissingEntrypoint(name)) => {
            assert_eq!(name, ENTRYPOINT);
        }
        other => panic!("missing entrypoint should be rejected, got {other:?}"),
    }
}

#[test]
fn oversized_manifest_entry_is_rejected() {
    let signer = signing_key(7);
    let oversized = vec![b'x'; 1024 * 1024 + 1];
    let bundle = zip_bytes(&[("manifest.json", &oversized)]);

    match trust_store_for(&signer).verify_bytes(&bundle) {
        Err(PluginVerifyError::EntryTooLarge {
            entry,
            max_bytes,
            actual_bytes,
        }) => {
            assert_eq!(entry, "manifest.json");
            assert_eq!(max_bytes, 1024 * 1024);
            assert_eq!(actual_bytes, 1024 * 1024 + 1);
        }
        other => panic!("oversized manifest should be rejected, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// EventBus test
// ---------------------------------------------------------------------------

#[test]
fn event_bus_broadcasts_to_all_subscribers() {
    let bus = EventBus::new();
    assert_eq!(bus.receiver_count(), 0);
    assert_eq!(
        bus.publish(CorsaxEvent::StateChanged(ConnectionState::Connecting)),
        0,
        "publishing with no subscribers delivers nowhere"
    );

    let mut first = bus.subscribe();
    let mut second = bus.subscribe();
    assert_eq!(bus.receiver_count(), 2);

    let mut telemetry = TelemetrySnapshot::default();
    telemetry.rx_bytes_per_sec = 1_250_000;
    let mut log = LogEvent::default();
    log.timestamp_unix_ms = 1_765_000_000_123;
    log.level = LogLevel::Info;
    log.target = "chain".to_owned();
    log.message = "chain up".to_owned();

    let events = [
        CorsaxEvent::StateChanged(ConnectionState::Connecting),
        CorsaxEvent::Telemetry(telemetry),
        CorsaxEvent::Log(log),
    ];
    for event in &events {
        assert_eq!(bus.publish(event.clone()), 2, "both subscribers receive");
    }
    for event in &events {
        assert_eq!(first.try_recv(), Ok(event.clone()));
        assert_eq!(second.try_recv(), Ok(event.clone()));
    }
}

// ---------------------------------------------------------------------------
// ChainOrchestrator tests
// ---------------------------------------------------------------------------

fn hop_config_for_chain() -> HopConfig {
    let mut hop = HopConfig::default();
    "hop-1".clone_into(&mut hop.hop_id);
    "wireguard".clone_into(&mut hop.plugin_id);
    hop
}

/// Builds a hop with the given id and `start` params, for multi-hop
/// chains driven by the mock plugin's config fields.
fn hop_with_params(hop_id: &str, params: serde_json::Value) -> HopConfig {
    let mut hop = hop_config_for_chain();
    hop_id.clone_into(&mut hop.hop_id);
    hop.params = params;
    hop
}

#[tokio::test]
async fn orchestrator_rejects_empty_chain() {
    let event_bus = EventBus::new();
    let mut orchestrator = ChainOrchestrator::new(event_bus, env::temp_dir());
    let chain = ConnectionChain::default();

    let error = orchestrator
        .connect(&chain, &[])
        .await
        .expect_err("an empty chain must be rejected");
    assert!(
        matches!(
            error,
            OrchestratorError::InvalidChain(ConnectionChainError::EmptyChain)
        ),
        "expected InvalidChain(EmptyChain), got {error:?}"
    );
    assert!(!orchestrator.is_connected());
    assert_eq!(
        orchestrator.exit_listen_addr(),
        None,
        "a fresh orchestrator reports no exit endpoint"
    );
}

#[tokio::test]
async fn orchestrator_chains_hops_forwards_logs_and_stops() {
    if env::var(MOCK_PLUGIN_ENV).ok().as_deref() == Some("1") {
        run_mock_plugin();
    }

    let event_bus = EventBus::new();
    let mut receiver = event_bus.subscribe();
    let data_dir = env::temp_dir().join(format!("corsax-core-orchestrator-test-{}", process::id()));
    let mut orchestrator = ChainOrchestrator::new(event_bus, &data_dir);

    let mut second_hop = hop_config_for_chain();
    second_hop.hop_id = "hop-2".to_owned();
    let mut chain = ConnectionChain::default();
    chain.hops = vec![hop_config_for_chain(), second_hop];

    let command = mock_command();
    let commands = vec![command.clone(), command];

    let connected = tokio::time::timeout(Duration::from_secs(20), async {
        orchestrator.connect(&chain, &commands).await
    })
    .await
    .expect("connect timed out against the mock plugin");
    match connected {
        Ok(()) => {}
        Err(error) => panic!("connect should succeed against the mock plugin: {error}"),
    }
    assert!(orchestrator.is_connected());

    let mut mock_logs = 0_usize;
    let events = collect_until(&mut receiver, Duration::from_secs(10), |event| {
        if let CorsaxEvent::Log(log) = event
            && log.message.starts_with("mock-start")
        {
            mock_logs += 1;
        }
        mock_logs >= 2
            && matches!(
                event,
                CorsaxEvent::StateChanged(ConnectionState::Connected { .. })
            )
    })
    .await;

    let starts: Vec<&str> = events
        .iter()
        .filter_map(|event| match event {
            CorsaxEvent::Log(log) if log.message.starts_with("mock-start") => {
                Some(log.message.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        starts.len(),
        2,
        "one mock-start log per hop, got {starts:?}"
    );

    let (first_listen, first_upstream) = mock_start_fields(starts[0]);
    let (second_listen, second_upstream) = mock_start_fields(starts[1]);
    assert_eq!(first_upstream, "none", "the first hop has no upstream");
    assert_eq!(
        second_upstream, first_listen,
        "the second hop must chain onto the first hop's listen address"
    );
    assert_ne!(
        first_listen, second_listen,
        "each hop needs its own ephemeral port"
    );
    let first_listen_addr: SocketAddr = first_listen
        .parse()
        .expect("first hop listen address should be a socket address");
    let second_listen_addr: SocketAddr = second_listen
        .parse()
        .expect("second hop listen address should be a socket address");

    assert_connected_listen_addrs(&orchestrator, first_listen_addr, second_listen_addr);

    assert_reconnect_rejected(
        &mut orchestrator,
        &chain,
        &commands,
        first_listen_addr,
        second_listen_addr,
    )
    .await;

    orchestrator
        .disconnect()
        .await
        .expect("disconnect should stop both mock hops cleanly");
    assert!(!orchestrator.is_connected());
    assert_no_listen_addrs(&orchestrator);

    assert_disconnect_idempotent(&mut orchestrator).await;
    assert_eq!(orchestrator.state(), &ConnectionState::Disconnected);

    let tail = collect_until(&mut receiver, Duration::from_secs(10), |event| {
        matches!(
            event,
            CorsaxEvent::StateChanged(ConnectionState::Disconnected)
        )
    })
    .await;
    assert!(
        tail.iter().any(|event| matches!(
            event,
            CorsaxEvent::StateChanged(ConnectionState::Disconnecting)
        )),
        "disconnect should publish Disconnecting before Disconnected"
    );

    std::fs::remove_dir_all(&data_dir).expect("temporary data dir should clean up");
}

/// A hop that fails to spawn after earlier hops started rolls the whole
/// connection back: nothing stays connected and no listen addresses are
/// reported for the stopped hops.
#[tokio::test]
async fn orchestrator_rollback_clears_listen_addrs() {
    if env::var(MOCK_PLUGIN_ENV).ok().as_deref() == Some("1") {
        run_mock_plugin();
    }

    let event_bus = EventBus::new();
    let data_dir = env::temp_dir().join(format!("corsax-core-rollback-test-{}", process::id()));
    let mut orchestrator = ChainOrchestrator::new(event_bus, &data_dir);

    let mut second_hop = hop_config_for_chain();
    second_hop.hop_id = "hop-2".to_owned();
    let mut chain = ConnectionChain::default();
    chain.hops = vec![hop_config_for_chain(), second_hop];

    let missing_program = HopCommand::new(data_dir.join("no-such-plugin"));
    let commands = vec![mock_command(), missing_program];

    let connected = tokio::time::timeout(Duration::from_secs(20), async {
        orchestrator.connect(&chain, &commands).await
    })
    .await
    .expect("connect timed out against the mock plugin");
    assert!(
        matches!(connected, Err(OrchestratorError::Spawn { .. })),
        "the missing second hop should fail to spawn, got {connected:?}"
    );
    assert!(!orchestrator.is_connected());
    assert_no_listen_addrs(&orchestrator);

    std::fs::remove_dir_all(&data_dir).expect("temporary data dir should clean up");
}

/// A three-hop chain forwards a payload end to end: the client talks
/// to the exit hop, each hop relays to the previous hop's listen
/// address, and the first hop reaches the target echo server.
#[tokio::test]
async fn orchestrator_three_hop_chain_forwards_payload_end_to_end() {
    if env::var(MOCK_PLUGIN_ENV).ok().as_deref() == Some("1") {
        run_mock_plugin();
    }

    let echo_addr = spawn_echo_server();
    let event_bus = EventBus::new();
    let mut receiver = event_bus.subscribe();
    let data_dir = env::temp_dir().join(format!("corsax-core-three-hop-test-{}", process::id()));
    let mut orchestrator = ChainOrchestrator::new(event_bus, &data_dir);

    let mut chain = ConnectionChain::default();
    chain.hops = vec![
        hop_with_params(
            "hop-1",
            serde_json::json!({ "target": echo_addr.to_string() }),
        ),
        hop_with_params("hop-2", serde_json::json!({})),
        hop_with_params("hop-3", serde_json::json!({})),
    ];
    let command = mock_command_for("orchestrator_three_hop_chain_forwards_payload_end_to_end");
    let commands = vec![command.clone(), command.clone(), command];

    let connected = tokio::time::timeout(Duration::from_secs(20), async {
        orchestrator.connect(&chain, &commands).await
    })
    .await
    .expect("connect timed out against the mock plugins");
    match connected {
        Ok(()) => {}
        Err(error) => panic!("three-hop connect should succeed: {error}"),
    }
    assert!(orchestrator.is_connected());

    let mut mock_logs = 0_usize;
    let events = collect_until(&mut receiver, Duration::from_secs(10), |event| {
        if let CorsaxEvent::Log(log) = event
            && log.message.starts_with("mock-start")
        {
            mock_logs += 1;
        }
        mock_logs >= 3
            && matches!(
                event,
                CorsaxEvent::StateChanged(ConnectionState::Connected { .. })
            )
    })
    .await;
    let starts: Vec<&str> = events
        .iter()
        .filter_map(|event| match event {
            CorsaxEvent::Log(log) if log.message.starts_with("mock-start") => {
                Some(log.message.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        starts.len(),
        3,
        "one mock-start log per hop, got {starts:?}"
    );

    let (first_listen, first_upstream) = mock_start_fields(starts[0]);
    let (second_listen, second_upstream) = mock_start_fields(starts[1]);
    let (third_listen, third_upstream) = mock_start_fields(starts[2]);
    assert_eq!(first_upstream, "none", "the first hop has no upstream");
    assert_eq!(
        second_upstream, first_listen,
        "hop 2 must receive hop 1's listen address as its upstream"
    );
    assert_eq!(
        third_upstream, second_listen,
        "hop 3 must receive hop 2's listen address as its upstream"
    );
    let addrs: Vec<SocketAddr> = [first_listen, second_listen, third_listen]
        .iter()
        .map(|text| text.parse().expect("mock listen address should parse"))
        .collect();
    assert_eq!(
        orchestrator.listen_addrs(),
        addrs.as_slice(),
        "listen addresses should be reported in hop order"
    );
    assert_eq!(
        orchestrator.exit_listen_addr(),
        Some(addrs[2]),
        "the exit endpoint should be the last hop's listen address"
    );

    assert_payload_echo(addrs[2], b"three-hop-payload");

    orchestrator
        .disconnect()
        .await
        .expect("disconnect should stop all three mock hops cleanly");
    assert!(!orchestrator.is_connected());
    assert_no_listen_addrs(&orchestrator);

    std::fs::remove_dir_all(&data_dir).expect("temporary data dir should clean up");
}

/// When a plugin binds a different port than the allocated one and
/// reports the real address in `Ready` before answering `start`, the
/// next hop must chain onto the `Ready` address, the orchestrator
/// must report it, and payload must flow through it.
#[tokio::test]
async fn orchestrator_two_hop_ready_addr_chains_and_forwards_payload() {
    if env::var(MOCK_PLUGIN_ENV).ok().as_deref() == Some("1") {
        run_mock_plugin();
    }

    let echo_addr = spawn_echo_server();
    let event_bus = EventBus::new();
    let mut receiver = event_bus.subscribe();
    let data_dir = env::temp_dir().join(format!("corsax-core-ready-chain-test-{}", process::id()));
    let mut orchestrator = ChainOrchestrator::new(event_bus, &data_dir);

    let mut chain = ConnectionChain::default();
    chain.hops = vec![
        hop_with_params(
            "hop-1",
            serde_json::json!({
                "bind_ephemeral": true,
                "target": echo_addr.to_string(),
            }),
        ),
        hop_with_params("hop-2", serde_json::json!({ "bind_ephemeral": true })),
    ];
    let command = mock_command_for("orchestrator_two_hop_ready_addr_chains_and_forwards_payload");
    let commands = vec![command.clone(), command];

    let connected = tokio::time::timeout(Duration::from_secs(20), async {
        orchestrator.connect(&chain, &commands).await
    })
    .await
    .expect("connect timed out against the mock plugins");
    match connected {
        Ok(()) => {}
        Err(error) => panic!("two-hop ready connect should succeed: {error}"),
    }

    let mut mock_logs = 0_usize;
    let events = collect_until(&mut receiver, Duration::from_secs(10), |event| {
        if let CorsaxEvent::Log(log) = event
            && log.message.starts_with("mock-start")
        {
            mock_logs += 1;
        }
        mock_logs >= 2
            && matches!(
                event,
                CorsaxEvent::StateChanged(ConnectionState::Connected { .. })
            )
    })
    .await;
    let starts: Vec<&str> = events
        .iter()
        .filter_map(|event| match event {
            CorsaxEvent::Log(log) if log.message.starts_with("mock-start") => {
                Some(log.message.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        starts.len(),
        2,
        "one mock-start log per hop, got {starts:?}"
    );

    let (first_listen, first_upstream) = mock_start_fields(starts[0]);
    let (second_listen, second_upstream) = mock_start_fields(starts[1]);
    assert_eq!(first_upstream, "none", "the first hop has no upstream");
    assert_eq!(
        second_upstream, first_listen,
        "hop 2 must chain onto hop 1's Ready-reported listen address"
    );
    let first_addr: SocketAddr = first_listen
        .parse()
        .expect("first hop Ready address should parse");
    let second_addr: SocketAddr = second_listen
        .parse()
        .expect("second hop Ready address should parse");
    assert_connected_listen_addrs(&orchestrator, first_addr, second_addr);

    assert_payload_echo(second_addr, b"ready-hop-payload");

    orchestrator
        .disconnect()
        .await
        .expect("disconnect should stop both mock hops cleanly");
    assert_no_listen_addrs(&orchestrator);

    std::fs::remove_dir_all(&data_dir).expect("temporary data dir should clean up");
}

/// A failure on the last hop stops every spawned hop — the failing
/// one included — in reverse start order, and leaves no listen
/// addresses behind. Each mock appends its label to the stop log in
/// its config when it receives `stop`, so the file records the exact
/// teardown order.
#[tokio::test]
async fn orchestrator_mid_chain_failure_rolls_back_in_reverse_order() {
    if env::var(MOCK_PLUGIN_ENV).ok().as_deref() == Some("1") {
        run_mock_plugin();
    }

    let stop_log = env::temp_dir().join(format!("corsax-core-stop-log-{}.txt", process::id()));
    let _removed = std::fs::remove_file(&stop_log);
    let stop_log_text = stop_log.to_string_lossy().into_owned();

    let event_bus = EventBus::new();
    let data_dir =
        env::temp_dir().join(format!("corsax-core-rollback-order-test-{}", process::id()));
    let mut orchestrator = ChainOrchestrator::new(event_bus, &data_dir);

    let mut chain = ConnectionChain::default();
    chain.hops = vec![
        hop_with_params(
            "hop-1",
            serde_json::json!({ "hop_label": "hop-1", "stop_log": stop_log_text }),
        ),
        hop_with_params(
            "hop-2",
            serde_json::json!({ "hop_label": "hop-2", "stop_log": stop_log_text }),
        ),
        hop_with_params(
            "hop-3",
            serde_json::json!({
                "hop_label": "hop-3",
                "stop_log": stop_log_text,
                "fail_start": true,
            }),
        ),
    ];
    let command = mock_command_for("orchestrator_mid_chain_failure_rolls_back_in_reverse_order");
    let commands = vec![command.clone(), command.clone(), command];

    let connected = tokio::time::timeout(Duration::from_secs(20), async {
        orchestrator.connect(&chain, &commands).await
    })
    .await
    .expect("connect timed out against the mock plugins");
    match connected {
        Err(OrchestratorError::PluginError { hop_id, .. }) => {
            assert_eq!(hop_id, "hop-3", "the failing hop should be reported");
        }
        other => panic!("the third hop's start failure should abort connect, got {other:?}"),
    }
    assert!(!orchestrator.is_connected());
    assert_no_listen_addrs(&orchestrator);

    let stopped = std::fs::read_to_string(&stop_log)
        .expect("every spawned hop should have recorded receiving stop");
    let stopped: Vec<&str> = stopped.lines().collect();
    assert_eq!(
        stopped,
        ["hop-3", "hop-2", "hop-1"],
        "rollback should stop hops in reverse start order, failing hop first"
    );

    let _removed = std::fs::remove_file(&stop_log);
    std::fs::remove_dir_all(&data_dir).expect("temporary data dir should clean up");
}

/// `health_check` reaches every running hop, `protect_socket` reaches
/// the addressed hop (and only it), and both surface plugin errors.
#[tokio::test]
async fn orchestrator_health_check_and_protect_socket_reach_running_hops() {
    if env::var(MOCK_PLUGIN_ENV).ok().as_deref() == Some("1") {
        run_mock_plugin();
    }

    let event_bus = EventBus::new();
    let mut receiver = event_bus.subscribe();
    let data_dir = env::temp_dir().join(format!("corsax-core-protect-test-{}", process::id()));
    let mut orchestrator = ChainOrchestrator::new(event_bus, &data_dir);

    let mut chain = ConnectionChain::default();
    chain.hops = vec![
        hop_with_params("hop-1", serde_json::json!({})),
        hop_with_params("hop-2", serde_json::json!({})),
    ];
    let command =
        mock_command_for("orchestrator_health_check_and_protect_socket_reach_running_hops");
    let commands = vec![command.clone(), command];

    let connected = tokio::time::timeout(Duration::from_secs(20), async {
        orchestrator.connect(&chain, &commands).await
    })
    .await
    .expect("connect timed out against the mock plugins");
    match connected {
        Ok(()) => {}
        Err(error) => panic!("connect should succeed against the mock plugins: {error}"),
    }

    orchestrator
        .health_check()
        .await
        .expect("both mock hops should answer health_check");

    // Each hop was probed once during startup and once by the public
    // health check above, so each should have logged mock-health
    // twice by now.
    let (hop_1_health, hop_2_health) = collect_health_counts(&mut receiver).await;
    assert!(
        hop_1_health >= 2 && hop_2_health >= 2,
        "both hops should be probed at startup and by health_check(), \
         got hop-1={hop_1_health} hop-2={hop_2_health}"
    );

    let unknown = orchestrator.protect_socket("hop-99", 7).await;
    assert!(
        matches!(unknown, Err(OrchestratorError::UnknownHop { .. })),
        "protecting an unknown hop should give UnknownHop, got {unknown:?}"
    );

    orchestrator
        .protect_socket("hop-2", 42)
        .await
        .expect("the mock hop should accept protect_socket");

    let mut protect_logs = 0_usize;
    let events = collect_until(&mut receiver, Duration::from_secs(10), |event| {
        if let CorsaxEvent::Log(log) = event
            && log.message.starts_with("mock-protect fd=42")
        {
            protect_logs += 1;
        }
        protect_logs >= 1
    })
    .await;
    assert!(
        events.iter().any(|event| matches!(
            event,
            CorsaxEvent::Log(log)
                if log.target == "hop-2" && log.message.starts_with("mock-protect fd=42")
        )),
        "the protect request should be logged by hop-2 only, got {events:?}"
    );
    assert!(
        !events.iter().any(|event| matches!(
            event,
            CorsaxEvent::Log(log)
                if log.target == "hop-1" && log.message.starts_with("mock-protect")
        )),
        "hop-1 must not receive the protect request addressed to hop-2, got {events:?}"
    );

    let refused = orchestrator.protect_socket("hop-1", -1).await;
    assert!(
        matches!(refused, Err(OrchestratorError::PluginError { .. })),
        "a plugin error response should surface as PluginError, got {refused:?}"
    );

    orchestrator
        .disconnect()
        .await
        .expect("disconnect should stop both mock hops cleanly");
    assert_no_listen_addrs(&orchestrator);
    let disconnected_probe = orchestrator.health_check().await;
    assert!(
        matches!(disconnected_probe, Err(OrchestratorError::NotConnected)),
        "health_check while disconnected should give NotConnected, got {disconnected_probe:?}"
    );

    std::fs::remove_dir_all(&data_dir).expect("temporary data dir should clean up");
}

/// A hop whose post-start `health_check` fails aborts the connection
/// and rolls back every spawned hop in reverse order.
#[tokio::test]
async fn orchestrator_health_failure_rolls_back_started_hops() {
    if env::var(MOCK_PLUGIN_ENV).ok().as_deref() == Some("1") {
        run_mock_plugin();
    }

    let stop_log = env::temp_dir().join(format!("corsax-core-health-stop-{}.txt", process::id()));
    let _removed = std::fs::remove_file(&stop_log);
    let stop_log_text = stop_log.to_string_lossy().into_owned();
    let event_bus = EventBus::new();
    let data_dir = env::temp_dir().join(format!(
        "corsax-core-health-rollback-test-{}",
        process::id()
    ));
    let mut orchestrator = ChainOrchestrator::new(event_bus, &data_dir);

    let mut chain = ConnectionChain::default();
    chain.hops = vec![
        hop_with_params(
            "hop-1",
            serde_json::json!({ "hop_label": "hop-1", "stop_log": stop_log_text }),
        ),
        hop_with_params(
            "hop-2",
            serde_json::json!({
                "hop_label": "hop-2",
                "stop_log": stop_log_text,
                "fail_health": true,
            }),
        ),
    ];
    let command = mock_command_for("orchestrator_health_failure_rolls_back_started_hops");
    let commands = vec![command.clone(), command];

    let connected = tokio::time::timeout(Duration::from_secs(20), async {
        orchestrator.connect(&chain, &commands).await
    })
    .await
    .expect("connect timed out against the mock plugins");
    match connected {
        Err(OrchestratorError::PluginError { hop_id, .. }) => {
            assert_eq!(hop_id, "hop-2", "the unhealthy hop should be reported");
        }
        other => panic!("the health failure should abort connect, got {other:?}"),
    }
    assert!(!orchestrator.is_connected());
    assert_no_listen_addrs(&orchestrator);

    let stopped = std::fs::read_to_string(&stop_log)
        .expect("every spawned hop should have recorded receiving stop");
    assert_eq!(
        stopped.lines().collect::<Vec<_>>(),
        ["hop-2", "hop-1"],
        "health-failure rollback should stop hops in reverse order"
    );

    let _removed = std::fs::remove_file(&stop_log);
    std::fs::remove_dir_all(&data_dir).expect("temporary data dir should clean up");
}

/// A hop whose `initialize` fails aborts the connection and rolls
/// back every spawned hop in reverse order, including itself.
#[tokio::test]
async fn orchestrator_initialize_failure_rolls_back_started_hops() {
    if env::var(MOCK_PLUGIN_ENV).ok().as_deref() == Some("1") {
        run_mock_plugin();
    }

    let stop_log = env::temp_dir().join(format!("corsax-core-init-stop-{}.txt", process::id()));
    let _removed = std::fs::remove_file(&stop_log);
    let stop_log_text = stop_log.to_string_lossy().into_owned();
    let event_bus = EventBus::new();
    let data_dir =
        env::temp_dir().join(format!("corsax-core-init-rollback-test-{}", process::id()));
    let mut orchestrator = ChainOrchestrator::new(event_bus, &data_dir);

    let mut chain = ConnectionChain::default();
    chain.hops = vec![
        hop_with_params(
            "hop-1",
            serde_json::json!({ "hop_label": "hop-1", "stop_log": stop_log_text }),
        ),
        hop_with_params(
            "hop-2",
            serde_json::json!({ "hop_label": "hop-2", "stop_log": stop_log_text }),
        ),
    ];
    let mut failing_command =
        mock_command_for("orchestrator_initialize_failure_rolls_back_started_hops");
    failing_command.env.push((
        OsString::from(MOCK_PLUGIN_FAIL_INITIALIZE_ENV),
        OsString::from("1"),
    ));
    // The failing hop never reaches `start`, so its label and stop
    // log arrive via the environment instead of its config.
    failing_command.env.push((
        OsString::from(MOCK_PLUGIN_HOP_LABEL_ENV),
        OsString::from("hop-2"),
    ));
    failing_command.env.push((
        OsString::from(MOCK_PLUGIN_STOP_LOG_ENV),
        OsString::from(stop_log_text.clone()),
    ));
    let commands = vec![
        mock_command_for("orchestrator_initialize_failure_rolls_back_started_hops"),
        failing_command,
    ];

    let connected = tokio::time::timeout(Duration::from_secs(20), async {
        orchestrator.connect(&chain, &commands).await
    })
    .await
    .expect("connect timed out against the mock plugins");
    match connected {
        Err(OrchestratorError::PluginError { hop_id, .. }) => {
            assert_eq!(
                hop_id, "hop-2",
                "the initialize-failing hop should be reported"
            );
        }
        other => panic!("the initialize failure should abort connect, got {other:?}"),
    }
    assert!(!orchestrator.is_connected());
    assert_no_listen_addrs(&orchestrator);

    let stopped = std::fs::read_to_string(&stop_log)
        .expect("every spawned hop should have recorded receiving stop");
    assert_eq!(
        stopped.lines().collect::<Vec<_>>(),
        ["hop-2", "hop-1"],
        "initialize-failure rollback should stop hops in reverse order"
    );

    let _removed = std::fs::remove_file(&stop_log);
    std::fs::remove_dir_all(&data_dir).expect("temporary data dir should clean up");
}

/// A `Ready` address that is not a loopback endpoint is ignored: the
/// next hop chains onto the allocated address the plugin actually
/// bound, and payload still flows end to end.
#[tokio::test]
async fn orchestrator_non_loopback_ready_addr_is_ignored() {
    if env::var(MOCK_PLUGIN_ENV).ok().as_deref() == Some("1") {
        run_mock_plugin();
    }

    let echo_addr = spawn_echo_server();
    let event_bus = EventBus::new();
    let mut receiver = event_bus.subscribe();
    let data_dir = env::temp_dir().join(format!("corsax-core-bad-ready-test-{}", process::id()));
    let mut orchestrator = ChainOrchestrator::new(event_bus, &data_dir);

    let mut chain = ConnectionChain::default();
    chain.hops = vec![
        hop_with_params(
            "hop-1",
            serde_json::json!({
                "target": echo_addr.to_string(),
                "ready_addr": "203.0.113.9:1080",
            }),
        ),
        hop_with_params("hop-2", serde_json::json!({})),
    ];
    let command = mock_command_for("orchestrator_non_loopback_ready_addr_is_ignored");
    let commands = vec![command.clone(), command];

    let connected = tokio::time::timeout(Duration::from_secs(20), async {
        orchestrator.connect(&chain, &commands).await
    })
    .await
    .expect("connect timed out against the mock plugins");
    match connected {
        Ok(()) => {}
        Err(error) => panic!("connect should succeed despite the bogus Ready: {error}"),
    }

    let mut mock_logs = 0_usize;
    let events = collect_until(&mut receiver, Duration::from_secs(10), |event| {
        if let CorsaxEvent::Log(log) = event
            && log.message.starts_with("mock-start")
        {
            mock_logs += 1;
        }
        mock_logs >= 2
            && matches!(
                event,
                CorsaxEvent::StateChanged(ConnectionState::Connected { .. })
            )
    })
    .await;
    let starts: Vec<&str> = events
        .iter()
        .filter_map(|event| match event {
            CorsaxEvent::Log(log) if log.message.starts_with("mock-start") => {
                Some(log.message.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        starts.len(),
        2,
        "one mock-start log per hop, got {starts:?}"
    );

    let (first_listen, _) = mock_start_fields(starts[0]);
    let (second_listen, second_upstream) = mock_start_fields(starts[1]);
    assert_eq!(
        second_upstream, first_listen,
        "hop 2 must chain onto hop 1's bound listen address, not its bogus Ready"
    );
    let first_addr: SocketAddr = first_listen
        .parse()
        .expect("first hop listen address should parse");
    let second_addr: SocketAddr = second_listen
        .parse()
        .expect("second hop listen address should parse");
    assert_connected_listen_addrs(&orchestrator, first_addr, second_addr);

    assert_payload_echo(second_addr, b"loopback-only-payload");

    orchestrator
        .disconnect()
        .await
        .expect("disconnect should stop both mock hops cleanly");
    assert_no_listen_addrs(&orchestrator);

    std::fs::remove_dir_all(&data_dir).expect("temporary data dir should clean up");
}

/// `connect` is not cancellation-safe: dropping its future mid-start
/// leaves the spawned hops running, and `disconnect` is the documented
/// recovery path that stops the partial chain.
#[tokio::test]
async fn orchestrator_cancelled_connect_leaves_partial_hop_disconnectable() {
    if env::var(MOCK_PLUGIN_ENV).ok().as_deref() == Some("1") {
        run_mock_plugin();
    }

    let event_bus = EventBus::new();
    let data_dir = env::temp_dir().join(format!("corsax-core-cancelled-test-{}", process::id()));
    let mut orchestrator = ChainOrchestrator::new(event_bus, &data_dir);

    let mut chain = ConnectionChain::default();
    chain.hops = vec![
        hop_with_params("hop-1", serde_json::json!({})),
        hop_with_params("hop-2", serde_json::json!({ "delay_start_ms": 5000 })),
    ];
    let command =
        mock_command_for("orchestrator_cancelled_connect_leaves_partial_hop_disconnectable");
    let commands = vec![command.clone(), command];

    // Hop 1 starts promptly; hop 2's start sleeps, so the timeout
    // drops the connect future while it waits for hop 2's response.
    let attempted = tokio::time::timeout(Duration::from_secs(2), async {
        orchestrator.connect(&chain, &commands).await
    })
    .await;
    match attempted {
        Err(_elapsed) => {}
        Ok(result) => panic!("the connect attempt should time out, got {result:?}"),
    }
    assert!(
        orchestrator.is_connected(),
        "spawned hops survive a dropped connect future"
    );
    assert!(
        orchestrator.listen_addrs().is_empty(),
        "no listen addresses are reported for the partial chain"
    );
    assert_eq!(
        orchestrator.state(),
        &ConnectionState::Connecting,
        "state stays Connecting until disconnect"
    );

    orchestrator
        .disconnect()
        .await
        .expect("disconnect should recover from the cancelled connect");
    assert!(!orchestrator.is_connected());
    assert_no_listen_addrs(&orchestrator);
    assert_eq!(orchestrator.state(), &ConnectionState::Disconnected);

    std::fs::remove_dir_all(&data_dir).expect("temporary data dir should clean up");
}

/// Asserts disconnecting a disconnected orchestrator is a no-op that
/// still reports no listen addresses.
async fn assert_disconnect_idempotent(orchestrator: &mut ChainOrchestrator) {
    orchestrator
        .disconnect()
        .await
        .expect("second disconnect should be a no-op");
    assert_no_listen_addrs(orchestrator);
}

/// Asserts a second connect while connected is rejected with
/// `AlreadyConnected` and leaves the active listen addresses unchanged.
async fn assert_reconnect_rejected(
    orchestrator: &mut ChainOrchestrator,
    chain: &ConnectionChain,
    commands: &[HopCommand],
    first: SocketAddr,
    second: SocketAddr,
) {
    let reconnect = orchestrator.connect(chain, commands).await;
    assert!(
        matches!(reconnect, Err(OrchestratorError::AlreadyConnected)),
        "second connect should give AlreadyConnected, got {reconnect:?}"
    );
    assert!(orchestrator.is_connected());
    assert_connected_listen_addrs(orchestrator, first, second);
}

/// Asserts the orchestrator reports both hop listen addresses in order.
fn assert_connected_listen_addrs(
    orchestrator: &ChainOrchestrator,
    first: SocketAddr,
    second: SocketAddr,
) {
    assert_eq!(
        orchestrator.listen_addrs(),
        [first, second].as_slice(),
        "listen addresses should be reported in hop order while connected"
    );
    assert_eq!(
        orchestrator.exit_listen_addr(),
        Some(second),
        "the exit endpoint should be the last hop's listen address"
    );
}

/// Asserts the orchestrator reports no listen addresses while disconnected.
fn assert_no_listen_addrs(orchestrator: &ChainOrchestrator) {
    assert!(
        orchestrator.listen_addrs().is_empty(),
        "listen addresses should be cleared on disconnect"
    );
    assert_eq!(
        orchestrator.exit_listen_addr(),
        None,
        "no exit endpoint should be reported while disconnected"
    );
}

/// Builds the command that re-executes the test binary as a mock
/// plugin, entering the mock loop from the named test (each
/// orchestrator test checks the mock env var first and hands control
/// to `run_mock_plugin`).
fn mock_command_for(test_name: &str) -> HopCommand {
    let mut command = HopCommand::new(env::current_exe().expect("test binary path"));
    command.args = vec![
        OsString::from("--exact"),
        OsString::from(test_name),
        OsString::from("--nocapture"),
        OsString::from("--test-threads=1"),
    ];
    command.env = vec![(OsString::from(MOCK_PLUGIN_ENV), OsString::from("1"))];
    command
}

/// Builds a mock-plugin command entering through the original chain
/// test, for tests that reuse its entrypoint.
fn mock_command() -> HopCommand {
    mock_command_for("orchestrator_chains_hops_forwards_logs_and_stops")
}

/// Spawns a loopback echo server on its own thread and returns its
/// address; the chain's first hop relays payload to it as the target.
fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("echo server should bind loopback");
    let addr = listener
        .local_addr()
        .expect("echo server should report its address");
    thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut client) = incoming else { break };
            thread::spawn(move || {
                let mut buffer = [0_u8; 8192];
                loop {
                    match client.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            if client.write_all(&buffer[..count]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Sends `payload` to the chain exit at `addr` and asserts it echoes
/// back intact through every hop.
fn assert_payload_echo(addr: SocketAddr, payload: &[u8]) {
    let mut stream = TcpStream::connect(addr).expect("client should connect to the exit hop");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout should be set");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .expect("write timeout should be set");
    stream
        .write_all(payload)
        .expect("client should write the payload");
    let mut echoed = vec![0_u8; payload.len()];
    stream
        .read_exact(&mut echoed)
        .expect("payload should echo back through the chain");
    assert_eq!(echoed, payload, "payload should survive every hop intact");
}

/// Splits a mock `mock-start listen=… upstream=…` message into its fields.
fn mock_start_fields(message: &str) -> (&str, &str) {
    let after_prefix = message
        .strip_prefix("mock-start listen=")
        .expect("mock log should carry a listen field");
    after_prefix
        .split_once(" upstream=")
        .expect("mock log should carry an upstream field")
}

/// Collects events until both mock hops have logged `mock-health`
/// twice, returning the per-hop counts observed.
async fn collect_health_counts(receiver: &mut broadcast::Receiver<CorsaxEvent>) -> (usize, usize) {
    let (mut hop_1_health, mut hop_2_health) = (0_usize, 0_usize);
    let events = collect_until(receiver, Duration::from_secs(10), |event| {
        if let CorsaxEvent::Log(log) = event
            && log.message == "mock-health"
        {
            match log.target.as_str() {
                "hop-1" => hop_1_health += 1,
                "hop-2" => hop_2_health += 1,
                _ => {}
            }
        }
        hop_1_health >= 2 && hop_2_health >= 2
    })
    .await;
    let count_for =
        |hop_id: &str| {
            events
            .iter()
            .filter(|event| matches!(
                event,
                CorsaxEvent::Log(log) if log.target == hop_id && log.message == "mock-health"
            ))
            .count()
        };
    (count_for("hop-1"), count_for("hop-2"))
}

/// Collects events until `is_done` accepts one or the timeout elapses.
async fn collect_until(
    receiver: &mut broadcast::Receiver<CorsaxEvent>,
    within: Duration,
    mut is_done: impl FnMut(&CorsaxEvent) -> bool,
) -> Vec<CorsaxEvent> {
    let deadline = tokio::time::Instant::now() + within;
    let mut events = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, receiver.recv()).await {
            Ok(Ok(event)) => {
                let done = is_done(&event);
                events.push(event);
                if done {
                    return events;
                }
            }
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => {}
            Ok(Err(broadcast::error::RecvError::Closed)) => return events,
            Err(_elapsed) => return events,
        }
    }
}

// ---------------------------------------------------------------------------
// Mock plugin process (this test binary, re-executed)
// ---------------------------------------------------------------------------

/// Runs the mock plugin loop on stdin/stdout until `stop` or EOF, then
/// exits the process. Never returns.
fn run_mock_plugin() -> ! {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    // The test harness writes `test <name> ... ` without a newline before
    // this thread runs; terminate that line so the parent's line-based
    // protocol parser sees clean JSON-RPC frames from here on.
    writer
        .write_all(b"\n")
        .expect("mock plugin should be able to terminate the harness line");
    writer
        .flush()
        .expect("mock plugin should flush the harness line terminator");

    let mut state = MockPluginState {
        fail_initialize: env::var(MOCK_PLUGIN_FAIL_INITIALIZE_ENV).ok().as_deref() == Some("1"),
        label: env::var(MOCK_PLUGIN_HOP_LABEL_ENV).unwrap_or_default(),
        stop_log: env::var(MOCK_PLUGIN_STOP_LOG_ENV).ok().map(PathBuf::from),
        ..MockPluginState::default()
    };
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let request: JsonRpcRequest = match serde_json::from_str(line.trim()) {
            Ok(request) => request,
            Err(_) => continue,
        };

        let response = handle_mock_request(&request, &mut writer, &mut state);
        write_json_line(&mut writer, &response);
        if request.method == "stop" {
            break;
        }
    }

    process::exit(0);
}

/// Per-process mock plugin state captured from its `start` request:
/// the label and stop log the rollback tests observe, plus the relay
/// destination for hops without an upstream.
#[derive(Default)]
struct MockPluginState {
    /// Label appended to the stop log on `stop`, when configured.
    label: String,
    /// Stop-log path from the hop config, when configured.
    stop_log: Option<PathBuf>,
    /// Whether the hop config asked `health_check` to fail.
    fail_health: bool,
    /// Whether the environment asked `initialize` to fail.
    fail_initialize: bool,
}

fn handle_mock_request(
    request: &JsonRpcRequest,
    writer: &mut impl Write,
    state: &mut MockPluginState,
) -> JsonRpcResponse {
    match request.method.as_str() {
        "initialize" => {
            if state.fail_initialize {
                mock_error_response(request.id, -32000, "mock initialize failure")
            } else {
                JsonRpcResponse::ok(request.id, ok_payload())
            }
        }
        "health_check" => {
            let log = JsonRpcNotification::new(
                "plugin_notification",
                serde_json::to_value(PluginNotification::Log {
                    level: "info".to_owned(),
                    message: "mock-health".to_owned(),
                })
                .expect("log notification should serialise"),
            );
            write_json_line(writer, &log);
            if state.fail_health {
                mock_error_response(request.id, -32000, "mock health failure")
            } else {
                JsonRpcResponse::ok(request.id, ok_payload())
            }
        }
        "stop" => {
            if let (Some(stop_log), label) = (&state.stop_log, state.label.as_str())
                && !label.is_empty()
                && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(stop_log)
            {
                let _written = writeln!(file, "{label}");
            }
            JsonRpcResponse::ok(request.id, ok_payload())
        }
        "protect_socket" => handle_mock_protect(request, writer),
        "start" => handle_mock_start(request, writer, state),
        _ => JsonRpcResponse::err(request.id, JsonRpcError::new(-32601, "unknown method")),
    }
}

/// Handles the mock plugin's `protect_socket` request: valid
/// descriptors are logged for the test to observe, negative ones are
/// refused with a plugin error response.
fn handle_mock_protect(request: &JsonRpcRequest, writer: &mut impl Write) -> JsonRpcResponse {
    match serde_json::from_value::<PluginRequest>(request.params.clone()) {
        Ok(PluginRequest::ProtectSocket { fd }) if fd >= 0 => {
            let log = JsonRpcNotification::new(
                "plugin_notification",
                serde_json::to_value(PluginNotification::Log {
                    level: "info".to_owned(),
                    message: format!("mock-protect fd={fd}"),
                })
                .expect("log notification should serialise"),
            );
            write_json_line(writer, &log);
            JsonRpcResponse::ok(request.id, ok_payload())
        }
        Ok(PluginRequest::ProtectSocket { .. }) => JsonRpcResponse::ok(
            request.id,
            serde_json::to_value(PluginResponse::Err {
                code: -32000,
                message: "mock refuses invalid descriptor".to_owned(),
            })
            .expect("error response should serialise"),
        ),
        _ => JsonRpcResponse::err(
            request.id,
            JsonRpcError::new(-32602, "invalid protect_socket params"),
        ),
    }
}

/// Handles the mock plugin's `start` request: captures the hop label
/// and stop log, binds the listen address (or an ephemeral port when
/// `bind_ephemeral` is set or the requested port was taken), starts
/// relaying, and reports the effective address via `Ready` before
/// answering. `fail_start` configs answer with a plugin error instead.
fn handle_mock_start(
    request: &JsonRpcRequest,
    writer: &mut impl Write,
    state: &mut MockPluginState,
) -> JsonRpcResponse {
    match serde_json::from_value::<PluginRequest>(request.params.clone()) {
        Ok(PluginRequest::Start {
            socks_listen_addr,
            upstream_socks_addr,
            config,
        }) => {
            if let Some(label) = config.get("hop_label").and_then(serde_json::Value::as_str) {
                label.clone_into(&mut state.label);
            }
            if let Some(stop_log) = config.get("stop_log").and_then(serde_json::Value::as_str) {
                state.stop_log = Some(PathBuf::from(stop_log));
            }
            state.fail_health = config
                .get("fail_health")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if config
                .get("fail_start")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
            {
                return JsonRpcResponse::ok(
                    request.id,
                    serde_json::to_value(PluginResponse::Err {
                        code: -32000,
                        message: "mock start failure".to_owned(),
                    })
                    .expect("error response should serialise"),
                );
            }

            if let Some(delay_ms) = config
                .get("delay_start_ms")
                .and_then(serde_json::Value::as_u64)
            {
                thread::sleep(Duration::from_millis(delay_ms));
            }

            let bind_ephemeral = config
                .get("bind_ephemeral")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let target = config
                .get("target")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let requested: SocketAddr = socks_listen_addr
                .parse()
                .expect("mock listen address should parse");
            let ready_override = config
                .get("ready_addr")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let listener = mock_bind_listener(requested, bind_ephemeral, ready_override.is_some());
            let listener = match listener {
                Ok(listener) => listener,
                Err(error) => {
                    return JsonRpcResponse::ok(
                        request.id,
                        serde_json::to_value(PluginResponse::Err {
                            code: -32001,
                            message: format!("mock bind failure: {error}"),
                        })
                        .expect("error response should serialise"),
                    );
                }
            };
            let effective_addr = listener
                .local_addr()
                .expect("mock listener should report its address");
            spawn_mock_relay(listener, upstream_socks_addr.clone(), target);

            let upstream = upstream_socks_addr.as_deref().unwrap_or("none");
            let log = JsonRpcNotification::new(
                "plugin_notification",
                serde_json::to_value(PluginNotification::Log {
                    level: "info".to_owned(),
                    message: format!("mock-start listen={effective_addr} upstream={upstream}"),
                })
                .expect("log notification should serialise"),
            );
            write_json_line(writer, &log);

            let ready_addr = ready_override.unwrap_or_else(|| effective_addr.to_string());
            let ready = JsonRpcNotification::new(
                "plugin_notification",
                serde_json::to_value(PluginNotification::Ready {
                    listen_addr: ready_addr,
                })
                .expect("ready notification should serialise"),
            );
            write_json_line(writer, &ready);

            JsonRpcResponse::ok(request.id, ok_payload())
        }
        _ => JsonRpcResponse::err(
            request.id,
            JsonRpcError::new(-32602, "invalid start params"),
        ),
    }
}

/// Binds the mock hop's listener. Normally the requested address is
/// bound with an ephemeral fallback (reported via `Ready`) if a
/// parallel test process won the race for the freed port. With a
/// Ready override the fallback cannot heal the race (the reported
/// address is bogus by design), so `retry_requested` retries the
/// requested bind briefly and then fails fast instead.
fn mock_bind_listener(
    requested: SocketAddr,
    bind_ephemeral: bool,
    retry_requested: bool,
) -> io::Result<TcpListener> {
    if bind_ephemeral {
        return TcpListener::bind("127.0.0.1:0");
    }
    if retry_requested {
        let mut result = TcpListener::bind(requested);
        for _ in 0..20 {
            if result.is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
            result = TcpListener::bind(requested);
        }
        return result;
    }
    TcpListener::bind(requested).or_else(|_| TcpListener::bind("127.0.0.1:0"))
}

/// Spawns the mock hop's accept loop: each accepted connection is
/// relayed to the upstream hop when one was chained, else to the
/// hop's configured target.
fn spawn_mock_relay(listener: TcpListener, upstream: Option<String>, target: Option<String>) {
    thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(client) = incoming else { continue };
            let destination = upstream.clone().or_else(|| target.clone());
            thread::spawn(move || {
                let Some(destination) = destination else {
                    return;
                };
                let Ok(destination_addr): Result<SocketAddr, _> = destination.parse() else {
                    return;
                };
                if let Ok(upstream_stream) = TcpStream::connect(destination_addr) {
                    relay_mock_connection(client, upstream_stream);
                }
            });
        }
    });
}

/// Relays bytes in both directions between a mock hop's client and
/// its destination until either side closes.
fn relay_mock_connection(mut client: TcpStream, mut destination: TcpStream) {
    let mut client_reader = client
        .try_clone()
        .expect("mock relay should clone the client stream");
    let mut destination_writer = destination
        .try_clone()
        .expect("mock relay should clone the destination stream");
    let reverse = thread::spawn(move || {
        let _copied = io::copy(&mut destination, &mut client);
        let _shutdown = client.shutdown(std::net::Shutdown::Write);
    });
    let _copied = io::copy(&mut client_reader, &mut destination_writer);
    let _shutdown = destination_writer.shutdown(std::net::Shutdown::Write);
    let _joined = reverse.join();
}

/// Builds a failed mock response with the given plugin error code
/// and message.
fn mock_error_response(id: u64, code: i32, message: &str) -> JsonRpcResponse {
    JsonRpcResponse::ok(
        id,
        serde_json::to_value(PluginResponse::Err {
            code,
            message: message.to_owned(),
        })
        .expect("error response should serialise"),
    )
}

fn ok_payload() -> serde_json::Value {
    serde_json::to_value(PluginResponse::Ok { payload: None })
        .expect("ok response should serialise")
}

fn write_json_line(writer: &mut impl Write, value: &impl serde::Serialize) {
    let mut line = serde_json::to_string(value).expect("mock plugin output should serialise");
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .expect("mock plugin output should be writable");
    writer.flush().expect("mock plugin output should flush");
}
