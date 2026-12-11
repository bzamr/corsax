//! Public-API integration tests for `corsax-core`.
//!
//! The `TrustStore` tests build real signed `.cxp` zip archives in memory.
//! The orchestrator test re-executes this test binary as a mock plugin
//! process (selected by environment variable, see `run_mock_plugin`).

use std::env;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Cursor, Write};
use std::net::SocketAddr;
use std::process;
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

/// Builds the command that re-executes this test binary as a mock plugin.
fn mock_command() -> HopCommand {
    let mut command = HopCommand::new(env::current_exe().expect("test binary path"));
    command.args = vec![
        OsString::from("--exact"),
        OsString::from("orchestrator_chains_hops_forwards_logs_and_stops"),
        OsString::from("--nocapture"),
        OsString::from("--test-threads=1"),
    ];
    command.env = vec![(OsString::from(MOCK_PLUGIN_ENV), OsString::from("1"))];
    command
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

        let response = handle_mock_request(&request, &mut writer);
        write_json_line(&mut writer, &response);
        if request.method == "stop" {
            break;
        }
    }

    process::exit(0);
}

fn handle_mock_request(request: &JsonRpcRequest, writer: &mut impl Write) -> JsonRpcResponse {
    match request.method.as_str() {
        "initialize" | "health_check" | "stop" => JsonRpcResponse::ok(request.id, ok_payload()),
        "start" => match serde_json::from_value::<PluginRequest>(request.params.clone()) {
            Ok(PluginRequest::Start {
                socks_listen_addr,
                upstream_socks_addr,
                ..
            }) => {
                let upstream = upstream_socks_addr.as_deref().unwrap_or("none");
                let log = JsonRpcNotification::new(
                    "plugin_notification",
                    serde_json::to_value(PluginNotification::Log {
                        level: "info".to_owned(),
                        message: format!(
                            "mock-start listen={socks_listen_addr} upstream={upstream}"
                        ),
                    })
                    .expect("log notification should serialise"),
                );
                write_json_line(writer, &log);

                let ready = JsonRpcNotification::new(
                    "plugin_notification",
                    serde_json::to_value(PluginNotification::Ready {
                        listen_addr: socks_listen_addr,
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
        },
        _ => JsonRpcResponse::err(request.id, JsonRpcError::new(-32601, "unknown method")),
    }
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
