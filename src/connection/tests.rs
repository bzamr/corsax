use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;

use serde_json::Map;

use corsax_storage::logging::LogService;

use crate::lifecycle::ReconnectPolicy;
use crate::netd::ConnectionError;

use super::commands::{handle_command, send_status};
use super::platform::persist_last_used;
use std::env;
use std::fs;
use std::time::{Duration, Instant};

use super::*;

#[test]
fn test_network_constructor_quits_cleanly_without_a_plugin() {
    let mut worker = WorkerHandle::spawn_with_test_network(
        None,
        Map::new(),
        RouteMode::ProxyOnly,
        PathBuf::from("/tmp/corsax-unused-test-netd.sock"),
        None,
    );
    worker.send(Command::Quit).expect("send quit");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut quit_complete = false;
    while !quit_complete && Instant::now() < deadline {
        quit_complete = worker
            .drain_events()
            .iter()
            .any(|event| matches!(event, WorkerEvent::QuitComplete));
        if !quit_complete {
            thread::sleep(Duration::from_millis(10));
        }
    }
    assert!(quit_complete, "worker did not report quit completion");
    worker.join();
}

#[test]
fn worker_telemetry_publishes_stats_and_resets_on_disconnect() {
    let shared = TelemetryHandle::new();
    let mut telemetry = WorkerTelemetry::new(shared.clone());
    let counters = TrafficCounters::new();
    let details = ConnectionDetails {
        socks5_addr: "127.0.0.1:1080".to_owned(),
        protocol_name: Some("WireGuard".to_owned()),
        plugin_name: Some("Example Plugin".to_owned()),
        counters: counters.clone(),
    };
    let started = Instant::now();
    telemetry.on_connected(&details, started);
    counters.add_rx(2048);
    counters.add_tx(1024);
    telemetry.sample_if_due(started + Duration::from_secs(1));

    let connected = shared.snapshot();
    assert!(connected.connected);
    assert_eq!(connected.stats.rx_bytes, 2048);
    assert_eq!(connected.stats.tx_bytes, 1024);
    assert_eq!(connected.stats.rx_bps, 2048);
    assert_eq!(connected.stats.tx_bps, 1024);
    assert_eq!(connected.protocol_label, "WireGuard");
    assert_eq!(
        connected.socks5_addr,
        Some("127.0.0.1:1080".parse().expect("valid SOCKS5 address"))
    );

    telemetry.on_disconnected();
    let disconnected = shared.snapshot();
    assert!(!disconnected.connected);
    assert_eq!(
        disconnected.stats,
        corsax_telemetry::SessionStats::default()
    );
    assert_eq!(disconnected.socks5_addr, None);
    assert_eq!(disconnected.protocol_label, "WireGuard");
}

#[test]
fn status_event_preserves_netd_connection_kind() {
    let (events, receiver) = mpsc::channel();
    let error = ConnectionError::netd_connect(
        std::path::Path::new("/tmp/missing-netd.sock"),
        std::io::Error::new(std::io::ErrorKind::NotFound, "missing"),
    );
    send_status(&events, ConnectionStatus::Error, Some(error));

    let event = receiver.try_recv().expect("status event");
    match event {
        WorkerEvent::Status {
            detail,
            netd_connection,
            ..
        } => {
            assert!(
                detail
                    .expect("error detail")
                    .contains("corsax-netd is not running")
            );
            let structured = netd_connection.expect("structured netd error");
            assert_eq!(structured.kind, std::io::ErrorKind::NotFound);
            assert!(structured.is_unavailable());
        }
        WorkerEvent::QuitComplete
        | WorkerEvent::PluginSettings(_)
        | WorkerEvent::Locations { .. } => {
            panic!("expected an error status")
        }
    }
}

#[test]
fn explicit_overrides_reject_setting_commands() {
    let (events, _events_receiver) = mpsc::channel();
    let mut settings = WorkerSettings::from_options(WorkerOptions {
        plugin_path: None,
        config: None,
        mode: RouteMode::ProxyOnly,
        netd_socket: None,
        state_path: None,
        settings_path: None,
        discovery_root: None,
        selected_plugin_id: None,
        selected_location: None,
        secret_store: std::sync::Arc::new(corsax_storage::secret_store::MemorySecretStore::new()),
        plugin_override: Some(PathBuf::from("/tmp/development-plugin")),
        mode_override: Some(RouteMode::Tun),
        logs: LogService::disabled(),
    });
    let mut state = WorkerState::new(ReconnectPolicy::standard());

    assert!(!handle_command(
        Command::SetMode(RouteMode::ProxyOnly),
        &mut settings,
        &mut state,
        &events,
    ));
    assert_eq!(settings.effective_mode(), RouteMode::Tun);
    assert!(!handle_command(
        Command::SelectPlugin {
            plugin_id: "io.example.other".to_owned(),
            plugin_path: PathBuf::from("/tmp/other-plugin"),
        },
        &mut settings,
        &mut state,
        &events,
    ));
    assert_eq!(settings.plugin_path, None);
    assert_eq!(
        settings.plugin_override,
        Some(PathBuf::from("/tmp/development-plugin"))
    );
}

#[test]
fn clear_plugin_command_clears_selection() {
    let (tx, _rx) = mpsc::channel();
    let mut settings = WorkerSettings::from_options(WorkerOptions {
        plugin_path: Some(PathBuf::from("/tmp/plugin")),
        config: None,
        mode: RouteMode::ProxyOnly,
        netd_socket: None,
        state_path: None,
        settings_path: None,
        discovery_root: None,
        selected_plugin_id: Some("io.example.plugin".to_owned()),
        selected_location: None,
        secret_store: std::sync::Arc::new(corsax_storage::secret_store::MemorySecretStore::new()),
        plugin_override: None,
        mode_override: None,
        logs: LogService::disabled(),
    });
    let mut state = WorkerState::new(ReconnectPolicy::standard());
    assert!(!handle_command(
        Command::ClearPlugin,
        &mut settings,
        &mut state,
        &tx,
    ));
    assert_eq!(settings.plugin_path, None);
    assert_eq!(settings.selected_plugin_id, None);
}

#[test]
fn persist_last_used_writes_settings_json_and_preserves_preferences() {
    let dir = env::temp_dir().join(format!(
        "corsax-worker-settings-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create settings test dir");
    let settings_path = dir.join("settings.json");
    let state_path = dir.join("state.json");
    let initial = corsax_storage::settings::Settings {
        auto_connect: true,
        ping_target: Some("1.1.1.1".to_owned()),
        ..corsax_storage::settings::Settings::default()
    };
    corsax_storage::settings::save_settings(&settings_path, &initial)
        .expect("write initial settings");

    let mut settings = WorkerSettings::from_options(WorkerOptions {
        plugin_path: None,
        config: None,
        mode: RouteMode::ProxyOnly,
        netd_socket: None,
        state_path: Some(state_path.clone()),
        settings_path: Some(settings_path.clone()),
        discovery_root: None,
        selected_plugin_id: None,
        selected_location: None,
        secret_store: std::sync::Arc::new(corsax_storage::secret_store::MemorySecretStore::new()),
        plugin_override: None,
        mode_override: None,
        logs: LogService::disabled(),
    });
    settings.selected_plugin_id = Some("io.example.vpn".to_owned());
    settings.mode = RouteMode::Tun;
    persist_last_used(&settings);

    let loaded = corsax_storage::settings::load_settings(&settings_path);
    assert!(
        loaded.auto_connect,
        "unrelated preferences must be preserved"
    );
    assert_eq!(loaded.ping_target.as_deref(), Some("1.1.1.1"));
    assert_eq!(loaded.selected_plugin(), Some("io.example.vpn"));
    assert_eq!(loaded.active_mode(), RouteMode::Tun);
    assert!(
        !state_path.exists(),
        "legacy state.json must not be written when settings.json is configured"
    );
    let _ = fs::remove_dir_all(&dir);
}
