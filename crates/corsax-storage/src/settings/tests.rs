use std::env;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;

use super::*;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "corsax-settings-test-{}-{index}",
            std::process::id()
        ));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale settings test dir");
        }
        fs::create_dir_all(&path).expect("create settings test dir");
        Self(path)
    }

    fn paths(&self) -> CorsaxPaths {
        CorsaxPaths::new(self.0.join(".corsax"))
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn defaults_match_the_documented_preferences() {
    let settings = Settings::default();
    assert!(!settings.start_minimized);
    assert!(!settings.auto_connect);
    assert_eq!(settings.close_behavior, CloseBehavior::HideToTray);
    assert_eq!(settings.default_mode, RouteMode::ProxyOnly);
    assert!(!settings.allow_live_mode_switch);
    assert!(!settings.auto_reconnect);
    assert_eq!(settings.ping_target, None);
    assert_eq!(settings.ip_endpoint, None);
    assert!(!settings.disk_logging);
    assert_eq!(settings.theme, ThemePreference::Gruvbox);
    assert_eq!(settings.appearance, AppearancePreference::Dark);
    assert_eq!(settings.last_selected_plugin, None);
    assert_eq!(settings.selected_plugin(), None);
    assert_eq!(settings.active_mode(), RouteMode::ProxyOnly);

    let value = serde_json::to_value(&settings).expect("serialize defaults");
    assert_eq!(value["close_behavior"], "hide_to_tray");
    assert_eq!(value["default_mode"], "proxy");
    assert_eq!(value["start_minimized"], false);
    assert_eq!(value["theme"], "gruvbox");
    assert_eq!(value["appearance"], "dark");
}

#[test]
fn settings_round_trip_atomically() {
    let temp = TestDir::new();
    let path = temp.0.join("nested").join("settings.json");
    assert_eq!(Settings::load(&path), Settings::default());

    let mut expected = Settings {
        start_minimized: true,
        auto_connect: true,
        close_behavior: CloseBehavior::Quit,
        default_mode: RouteMode::Tun,
        allow_live_mode_switch: true,
        auto_reconnect: true,
        ping_target: Some("1.1.1.1".to_owned()),
        ip_endpoint: Some("https://example.test/ip".to_owned()),
        disk_logging: true,
        ..Settings::default()
    };
    expected.set_last_used(Some("io.example.vpn".to_owned()), RouteMode::Tun);
    expected.save(&path).expect("save settings");
    assert_eq!(Settings::load(&path), expected);

    let value: Value =
        serde_json::from_slice(&fs::read(&path).expect("read settings")).expect("settings JSON");
    assert_eq!(value["default_mode"], "tun");
    assert_eq!(value["close_behavior"], "quit");
    assert_eq!(value["last_selected_plugin"], "io.example.vpn");
    assert_eq!(value["selected_plugin_id"], "io.example.vpn");
    assert_eq!(value["mode"], "tun");

    let entries = fs::read_dir(path.parent().expect("settings parent"))
        .expect("read settings parent")
        .count();
    assert_eq!(entries, 1, "atomic write must not leave temporary files");
}

#[test]
fn partial_unknown_and_legacy_json_loads_with_defaults() {
    let temp = TestDir::new();
    let path = temp.0.join("settings.json");

    fs::write(
        &path,
        r#"{
            "start_minimized": true,
            "close_behavior": "quit",
            "ping_target": "8.8.8.8",
            "future_field": {"ignored": true},
            "unknown_enum": 42
        }"#,
    )
    .expect("write partial settings");
    let settings = Settings::load(&path);
    assert!(settings.start_minimized);
    assert_eq!(settings.close_behavior, CloseBehavior::Quit);
    assert_eq!(settings.ping_target.as_deref(), Some("8.8.8.8"));
    assert!(!settings.auto_connect);
    assert_eq!(settings.default_mode, RouteMode::ProxyOnly);
    assert_eq!(settings.active_mode(), RouteMode::ProxyOnly);

    fs::write(
        &path,
        r#"{"selected_plugin_id":"io.example.vpn","mode":"tun"}"#,
    )
    .expect("write legacy-shaped settings");
    let settings = Settings::load(&path);
    assert_eq!(settings.selected_plugin(), Some("io.example.vpn"));
    assert_eq!(settings.active_mode(), RouteMode::Tun);

    fs::write(
        &path,
        r#"{"default_mode":"proxy_only","close_behavior":"unknown","last_selected_plugin":"bad:id"}"#,
    )
    .expect("write tolerant settings");
    let settings = Settings::load(&path);
    assert_eq!(settings.default_mode, RouteMode::ProxyOnly);
    assert_eq!(settings.close_behavior, CloseBehavior::HideToTray);
    assert_eq!(settings.last_selected_plugin, None);

    fs::write(&path, "not json").expect("write corrupt settings");
    assert_eq!(Settings::load(&path), Settings::default());
}

#[test]
fn migration_copies_legacy_state_and_configs_without_touching_originals() {
    let temp = TestDir::new();
    let paths = temp.paths();
    fs::create_dir_all(&paths.plugins_dir).expect("create legacy plugins dir");

    let state_path = paths.legacy_state_file();
    let legacy_state = br#"{"selected_plugin_id":"io.example.vpn","mode":"tun"}"#;
    fs::write(&state_path, legacy_state).expect("write legacy state");

    let migrated_id = "io.example.vpn";
    let kept_id = "io.example.kept";
    let migrated_legacy = paths.legacy_plugin_config_file(migrated_id);
    fs::create_dir_all(migrated_legacy.parent().expect("legacy plugin dir"))
        .expect("create legacy plugin dir");
    let legacy_config_bytes = br#"{"region":"eu"}"#;
    fs::write(&migrated_legacy, legacy_config_bytes).expect("write legacy config");

    let kept_legacy = paths.legacy_plugin_config_file(kept_id);
    fs::create_dir_all(kept_legacy.parent().expect("kept plugin dir"))
        .expect("create kept plugin dir");
    fs::write(&kept_legacy, br#"{"from":"legacy"}"#).expect("write kept legacy config");
    let kept_target = paths.plugin_config_file(kept_id);
    fs::create_dir_all(kept_target.parent().expect("kept data dir")).expect("create kept data dir");
    let kept_target_bytes = br#"{"from":"data"}"#;
    fs::write(&kept_target, kept_target_bytes).expect("write existing data config");

    let report = migrate_legacy_layout(&paths).expect("migrate legacy layout");
    assert!(report.settings_migrated);
    assert_eq!(report.migrated_configs, vec![migrated_id.to_owned()]);
    assert!(report.changed());

    // Original legacy files remain untouched.
    assert_eq!(
        fs::read(&state_path).expect("read legacy state"),
        legacy_state
    );
    assert_eq!(
        fs::read(&migrated_legacy).expect("read legacy config"),
        legacy_config_bytes
    );

    let settings = Settings::load(&paths.settings_file());
    assert_eq!(settings.selected_plugin(), Some(migrated_id));
    assert_eq!(settings.active_mode(), RouteMode::Tun);
    assert_eq!(settings.default_mode, RouteMode::Tun);

    let migrated_target = paths.plugin_config_file(migrated_id);
    assert_eq!(
        fs::read(&migrated_target).expect("read migrated config"),
        legacy_config_bytes
    );
    // Existing data config is never overwritten.
    assert_eq!(
        fs::read(&kept_target).expect("read kept data config"),
        kept_target_bytes
    );
    // The copied config exists in the new layout only once.
    assert_eq!(
        fs::read(&migrated_target).expect("read migrated config again"),
        legacy_config_bytes
    );

    let second = migrate_legacy_layout(&paths).expect("idempotent migration");
    assert!(!second.changed());
    assert_eq!(
        fs::read(&migrated_legacy).expect("legacy config still intact"),
        legacy_config_bytes
    );
}

#[test]
fn migration_never_overwrites_existing_settings() {
    let temp = TestDir::new();
    let paths = temp.paths();
    fs::create_dir_all(&paths.root).expect("create root");
    fs::write(
        paths.legacy_state_file(),
        r#"{"selected_plugin_id":"io.example.legacy","mode":"tun"}"#,
    )
    .expect("write legacy state");
    let settings_bytes = b"{\"start_minimized\":true}";
    fs::write(paths.settings_file(), settings_bytes).expect("write existing settings");

    let report = migrate_legacy_layout(&paths).expect("migrate with existing settings");
    assert!(!report.settings_migrated);
    assert_eq!(
        fs::read(paths.settings_file()).expect("read existing settings"),
        settings_bytes
    );
    let settings = Settings::load(&paths.settings_file());
    assert!(settings.start_minimized);
    assert_eq!(settings.selected_plugin(), None);
    // Legacy backup is still untouched.
    let legacy_state = paths.legacy_state_file();
    assert!(legacy_state.exists());
    assert_eq!(
        fs::read(&legacy_state).expect("read legacy state"),
        br#"{"selected_plugin_id":"io.example.legacy","mode":"tun"}"#
    );
}

#[test]
fn persisted_state_conversion_round_trips_selection_and_mode() {
    let state = PersistedState::new(Some("io.example.vpn".to_owned()), RouteMode::Tun);
    let settings = Settings::from(&state);
    assert_eq!(
        settings.last_selected_plugin.as_deref(),
        Some("io.example.vpn")
    );
    assert_eq!(
        settings.selected_plugin_id.as_deref(),
        Some("io.example.vpn")
    );
    assert_eq!(settings.default_mode, RouteMode::Tun);
    assert_eq!(settings.mode, Some(RouteMode::Tun));
    assert_eq!(PersistedState::from(&settings), state);
}

#[test]
fn json_shape_without_legacy_fields_uses_new_names() {
    let settings = Settings {
        last_selected_plugin: Some("io.example.vpn".to_owned()),
        default_mode: RouteMode::Tun,
        ..Settings::default()
    };
    let value: Value =
        serde_json::from_str(&serde_json::to_string(&settings).expect("serialize settings"))
            .expect("parse settings");
    assert_eq!(
        value,
        json!({
            "start_minimized": false,
            "auto_connect": false,
            "close_behavior": "hide_to_tray",
            "default_mode": "tun",
            "allow_live_mode_switch": false,
            "auto_reconnect": false,
            "ping_target": null,
            "ip_endpoint": null,
            "disk_logging": false,
            "theme": "gruvbox",
            "appearance": "dark",
            "last_selected_plugin": "io.example.vpn"
        })
    );
    let round_trip: Settings = serde_json::from_value(value).expect("deserialize settings");
    assert_eq!(round_trip, settings);
}
