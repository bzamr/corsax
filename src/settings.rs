//! Host preferences in `settings.json` and non-destructive legacy migration.

use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::atomic_file::{write_atomic, write_atomic_with_mode};
use crate::mode::RouteMode;
use crate::paths::CorsaxPaths;
use crate::state::PersistedState;

/// What closing the main window does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CloseBehavior {
    /// Hide the window and keep running in the tray.
    #[default]
    HideToTray,
    /// Quit the application and stop any active connection.
    Quit,
}

impl CloseBehavior {
    /// Returns the canonical settings spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HideToTray => "hide_to_tray",
            Self::Quit => "quit",
        }
    }
}

impl Serialize for CloseBehavior {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CloseBehavior {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Ok(match value.as_str() {
            Some("hide_to_tray") => Self::HideToTray,
            Some("quit") => Self::Quit,
            // Older or newer files with an unknown value fall back to the safe default.
            _ => Self::default(),
        })
    }
}

/// Host preferences stored in `<root>/settings.json`.
///
/// Missing fields use defaults and unknown fields are ignored so older and newer
/// settings files both load. Secrets are never stored here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Start hidden in the tray instead of opening the window.
    pub start_minimized: bool,
    /// Connect automatically once startup finishes.
    pub auto_connect: bool,
    /// What the window close button does.
    pub close_behavior: CloseBehavior,
    /// Default routing mode when no active mode is stored.
    #[serde(
        deserialize_with = "deserialize_default_mode",
        serialize_with = "serialize_default_mode"
    )]
    pub default_mode: RouteMode,
    /// Allow switching proxy/TUN while a connection is active.
    pub allow_live_mode_switch: bool,
    /// Reconnect after an unexpected plugin exit.
    pub auto_reconnect: bool,
    /// Optional ping target used by latency checks.
    pub ping_target: Option<String>,
    /// Optional IP endpoint used by address checks.
    pub ip_endpoint: Option<String>,
    /// Opt in to writing `logs/corsax.log`.
    pub disk_logging: bool,
    /// Last plugin selected in the UI.
    pub last_selected_plugin: Option<String>,
    /// Legacy active plugin field retained for `state.json` compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_plugin_id: Option<String>,
    /// Legacy active mode field retained for `state.json` compatibility.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_mode"
    )]
    pub mode: Option<RouteMode>,
}

impl Settings {
    /// Loads settings from `path`, falling back to defaults for missing,
    /// partial, or invalid data.
    #[must_use]
    pub fn load(path: &Path) -> Self {
        load_settings(path)
    }

    /// Atomically writes these settings to `path`.
    ///
    /// # Errors
    ///
    /// Returns a path-based message when a plugin id is unsafe, serialization
    /// fails, or the atomic write fails.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        save_settings(path, self)
    }

    /// Returns the active plugin id, preferring the legacy active field.
    #[must_use]
    pub fn selected_plugin(&self) -> Option<&str> {
        self.selected_plugin_id
            .as_deref()
            .or(self.last_selected_plugin.as_deref())
    }

    /// Returns the active routing mode, falling back to `default_mode`.
    #[must_use]
    pub fn active_mode(&self) -> RouteMode {
        self.mode.unwrap_or(self.default_mode)
    }

    /// Records the last-used plugin and mode in both new and legacy fields.
    pub fn set_last_used(&mut self, plugin_id: Option<String>, mode: RouteMode) {
        self.selected_plugin_id = plugin_id.clone();
        self.last_selected_plugin = plugin_id;
        self.mode = Some(mode);
        self.default_mode = mode;
    }

    fn sanitize(&mut self) {
        if self
            .selected_plugin_id
            .as_deref()
            .is_some_and(|id| !corsax_core::is_safe_plugin_id(id))
        {
            self.selected_plugin_id = None;
        }
        if self
            .last_selected_plugin
            .as_deref()
            .is_some_and(|id| !corsax_core::is_safe_plugin_id(id))
        {
            self.last_selected_plugin = None;
        }
    }

    fn validate(&self) -> Result<(), String> {
        for id in [
            self.selected_plugin_id.as_deref(),
            self.last_selected_plugin.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if !corsax_core::is_safe_plugin_id(id) {
                return Err("refusing to persist an unsafe plugin id".to_owned());
            }
        }
        Ok(())
    }
}

fn parse_mode(value: Option<&str>) -> Option<RouteMode> {
    match value {
        Some("proxy" | "proxy_only" | "proxy-only") => Some(RouteMode::ProxyOnly),
        Some("tun") => Some(RouteMode::Tun),
        _ => None,
    }
}

fn serialize_default_mode<S>(mode: &RouteMode, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(match mode {
        RouteMode::ProxyOnly => "proxy",
        RouteMode::Tun => "tun",
    })
}

fn deserialize_default_mode<'de, D>(deserializer: D) -> Result<RouteMode, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(parse_mode(value.as_str()).unwrap_or_default())
}

fn deserialize_optional_mode<'de, D>(deserializer: D) -> Result<Option<RouteMode>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(parse_mode(value.as_str()))
}

impl From<&PersistedState> for Settings {
    fn from(state: &PersistedState) -> Self {
        let plugin_id = state.selected_plugin_id().map(str::to_owned);
        let mode = state.mode();
        Self {
            selected_plugin_id: plugin_id.clone(),
            last_selected_plugin: plugin_id,
            default_mode: mode,
            mode: Some(mode),
            ..Self::default()
        }
    }
}

impl From<PersistedState> for Settings {
    fn from(state: PersistedState) -> Self {
        Self::from(&state)
    }
}

impl From<&Settings> for PersistedState {
    fn from(settings: &Settings) -> Self {
        Self::new(
            settings.selected_plugin().map(str::to_owned),
            settings.active_mode(),
        )
    }
}

impl From<Settings> for PersistedState {
    fn from(settings: Settings) -> Self {
        Self::from(&settings)
    }
}

/// Loads settings, falling back to defaults for missing or unreadable data.
///
/// The file contents are never included in logs or errors so a corrupt or
/// foreign file cannot leak sensitive values.
#[must_use]
pub fn load_settings(path: &Path) -> Settings {
    let Ok(bytes) = fs::read(path) else {
        return Settings::default();
    };
    let Ok(mut settings) = serde_json::from_slice::<Settings>(&bytes) else {
        return Settings::default();
    };
    settings.sanitize();
    settings
}

/// Atomically persists settings to `path`.
///
/// # Errors
///
/// Returns a path-based message when a plugin id is unsafe, serialization fails,
/// or the atomic write fails; the settings values are never included.
pub fn save_settings(path: &Path, settings: &Settings) -> Result<(), String> {
    settings.validate()?;
    let bytes = serde_json::to_vec_pretty(settings)
        .map_err(|error| format!("failed to serialize settings: {error}"))?;
    write_atomic(path, &bytes, "settings")
}

/// Result of a non-destructive legacy layout migration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationReport {
    /// Whether `settings.json` was created from `state.json`.
    pub settings_migrated: bool,
    /// Plugin ids whose legacy config was copied to `data/<id>/config.json`.
    pub migrated_configs: Vec<String>,
}

impl MigrationReport {
    /// Returns true when migration created or copied anything.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.settings_migrated || !self.migrated_configs.is_empty()
    }
}

/// Migrates the legacy layout into the current one without overwriting or
/// deleting existing data.
///
/// - If `settings.json` is absent and `state.json` exists, writes
///   `settings.json` atomically and keeps `state.json` as a backup.
/// - For each safe plugin id with `plugins/<id>/config.json` and no
///   `data/<id>/config.json`, copies the config into `data/<id>/config.json`
///   and leaves the legacy file untouched.
///
/// # Errors
///
/// Returns a path-based message when a legacy file cannot be read or the atomic
/// write fails. Existing files are never overwritten.
pub fn migrate_legacy_layout(paths: &CorsaxPaths) -> Result<MigrationReport, String> {
    let mut report = MigrationReport::default();
    migrate_settings(paths, &mut report)?;
    migrate_plugin_configs(paths, &mut report)?;
    Ok(report)
}

fn migrate_settings(paths: &CorsaxPaths, report: &mut MigrationReport) -> Result<(), String> {
    let settings_path = paths.settings_file();
    let legacy_path = paths.legacy_state_file();
    if path_present(&settings_path) || !path_present(&legacy_path) {
        return Ok(());
    }
    let legacy = crate::state::load_state(&legacy_path);
    let settings = Settings::from(&legacy);
    // Re-check immediately before writing so an existing settings file is never
    // replaced even if another actor created it after the first check.
    if path_present(&settings_path) {
        return Ok(());
    }
    save_settings(&settings_path, &settings)?;
    report.settings_migrated = true;
    Ok(())
}

fn migrate_plugin_configs(paths: &CorsaxPaths, report: &mut MigrationReport) -> Result<(), String> {
    let entries = match fs::read_dir(&paths.plugins_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "failed to read legacy plugins directory {}: {error}",
                paths.plugins_dir.display()
            ));
        }
    };
    let mut plugin_ids = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!(
                "failed to read legacy plugins directory entry in {}: {error}",
                paths.plugins_dir.display()
            )
        })?;
        let file_type = entry.file_type().map_err(|error| {
            format!(
                "failed to inspect legacy plugin entry {}: {error}",
                entry.path().display()
            )
        })?;
        if !file_type.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(plugin_id) = name.to_str() else {
            continue;
        };
        if !corsax_core::is_safe_plugin_id(plugin_id) {
            continue;
        }
        plugin_ids.push(plugin_id.to_owned());
    }
    plugin_ids.sort();

    for plugin_id in plugin_ids {
        let legacy_config = paths.legacy_plugin_config_file(&plugin_id);
        let metadata = match fs::symlink_metadata(&legacy_config) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!(
                    "failed to inspect legacy plugin config {}: {error}",
                    legacy_config.display()
                ));
            }
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            continue;
        }
        let target = paths.plugin_config_file(&plugin_id);
        if path_present(&target) {
            continue;
        }
        let bytes = fs::read(&legacy_config).map_err(|error| {
            format!(
                "failed to read legacy plugin config {}: {error}",
                legacy_config.display()
            )
        })?;
        let mode = file_mode(&metadata);
        write_atomic_with_mode(&target, &bytes, "config", mode)?;
        report.migrated_configs.push(plugin_id);
    }
    Ok(())
}

fn path_present(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        // Be conservative: if the path cannot be inspected, never overwrite it.
        Err(_) => true,
    }
}

#[cfg(unix)]
fn file_mode(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;

    metadata.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn file_mode(_metadata: &fs::Metadata) -> u32 {
    crate::atomic_file::PRIVATE_FILE_MODE
}

#[cfg(test)]
mod tests {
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
        assert_eq!(settings.last_selected_plugin, None);
        assert_eq!(settings.selected_plugin(), None);
        assert_eq!(settings.active_mode(), RouteMode::ProxyOnly);

        let value = serde_json::to_value(&settings).expect("serialize defaults");
        assert_eq!(value["close_behavior"], "hide_to_tray");
        assert_eq!(value["default_mode"], "proxy");
        assert_eq!(value["start_minimized"], false);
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

        let value: Value = serde_json::from_slice(&fs::read(&path).expect("read settings"))
            .expect("settings JSON");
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
        fs::create_dir_all(kept_target.parent().expect("kept data dir"))
            .expect("create kept data dir");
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
                "last_selected_plugin": "io.example.vpn"
            })
        );
        let round_trip: Settings = serde_json::from_value(value).expect("deserialize settings");
        assert_eq!(round_trip, settings);
    }
}
