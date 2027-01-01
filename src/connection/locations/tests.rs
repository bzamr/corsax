use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use corsax_core::GetSchemasResult;
use corsax_storage::locations::LocationSelection;
use corsax_storage::logging::LogService;
use corsax_storage::mode::RouteMode;
use corsax_storage::secret_store::{MemorySecretStore, SecretStore};
use serde_json::{Map, Value, json};

use super::super::{WorkerOptions, WorkerSettings};
use super::start_params;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "corsax-start-params-test-{}-{index}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create start params test dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create test parent");
    }
    fs::write(path, contents).expect("write test file");
}

fn object(value: Value) -> Map<String, Value> {
    value.as_object().expect("JSON object").clone()
}

fn settings(
    root: &Path,
    plugin_id: &str,
    config: Option<Map<String, Value>>,
    selected_location: Option<LocationSelection>,
    secret_store: Arc<MemorySecretStore>,
) -> WorkerSettings {
    WorkerSettings::from_options(WorkerOptions {
        plugin_path: None,
        config,
        mode: RouteMode::ProxyOnly,
        netd_socket: None,
        state_path: None,
        settings_path: Some(root.join("settings.json")),
        discovery_root: None,
        selected_plugin_id: Some(plugin_id.to_owned()),
        selected_location,
        secret_store,
        plugin_override: None,
        mode_override: None,
        logs: LogService::disabled(),
    })
}

fn schema() -> GetSchemasResult {
    let schema = json!({
        "type": "object",
        "properties": {
            "ovpn_profiles": {"type": "array"},
            "dns_servers": {"type": "array"},
            "username": {"type": "string", "x-corsax-secret": true},
            "password": {"type": "string", "x-corsax-secret": true}
        }
    });
    GetSchemasResult {
        config_schema: Some(object(schema)),
        ui_schema: None,
    }
}

#[test]
fn start_params_loads_config_secrets_files_dir_and_location() {
    let temp = TestDir::new();
    let plugin_id = "io.corsax.openvpn";
    let plugin_dir = temp.path().join("plugin");
    fs::create_dir_all(&plugin_dir).expect("create plugin dir");
    write_file(
        &temp.path().join("data").join(plugin_id).join("config.json"),
        r#"{"ovpn_profiles":["work.ovpn"],"dns_servers":["1.1.1.1"]}"#,
    );

    let secret_store = Arc::new(MemorySecretStore::new());
    secret_store
        .set(plugin_id, "username", "alice")
        .expect("store username");
    secret_store
        .set(plugin_id, "password", "s3cret")
        .expect("store password");
    secret_store
        .set(plugin_id, "not_in_schema", "do-not-send")
        .expect("store unrelated secret");
    let settings = settings(
        temp.path(),
        plugin_id,
        None,
        Some(LocationSelection::new(plugin_id, "work.ovpn")),
        secret_store,
    );

    let params = start_params(&settings, plugin_id, &plugin_dir, schema())
        .expect("build schema-based start params");

    assert_eq!(
        params.config,
        object(json!({
            "ovpn_profiles": ["work.ovpn"],
            "dns_servers": ["1.1.1.1"]
        })),
        "config must come from the plugin data config"
    );
    assert_eq!(
        params.secrets,
        object(json!({"username": "alice", "password": "s3cret"})),
        "only schema-marked secrets belong in the in-memory payload"
    );
    let expected_files_dir = temp
        .path()
        .join("data")
        .join(plugin_id)
        .join("files")
        .to_string_lossy()
        .into_owned();
    assert_eq!(params.files_dir, Some(expected_files_dir));
    assert_eq!(params.location_id.as_deref(), Some("work.ovpn"));
}

#[test]
fn start_params_without_schema_preserves_legacy_config() {
    let temp = TestDir::new();
    let plugin_id = "io.example.legacy";
    let plugin_dir = temp.path().join("plugin");
    write_file(
        &plugin_dir.join("config.json"),
        r#"{"ovpn_path":"/tmp/legacy.ovpn"}"#,
    );
    let settings = settings(
        temp.path(),
        plugin_id,
        None,
        Some(LocationSelection::new("io.example.other", "other-profile")),
        Arc::new(MemorySecretStore::new()),
    );

    let params = start_params(
        &settings,
        plugin_id,
        &plugin_dir,
        GetSchemasResult::default(),
    )
    .expect("build legacy start params");

    assert_eq!(
        params.config,
        object(json!({"ovpn_path": "/tmp/legacy.ovpn"})),
        "legacy plugin-folder config must still be used"
    );
    assert!(params.secrets.is_empty(), "no schema means no secrets");
    let expected_files_dir = temp
        .path()
        .join("data")
        .join(plugin_id)
        .join("files")
        .to_string_lossy()
        .into_owned();
    assert_eq!(params.files_dir, Some(expected_files_dir));
    assert_eq!(
        params.location_id, None,
        "a location selected for another plugin must be ignored"
    );
}
