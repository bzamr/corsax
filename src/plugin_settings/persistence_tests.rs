use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use corsax_core::ConfigSchema;
use corsax_storage::paths::CorsaxPaths;
use corsax_storage::secret_store::{MemorySecretStore, SecretStore};
use serde_json::{Map, Value, json};

use super::*;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "corsax-plugin-persistence-test-{}-{index}",
            std::process::id()
        ));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale persistence test dir");
        }
        fs::create_dir_all(&path).expect("create persistence test dir");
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

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create test parent");
    }
    fs::write(path, contents).expect("write test file");
}

fn action_schema() -> ConfigSchema {
    ConfigSchema::from_value(json!({
        "type": "object",
        "properties": {
            "region": {"type": "string"},
            "mode": {"type": "string"},
            "token": {"type": "string", "x-corsax-secret": true},
            "password": {"type": "string", "x-corsax-secret": true}
        },
        "required": ["region"]
    }))
    .expect("action schema")
}

fn saved_config() -> Map<String, Value> {
    json!({"region":"eu","mode":"basic"})
        .as_object()
        .expect("object")
        .clone()
}

fn read_config(paths: &CorsaxPaths, plugin_id: &str) -> Value {
    serde_json::from_slice(
        &fs::read(paths.plugin_config_file(plugin_id)).expect("read saved config"),
    )
    .expect("parse saved config")
}

#[test]
fn action_updates_persist_only_returned_fields() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.action";
    let schema = action_schema();
    let secrets = MemorySecretStore::new();
    secrets
        .set(plugin_id, "token", "old-token")
        .expect("seed token");
    secrets
        .set(plugin_id, "password", "keep-password")
        .expect("seed password");
    let saved_secrets = secrets
        .load_secrets(plugin_id, &["token", "password"])
        .expect("load secrets");
    let mut draft = Draft::new(&schema, saved_config(), saved_secrets);
    draft
        .set_value(&schema, "mode", Value::String("advanced".to_owned()))
        .expect("edit unrelated field");
    draft
        .set_secret(&schema, "password", Some("typed-password".to_owned()))
        .expect("edit unrelated secret");
    let updates = json!({"region":"us","token":"new-token"})
        .as_object()
        .expect("object")
        .clone();

    let saved = save_action_updates(&paths, plugin_id, &schema, draft, &updates, &secrets)
        .expect("persist action updates");

    assert_eq!(
        read_config(&paths, plugin_id),
        json!({"region":"us","mode":"basic"})
    );
    assert_eq!(
        secrets.get(plugin_id, "token").expect("read token"),
        Some("new-token".to_owned())
    );
    assert_eq!(
        secrets.get(plugin_id, "password").expect("read password"),
        Some("keep-password".to_owned())
    );
    assert_eq!(
        saved.value("mode"),
        Some(&Value::String("advanced".to_owned()))
    );
    assert_eq!(saved.secret_string("password"), Some("typed-password"));
    assert_eq!(saved.secret_edit("password"), Some(SecretEditKind::Typed));
    assert_eq!(saved.secret_edit("token"), None);
    assert!(saved.is_dirty(&schema));
}

#[test]
fn manual_save_preserves_untouched_secrets_and_honors_clear() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.secrets";
    let schema = action_schema();
    let secrets = MemorySecretStore::new();
    secrets
        .set(plugin_id, "token", "old-token")
        .expect("seed token");
    secrets
        .set(plugin_id, "password", "keep-password")
        .expect("seed password");
    let saved_secrets = secrets
        .load_secrets(plugin_id, &["token", "password"])
        .expect("load secrets");
    let mut draft = Draft::new(&schema, saved_config(), saved_secrets);
    draft
        .set_value(&schema, "region", Value::String("us".to_owned()))
        .expect("edit region");

    let saved = save_draft(
        &paths,
        plugin_id,
        &schema,
        draft,
        &BTreeMap::new(),
        &secrets,
    )
    .expect("save unrelated field");
    assert_eq!(
        secrets.get(plugin_id, "token").expect("read token"),
        Some("old-token".to_owned())
    );
    assert_eq!(
        secrets.get(plugin_id, "password").expect("read password"),
        Some("keep-password".to_owned())
    );

    let mut cleared = saved;
    cleared.clear_secret(&schema, "token").expect("clear token");
    save_draft(
        &paths,
        plugin_id,
        &schema,
        cleared,
        &BTreeMap::new(),
        &secrets,
    )
    .expect("save cleared secret");
    assert_eq!(
        secrets.get(plugin_id, "token").expect("read cleared token"),
        None
    );
    assert_eq!(
        secrets.get(plugin_id, "password").expect("read password"),
        Some("keep-password".to_owned())
    );
}

#[test]
fn invalid_action_updates_do_not_write_state() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.invalid";
    let schema = action_schema();
    let secrets = MemorySecretStore::new();
    secrets
        .set(plugin_id, "token", "old-token")
        .expect("seed token");
    let saved_secrets = secrets
        .load_secrets(plugin_id, &["token"])
        .expect("load secrets");
    let draft = Draft::new(&schema, saved_config(), saved_secrets);
    let updates = json!({"region":42}).as_object().expect("object").clone();

    let error = save_action_updates(&paths, plugin_id, &schema, draft, &updates, &secrets)
        .expect_err("invalid update must fail");
    assert!(error.contains("config schema"), "{error}");
    assert!(!paths.plugin_config_file(plugin_id).exists());
    assert_eq!(
        secrets.get(plugin_id, "token").expect("read token"),
        Some("old-token".to_owned())
    );
}

#[test]
fn file_replacement_removes_previous_copy() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.replace";
    let schema = ConfigSchema::from_value(json!({
        "type": "object",
        "properties": {"cert": {"type": "string", "x-corsax-file": true}}
    }))
    .expect("file schema");
    let old = paths.plugin_files_dir(plugin_id).join("old.pem");
    write_file(&old, "old");
    let source = temp.0.join("source/new.pem");
    write_file(&source, "new");
    let saved = json!({"cert":"old.pem"})
        .as_object()
        .expect("object")
        .clone();
    let draft = Draft::new(&schema, saved, BTreeMap::new());
    let pending = BTreeMap::from([(
        "cert".to_owned(),
        PendingFileSelection {
            sources: vec![source],
            previous: vec!["old.pem".to_owned()],
            multiple: false,
        },
    )]);

    let saved = save_draft(
        &paths,
        plugin_id,
        &schema,
        draft,
        &pending,
        &MemorySecretStore::new(),
    )
    .expect("replace file");
    assert!(!old.exists());
    assert!(paths.plugin_files_dir(plugin_id).join("new.pem").is_file());
    assert_eq!(
        saved.value("cert"),
        Some(&Value::String("new.pem".to_owned()))
    );
    assert_eq!(read_config(&paths, plugin_id), json!({"cert":"new.pem"}));
}
