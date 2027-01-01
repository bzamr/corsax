use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use corsax_core::{ConfigSchema, InvokeActionResult, UiSchema, parse_ui_schema};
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
            "corsax-plugin-settings-test-{}-{index}",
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

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create test parent");
    }
    fs::write(path, contents).expect("write test file");
}

fn schema() -> ConfigSchema {
    ConfigSchema::from_value(json!({
        "type": "object",
        "properties": {
            "region": {"type": "string", "title": "Region"},
            "mode": {"type": "string"},
            "advanced": {"type": "string"},
            "enabled": {"type": "boolean"},
            "token": {"type": "string", "x-corsax-secret": true}
        },
        "required": ["region"]
    }))
    .expect("test schema")
}

fn saved_config() -> Map<String, Value> {
    json!({"region": "eu", "mode": "basic", "enabled": true})
        .as_object()
        .expect("object")
        .clone()
}

#[test]
fn draft_dirty_reset_and_secret_preservation() {
    let schema = schema();
    let secrets = MemorySecretStore::new();
    secrets
        .set("plugin", "token", "saved-secret")
        .expect("seed secret");
    let saved_secrets = secrets
        .load_secrets("plugin", &["token"])
        .expect("load secrets");
    let mut draft = Draft::new(&schema, saved_config(), saved_secrets);
    assert!(!draft.is_dirty(&schema));
    assert_eq!(draft.secret_string("token"), Some("saved-secret"));

    draft
        .set_value(&schema, "region", Value::String("us".to_owned()))
        .expect("edit region");
    assert!(draft.is_dirty(&schema));
    draft
        .set_secret(&schema, "token", Some("saved-secret".to_owned()))
        .expect("unchanged secret");
    assert_eq!(draft.secret_edit("token"), None);

    draft.reset(&schema);
    assert!(!draft.is_dirty(&schema));
    assert_eq!(draft.value("region"), Some(&Value::String("eu".to_owned())));
    draft.clear_secret(&schema, "token").expect("clear secret");
    assert_eq!(draft.secret_edit("token"), Some(SecretEditKind::Cleared));
    assert_eq!(draft.secret_string("token"), None);
    draft.reset(&schema);
    assert_eq!(draft.secret_string("token"), Some("saved-secret"));
}

#[test]
fn typed_secret_is_distinct_from_saved_secret() {
    let schema = schema();
    let mut draft = Draft::new(&schema, saved_config(), Default::default());
    draft
        .set_secret(&schema, "token", Some("new-secret".to_owned()))
        .expect("type secret");
    assert_eq!(draft.secret_edit("token"), Some(SecretEditKind::Typed));
    assert!(draft.is_dirty(&schema));
    draft
        .set_secret(&schema, "token", None)
        .expect("clear secret");
    assert_eq!(draft.secret_edit("token"), None);
    assert!(!draft.is_dirty(&schema));
}

#[test]
fn rules_re_evaluate_as_draft_changes() {
    let schema = schema();
    let ui_value = json!({
        "type": "VerticalLayout",
        "elements": [
            {"type": "Control", "scope": "#/properties/mode"},
            {
                "type": "Control",
                "scope": "#/properties/advanced",
                "rule": {
                    "effect": "SHOW",
                    "condition": {
                        "scope": "#/properties/mode",
                        "schema": {"const": "advanced"}
                    }
                }
            }
        ]
    });
    let ui = parse_ui_schema(Some(&ui_value), &schema);
    let mut draft = Draft::new(&schema, saved_config(), Default::default());
    let item = |draft: &Draft| {
        form_items(&schema, &ui, draft, &Default::default())
            .into_iter()
            .find_map(|item| match item.kind {
                FormItemKind::Control(control) if control.field == "advanced" => {
                    Some((item.visible, item.enabled))
                }
                _ => None,
            })
            .expect("advanced control")
    };
    assert_eq!(item(&draft), (false, true));
    draft
        .set_value(&schema, "mode", Value::String("advanced".to_owned()))
        .expect("change mode");
    assert_eq!(item(&draft), (true, true));
}

#[test]
fn action_flow_tracks_next_prompt_and_completion() {
    let mut flow = ActionFlow::begin("verify".to_owned());
    assert!(flow.active());
    flow.complete(&InvokeActionResult {
        ok: true,
        message: Some("code required".to_owned()),
        updated_values: None,
        next_prompt: Some("Enter code".to_owned()),
    });
    assert_eq!(flow.prompt.as_deref(), Some("Enter code"));
    assert!(!flow.busy);
    assert!(flow.active());
    flow.submit_prompt();
    assert!(flow.busy);
    assert_eq!(flow.prompt, None);
    flow.complete(&InvokeActionResult {
        ok: true,
        message: None,
        updated_values: None,
        next_prompt: None,
    });
    assert!(!flow.active());
    assert!(flow.feedback.expect("feedback").ok);
}

#[test]
fn unknown_widget_falls_back_to_generated_controls() {
    let schema = schema();
    let ui_value = json!({
        "type": "VerticalLayout",
        "elements": [{
            "type": "Control",
            "scope": "#/properties/region",
            "options": {"format": "not-a-widget"}
        }]
    });
    let ui: UiSchema = UiSchema::parse(Some(&ui_value), &schema);
    let draft = Draft::new(&schema, saved_config(), Default::default());
    let items = form_items(&schema, &ui, &draft, &Default::default());
    assert!(items.iter().any(|item| matches!(
        &item.kind,
        FormItemKind::Control(control) if control.field == "mode"
    )));
}

#[test]
fn all_rule_effects_re_evaluate_in_rendered_items() {
    let schema = schema();
    let rule = |effect: &str| {
        json!({
            "effect": effect,
            "condition": {
                "scope": "#/properties/mode",
                "schema": {"const": "advanced"}
            }
        })
    };
    let ui_value = json!({
        "type": "VerticalLayout",
        "elements": [
            {"type": "Control", "scope": "#/properties/region", "rule": rule("SHOW")},
            {"type": "Control", "scope": "#/properties/advanced", "rule": rule("HIDE")},
            {"type": "Control", "scope": "#/properties/enabled", "rule": rule("ENABLE")},
            {"type": "Control", "scope": "#/properties/token", "rule": rule("DISABLE")}
        ]
    });
    let ui = parse_ui_schema(Some(&ui_value), &schema);
    let mut draft = Draft::new(&schema, saved_config(), Default::default());
    let state = |draft: &Draft, field: &str| {
        form_items(&schema, &ui, draft, &Default::default())
            .into_iter()
            .find_map(|item| match item.kind {
                FormItemKind::Control(control) if control.field == field => {
                    Some((item.visible, item.enabled))
                }
                _ => None,
            })
            .expect("ruled control")
    };

    assert_eq!(state(&draft, "region"), (false, true));
    assert_eq!(state(&draft, "advanced"), (true, true));
    assert_eq!(state(&draft, "enabled"), (true, false));
    assert_eq!(state(&draft, "token"), (true, true));
    draft
        .set_value(&schema, "mode", Value::String("advanced".to_owned()))
        .expect("change mode");
    assert_eq!(state(&draft, "region"), (true, true));
    assert_eq!(state(&draft, "advanced"), (false, true));
    assert_eq!(state(&draft, "enabled"), (true, true));
    assert_eq!(state(&draft, "token"), (true, false));
}

#[test]
fn file_only_selection_is_unsaved_and_saves() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.files";
    let schema = ConfigSchema::from_value(json!({
        "type": "object",
        "properties": {
            "cert": {"type": "string", "x-corsax-file": true}
        }
    }))
    .expect("file schema");
    let source = temp.0.join("source/cert.pem");
    write_file(&source, "certificate");
    let draft = Draft::new(&schema, Map::new(), BTreeMap::new());
    let pending = BTreeMap::from([(
        "cert".to_owned(),
        PendingFileSelection {
            sources: vec![source],
            previous: Vec::new(),
            multiple: false,
        },
    )]);

    assert!(has_unsaved_changes(&draft, &schema, &pending));
    let saved = save_draft(
        &paths,
        plugin_id,
        &schema,
        draft,
        &pending,
        &MemorySecretStore::new(),
    )
    .expect("save file-only draft");
    assert!(!has_unsaved_changes(&saved, &schema, &BTreeMap::new()));
    assert_eq!(
        saved.value("cert"),
        Some(&Value::String("cert.pem".to_owned()))
    );
    assert!(paths.plugin_files_dir(plugin_id).join("cert.pem").is_file());
    let config: Value = serde_json::from_slice(
        &fs::read(paths.plugin_config_file(plugin_id)).expect("read saved config"),
    )
    .expect("parse saved config");
    assert_eq!(config, json!({"cert": "cert.pem"}));
}

#[test]
fn schema_less_actions_keep_saved_config() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.legacy";
    let plugin_dir = temp.0.join("plugins").join(plugin_id);
    write_file(&plugin_dir.join("config.json"), r#"{"region":"legacy"}"#);
    write_file(
        &paths.plugin_config_file(plugin_id),
        r#"{"region":"eu","retries":2}"#,
    );

    let local = load_local_settings(
        &plugin_dir,
        plugin_id,
        &paths,
        &MemorySecretStore::new(),
        None,
    )
    .expect("load schema-less settings");
    let (config, secrets) = local.action_values();
    assert!(local.schema.is_none());
    assert_eq!(Value::Object(config), json!({"region":"eu","retries":2}));
    assert!(secrets.is_empty());
}
