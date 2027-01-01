use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use corsax_core::{ConfigSchema, GetSchemasResult, UiSchema};
use corsax_storage::atomic_file::write_atomic;
use corsax_storage::paths::CorsaxPaths;
use corsax_storage::plugin_files::{delete_plugin_file, import_plugin_file};
use corsax_storage::secret_store::SecretStore;
use serde_json::{Map, Value};

use super::{Draft, SecretEditKind};

/// Schemas and draft loaded from one installed plugin.
pub(crate) struct LocalSettings {
    pub(crate) schema: Option<ConfigSchema>,
    pub(crate) ui_schema: Option<UiSchema>,
    pub(crate) draft: Draft,
}

impl LocalSettings {
    pub(crate) fn action_values(&self) -> (Map<String, Value>, Map<String, Value>) {
        match self.schema.as_ref() {
            Some(schema) => (self.draft.config(schema), self.draft.secrets(schema)),
            None => (self.draft.values().clone(), Map::new()),
        }
    }
}

/// A file selection staged until the user explicitly saves the draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingFileSelection {
    pub(crate) sources: Vec<PathBuf>,
    pub(crate) previous: Vec<String>,
    pub(crate) multiple: bool,
}

pub(crate) fn has_unsaved_changes(
    draft: &Draft,
    schema: &ConfigSchema,
    pending_files: &BTreeMap<String, PendingFileSelection>,
) -> bool {
    draft.is_dirty(schema)
        || pending_files
            .values()
            .any(|selection| !selection.sources.is_empty())
}

/// Loads local schemas/config and secret presence without displaying secrets.
/// Remote schemas are used when a platform has no physical schema files.
pub(crate) fn load_local_settings(
    plugin_path: &Path,
    plugin_id: &str,
    paths: &CorsaxPaths,
    secret_store: &dyn SecretStore,
    remote: Option<&GetSchemasResult>,
) -> Result<LocalSettings, String> {
    let config_path = plugin_path.join("config_schema.json");
    let local_config = read_optional_json(&config_path)?;
    let remote_config = remote.and_then(|schemas| schemas.config_schema.clone());
    let config_value = local_config.or_else(|| remote_config.map(Value::Object));
    let schema = config_value
        .map(|value| {
            ConfigSchema::from_value(value).map_err(|error| {
                format!("invalid config schema {}: {error}", config_path.display())
            })
        })
        .transpose()?;

    let data_config = paths.plugin_config_file(plugin_id);
    let saved = crate::config::load_config_for_plugin_paths(
        plugin_path,
        Some(data_config.as_path()),
        None,
    )?;

    let Some(schema) = schema else {
        return Ok(LocalSettings {
            schema: None,
            ui_schema: None,
            draft: Draft::from_saved_without_schema(saved),
        });
    };

    let ui_path = plugin_path.join("ui_schema.json");
    // A malformed or unreadable UI schema is intentionally non-fatal: the
    // core parser generates the default form instead.
    let local_ui = read_optional_json(&ui_path).unwrap_or(None);
    let remote_ui = remote.and_then(|schemas| schemas.ui_schema.clone());
    let ui_value = local_ui.or_else(|| remote_ui.map(Value::Object));
    let ui_schema = Some(UiSchema::parse(ui_value.as_ref(), &schema));

    let secret_keys = schema
        .fields()
        .iter()
        .filter(|field| field.secret)
        .map(|field| field.name.as_str())
        .collect::<Vec<_>>();
    let saved_secrets = secret_store.load_secrets(plugin_id, &secret_keys)?;
    let draft = Draft::new(&schema, saved, saved_secrets);
    Ok(LocalSettings {
        schema: Some(schema),
        ui_schema,
        draft,
    })
}

/// Validates and persists a draft, importing staged files and applying only
/// explicit secret edits. Untouched secret entries are never deleted.
pub(crate) fn save_draft(
    paths: &CorsaxPaths,
    plugin_id: &str,
    schema: &ConfigSchema,
    mut draft: Draft,
    pending_files: &BTreeMap<String, PendingFileSelection>,
    secret_store: &dyn SecretStore,
) -> Result<Draft, String> {
    if draft.has_errors() {
        return Err("fix the configuration validation errors before saving".to_owned());
    }
    import_staged_files(paths, plugin_id, schema, &mut draft, pending_files)?;
    if draft.has_errors() {
        return Err("fix the configuration validation errors before saving".to_owned());
    }

    let split = schema.split_config(draft.values());
    let edits = draft
        .secret_edits()
        .iter()
        .map(|(field, kind)| (field.clone(), *kind))
        .collect::<Vec<_>>();
    for (field, kind) in edits {
        match kind {
            SecretEditKind::Typed => {
                let value = draft
                    .secret_string(&field)
                    .ok_or_else(|| format!("secret field {field} has no typed value"))?;
                secret_store.set(plugin_id, &field, value)?;
            }
            SecretEditKind::Cleared => secret_store.delete(plugin_id, &field)?,
        }
    }

    let bytes = serde_json::to_vec(&Value::Object(split.config))
        .map_err(|error| format!("failed to serialize plugin config: {error}"))?;
    write_atomic(
        &paths.plugin_config_file(plugin_id),
        &bytes,
        "plugin config",
    )?;
    draft.mark_saved(schema);
    Ok(draft)
}

/// Persists only fields returned by a plugin action. Unrelated draft edits
/// remain unsaved, and unrelated secret entries are never rewritten.
pub(crate) fn save_action_updates(
    paths: &CorsaxPaths,
    plugin_id: &str,
    schema: &ConfigSchema,
    mut draft: Draft,
    updates: &Map<String, Value>,
    secret_store: &dyn SecretStore,
) -> Result<Draft, String> {
    if updates.is_empty() {
        return Ok(draft);
    }
    draft.merge_updated_values(schema, updates.clone())?;
    draft.mark_action_updates_saved(schema, updates);
    draft.validate_persisted(schema)?;

    for field in updates.keys().filter(|field| schema.is_secret_field(field)) {
        let value = draft
            .secret_string(field)
            .ok_or_else(|| format!("secret field {field} has no updated value"))?;
        secret_store.set(plugin_id, field, value)?;
    }
    let bytes = serde_json::to_vec(&Value::Object(draft.saved_config().clone()))
        .map_err(|error| format!("failed to serialize plugin config: {error}"))?;
    write_atomic(
        &paths.plugin_config_file(plugin_id),
        &bytes,
        "plugin config",
    )?;
    Ok(draft)
}

fn import_staged_files(
    paths: &CorsaxPaths,
    plugin_id: &str,
    schema: &ConfigSchema,
    draft: &mut Draft,
    pending_files: &BTreeMap<String, PendingFileSelection>,
) -> Result<(), String> {
    for (field, selection) in pending_files {
        if selection.sources.is_empty() {
            continue;
        }
        if !selection.multiple && selection.sources.len() != 1 {
            return Err(format!("file field {field} accepts one file"));
        }
        let mut imported = Vec::with_capacity(selection.sources.len());
        for (index, source) in selection.sources.iter().enumerate() {
            let previous = selection.previous.get(index).map(String::as_str);
            imported.push(import_plugin_file(paths, plugin_id, source, previous)?);
        }
        if selection.multiple {
            for previous in selection.previous.iter().skip(imported.len()) {
                delete_plugin_file(paths, plugin_id, previous)?;
            }
        }
        let value = if selection.multiple {
            Value::Array(imported.into_iter().map(Value::String).collect())
        } else {
            Value::String(
                imported
                    .into_iter()
                    .next()
                    .ok_or_else(|| format!("file field {field} has no imported file"))?,
            )
        };
        draft.set_value(schema, field, value)?;
    }
    Ok(())
}

fn read_optional_json(path: &Path) -> Result<Option<Value>, String> {
    match fs::read_to_string(path) {
        Ok(contents) => {
            let value = serde_json::from_str(&contents)
                .map_err(|error| format!("invalid JSON in {}: {error}", path.display()))?;
            Ok(Some(value))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("failed to read {}: {error}", path.display())),
    }
}
