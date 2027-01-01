use nsh_core::file_dialog::FileFilter;
use nsh_core::prelude::*;
use serde_json::Value;

use crate::plugin_settings::{
    Draft, FieldKind, LocalSettings, PendingFileSelection, file_names, has_unsaved_changes,
    save_draft,
};

use super::controller::{PluginSettingsController, Runtime};

impl PluginSettingsController {
    pub(crate) fn set_text(&self, field: String, kind: FieldKind, text: String) {
        let result = self.runtime.with(|runtime| {
            with_schema_draft(runtime, |draft, schema| {
                let value = if kind == FieldKind::Number {
                    number_value(&text)
                } else {
                    Value::String(text)
                };
                draft.set_value(schema, &field, value)
            })
        });
        self.apply_edit_result(result);
    }

    pub(crate) fn set_json(&self, field: String, value: Value) {
        let result = self.runtime.with(|runtime| {
            with_schema_draft(runtime, |draft, schema| {
                draft.set_value(schema, &field, value)
            })
        });
        self.apply_edit_result(result);
    }

    pub(crate) fn set_secret_buffer(&self, field: String, text: String) {
        let result = self.runtime.with(|runtime| {
            let outcome = with_schema_draft(runtime, |draft, schema| {
                if text.is_empty() {
                    draft.restore_secret(schema, &field)
                } else {
                    draft.set_secret(schema, &field, Some(text.clone()))
                }
            });
            if outcome.as_ref().is_some_and(|result| result.is_ok()) {
                if text.is_empty() {
                    runtime.secret_buffers.remove(&field);
                } else {
                    runtime.secret_buffers.insert(field, text);
                }
            }
            outcome
        });
        self.apply_edit_result(result);
    }

    pub(crate) fn clear_secret(&self, field: String) {
        let result = self.runtime.with(|runtime| {
            with_schema_draft(runtime, |draft, schema| draft.clear_secret(schema, &field))
        });
        if result.as_ref().is_some_and(|result| result.is_ok()) {
            self.runtime
                .with(|runtime| runtime.secret_buffers.remove(&field));
        }
        self.apply_edit_result(result);
    }

    pub(crate) fn reset(&self) {
        self.runtime.with(|runtime| {
            if runtime.action_update_request.is_some() {
                return;
            }
            if let Some(local) = runtime.local.as_mut()
                && let Some(schema) = local.schema.clone()
            {
                local.draft.reset(&schema);
            }
            runtime.pending_files.clear();
            runtime.secret_buffers.clear();
            runtime.prompt_input.clear();
            runtime.flow = None;
            runtime.confirm_prompt = None;
            runtime.action_request = None;
            runtime.error = None;
            runtime.reconnect_needed = false;
        });
        self.refresh();
    }

    pub(crate) fn save(&self) {
        let prepared = self.runtime.with(|runtime| {
            if runtime.saving
                || runtime.action_request.is_some()
                || runtime.action_update_request.is_some()
            {
                return None;
            }
            let local = runtime.local.as_ref()?;
            let schema = local.schema.as_ref()?.clone();
            if local.draft.has_errors()
                || !has_unsaved_changes(&local.draft, &schema, &runtime.pending_files)
            {
                return None;
            }
            Some((
                schema,
                local.draft.clone(),
                runtime.pending_files.clone(),
                runtime.context.clone()?,
            ))
        });
        let Some((schema, draft, pending, context)) = prepared else {
            return;
        };
        let generation = self.runtime.with(|runtime| runtime.generation);
        let request_id = self.allocate_request();
        self.runtime.with(|runtime| {
            runtime.saving = true;
            runtime.save_request = Some(request_id);
            runtime.error = None;
        });
        self.refresh();

        let controller = *self;
        let secret_store = self.secret_store.get();
        let plugin_id = context.plugin_id.clone();
        let paths = context.paths.clone();
        spawn(async move {
            let outcome = blocking(move || {
                save_draft(
                    &paths,
                    &plugin_id,
                    &schema,
                    draft,
                    &pending,
                    secret_store.as_ref(),
                )
            })
            .await;
            let result = match outcome {
                Ok(result) => result,
                Err(error) => Err(format!("settings save task failed: {error}")),
            };
            controller.apply_save(generation, request_id, result);
        });
    }

    fn apply_save(&self, generation: u64, request_id: u64, result: Result<Draft, String>) {
        let current = self.runtime.with(|runtime| {
            runtime.generation == generation && runtime.save_request == Some(request_id)
        });
        if !current {
            return;
        }
        let saved = self.runtime.with(|runtime| {
            runtime.saving = false;
            runtime.save_request = None;
            match result {
                Ok(draft) => {
                    if let Some(local) = runtime.local.as_mut() {
                        local.draft = draft;
                    }
                    runtime.pending_files.clear();
                    runtime.secret_buffers.clear();
                    runtime.error = None;
                    runtime.reconnect_needed = runtime
                        .context
                        .as_ref()
                        .is_some_and(|context| context.connected);
                    true
                }
                Err(error) => {
                    runtime.error = Some(error);
                    false
                }
            }
        });
        self.refresh();
        if saved {
            self.store.show_notice("Plugin settings saved", false);
        }
    }

    pub(crate) fn choose_file(&self, field: String) {
        let selected = self.runtime.with(|runtime| {
            if runtime.file_picker_active {
                return None;
            }
            let local = runtime.local.as_ref()?;
            let schema = local.schema.as_ref()?;
            let file = schema.field(&field)?.file.clone()?;
            let previous = local
                .draft
                .value(&field)
                .map(file_names)
                .unwrap_or_default();
            Some((file.multiple, file.accept, previous))
        });
        let Some((multiple, accept, previous)) = selected else {
            return;
        };
        self.runtime
            .with(|runtime| runtime.file_picker_active = true);
        self.refresh();

        let controller = *self;
        spawn(async move {
            let mut dialog = file_dialog()
                .title(format!("Choose {field}"))
                .button_label("Choose");
            let extensions = file_extensions(&accept);
            if !extensions.is_empty() {
                dialog = dialog.filter(FileFilter::new("Allowed files", extensions));
            }
            let result = if multiple {
                dialog.open_files().await
            } else {
                dialog
                    .open_file()
                    .await
                    .map(|path| path.into_iter().collect())
            };
            controller.apply_file_picker(field, previous, multiple, result);
        });
    }

    fn apply_file_picker(
        &self,
        field: String,
        previous: Vec<String>,
        multiple: bool,
        result: Result<Vec<std::path::PathBuf>, String>,
    ) {
        self.runtime.with(|runtime| {
            runtime.file_picker_active = false;
            match result {
                Ok(sources) if !sources.is_empty() => {
                    runtime.pending_files.insert(
                        field,
                        PendingFileSelection {
                            sources,
                            previous,
                            multiple,
                        },
                    );
                }
                Ok(_) => {}
                Err(error) => runtime.error = Some(format!("could not choose file: {error}")),
            }
        });
        self.refresh();
    }

    fn apply_edit_result(&self, result: Option<Result<(), String>>) {
        match result {
            Some(Err(error)) => self.runtime.with(|runtime| runtime.error = Some(error)),
            Some(Ok(())) => self.runtime.with(|runtime| runtime.error = None),
            None => {}
        }
        self.refresh();
    }
}

fn with_schema_draft<T>(
    runtime: &mut Runtime,
    edit: impl FnOnce(&mut Draft, &corsax_core::ConfigSchema) -> T,
) -> Option<T> {
    let local = runtime.local.as_mut()?;
    let LocalSettings { schema, draft, .. } = local;
    let schema = schema.as_ref()?;
    Some(edit(draft, schema))
}

fn number_value(text: &str) -> Value {
    serde_json::from_str(text)
        .ok()
        .filter(Value::is_number)
        .unwrap_or_else(|| Value::String(text.to_owned()))
}

fn file_extensions(accept: &[String]) -> Vec<String> {
    accept
        .iter()
        .filter_map(|item| {
            let extension = item.trim().trim_start_matches('.');
            (!extension.is_empty() && !extension.contains('/')).then(|| extension.to_owned())
        })
        .collect()
}
