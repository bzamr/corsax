use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use corsax_core::GetSchemasResult;
use nsh_core::prelude::*;

use crate::connection::PluginSettingsEvent;
use crate::connection::settings::PluginMetadata;
use crate::plugin_settings::{LocalSettings, SettingsSnapshot, form_items, has_unsaved_changes};
use crate::store::{AppStore, PluginSettingsContext};

use super::action_updates;

#[derive(Clone, Copy)]
pub(crate) struct PluginSettingsController {
    pub(super) store: AppStore,
    pub(super) snapshot: Signal<SettingsSnapshot>,
    pub(super) runtime: Stored<Runtime>,
    pub(super) secret_store: Stored<Arc<dyn corsax_storage::secret_store::SecretStore>>,
}

#[derive(Default)]
pub(super) struct Runtime {
    pub(super) context: Option<PluginSettingsContext>,
    pub(super) local: Option<LocalSettings>,
    pub(super) remote: Option<GetSchemasResult>,
    pub(super) actions: Vec<corsax_core::ActionDescriptor>,
    pub(super) flow: Option<crate::plugin_settings::ActionFlow>,
    pub(super) confirm_prompt: Option<crate::plugin_settings::ConfirmPrompt>,
    pub(super) pending_files: BTreeMap<String, crate::plugin_settings::PendingFileSelection>,
    pub(super) secret_buffers: BTreeMap<String, String>,
    pub(super) prompt_input: String,
    pub(super) loading: bool,
    pub(super) error: Option<String>,
    pub(super) saving: bool,
    pub(super) reconnect_needed: bool,
    pub(super) file_picker_active: bool,
    pub(super) generation: u64,
    pub(super) next_request_id: u64,
    pub(super) load_request: Option<u64>,
    pub(super) metadata_request: Option<u64>,
    pub(super) save_request: Option<u64>,
    pub(super) action_request: Option<u64>,
    pub(super) action_update_request: Option<u64>,
}

impl PluginSettingsController {
    pub(crate) fn new(store: AppStore) -> Self {
        let controller = Self {
            store,
            snapshot: signal(SettingsSnapshot::default()),
            runtime: stored(Runtime::default()),
            secret_store: stored(crate::store::app_secret_store()),
        };
        controller.ensure_context();
        let poll = controller;
        set_interval(Duration::from_millis(50), move || poll.poll_events());
        controller
    }

    pub(crate) fn snapshot(&self) -> Signal<SettingsSnapshot> {
        self.snapshot
    }

    pub(crate) fn ensure_context(&self) {
        match self.store.plugin_settings_context() {
            Some(context) => {
                let changed = self
                    .runtime
                    .with(|runtime| runtime.context.as_ref() != Some(&context));
                if changed {
                    self.load_context(context);
                } else {
                    self.refresh();
                }
            }
            None => self.clear(),
        }
    }

    fn clear(&self) {
        self.runtime.with(|runtime| {
            let generation = runtime.generation + 1;
            let next_request_id = runtime.next_request_id;
            *runtime = Runtime {
                generation,
                next_request_id,
                ..Runtime::default()
            };
        });
        self.snapshot.set(SettingsSnapshot::default());
    }

    fn load_context(&self, context: PluginSettingsContext) {
        self.runtime.with(|runtime| {
            let generation = runtime.generation + 1;
            let next_request_id = runtime.next_request_id;
            *runtime = Runtime {
                context: Some(context.clone()),
                generation,
                next_request_id,
                ..Runtime::default()
            };
        });
        self.start_local_load(context.clone(), None);
        let request_id = self.allocate_request();
        self.runtime
            .with(|runtime| runtime.metadata_request = Some(request_id));
        if let Err(error) = self.store.request_plugin_metadata(request_id, &context) {
            self.runtime.with(|runtime| {
                runtime.metadata_request = None;
                runtime.error = Some(format!("could not request plugin actions: {error}"));
            });
            self.refresh();
        }
    }

    fn start_local_load(&self, context: PluginSettingsContext, remote: Option<GetSchemasResult>) {
        let generation = self.runtime.with(|runtime| runtime.generation);
        let request_id = self.allocate_request();
        self.runtime.with(|runtime| {
            runtime.loading = true;
            runtime.error = None;
            runtime.load_request = Some(request_id);
        });
        self.refresh();

        let controller = *self;
        let plugin_path = context.plugin_path.clone();
        let plugin_id = context.plugin_id.clone();
        let paths = context.paths.clone();
        let secret_store = self.secret_store.get();
        spawn(async move {
            let outcome = blocking(move || {
                crate::plugin_settings::load_local_settings(
                    &plugin_path,
                    &plugin_id,
                    &paths,
                    secret_store.as_ref(),
                    remote.as_ref(),
                )
            })
            .await;
            let result = match outcome {
                Ok(result) => result,
                Err(error) => Err(format!("settings load task failed: {error}")),
            };
            controller.apply_load(generation, request_id, result);
        });
    }

    fn apply_load(&self, generation: u64, request_id: u64, result: Result<LocalSettings, String>) {
        let current = self.runtime.with(|runtime| {
            runtime.generation == generation && runtime.load_request == Some(request_id)
        });
        if !current {
            return;
        }
        self.runtime.with(|runtime| {
            runtime.load_request = None;
            runtime.loading = false;
            match result {
                Ok(local) => runtime.local = Some(local),
                Err(error) => runtime.error = Some(error),
            }
        });
        self.refresh();
    }

    fn apply_metadata(&self, request_id: u64, result: Result<PluginMetadata, String>) {
        let current = self
            .runtime
            .with(|runtime| runtime.metadata_request == Some(request_id));
        if !current {
            return;
        }
        match result {
            Ok(PluginMetadata { hello, schemas }) => {
                let reload = self.runtime.with(|runtime| {
                    runtime.metadata_request = None;
                    runtime.actions = hello.actions;
                    runtime.remote = Some(schemas.clone());
                    runtime.local.as_ref().is_none_or(|local| {
                        local.schema.is_none() && schemas.config_schema.is_some()
                    })
                });
                if reload {
                    if let Some(context) = self.context() {
                        self.start_local_load(context, Some(schemas));
                    }
                } else {
                    self.refresh();
                }
            }
            Err(error) => {
                self.runtime.with(|runtime| {
                    runtime.metadata_request = None;
                    if runtime.local.is_none() {
                        runtime.error = Some(format!("could not load plugin actions: {error}"));
                    }
                });
                self.refresh();
            }
        }
    }

    pub(super) fn apply_action_result(
        &self,
        request_id: u64,
        result: Result<corsax_core::InvokeActionResult, String>,
    ) {
        action_updates::apply_action_result(self, request_id, result);
    }

    fn poll_events(&self) {
        for event in self.store.take_plugin_settings_events() {
            match event {
                PluginSettingsEvent::Metadata { request_id, result } => {
                    self.apply_metadata(request_id, result)
                }
                PluginSettingsEvent::Action { request_id, result } => {
                    self.apply_action_result(request_id, result)
                }
            }
        }
    }

    pub(super) fn context(&self) -> Option<PluginSettingsContext> {
        self.runtime.with(|runtime| runtime.context.clone())
    }

    pub(super) fn allocate_request(&self) -> u64 {
        self.runtime.with(|runtime| {
            runtime.next_request_id += 1;
            runtime.next_request_id
        })
    }

    pub(super) fn refresh(&self) {
        let snapshot = self.runtime.with(|runtime| {
            let file_selections = pending_file_names(runtime);
            let mut snapshot = SettingsSnapshot {
                plugin_id: runtime
                    .context
                    .as_ref()
                    .map(|context| context.plugin_id.clone()),
                plugin_name: runtime
                    .context
                    .as_ref()
                    .map(|context| context.plugin_name.clone()),
                loading: runtime.loading,
                error: runtime.error.clone(),
                saving: runtime.saving,
                action_update_active: runtime.action_update_request.is_some(),
                reconnect_needed: runtime.reconnect_needed,
                file_picker_active: runtime.file_picker_active,
                actions: runtime.actions.clone(),
                action_flow: runtime.flow.clone(),
                confirm_prompt: runtime.confirm_prompt.clone(),
                prompt_input: runtime.prompt_input.clone(),
                secret_buffers: runtime.secret_buffers.clone(),
                file_selections,
                ..SettingsSnapshot::default()
            };
            if let Some(local) = runtime.local.as_ref()
                && let Some(schema) = local.schema.as_ref()
            {
                snapshot.has_schema = true;
                snapshot.values = local.draft.config(schema);
                snapshot.dirty = has_unsaved_changes(&local.draft, schema, &runtime.pending_files);
                snapshot.general_errors = local.draft.general_errors();
                if let Some(ui) = local.ui_schema.as_ref() {
                    snapshot.items =
                        form_items(schema, ui, &local.draft, &snapshot.file_selections);
                }
            }
            snapshot
        });
        self.snapshot.set(snapshot);
    }
}

fn pending_file_names(runtime: &Runtime) -> BTreeMap<String, Vec<String>> {
    runtime
        .pending_files
        .iter()
        .map(|(field, selection)| {
            let names = selection
                .sources
                .iter()
                .filter_map(|path| path.file_name())
                .map(|name| name.to_string_lossy().into_owned())
                .collect();
            (field.clone(), names)
        })
        .collect()
}
