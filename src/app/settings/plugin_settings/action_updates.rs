use corsax_core::InvokeActionResult;
use nsh_core::prelude::*;
use serde_json::Map;

use crate::plugin_settings::{Draft, save_action_updates};

use super::controller::PluginSettingsController;

pub(super) fn apply_action_result(
    controller: &PluginSettingsController,
    request_id: u64,
    result: Result<InvokeActionResult, String>,
) {
    let current = controller
        .runtime
        .with(|runtime| runtime.action_request == Some(request_id));
    if !current {
        return;
    }
    match result {
        Err(error) => controller.fail_action(request_id, error),
        Ok(result) => {
            let updates = result
                .updated_values
                .clone()
                .filter(|updates| !updates.is_empty());
            if let Some(updates) = updates {
                if let Err(error) = start_update(controller, request_id, &result, updates) {
                    controller.fail_action(request_id, error);
                }
                return;
            }
            controller
                .runtime
                .with(|runtime| runtime.action_request = None);
            complete(controller, &result);
        }
    }
}

fn start_update(
    controller: &PluginSettingsController,
    request_id: u64,
    result: &InvokeActionResult,
    updates: Map<String, serde_json::Value>,
) -> Result<(), String> {
    let prepared = controller.runtime.with(|runtime| {
        let Some(local) = runtime.local.as_ref() else {
            return Err("settings are not loaded".to_owned());
        };
        let Some(schema) = local.schema.as_ref() else {
            return Err("updated values require a config schema".to_owned());
        };
        let Some(context) = runtime.context.clone() else {
            return Err("plugin context is unavailable".to_owned());
        };
        let secret_fields = updates
            .keys()
            .filter(|field| schema.is_secret_field(field))
            .cloned()
            .collect::<Vec<_>>();
        Ok((
            runtime.generation,
            context,
            schema.clone(),
            local.draft.clone(),
            secret_fields,
        ))
    })?;
    let (generation, context, schema, draft, secret_fields) = prepared;
    controller.runtime.with(|runtime| {
        runtime.action_request = None;
        runtime.action_update_request = Some(request_id);
    });
    controller.refresh();

    let paths = context.paths.clone();
    let plugin_id = context.plugin_id.clone();
    let secret_store = controller.secret_store.get();
    let action_result = result.clone();
    let task_controller = *controller;
    spawn(async move {
        let outcome = blocking(move || {
            save_action_updates(
                &paths,
                &plugin_id,
                &schema,
                draft,
                &updates,
                secret_store.as_ref(),
            )
        })
        .await;
        let persistence = match outcome {
            Ok(result) => result,
            Err(error) => Err(format!("settings update task failed: {error}")),
        };
        apply_update_save(
            &task_controller,
            generation,
            request_id,
            action_result,
            persistence,
            secret_fields,
        );
    });
    Ok(())
}

fn complete(controller: &PluginSettingsController, result: &InvokeActionResult) {
    controller.runtime.with(|runtime| {
        if let Some(flow) = runtime.flow.as_mut() {
            flow.complete(result);
        }
    });
    controller.refresh();
}

fn apply_update_save(
    controller: &PluginSettingsController,
    generation: u64,
    request_id: u64,
    action_result: InvokeActionResult,
    result: Result<Draft, String>,
    secret_fields: Vec<String>,
) {
    let current = controller.runtime.with(|runtime| {
        runtime.generation == generation && runtime.action_update_request == Some(request_id)
    });
    if !current {
        return;
    }
    controller.runtime.with(|runtime| {
        runtime.action_update_request = None;
        match result {
            Ok(draft) => {
                if let Some(local) = runtime.local.as_mut() {
                    local.draft = draft;
                }
                for field in secret_fields {
                    runtime.secret_buffers.remove(&field);
                }
                runtime.reconnect_needed = runtime.reconnect_needed
                    || runtime
                        .context
                        .as_ref()
                        .is_some_and(|context| context.connected);
                if let Some(flow) = runtime.flow.as_mut() {
                    flow.complete(&action_result);
                }
            }
            Err(error) => {
                if let Some(flow) = runtime.flow.as_mut() {
                    flow.fail(error);
                }
            }
        }
    });
    controller.refresh();
}
