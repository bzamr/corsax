use corsax_core::InvokeActionParams;
use serde_json::Value;

use crate::plugin_settings::{ActionFlow, ConfirmPrompt};

use super::controller::PluginSettingsController;

impl PluginSettingsController {
    pub(crate) fn request_action(&self, action_id: String) {
        let descriptor = self.runtime.with(|runtime| {
            if runtime.saving
                || runtime.action_update_request.is_some()
                || runtime.flow.as_ref().is_some_and(ActionFlow::active)
            {
                return None;
            }
            runtime
                .actions
                .iter()
                .find(|action| action.id == action_id)
                .cloned()
        });
        let Some(descriptor) = descriptor else {
            return;
        };
        if let Some(message) = descriptor.confirm {
            self.runtime.with(|runtime| {
                runtime.confirm_prompt = Some(ConfirmPrompt { action_id, message });
            });
            self.refresh();
        } else {
            self.start_action(action_id);
        }
    }

    fn start_action(&self, action_id: String) {
        let active = self.runtime.with(|runtime| {
            if runtime.flow.as_ref().is_some_and(ActionFlow::active) {
                return true;
            }
            runtime.flow = Some(ActionFlow::begin(action_id.clone()));
            runtime.confirm_prompt = None;
            runtime.prompt_input.clear();
            runtime.error = None;
            false
        });
        if !active {
            self.refresh();
            self.send_action(action_id, None);
        }
    }

    fn send_action(&self, action_id: String, input: Option<Value>) {
        let Some(context) = self.context() else {
            return;
        };
        let (config, secrets) = self.runtime.with(|runtime| {
            runtime
                .local
                .as_ref()
                .map(|local| local.action_values())
                .unwrap_or_default()
        });
        let request_id = self.allocate_request();
        self.runtime.with(|runtime| {
            runtime.action_request = Some(request_id);
            if let Some(flow) = runtime.flow.as_mut() {
                flow.busy = true;
            }
        });
        self.refresh();
        let params = InvokeActionParams {
            action_id,
            config,
            secrets,
            input,
        };
        if let Err(error) = self
            .store
            .request_plugin_action(request_id, &context, params)
        {
            self.fail_action(request_id, error);
        }
    }

    pub(crate) fn confirm_action(&self) {
        let action_id = self
            .runtime
            .with(|runtime| runtime.confirm_prompt.take().map(|prompt| prompt.action_id));
        if let Some(action_id) = action_id {
            self.start_action(action_id);
        }
    }

    pub(crate) fn cancel_confirm(&self) {
        self.runtime.with(|runtime| runtime.confirm_prompt = None);
        self.refresh();
    }

    pub(crate) fn set_prompt_input(&self, text: String) {
        self.runtime.with(|runtime| runtime.prompt_input = text);
        self.refresh();
    }

    pub(crate) fn submit_prompt(&self) {
        let submitted = self.runtime.with(|runtime| {
            let flow = runtime.flow.as_ref()?;
            let action_id = flow.action_id.clone();
            let input = runtime.prompt_input.clone();
            runtime.flow.as_mut()?.submit_prompt();
            runtime.prompt_input.clear();
            Some((action_id, input))
        });
        if let Some((action_id, input)) = submitted {
            self.refresh();
            self.send_action(action_id, Some(Value::String(input)));
        }
    }

    pub(crate) fn cancel_prompt(&self) {
        self.runtime.with(|runtime| {
            if let Some(flow) = runtime.flow.as_mut() {
                flow.cancel_prompt();
            }
            runtime.prompt_input.clear();
            runtime.action_request = None;
        });
        self.refresh();
    }

    pub(super) fn fail_action(&self, request_id: u64, error: String) {
        let current = self
            .runtime
            .with(|runtime| runtime.action_request == Some(request_id));
        if !current {
            return;
        }
        self.runtime.with(|runtime| {
            runtime.action_request = None;
            if let Some(flow) = runtime.flow.as_mut() {
                flow.fail(error);
            }
        });
        self.refresh();
    }
}
