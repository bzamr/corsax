use std::collections::BTreeMap;

use corsax_core::{ActionDescriptor, FieldError};
use serde_json::{Map, Value};

use super::{ActionFlow, SecretEditKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldKind {
    Text,
    Secret,
    File,
    Boolean,
    Number,
    Enum,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SelectChoice {
    pub(crate) value: String,
    pub(crate) label: String,
    pub(crate) json: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ControlView {
    pub(crate) field: String,
    pub(crate) label: String,
    pub(crate) description: Option<String>,
    pub(crate) placeholder: Option<String>,
    pub(crate) kind: FieldKind,
    pub(crate) value: Option<Value>,
    pub(crate) choices: Vec<SelectChoice>,
    pub(crate) secret_saved: bool,
    pub(crate) secret_edit: Option<SecretEditKind>,
    pub(crate) file_names: Vec<String>,
    pub(crate) errors: Vec<FieldError>,
    pub(crate) masked: bool,
    pub(crate) multiline: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum FormItemKind {
    Group(String),
    Control(ControlView),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FormItem {
    pub(crate) path: String,
    pub(crate) depth: usize,
    pub(crate) visible: bool,
    pub(crate) enabled: bool,
    pub(crate) kind: FormItemKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfirmPrompt {
    pub(crate) action_id: String,
    pub(crate) message: String,
}

/// UI-safe snapshot. Secret buffers are masked by the view and are never
/// included in debug output; saved secret values are not present at all.
#[derive(Clone, PartialEq)]
pub(crate) struct SettingsSnapshot {
    pub(crate) plugin_id: Option<String>,
    pub(crate) plugin_name: Option<String>,
    pub(crate) loading: bool,
    pub(crate) error: Option<String>,
    pub(crate) has_schema: bool,
    pub(crate) values: Map<String, Value>,
    pub(crate) items: Vec<FormItem>,
    pub(crate) general_errors: Vec<FieldError>,
    pub(crate) dirty: bool,
    pub(crate) reconnect_needed: bool,
    pub(crate) saving: bool,
    pub(crate) action_update_active: bool,
    pub(crate) file_picker_active: bool,
    pub(crate) actions: Vec<ActionDescriptor>,
    pub(crate) action_flow: Option<ActionFlow>,
    pub(crate) confirm_prompt: Option<ConfirmPrompt>,
    pub(crate) prompt_input: String,
    pub(crate) secret_buffers: BTreeMap<String, String>,
    pub(crate) file_selections: BTreeMap<String, Vec<String>>,
}

impl Default for SettingsSnapshot {
    fn default() -> Self {
        Self {
            plugin_id: None,
            plugin_name: None,
            loading: false,
            error: None,
            has_schema: false,
            values: Map::new(),
            items: Vec::new(),
            general_errors: Vec::new(),
            dirty: false,
            reconnect_needed: false,
            saving: false,
            action_update_active: false,
            file_picker_active: false,
            actions: Vec::new(),
            action_flow: None,
            confirm_prompt: None,
            prompt_input: String::new(),
            secret_buffers: BTreeMap::new(),
            file_selections: BTreeMap::new(),
        }
    }
}

impl std::fmt::Debug for SettingsSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SettingsSnapshot")
            .field("plugin_id", &self.plugin_id)
            .field("has_schema", &self.has_schema)
            .field("dirty", &self.dirty)
            .field("saving", &self.saving)
            .field("item_count", &self.items.len())
            .field("action_count", &self.actions.len())
            .finish_non_exhaustive()
    }
}
