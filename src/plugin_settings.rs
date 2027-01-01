//! Plugin settings drafts, JSON Forms presentation models, and persistence.

mod action;
mod draft;
mod form;
mod form_control;
mod model;
mod persistence;

pub(crate) use action::ActionFlow;
pub(crate) use draft::{Draft, SecretEditKind};
pub(crate) use form::form_items;
pub(crate) use form_control::file_names;
pub(crate) use model::{
    ConfirmPrompt, ControlView, FieldKind, FormItem, FormItemKind, SettingsSnapshot,
};
pub(crate) use persistence::{
    LocalSettings, PendingFileSelection, has_unsaved_changes, load_local_settings,
    save_action_updates, save_draft,
};

#[cfg(test)]
#[path = "plugin_settings/persistence_tests.rs"]
mod persistence_tests;
#[cfg(test)]
#[path = "plugin_settings/tests.rs"]
mod tests;
