use nsh_core::prelude::*;

use crate::store::AppStore;

mod action_operations;
mod action_updates;
mod actions;
mod control_inputs;
mod controller;
mod controls;
mod operations;
mod reconnect;
mod view;

pub(crate) fn plugin_settings_panel(store: AppStore) -> impl IntoElement {
    let controller = controller::PluginSettingsController::new(store);
    view::plugin_settings_view(controller)
}
