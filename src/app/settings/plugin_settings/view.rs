use corsax_ui::{
    ButtonContent, ButtonSize, ButtonVariant, CardPadding, IconName, button, card, empty_state,
    section_label,
};
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::connection::ConnectionStatus;
use crate::plugin_settings::{FormItemKind, SettingsSnapshot};

use super::controller::PluginSettingsController;
use super::{actions, controls};

pub(super) fn plugin_settings_view(controller: PluginSettingsController) -> impl IntoElement {
    effect(move || {
        let _ = controller.store.selected_plugin_id_signal().get();
        let _ = controller.store.plugins();
        controller.ensure_context();
    });
    effect(move || {
        if controller.store.status() != ConnectionStatus::Connected {
            controller.clear_reconnect_hint();
        }
    });
    view()
        .flex_col()
        .gap_3()
        .child(loading_text(controller))
        .child(error_text(controller))
        .child(empty_settings(controller))
        .child(settings_form(controller))
        .child(actions::plugin_actions(controller))
        .child(save_reset(controller))
        .child(reconnect_hint(controller))
        .child(actions::action_dialogs(controller))
}

fn loading_text(controller: PluginSettingsController) -> impl IntoElement {
    when(
        move || controller.snapshot().get().loading,
        || {
            text("Loading plugin settings…")
                .text_sm()
                .text_color(move || theme().muted_foreground)
        },
    )
}

fn error_text(controller: PluginSettingsController) -> impl IntoElement {
    when(
        move || controller.snapshot().get().error.is_some(),
        move || {
            text(move || controller.snapshot().get().error.unwrap_or_default())
                .text_sm()
                .text_color(move || theme().destructive)
        },
    )
}

fn empty_settings(controller: PluginSettingsController) -> impl IntoElement {
    when(
        move || {
            let snapshot = controller.snapshot().get();
            !snapshot.has_schema && !snapshot.loading
        },
        || {
            empty_state(
                IconName::Settings,
                "This plugin has no configurable settings.",
                "Update or remove the plugin using the actions below.",
            )
        },
    )
}

fn settings_form(controller: PluginSettingsController) -> impl IntoElement {
    when(
        move || controller.snapshot().get().has_schema,
        move || {
            card(CardPadding::Md)
                .gap_3()
                .child(section_label("Plugin Settings"))
                .child(general_errors(controller))
                .child(when(
                    move || controller.snapshot().get().items.is_empty(),
                    || {
                        text("No configurable fields.")
                            .text_sm()
                            .text_color(move || theme().muted_foreground)
                    },
                ))
                .child(controls::form_rows(controller))
        },
    )
}

fn general_errors(controller: PluginSettingsController) -> impl IntoElement {
    dynamic(move || {
        let errors = controller.snapshot().get().general_errors;
        view()
            .flex_col()
            .gap_1()
            .children(
                errors
                    .into_iter()
                    .map(|error| {
                        text(error.message)
                            .text_sm()
                            .text_color(move || theme().destructive)
                            .into_element()
                    })
                    .collect::<Vec<AnyElement>>(),
            )
            .into_element()
    })
}

fn save_reset(controller: PluginSettingsController) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(button(
            ButtonContent::label("Save"),
            ButtonVariant::Default,
            ButtonSize::Sm,
            move || !can_save(&controller.snapshot().get()),
            move || controller.save(),
        ))
        .child(button(
            ButtonContent::label("Reset"),
            ButtonVariant::Outline,
            ButtonSize::Sm,
            move || {
                let snapshot = controller.snapshot().get();
                !snapshot.dirty || snapshot.saving || snapshot.action_update_active
            },
            move || controller.reset(),
        ))
        .child(when(
            move || controller.snapshot().get().dirty,
            || {
                text("Unsaved changes")
                    .text_sm()
                    .text_color(move || theme().muted_foreground)
            },
        ))
}

fn reconnect_hint(controller: PluginSettingsController) -> impl IntoElement {
    when(
        move || {
            controller.snapshot().get().reconnect_needed
                && controller.store.status() == ConnectionStatus::Connected
        },
        move || {
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    text("Reconnect to apply")
                        .text_sm()
                        .text_color(move || theme().muted_foreground),
                )
                .child(button(
                    ButtonContent::label("Reconnect"),
                    ButtonVariant::Outline,
                    ButtonSize::Sm,
                    || false,
                    move || controller.reconnect(),
                ))
        },
    )
}

fn can_save(snapshot: &SettingsSnapshot) -> bool {
    snapshot.has_schema
        && snapshot.dirty
        && !snapshot.saving
        && !snapshot.action_update_active
        && snapshot.general_errors.is_empty()
        && !snapshot.items.iter().any(|item| {
            matches!(&item.kind, FormItemKind::Control(control) if !control.errors.is_empty())
        })
}
