use corsax_ui::{
    ButtonContent, ButtonSize, ButtonVariant, FormInputOptions, card, form_input, modal_dialog,
    section_label,
};
use nsh_base::theme;
use nsh_core::prelude::*;

use super::controller::PluginSettingsController;
use crate::plugin_settings::{ActionFlow, SettingsSnapshot};

pub(super) fn plugin_actions(controller: PluginSettingsController) -> impl IntoElement {
    view()
        .flex_col()
        .gap_2()
        .child(when(
            move || !controller.snapshot().get().actions.is_empty(),
            move || {
                card(corsax_ui::CardPadding::Md)
                    .gap_2()
                    .child(section_label("Plugin Commands"))
                    .child(each(
                        move || controller.snapshot().get().actions,
                        |action: &corsax_core::ActionDescriptor| action.id.clone(),
                        move |action, _index| {
                            let id = action.get_untracked().id.clone();
                            let destructive = action.get_untracked().confirm.is_some();
                            corsax_ui::button(
                                ButtonContent::label(move || {
                                    SharedString::from(action.with(|action| {
                                        action.label.clone().unwrap_or_else(|| action.id.clone())
                                    }))
                                }),
                                if destructive {
                                    ButtonVariant::Destructive
                                } else {
                                    ButtonVariant::Outline
                                },
                                ButtonSize::Sm,
                                move || commands_disabled(controller),
                                move || controller.request_action(id.clone()),
                            )
                        },
                    ))
            },
        ))
        .child(action_feedback(controller))
}

pub(super) fn action_dialogs(controller: PluginSettingsController) -> impl IntoElement {
    view()
        .child(when(
            move || controller.snapshot().get().confirm_prompt.is_some(),
            move || confirm_dialog(controller),
        ))
        .child(when(
            move || {
                controller
                    .snapshot()
                    .get()
                    .action_flow
                    .and_then(|flow| flow.prompt)
                    .is_some()
            },
            move || prompt_dialog(controller),
        ))
}

fn confirm_dialog(controller: PluginSettingsController) -> AnyElement {
    let Some(prompt) = controller.snapshot().get().confirm_prompt else {
        return view().into_element();
    };
    let message = prompt.message;
    modal_dialog(
        || SharedString::from("Confirm plugin action"),
        move || controller.cancel_confirm(),
        view()
            .flex_col()
            .gap_3()
            .child(text(message).text_color(move || theme().foreground))
            .child(dialog_actions(
                move || controller.cancel_confirm(),
                move || controller.confirm_action(),
                "Confirm",
                ButtonVariant::Destructive,
                || false,
            )),
    )
    .into_element()
}

fn prompt_dialog(controller: PluginSettingsController) -> AnyElement {
    let prompt = controller
        .snapshot()
        .get()
        .action_flow
        .and_then(|flow| flow.prompt)
        .unwrap_or_default();
    let placeholder = prompt.clone();
    let input_label = prompt.clone();
    modal_dialog(
        || SharedString::from("Plugin action"),
        move || controller.cancel_prompt(),
        view()
            .flex_col()
            .gap_3()
            .child(text(prompt).text_color(move || theme().foreground))
            .child(form_input(
                move || controller.snapshot().get().prompt_input,
                move || Some(placeholder.clone()),
                move || SharedString::from(input_label.clone()),
                || false,
                || false,
                FormInputOptions::default(),
                move |text| controller.set_prompt_input(text.to_owned()),
            ))
            .child(dialog_actions(
                move || controller.cancel_prompt(),
                move || controller.submit_prompt(),
                "Submit",
                ButtonVariant::Default,
                move || {
                    controller
                        .snapshot()
                        .get()
                        .action_flow
                        .is_some_and(|flow| flow.busy)
                },
            )),
    )
    .into_element()
}

fn dialog_actions(
    cancel: impl Fn() + 'static,
    submit: impl Fn() + 'static,
    label: &'static str,
    variant: ButtonVariant,
    disabled: impl Fn() -> bool + 'static,
) -> impl IntoElement {
    view()
        .flex_row()
        .justify_end()
        .gap_2()
        .child(corsax_ui::button(
            ButtonContent::label("Cancel"),
            ButtonVariant::Outline,
            ButtonSize::Sm,
            || false,
            cancel,
        ))
        .child(corsax_ui::button(
            ButtonContent::label(label),
            variant,
            ButtonSize::Sm,
            disabled,
            submit,
        ))
}

fn action_feedback(controller: PluginSettingsController) -> impl IntoElement {
    when(
        move || feedback(&controller.snapshot().get()).is_some(),
        move || {
            text(move || feedback(&controller.snapshot().get()).unwrap_or_default()).text_color(
                move || {
                    if controller
                        .snapshot()
                        .get()
                        .action_flow
                        .and_then(|flow| flow.feedback)
                        .is_some_and(|feedback| !feedback.ok)
                    {
                        theme().destructive
                    } else {
                        theme().muted_foreground
                    }
                },
            )
        },
    )
}

fn feedback(snapshot: &SettingsSnapshot) -> Option<SharedString> {
    let feedback = snapshot.action_flow.as_ref()?.feedback.as_ref()?;
    Some(
        feedback
            .message
            .clone()
            .map(SharedString::from)
            .unwrap_or_else(|| {
                SharedString::from(if feedback.ok {
                    "Action completed"
                } else {
                    "Action failed"
                })
            }),
    )
}

fn commands_disabled(controller: PluginSettingsController) -> bool {
    controller.snapshot().with(|snapshot| {
        snapshot.saving
            || snapshot.file_picker_active
            || snapshot
                .action_flow
                .as_ref()
                .is_some_and(ActionFlow::active)
    })
}
