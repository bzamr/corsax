use corsax_ui::{
    ButtonContent, ButtonSize, ButtonVariant, FormInputOptions, SelectOption, SelectSize, button,
    file_picker_row, form_checkbox, form_input, select_field,
};
use nsh_core::prelude::*;
use serde_json::Value;

use crate::plugin_settings::{ControlView, FormItem, SecretEditKind};

use super::controller::PluginSettingsController;
use super::controls::{control_view, disabled, invalid, placeholder, value_text};

pub(super) fn text_control(
    item: ReadSignal<FormItem>,
    controller: PluginSettingsController,
    control: ControlView,
) -> AnyElement {
    let field = control.field.clone();
    let kind = control.kind;
    let options = FormInputOptions {
        masked: control.masked,
        multiline: control.multiline,
    };
    form_input(
        move || {
            control_view(&item)
                .map(|control| value_text(&control))
                .unwrap_or_default()
        },
        move || control_view(&item).and_then(|control| placeholder(&control)),
        move || {
            control_view(&item)
                .map(|control| SharedString::from(control.label))
                .unwrap_or_default()
        },
        move || disabled(controller, &item),
        move || invalid(&item),
        options,
        move |text| controller.set_text(field.clone(), kind, text.to_owned()),
    )
    .into_element()
}

pub(super) fn secret_control(
    item: ReadSignal<FormItem>,
    controller: PluginSettingsController,
    control: ControlView,
) -> AnyElement {
    let field = control.field.clone();
    let clear_field = field.clone();
    view()
        .flex_col()
        .gap_1()
        .child(form_input(
            move || {
                let field = control_view(&item)
                    .map(|control| control.field)
                    .unwrap_or_default();
                controller.snapshot().with(|snapshot| {
                    snapshot
                        .secret_buffers
                        .get(&field)
                        .cloned()
                        .unwrap_or_default()
                })
            },
            move || {
                control_view(&item).map(|control| match control.secret_edit {
                    Some(SecretEditKind::Cleared) => "Secret cleared".to_owned(),
                    Some(SecretEditKind::Typed) => "New secret".to_owned(),
                    None if control.secret_saved => "Saved in keyring".to_owned(),
                    None => "Enter secret".to_owned(),
                })
            },
            move || {
                control_view(&item)
                    .map(|control| SharedString::from(control.label))
                    .unwrap_or_default()
            },
            move || disabled(controller, &item),
            move || invalid(&item),
            FormInputOptions {
                masked: true,
                multiline: false,
            },
            move |text| controller.set_secret_buffer(field.clone(), text.to_owned()),
        ))
        .child(when(
            move || {
                control_view(&item)
                    .is_some_and(|control| control.secret_saved || control.secret_edit.is_some())
            },
            move || {
                let clear_field = clear_field.clone();
                button(
                    ButtonContent::label("Clear"),
                    ButtonVariant::Ghost,
                    ButtonSize::Xs,
                    move || disabled(controller, &item),
                    move || controller.clear_secret(clear_field.clone()),
                )
            },
        ))
        .into_element()
}

pub(super) fn file_control(
    item: ReadSignal<FormItem>,
    controller: PluginSettingsController,
    control: ControlView,
) -> AnyElement {
    let field = control.field;
    file_picker_row(
        move || {
            control_view(&item)
                .map(|control| {
                    control
                        .file_names
                        .into_iter()
                        .map(SharedString::from)
                        .collect()
                })
                .unwrap_or_default()
        },
        move || disabled(controller, &item),
        move || controller.choose_file(field.clone()),
    )
    .into_element()
}

pub(super) fn boolean_control(
    item: ReadSignal<FormItem>,
    controller: PluginSettingsController,
    control: ControlView,
) -> AnyElement {
    let field = control.field;
    form_checkbox(
        move || {
            control_view(&item)
                .and_then(|control| control.value)
                .and_then(|value| value.as_bool())
                .unwrap_or(false)
        },
        move || {
            control_view(&item)
                .map(|control| SharedString::from(control.label))
                .unwrap_or_default()
        },
        move || disabled(controller, &item),
        move |value| controller.set_json(field.clone(), Value::Bool(value)),
    )
    .into_element()
}

pub(super) fn enum_control(
    item: ReadSignal<FormItem>,
    controller: PluginSettingsController,
    control: ControlView,
) -> AnyElement {
    let field = control.field;
    select_field(
        move || {
            control_view(&item)
                .map(|control| {
                    control
                        .choices
                        .into_iter()
                        .map(|choice| SelectOption {
                            value: SharedString::from(choice.value),
                            title: SharedString::from(choice.label),
                        })
                        .collect()
                })
                .unwrap_or_default()
        },
        move || {
            control_view(&item).and_then(|control| {
                let value = control.value.as_ref()?;
                control
                    .choices
                    .iter()
                    .find(|choice| choice.json == *value)
                    .map(|choice| SharedString::from(choice.value.clone()))
            })
        },
        move || {
            control_view(&item)
                .map(|control| SharedString::from(control.label))
                .unwrap_or_default()
        },
        move || disabled(controller, &item),
        SelectSize::Md,
        None,
        move |next: &Option<SharedString>| {
            let Some(next) = next else {
                return;
            };
            let selected = control_view(&item).and_then(|control| {
                control
                    .choices
                    .into_iter()
                    .find(|choice| choice.value == next.as_str())
                    .map(|choice| choice.json)
            });
            if let Some(selected) = selected {
                controller.set_json(field.clone(), selected);
            }
        },
    )
    .into_element()
}
