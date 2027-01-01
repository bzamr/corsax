use corsax_ui::form_field;
use nsh_base::theme;
use nsh_core::prelude::*;
use serde_json::Value;

use crate::plugin_settings::{ActionFlow, ControlView, FieldKind, FormItem, FormItemKind};

use super::control_inputs;
use super::controller::PluginSettingsController;

pub(super) fn form_rows(controller: PluginSettingsController) -> impl IntoElement {
    each(
        move || controller.snapshot().get().items,
        |item: &FormItem| item_key(item),
        move |item, _index| item_row(item, controller),
    )
}

fn item_key(item: &FormItem) -> String {
    let kind = match &item.kind {
        FormItemKind::Group(_) => "group".to_owned(),
        FormItemKind::Control(control) => format!(
            "control-{}:{}:{}:{}",
            control.field, control.kind as u8, control.masked, control.multiline
        ),
    };
    format!("{}:{}:{kind}", item.path, item.depth)
}

fn item_row(item: ReadSignal<FormItem>, controller: PluginSettingsController) -> impl IntoElement {
    let initial = item.get_untracked();
    let depth = initial.depth;
    let content: AnyElement = match initial.kind {
        FormItemKind::Group(_) => group_row(item).into_element(),
        FormItemKind::Control(control) => control_row(item, controller, control, depth),
    };
    view().child(content).style_when(
        move || !item.with(|item| item.visible),
        |style| style.hidden(),
    )
}

fn group_row(item: ReadSignal<FormItem>) -> impl IntoElement {
    let depth = item.get_untracked().depth;
    view().ps(px(8.0 * depth as f32)).gap_1().child(
        text(move || {
            item.with(|item| match &item.kind {
                FormItemKind::Group(label) => label.clone(),
                _ => String::new(),
            })
        })
        .text_sm()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(move || theme().foreground),
    )
}

fn control_row(
    item: ReadSignal<FormItem>,
    controller: PluginSettingsController,
    control: ControlView,
    depth: usize,
) -> AnyElement {
    let content: AnyElement = match control.kind {
        FieldKind::Text | FieldKind::Number => {
            control_inputs::text_control(item, controller, control)
        }
        FieldKind::Secret => control_inputs::secret_control(item, controller, control),
        FieldKind::File => control_inputs::file_control(item, controller, control),
        FieldKind::Boolean => control_inputs::boolean_control(item, controller, control),
        FieldKind::Enum => control_inputs::enum_control(item, controller, control),
    };
    view()
        .ps(px(8.0 * depth as f32))
        .child(field_shell(item, content))
        .into_element()
}

fn field_shell(item: ReadSignal<FormItem>, content: impl IntoElement) -> impl IntoElement {
    form_field(
        move || {
            control_view(&item)
                .map(|control| SharedString::from(control.label))
                .unwrap_or_default()
        },
        move || {
            control_view(&item)
                .and_then(|control| control.description)
                .map(SharedString::from)
        },
        move || {
            control_view(&item)
                .map(|control| {
                    control
                        .errors
                        .into_iter()
                        .map(|error| SharedString::from(error.message))
                        .collect()
                })
                .unwrap_or_default()
        },
        content,
    )
}

pub(super) fn control_view(item: &ReadSignal<FormItem>) -> Option<ControlView> {
    item.with(|item| match &item.kind {
        FormItemKind::Control(control) => Some(control.clone()),
        _ => None,
    })
}

pub(super) fn disabled(controller: PluginSettingsController, item: &ReadSignal<FormItem>) -> bool {
    !item.with(|item| item.enabled)
        || controller.snapshot().with(|snapshot| {
            snapshot.saving
                || snapshot.file_picker_active
                || snapshot
                    .action_flow
                    .as_ref()
                    .is_some_and(ActionFlow::active)
        })
}

pub(super) fn invalid(item: &ReadSignal<FormItem>) -> bool {
    control_view(item).is_some_and(|control| !control.errors.is_empty())
}

pub(super) fn value_text(control: &ControlView) -> String {
    match control.value.as_ref() {
        Some(Value::String(value)) => value.clone(),
        Some(value) => value.to_string(),
        None => String::new(),
    }
}

pub(super) fn placeholder(control: &ControlView) -> Option<String> {
    control.placeholder.clone().or_else(|| match control.kind {
        FieldKind::Number => Some("123".to_owned()),
        FieldKind::Enum => Some("Select…".to_owned()),
        _ => None,
    })
}
