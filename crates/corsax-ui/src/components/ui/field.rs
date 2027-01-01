use std::rc::Rc;

use nsh_base::{checkbox as base_checkbox, input, theme};
use nsh_core::prelude::*;

use crate::theme::{font_size, on_surface_variant, outline_variant};

#[derive(Debug, Clone, Copy, Default)]
pub struct FormInputOptions {
    pub masked: bool,
    pub multiline: bool,
}

/// A labeled field with description and structured inline errors.
pub fn form_field(
    label: impl Fn() -> SharedString + 'static,
    description: impl Fn() -> Option<SharedString> + 'static,
    errors: impl Fn() -> Vec<SharedString> + 'static,
    content: impl IntoElement,
) -> impl IntoElement {
    view()
        .w_full()
        .flex_col()
        .gap_1()
        .child(
            text(label)
                .text_size(font_size("text-label-sm", 12.0))
                .text_color(on_surface_variant),
        )
        .child(content)
        .child(dynamic(move || match description() {
            Some(description) => text(description)
                .text_size(font_size("text-body-sm", 12.0))
                .text_color(on_surface_variant)
                .into_element(),
            None => view().into_element(),
        }))
        .child(dynamic(move || error_list(errors())))
}

/// A controlled input styled by the shared Corsax theme.
pub fn form_input(
    value: impl Fn() -> String + 'static,
    placeholder: impl Fn() -> Option<String> + 'static,
    label: impl Fn() -> SharedString + 'static,
    disabled: impl Fn() -> bool + 'static,
    invalid: impl Fn() -> bool + 'static,
    options: FormInputOptions,
    on_change: impl Fn(&str) + 'static,
) -> impl IntoElement {
    input()
        .value(value)
        .on_change(on_change)
        .placeholder(move || placeholder().unwrap_or_default())
        .placeholder_color(|| color(theme().muted_foreground))
        .caret_color(|| color(theme().primary))
        .label(label)
        .disabled(disabled)
        .masked(options.masked)
        .multiline(options.multiline)
        .min_h(px(32.0))
        .px(px(12.0))
        .py(px(6.0))
        .text_size(font_size("text-body-sm", 14.0))
        .text_color(move || theme().foreground)
        .rounded(crate::theme::radius("radius-icon", 6.0))
        .border_1()
        .border_color(move || {
            if invalid() {
                theme().destructive
            } else {
                outline_variant()
            }
        })
        .bg(crate::theme::surface_container)
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.5))
}

/// A controlled checkbox with a reactive accessible label.
pub fn form_checkbox(
    checked: impl Fn() -> bool + 'static,
    label: impl Fn() -> SharedString + 'static,
    disabled: impl Fn() -> bool + 'static,
    on_change: impl Fn(bool) + 'static,
) -> impl IntoElement {
    let label: Rc<dyn Fn() -> SharedString> = Rc::new(label);
    let accessibility_label = label.clone();
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(
            base_checkbox()
                .checked(checked)
                .disabled(disabled)
                .on_change(move |next: &bool| on_change(*next))
                .accessibility_label(move || accessibility_label())
                .size(px(16.0))
                .rounded(px(4.0))
                .border_1()
                .border_color(move || theme().border)
                .checked_style(|s| {
                    s.bg(move || theme().primary)
                        .border_color(move || theme().primary)
                })
                .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
                .disabled_style(|s| s.opacity(0.5))
                .indicator_style(|s| {
                    s.size(px(12.0))
                        .text_color(move || theme().primary_foreground)
                }),
        )
        .child(text(move || label()).text_sm())
}

fn error_list(errors: Vec<SharedString>) -> AnyElement {
    if errors.is_empty() {
        return view().into_element();
    }
    view()
        .flex_col()
        .gap_1()
        .children(errors.into_iter().map(|error| {
            text(error)
                .text_size(font_size("text-body-sm", 12.0))
                .text_color(move || theme().destructive)
        }))
        .into_element()
}
