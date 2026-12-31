use std::rc::Rc;

use nsh_base::{input, theme};
use nsh_core::prelude::*;

use crate::theme::{font_size, on_surface_variant, outline_variant, radius};

pub fn text_input(
    value: impl Fn() -> SharedString + 'static,
    placeholder: &'static str,
    accessibility_label: &'static str,
    disabled: impl Fn() -> bool + 'static,
    on_change: impl Fn(&str) + 'static,
    on_submit: impl Fn(&str) + 'static,
) -> impl IntoElement {
    let value: Rc<dyn Fn() -> SharedString> = Rc::new(value);
    let on_submit: Rc<dyn Fn(&str)> = Rc::new(on_submit);
    let display_value = value.clone();
    let submit_on_submit = on_submit.clone();
    let blur_value = value;
    let submit_on_blur = on_submit;
    input()
        .value(move || display_value().to_string())
        .on_change(on_change)
        .on_submit(move |text: &str| submit_on_submit(text))
        .on_blur(move || submit_on_blur(blur_value().as_str()))
        .placeholder(placeholder)
        .placeholder_color(|| color(theme().muted_foreground))
        .caret_color(|| color(theme().primary))
        .disabled(disabled)
        .label(accessibility_label)
        .h(px(32.0))
        .px(px(12.0))
        .text_size(font_size("text-mono-sm", 12.0))
        .font_family(crate::theme::mono_font())
        .text_color(move || theme().foreground)
        .rounded(radius("radius-icon", 6.0))
        .border_1()
        .border_color(outline_variant)
        .bg(crate::theme::surface_container)
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.5))
}

/// A visible-label text input matching the settings form rhythm.
pub fn labeled_input(
    label: &'static str,
    value: impl Fn() -> SharedString + 'static,
    placeholder: &'static str,
    disabled: impl Fn() -> bool + 'static,
    on_change: impl Fn(&str) + 'static,
    on_submit: impl Fn(&str) + 'static,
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
        .child(text_input(
            value,
            placeholder,
            label,
            disabled,
            on_change,
            on_submit,
        ))
}
