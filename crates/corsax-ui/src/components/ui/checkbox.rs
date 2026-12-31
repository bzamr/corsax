use nsh_base::{checkbox as base_checkbox, theme};
use nsh_core::prelude::*;

pub fn checkbox(
    checked: impl Fn() -> bool + 'static,
    label: &'static str,
    disabled: impl Fn() -> bool + 'static,
    on_change: impl Fn(bool) + 'static,
) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(
            base_checkbox()
                .checked(checked)
                .disabled(disabled)
                .on_change(move |next: &bool| on_change(*next))
                .accessibility_label(label)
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
        .child(text(label).text_sm())
}
