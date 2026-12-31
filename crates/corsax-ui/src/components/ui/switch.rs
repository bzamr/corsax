use nsh_base::{switch, theme, toggle};
use nsh_core::prelude::*;

use super::icon::{IconName, icon};
use crate::theme::{outline_variant, surface_highest};

pub fn switch_row(
    checked: impl Fn() -> bool + 'static,
    label: &'static str,
    disabled: impl Fn() -> bool + 'static,
    on_change: impl Fn(bool) + 'static,
) -> impl IntoElement {
    switch()
        .checked(checked)
        .disabled(disabled)
        .on_change(move |next: &bool| on_change(*next))
        .accessibility_label(label)
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .track_style(|s| {
            s.w(px(36.0))
                .h(px(20.0))
                .p(px(2.0))
                .rounded_full()
                .border_1()
                .bg(surface_highest)
                .border_color(outline_variant)
                .checked(|s| {
                    s.bg(move || theme().primary)
                        .border_color(move || theme().primary)
                })
                .transition_colors()
                .duration(150.0)
        })
        .thumb_style(|s| {
            s.size(px(14.0))
                .rounded_full()
                .bg(crate::theme::on_surface_variant)
                .checked(|s| {
                    s.bg(move || theme().primary_foreground)
                        .translate_x(px(16.0))
                })
                .transition_transform()
                .duration(150.0)
        })
}

/// An icon-only toggle button sized to match the segmented tabs bar.
pub fn toggle_icon(
    icon_name: IconName,
    accessibility_label: &'static str,
    pressed: impl Fn() -> bool + 'static,
    disabled: impl Fn() -> bool + 'static,
    on_change: impl Fn(bool) + 'static,
) -> impl IntoElement {
    toggle()
        .pressed(pressed)
        .disabled(disabled)
        .on_change(move |next: &bool| on_change(*next))
        .accessibility_label(accessibility_label)
        .size(px(40.0))
        .items_center()
        .justify_center()
        .rounded(px(8.0))
        .border_1()
        .border_color(outline_variant)
        .bg(move || theme().background)
        .text_color(move || theme().muted_foreground)
        .hover(|s| {
            s.bg(move || theme().accent)
                .text_color(move || theme().foreground)
        })
        .pressed_style(|s| {
            s.bg(move || theme().primary)
                .border_color(move || theme().primary)
                .text_color(move || theme().primary_foreground)
        })
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.5))
        .transition_colors()
        .duration(150.0)
        .child(icon(icon_name, 16.0))
}
