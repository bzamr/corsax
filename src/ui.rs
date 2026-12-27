//! App-owned styled controls for the minimal connection window.

use nsh_base::{SelectEntry, SelectItem, button, select, switch, theme};
use nsh_core::prelude::*;

/// Control and status color transitions, in milliseconds.
///
/// Used instead of literal durations in controls; reduced motion collapses
/// it to an instant state change.
pub(crate) const MOTION_FAST_MS: f32 = 180.0;

/// A transition duration binding that honors the system's reduced-motion
/// preference.
pub(crate) fn motion_duration(ms: f32) -> impl Fn() -> f32 {
    move || if reduce_motion() { 0.0 } else { ms }
}

/// A semantic button with the app's shared action styling.
pub(crate) fn connection_button(
    label: impl IntoReactive<SharedString>,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .disabled(disabled)
        .on_press(on_press)
        .h_11()
        .px_4()
        .items_center()
        .justify_center()
        .rounded(move || theme().radius)
        .bg(move || theme().primary)
        .hover(|s| s.bg(move || theme().primary.opacity(0.9)))
        .active(|s| s.opacity(0.85))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.5))
        .transition_colors()
        .duration(motion_duration(MOTION_FAST_MS))
        .child(
            text(label)
                .text_sm()
                .text_color(move || theme().primary_foreground),
        )
}

/// A compact secondary action for recoverable connection errors.
pub(crate) fn secondary_button(
    label: impl IntoReactive<SharedString>,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button()
        .disabled(disabled)
        .on_press(on_press)
        .h_11()
        .px_3()
        .items_center()
        .justify_center()
        .rounded(move || theme().radius)
        .bg(move || theme().secondary)
        .hover(|s| s.bg(move || theme().accent))
        .active(|s| s.opacity(0.85))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.5))
        .transition_colors()
        .duration(motion_duration(MOTION_FAST_MS))
        .child(
            text(label)
                .text_sm()
                .text_color(move || theme().secondary_foreground),
        )
}

/// The app's styled plugin picker, backed by NSH's semantic `Select`.
pub(crate) fn plugin_picker(
    items: impl Fn() -> Vec<SelectItem> + 'static,
    selected: Signal<Option<String>>,
    label: impl IntoReactive<SharedString>,
    disabled: impl Fn() -> bool + 'static,
    on_change: impl Fn(&Option<SharedString>) + 'static,
) -> impl IntoElement {
    select()
        .items(items)
        .value(move || selected.get().map(SharedString::from))
        .disabled(disabled)
        .on_change(on_change)
        .accessibility_label("Plugin")
        .placeholder("No plugins found")
        .w_64()
        .trigger(
            view()
                .h_11()
                .px_3()
                .justify_center()
                .rounded(move || theme().radius)
                .border_1()
                .border_color(move || theme().input)
                .bg(move || theme().background)
                .hover(|s| s.bg(move || theme().muted))
                .active(|s| s.opacity(0.85))
                .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
                .disabled_style(|s| s.opacity(0.5))
                .transition_colors()
                .duration(motion_duration(MOTION_FAST_MS))
                .child(
                    text(label)
                        .text_sm()
                        .number_of_lines(1)
                        .text_color(move || theme().foreground)
                        .transition_colors()
                        .duration(motion_duration(MOTION_FAST_MS)),
                ),
        )
        .popup_style(|s| {
            s.p_1()
                .rounded_lg()
                .border_1()
                .border_color(move || theme().border)
                .bg(move || theme().popover)
                .shadow_md()
        })
        .item_class("rounded-md px-2 py-2 focus:bg-accent selected:font-medium disabled:opacity-50")
        .render_item(|item: &SelectEntry| view().child(text(item.title.clone()).text_sm()))
}

/// The app's styled Proxy/TUN switch, backed by NSH's semantic `Switch`.
pub(crate) fn mode_switch(
    checked: impl Fn() -> bool + 'static,
    disabled: impl Fn() -> bool + 'static,
    label: impl IntoReactive<SharedString>,
    on_change: impl Fn(&bool) + 'static,
) -> impl IntoElement {
    switch()
        .checked(checked)
        .disabled(disabled)
        .on_change(on_change)
        .accessibility_label("TUN mode")
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .flex_row()
        .items_center()
        .gap_3()
        .track_class("w-11 h-6 p-0.5 rounded-full bg-muted hover:bg-accent active:opacity-80 checked:bg-primary disabled:opacity-50")
        .thumb_class("size-5 rounded-full bg-background shadow-sm checked:translate-x-5 disabled:opacity-50")
        .track_style(|s| {
            s.transition_colors()
                .duration(motion_duration(MOTION_FAST_MS))
        })
        .thumb_style(|s| {
            s.transition_transform()
                .duration(motion_duration(MOTION_FAST_MS))
        })
        .child(
            text(label)
                .text_sm()
                .text_color(move || theme().foreground)
                .transition_colors()
                .duration(motion_duration(MOTION_FAST_MS)),
        )
}
