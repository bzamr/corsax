//! App-owned styled controls for the minimal connection window.

use nsh_base::{button, theme};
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
