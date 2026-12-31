use nsh_base::{radio, radio_group, theme};
use nsh_core::{geometry::Axis, prelude::*};

use crate::theme::{on_surface_variant, outline_variant, surface_container};

/// Renders the Proxy/TUN mode selector.
///
/// `selected` returns `"proxy"` or `"tun"`; `on_change` receives the same values.
pub fn mode_selector(
    proxy_label: &'static str,
    tun_label: &'static str,
    selected: impl Fn() -> SharedString + Clone + 'static,
    disabled: impl Fn() -> bool + Clone + 'static,
    on_change: impl Fn(&str) + Clone + 'static,
) -> impl IntoElement {
    let proxy_checked = {
        let selected = selected.clone();
        move || selected().as_str() == "proxy"
    };
    let tun_checked = {
        let selected = selected.clone();
        move || selected().as_str() == "tun"
    };

    radio_group()
        .accessibility_label("Tunnel mode")
        .axis(Axis::Horizontal)
        .flex_row()
        .items_center()
        .p_1()
        .gap_1()
        .rounded_full()
        .bg(surface_container)
        .border_1()
        .border_color(outline_variant)
        .child(mode_option(
            "proxy",
            proxy_label,
            proxy_checked,
            disabled.clone(),
            on_change.clone(),
        ))
        .child(mode_option(
            "tun",
            tun_label,
            tun_checked,
            disabled,
            on_change,
        ))
}

fn mode_option(
    value: &'static str,
    label: &'static str,
    checked: impl Fn() -> bool + Clone + 'static,
    disabled: impl Fn() -> bool + 'static,
    on_change: impl Fn(&str) + 'static,
) -> impl IntoElement {
    let hover_checked = checked.clone();
    let label_checked = checked.clone();

    radio()
        .accessibility_label(label)
        .checked(checked)
        .disabled(disabled)
        .on_change(move |next: &bool| {
            if *next {
                on_change(value);
            }
        })
        .px_3()
        .py_1()
        .items_center()
        .justify_center()
        .rounded_full()
        .text_sm()
        .text_color(move || {
            if label_checked() {
                theme().primary_foreground
            } else {
                on_surface_variant()
            }
        })
        .checked_style(|s| s.bg(move || theme().primary))
        .hover(|s| {
            s.text_color(move || {
                if hover_checked() {
                    theme().primary_foreground
                } else {
                    theme().foreground
                }
            })
        })
        .active(|s| s.opacity(0.85))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.5))
        .transition_colors()
        .duration(300.0)
        .child(text(label))
}
