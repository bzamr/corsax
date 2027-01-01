use nsh_base::{radio, theme};
use nsh_core::prelude::*;

use super::model::{LocationSelectorItem, LocationTarget};
use crate::components::ui::badge::{BadgeTone, badge};
use crate::components::ui::button::{ButtonContent, ButtonSize, ButtonVariant, button};
use crate::theme::{
    font_size, on_surface_variant, outline_variant, radius, surface_container,
    surface_container_high,
};

pub(super) fn location_row(
    item: ReadSignal<LocationSelectorItem>,
    show_plugin_name: impl Fn() -> bool + Clone + 'static,
    disabled: impl Fn() -> bool + Clone + 'static,
    on_select: impl Fn(&LocationTarget) + Clone + 'static,
    on_edit: impl Fn(LocationTarget, String) + 'static,
) -> impl IntoElement {
    let checked = move || item.with(|item| item.selected);
    let border = move || {
        if item.with(|item| item.selected) {
            theme().primary.opacity(0.5)
        } else {
            outline_variant()
        }
    };
    let background = move || {
        if item.with(|item| item.selected) {
            surface_container_high()
        } else {
            surface_container()
        }
    };
    let title = move || item.with(|item| item.label.clone());
    let subtitle = move || subtitle(item.get(), show_plugin_name());
    let accessibility = move || {
        SharedString::from(item.with(|item| format!("{} ({})", item.label, item.plugin_name)))
    };
    let select_target = {
        let on_select = on_select.clone();
        move || {
            let target = item.get_untracked().target.clone();
            on_select(&target);
        }
    };
    let edit_target = move || {
        let current = item.get_untracked();
        let code = current
            .user_country_code
            .or(current.country_code)
            .map_or_else(String::new, |code| code.to_string());
        on_edit(current.target.clone(), code);
    };
    let detected = when(
        move || item.with(|item| item.detected),
        || badge("Detected", BadgeTone::Neutral, false),
    )
    .otherwise(view);
    let trailing = view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(detected)
        .child(button(
            ButtonContent::label("Country"),
            ButtonVariant::Ghost,
            ButtonSize::Xs,
            disabled.clone(),
            edit_target,
        ));
    let copy = view()
        .flex_1()
        .min_w_0()
        .flex_col()
        .child(
            text(title)
                .text_size(font_size("text-title-sm", 14.0))
                .text_color(move || theme().foreground),
        )
        .child(
            text(subtitle)
                .text_size(font_size("text-body-sm", 12.0))
                .text_color(on_surface_variant),
        );

    radio()
        .checked(checked)
        .disabled(disabled)
        .on_change(move |next: &bool| {
            if *next {
                select_target();
            }
        })
        .accessibility_label(accessibility)
        .w_full()
        .flex_row()
        .items_center()
        .gap_2()
        .px_3()
        .py_2()
        .rounded(radius("radius", 8.0))
        .border_1()
        .border_color(border)
        .bg(background)
        .hover(|s| s.border_color(on_surface_variant()))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.5))
        .transition_colors()
        .duration(150.0)
        .child(copy)
        .child(trailing)
}

fn subtitle(item: LocationSelectorItem, show_plugin_name: bool) -> SharedString {
    let mut parts = Vec::new();
    if show_plugin_name {
        parts.push(item.plugin_name.to_string());
    }
    if let Some(city) = item.city {
        parts.push(city.to_string());
    }
    if let Some(code) = item.country_code {
        parts.push(code.to_string());
    }
    if parts.is_empty() {
        parts.push(item.target.location_id.map_or_else(
            || "Default / Configured profile".to_owned(),
            |id| id.to_string(),
        ));
    }
    SharedString::from(parts.join(" · "))
}
