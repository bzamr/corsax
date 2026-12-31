use nsh_base::{radio, theme};
use nsh_core::prelude::*;

use super::icon::{IconName, icon};
use crate::theme::{
    font_size, mono_font, on_surface_variant, outline_variant, radius, surface_container,
    surface_container_high,
};

/// A settings row with a leading title/description block and a trailing control.
pub fn setting_row(
    title: &'static str,
    description: Option<&'static str>,
    trailing: impl IntoElement,
) -> impl IntoElement {
    let has_description = description.is_some();
    let mut copy = view().flex_1().min_w_0().flex_col();
    if has_description {
        copy = copy.gap(px(2.0));
    }
    copy = copy.child(
        text(title)
            .text_size(font_size(
                if has_description {
                    "text-label-lg"
                } else {
                    "text-label-md"
                },
                if has_description { 14.0 } else { 12.0 },
            ))
            .text_color(move || theme().foreground),
    );
    if let Some(description) = description {
        copy = copy.child(
            text(description)
                .text_size(font_size("text-body-sm", 12.0))
                .text_color(on_surface_variant),
        );
    }
    let mut row = view()
        .w_full()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_3()
        .child(copy);
    if has_description {
        row = row.items_start();
    }
    let trailing = if has_description {
        view().mt(px(2.0)).child(trailing)
    } else {
        view().child(trailing)
    };
    row.child(trailing)
}

/// A selectable card row with NSH radio semantics and the design's visual states.
pub fn radio_row(
    title: impl IntoReactive<SharedString>,
    subtitle: impl IntoReactive<SharedString>,
    checked: impl Fn() -> bool + Clone + 'static,
    disabled: impl Fn() -> bool + 'static,
    accessibility_label: SharedString,
    on_select: impl Fn() + 'static,
) -> impl IntoElement {
    let checked_for_control = checked.clone();
    let checked_for_border = checked.clone();
    let checked_for_bg = checked.clone();
    let checked_for_title = checked.clone();
    let checked_for_check = checked;

    radio()
        .checked(checked_for_control)
        .disabled(disabled)
        .on_change(move |next: &bool| {
            if *next {
                on_select();
            }
        })
        .accessibility_label(accessibility_label)
        .w_full()
        .flex_row()
        .items_center()
        .justify_between()
        .gap(px(12.0))
        .px(px(12.0))
        .py(px(12.0))
        .rounded(radius("radius", 8.0))
        .border_1()
        .border_color(move || {
            if checked_for_border() {
                theme().primary.opacity(0.5)
            } else {
                outline_variant()
            }
        })
        .bg(move || {
            if checked_for_bg() {
                surface_container_high()
            } else {
                surface_container()
            }
        })
        .hover(|s| s.border_color(on_surface_variant()))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.5))
        .transition_colors()
        .duration(150.0)
        .child(
            view()
                .flex_1()
                .min_w(px(0.0))
                .flex_col()
                .child(
                    text(title)
                        .text_size(font_size("text-title-sm", 14.0))
                        .text_color(move || {
                            if checked_for_title() {
                                theme().primary
                            } else {
                                theme().foreground
                            }
                        }),
                )
                .child(
                    text(subtitle)
                        .font_family(mono_font())
                        .text_size(font_size("text-mono-sm", 12.0))
                        .tabular_nums()
                        .text_color(on_surface_variant()),
                ),
        )
        .child(
            view()
                .flex_shrink_0()
                .opacity(move || {
                    if checked_for_check() {
                        1.0_f32
                    } else {
                        0.0_f32
                    }
                })
                .child(icon(IconName::Check, 20.0)),
        )
}
