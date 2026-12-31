use nsh_base::{tab, tabs, theme};
use nsh_core::{geometry::Axis, prelude::*};

use crate::theme::{font_size, on_surface_variant, outline_variant, radius};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabItem {
    pub value: SharedString,
    pub label: SharedString,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabsVariant {
    Segmented,
    Pill,
}

pub fn tabs_bar(
    items: Vec<TabItem>,
    selected: impl Fn() -> SharedString + Clone + 'static,
    disabled: impl Fn() -> bool + Clone + 'static,
    variant: TabsVariant,
    accessibility_label: &'static str,
    on_change: impl Fn(&str) + Clone + 'static,
) -> impl IntoElement {
    let segmented = matches!(variant, TabsVariant::Segmented);
    let tab_height = 28.0;
    let mut list = tabs()
        .orientation(Axis::Horizontal)
        .accessibility_label(accessibility_label)
        .flex_row()
        .w_full()
        .p_1()
        .gap_1()
        .bg(crate::theme::surface_container)
        .border_1()
        .border_color(outline_variant)
        .rounded(radius("radius", 8.0));
    for item in items {
        let selected_tab = selected.clone();
        let disabled_tab = disabled.clone();
        let on_change_tab = on_change.clone();
        let value = item.value;
        let label = item.label;
        let value_text = value.clone();
        let value_selected = value_text.clone();
        let value_color = value_text.clone();
        let value_change = value_text.clone();
        let selected_color = selected_tab.clone();
        let selected_hover = selected_tab.clone();
        let value_hover = value_text.clone();
        let tab_radius = if segmented {
            radius("radius-icon", 6.0)
        } else {
            radius("radius-sheet", 16.0)
        };
        let disabled_tab = disabled_tab;
        let on_change_tab = on_change_tab;
        list = list.child(
            tab()
                .selected(move || selected_tab().as_str() == value_selected.as_str())
                .disabled(disabled_tab)
                .on_press(move |_: &()| on_change_tab(value_change.as_str()))
                .flex_1()
                .h(px(tab_height))
                .items_center()
                .justify_center()
                .rounded(tab_radius)
                .text_size(font_size("text-label-md", 12.0))
                .text_color(move || {
                    if selected_color().as_str() == value_color.as_str() {
                        theme().primary_foreground
                    } else {
                        on_surface_variant()
                    }
                })
                .selected_style(|s| s.bg(move || theme().primary))
                .hover(move |s| {
                    let selected = selected_hover.clone();
                    let value = value_hover.clone();
                    s.text_color(move || {
                        if selected().as_str() == value.as_str() {
                            theme().primary_foreground
                        } else {
                            theme().foreground
                        }
                    })
                })
                .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
                .transition_colors()
                .duration(150.0)
                .child(text(label)),
        );
    }
    list
}
