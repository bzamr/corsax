use nsh_core::prelude::*;

use super::model::{LocationSelectorGroup, LocationTarget, LocationViewMode};
use super::rows::location_row;
use crate::components::ui::button::{ButtonContent, ButtonSize, ButtonVariant, button};
use crate::components::ui::card::group_header;
use crate::components::ui::empty::empty_state;
use crate::components::ui::icon::IconName;
use crate::components::ui::input::text_input;
use crate::components::ui::select::{SelectOption, SelectSize, select_field};
use crate::components::ui::tabs::{TabItem, TabsVariant, tabs_bar};
use crate::theme::{outline_variant, radius, surface_container};

#[allow(clippy::too_many_arguments)]
pub fn location_selector(
    groups: impl Fn() -> Vec<LocationSelectorGroup> + Clone + 'static,
    filters: impl Fn() -> Vec<SelectOption> + Clone + 'static,
    mode: impl Fn() -> LocationViewMode + Clone + 'static,
    selected_plugin: impl Fn() -> SharedString + Clone + 'static,
    query: impl Fn() -> SharedString + Clone + 'static,
    disabled: impl Fn() -> bool + Clone + 'static,
    on_mode: impl Fn(LocationViewMode) + Clone + 'static,
    on_plugin: impl Fn(&str) + Clone + 'static,
    on_query: impl Fn(&str) + 'static,
    on_select: impl Fn(&LocationTarget) + Clone + 'static,
    on_override: impl Fn(&LocationTarget, Option<String>) + Clone + 'static,
    on_refresh: impl Fn() + Clone + 'static,
) -> impl IntoElement {
    let editing = signal(None::<LocationTarget>);
    let draft = signal(String::new());
    let view_items = vec![
        TabItem {
            value: SharedString::from("all"),
            label: SharedString::from("All"),
        },
        TabItem {
            value: SharedString::from("plugin"),
            label: SharedString::from("By plugin"),
        },
    ];
    let selected_view = {
        let mode = mode.clone();
        move || {
            SharedString::from(match mode() {
                LocationViewMode::All => "all",
                LocationViewMode::PerPlugin => "plugin",
            })
        }
    };
    let change_view = {
        let on_mode = on_mode.clone();
        move |value: &str| {
            on_mode(if value == "plugin" {
                LocationViewMode::PerPlugin
            } else {
                LocationViewMode::All
            });
        }
    };
    let plugin_filter = {
        let mode = mode.clone();
        let selected_plugin = selected_plugin.clone();
        let disabled = disabled.clone();
        let on_plugin = on_plugin.clone();
        let on_mode = on_mode.clone();
        move || {
            let mode = mode();
            if mode == LocationViewMode::PerPlugin {
                let selected_plugin = selected_plugin.clone();
                let on_plugin = on_plugin.clone();
                let on_mode = on_mode.clone();
                select_field(
                    filters.clone(),
                    move || Some(selected_plugin()),
                    "Filter by plugin",
                    disabled.clone(),
                    SelectSize::Scope,
                    Some(IconName::Plug),
                    move |next: &Option<SharedString>| {
                        if let Some(value) = next {
                            if value.is_empty() {
                                on_mode(LocationViewMode::All);
                            } else {
                                on_plugin(value.as_str());
                            }
                        }
                    },
                )
                .into_element()
            } else {
                view().into_element()
            }
        }
    };
    let apply = {
        let on_override = on_override.clone();
        move || {
            if let Some(target) = editing.get_untracked() {
                on_override(&target, Some(draft.get_untracked()));
                editing.set(None);
            }
        }
    };
    let clear = {
        let on_override = on_override.clone();
        move || {
            if let Some(target) = editing.get_untracked() {
                on_override(&target, None);
                editing.set(None);
            }
        }
    };
    let apply_disabled = {
        let disabled = disabled.clone();
        move || disabled() || draft.get().len() != 2
    };
    let submit_apply = {
        let apply = apply.clone();
        move |_: &str| apply()
    };
    let edit = move |target: LocationTarget, code: String| {
        draft.set(code);
        editing.set(Some(target));
    };
    let editor_disabled = disabled.clone();
    let editor = when(
        move || editing.get().is_some(),
        move || {
            view()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(radius("radius", 8.0))
                .border_1()
                .border_color(outline_variant)
                .bg(surface_container)
                .child(text("Country override"))
                .child(text_input(
                    move || SharedString::from(draft.get()),
                    "ISO code (e.g. US)",
                    "Country code",
                    editor_disabled.clone(),
                    move |value: &str| draft.set(value.to_owned()),
                    submit_apply.clone(),
                ))
                .child(
                    view()
                        .flex_row()
                        .gap_2()
                        .child(button(
                            ButtonContent::label("Apply"),
                            ButtonVariant::Default,
                            ButtonSize::Sm,
                            apply_disabled.clone(),
                            apply.clone(),
                        ))
                        .child(button(
                            ButtonContent::label("Clear"),
                            ButtonVariant::Outline,
                            ButtonSize::Sm,
                            editor_disabled.clone(),
                            clear.clone(),
                        ))
                        .child(button(
                            ButtonContent::label("Cancel"),
                            ButtonVariant::Ghost,
                            ButtonSize::Sm,
                            editor_disabled.clone(),
                            move || editing.set(None),
                        )),
                )
        },
    );
    let row_groups = groups.clone();
    let row_disabled = disabled.clone();
    let row_on_select = on_select.clone();
    let rows = each(
        row_groups,
        |group| group.key.to_string(),
        move |group, _index| {
            let disabled = row_disabled.clone();
            let on_select = row_on_select.clone();
            let show_plugin_names = move || group.get().show_plugin_names;
            view()
                .flex_col()
                .gap_2()
                .child(group_header(
                    move || group.get().title.clone(),
                    move || SharedString::from(format!("{} location(s)", group.get().items.len())),
                ))
                .child(each(
                    move || group.get().items,
                    |item| item.target.key(),
                    move |item, _index| {
                        location_row(
                            item,
                            show_plugin_names,
                            disabled.clone(),
                            on_select.clone(),
                            edit,
                        )
                    },
                ))
        },
    );

    view()
        .flex_col()
        .gap_3()
        .w_full()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(view().flex_1().min_w_0().child(tabs_bar(
                    view_items,
                    selected_view,
                    disabled.clone(),
                    TabsVariant::Segmented,
                    "Location view",
                    change_view,
                )))
                .child(button(
                    ButtonContent::label("Refresh"),
                    ButtonVariant::Ghost,
                    ButtonSize::Sm,
                    disabled.clone(),
                    on_refresh,
                )),
        )
        .child(text_input(
            {
                let query = query.clone();
                move || query()
            },
            "Search locations",
            "Search locations",
            disabled.clone(),
            on_query,
            |_| {},
        ))
        .child(dynamic(plugin_filter))
        .child(editor)
        .child(when(
            move || groups().is_empty(),
            || {
                empty_state(
                    IconName::Network,
                    "No locations found",
                    "Try another search or refresh locations.",
                )
            },
        ))
        .child(rows)
}
