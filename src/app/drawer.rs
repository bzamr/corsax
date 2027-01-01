use corsax_ui::theme::{font_size, mono_font, on_surface_variant};
use corsax_ui::{CardPadding, IconName, card, empty_state, group_header, icon, radio_row};
use nsh_base::radio_group;
use nsh_core::geometry::Axis;
use nsh_core::prelude::*;

use crate::store::AppStore;

#[derive(Clone, PartialEq, Eq)]
struct DrawerItem {
    target_id: String,
    title: String,
    mono: String,
}

#[derive(Clone, PartialEq, Eq)]
struct DrawerGroup {
    key: String,
    title: String,
    count_label: String,
    items: Vec<DrawerItem>,
}

fn drawer_groups(store: AppStore, scope: &str) -> Vec<DrawerGroup> {
    let all = store.plugins();
    let show_all = scope.is_empty() || !all.iter().any(|plugin| plugin.id == scope);
    let items: Vec<DrawerItem> = all
        .into_iter()
        .filter(|plugin| show_all || plugin.id == scope)
        .map(|plugin| {
            let name = plugin.name.trim();
            let title = if name.is_empty() {
                plugin.id.clone()
            } else {
                name.to_owned()
            };
            DrawerItem {
                target_id: plugin.id.clone(),
                title,
                mono: plugin.id,
            }
        })
        .collect();
    if items.is_empty() {
        return Vec::new();
    }
    let count_label = if items.len() == 1 {
        "1 plugin".to_owned()
    } else {
        format!("{} plugins", items.len())
    };
    vec![DrawerGroup {
        key: "installed-plugins".to_owned(),
        title: "Installed Plugins".to_owned(),
        count_label,
        items,
    }]
}

pub(crate) fn drawer_header(store: AppStore) -> impl IntoElement {
    view()
        .flex_col()
        .gap_3()
        .px(px(16.0))
        .pt(px(8.0))
        .pb(px(12.0))
        .child(
            text(move || store.selected_plugin_name())
                .text_size(corsax_ui::theme::font_size("text-headline-lg", 28.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_center(),
        )
        .child(crate::ui::exit_ip_card(store))
        .test_id("drawer-fixed-summary")
}

fn telemetry_metric(
    icon_name: IconName,
    direction: &'static str,
    value: impl IntoReactive<SharedString>,
) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(
            view()
                .role(AccessibilityRole::Image)
                .label(direction)
                .text_color(on_surface_variant())
                .child(icon(icon_name, 16.0)),
        )
        .child(text(value).text_sm().font_family(mono_font()))
}

fn telemetry_column(
    title: &'static str,
    down: impl IntoReactive<SharedString>,
    up: impl IntoReactive<SharedString>,
) -> impl IntoElement {
    view()
        .flex_1()
        .min_w(px(0.0))
        .flex_col()
        .gap_2()
        .child(
            text(title)
                .text_size(font_size("text-label-md", 12.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(on_surface_variant()),
        )
        .child(telemetry_metric(IconName::ChevronDown, "Down", down))
        .child(telemetry_metric(IconName::ChevronUp, "Up", up))
}

fn telemetry_card(store: AppStore) -> impl IntoElement {
    card(CardPadding::Sm)
        .flex_row()
        .w_full()
        .gap_3()
        .child(telemetry_column(
            "Session Total",
            move || SharedString::from(store.telemetry_stats().rx_total_label()),
            move || SharedString::from(store.telemetry_stats().tx_total_label()),
        ))
        .child(telemetry_column(
            "Live Speed",
            move || SharedString::from(store.telemetry_stats().rx_rate_label()),
            move || SharedString::from(store.telemetry_stats().tx_rate_label()),
        ))
}

pub(crate) fn drawer_content(store: AppStore) -> impl IntoElement {
    let scope = signal(SharedString::from(""));
    scroll()
        .flex_1()
        .min_h_0()
        .test_id("drawer-content-scroll")
        .child(
            view()
                .flex_col()
                .gap_4()
                .px(px(16.0))
                .pb(px(16.0))
                .test_id("drawer-scroll-body")
                .child(telemetry_card(store))
                .child(crate::ui::plugin_scope_select(store, scope))
                .child(when(
                    move || !store.plugins().is_empty(),
                    move || crate::ui::location_selector(store),
                ))
                .child(when(
                    move || store.plugins().is_empty(),
                    move || {
                        empty_state(
                            IconName::Plug,
                            "No plugins found",
                            "Install a .cxp package or plugin folder in Settings.",
                        )
                    },
                ))
                .child(when(
                    move || !store.plugins().is_empty(),
                    move || {
                        radio_group()
                            .axis(Axis::Vertical)
                            .accessibility_label("Active plugin")
                            .flex_col()
                            .w_full()
                            .gap(px(16.0))
                            .child(each(
                                move || {
                                    let current = scope.get();
                                    drawer_groups(store, current.as_str())
                                },
                                |group| group.key.clone(),
                                move |group, _index| {
                                    view()
                                        .flex_col()
                                        .w_full()
                                        .gap(px(8.0))
                                        .child(group_header(
                                            move || SharedString::from(group.get().title),
                                            move || SharedString::from(group.get().count_label),
                                        ))
                                        .child(view().flex_col().w_full().gap(px(8.0)).child(each(
                                            move || group.get().items,
                                            |item| item.target_id.clone(),
                                            move |item, _index| {
                                                let target_id =
                                                    item.get_untracked().target_id.clone();
                                                let title = item.get_untracked().title.clone();
                                                let mono = item.get_untracked().mono.clone();
                                                let label = SharedString::from(format!(
                                                    "{title} ({target_id})"
                                                ));
                                                let target_for_check = target_id.clone();
                                                let target_for_subtitle = target_id.clone();
                                                let target_for_press = target_id;
                                                radio_row(
                                                    move || SharedString::from(title.clone()),
                                                    move || {
                                                        let selected = store
                                                            .selected_plugin_id_signal()
                                                            .get()
                                                            .as_deref()
                                                            == Some(target_for_subtitle.as_str());
                                                        match (selected, store.telemetry_ping_ms())
                                                        {
                                                            (true, Some(ms)) => SharedString::from(
                                                                format!("{} · {ms} ms", mono),
                                                            ),
                                                            _ => SharedString::from(mono.clone()),
                                                        }
                                                    },
                                                    move || {
                                                        store
                                                            .selected_plugin_id_signal()
                                                            .get()
                                                            .as_deref()
                                                            == Some(target_for_check.as_str())
                                                    },
                                                    move || store.plugin_picker_disabled(),
                                                    label,
                                                    move || store.select_plugin(&target_for_press),
                                                )
                                            },
                                        )))
                                },
                            ))
                    },
                )),
        )
}
