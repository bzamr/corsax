use corsax_ui::theme::{
    font_size, mono_font, on_surface_variant, outline_variant, radius, surface_container,
    surface_low,
};
use corsax_ui::{IconName, icon};
use nsh_base::theme;
use nsh_core::prelude::*;

use super::section_heading;
use crate::discovery::DiscoveredPlugin;
use crate::store::AppStore;

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

pub(super) fn runtime_plugins(store: AppStore) -> impl IntoElement {
    view()
        .flex_col()
        .gap_1()
        .child(section_heading("Runtime Plugins"))
        .child(
            view()
                .w_full()
                .flex_col()
                .overflow_hidden()
                .rounded(radius("radius-card", 12.0))
                .bg(surface_low)
                .border_1()
                .border_color(outline_variant)
                .child(when(move || store.plugins().is_empty(), plugin_empty_row))
                .child(each(
                    move || store.plugins(),
                    |plugin| plugin.id.clone(),
                    move |plugin, index| plugin_row(store, plugin, index),
                ))
                .child(netd_row()),
        )
}

fn plugin_empty_row() -> impl IntoElement {
    view().w_full().px(px(12.0)).py(px(8.0)).child(
        text("No plugins installed")
            .text_size(font_size("text-body-sm", 12.0))
            .text_color(on_surface_variant),
    )
}

fn plugin_row(
    store: AppStore,
    plugin: ReadSignal<DiscoveredPlugin>,
    index: ReadSignal<usize>,
) -> impl IntoElement {
    let is_active = move || {
        let id = plugin.with(|p| p.id.clone());
        store
            .selected_plugin_id_signal()
            .get()
            .is_some_and(|selected| corsax_core::plugin_id_eq(&selected, &id))
    };
    view()
        .flex_col()
        .child(when(
            move || index.get() > 0,
            || view().h(px(1.0)).w_full().bg(outline_variant),
        ))
        .child(
            view()
                .w_full()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_3()
                .px(px(12.0))
                .py(px(8.0))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .min_w_0()
                        .child(
                            view()
                                .w(px(32.0))
                                .h(px(32.0))
                                .flex_shrink_0()
                                .rounded(radius("radius-card-sm", 10.0))
                                .bg(surface_container)
                                .flex_row()
                                .items_center()
                                .justify_center()
                                .text_color(move || {
                                    if is_active() {
                                        theme().primary
                                    } else {
                                        on_surface_variant()
                                    }
                                })
                                .child(when(is_active, || icon(IconName::Cpu, 18.0)))
                                .child(when(
                                    move || !is_active(),
                                    || icon(IconName::Package, 18.0),
                                )),
                        )
                        .child(
                            view()
                                .flex_col()
                                .min_w_0()
                                .gap(px(2.0))
                                .child(
                                    text(move || {
                                        plugin.with(|p| {
                                            let name = p.name.trim();
                                            if name.is_empty() {
                                                SharedString::from(p.id.clone())
                                            } else {
                                                SharedString::from(name.to_owned())
                                            }
                                        })
                                    })
                                    .text_size(font_size("text-title-sm", 14.0))
                                    .text_color(move || theme().foreground)
                                    .truncate(),
                                )
                                .child(
                                    text(move || {
                                        if is_active() {
                                            SharedString::from("Active plugin")
                                        } else {
                                            SharedString::from("Installed plugin")
                                        }
                                    })
                                    .text_size(font_size("text-body-sm", 12.0))
                                    .text_color(on_surface_variant),
                                ),
                        ),
                )
                .child(version_pill(
                    move || {
                        plugin.with(|p| {
                            let version = p.version.trim();
                            if version.is_empty() {
                                SharedString::from("—")
                            } else {
                                SharedString::from(format!("v{version}"))
                            }
                        })
                    },
                    move || {
                        if is_active() {
                            theme().primary
                        } else {
                            on_surface_variant()
                        }
                    },
                )),
        )
}

fn netd_row() -> impl IntoElement {
    view()
        .flex_col()
        .child(view().h(px(1.0)).w_full().bg(outline_variant))
        .child(
            view()
                .w_full()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_3()
                .px(px(12.0))
                .py(px(8.0))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .min_w_0()
                        .child(
                            view()
                                .w(px(32.0))
                                .h(px(32.0))
                                .flex_shrink_0()
                                .rounded(radius("radius-card-sm", 10.0))
                                .bg(surface_container)
                                .flex_row()
                                .items_center()
                                .justify_center()
                                .text_color(on_surface_variant)
                                .child(icon(IconName::Network, 18.0)),
                        )
                        .child(
                            view()
                                .flex_col()
                                .min_w_0()
                                .gap(px(2.0))
                                .child(
                                    text("corsax-netd")
                                        .text_size(font_size("text-title-sm", 14.0))
                                        .text_color(move || theme().foreground),
                                )
                                .child(
                                    text("TUN & DNS daemon")
                                        .text_size(font_size("text-body-sm", 12.0))
                                        .text_color(on_surface_variant),
                                ),
                        ),
                )
                .child(version_pill(
                    SharedString::from(format!("v{APP_VERSION}")),
                    on_surface_variant,
                )),
        )
}

fn version_pill(
    value: impl IntoReactive<SharedString> + 'static,
    color: impl Fn() -> AdaptiveColor + 'static,
) -> impl IntoElement {
    view()
        .h(px(20.0))
        .px(px(8.0))
        .flex_shrink_0()
        .flex_row()
        .items_center()
        .rounded(radius("radius-icon", 6.0))
        .bg(surface_container)
        .child(
            text(value)
                .font_family(mono_font())
                .text_size(font_size("text-mono-sm", 12.0))
                .text_color(color)
                .tabular_nums(),
        )
}
