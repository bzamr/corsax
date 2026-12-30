//! The connection window view: plugin picker, mode switch, status, and actions.
//!
//! Pure `nsh` rendering over `AppStore` signals. State transitions live in
//! `crate::store`; this module only reads and dispatches.

use nsh_base::{SelectItem, theme};
use nsh_core::prelude::*;

use crate::store::{AppStore, ConnectionAction};
use crate::ui;
use corsax_storage::mode::RouteMode;

pub(crate) fn connection_view(store: AppStore) -> impl IntoElement {
    view()
        .flex_1()
        .p_safe_area()
        .p_6()
        .gap_4()
        .items_center()
        .justify_center()
        .bg(move || theme().background)
        .text_color(move || theme().foreground)
        .child(text("Corsax").text_xl().font_weight(FontWeight::SEMIBOLD))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_3()
                .child(
                    text("Plugin")
                        .text_sm()
                        .text_color(move || theme().muted_foreground),
                )
                .child(ui::plugin_picker(
                    move || {
                        store
                            .plugins()
                            .into_iter()
                            .map(|plugin| SelectItem::new(plugin.id.clone(), plugin.id))
                            .collect::<Vec<_>>()
                    },
                    store.selected_plugin_id_signal(),
                    move || store.plugin_label(),
                    move || store.plugin_picker_disabled(),
                    move |next: &Option<SharedString>| {
                        if let Some(id) = next {
                            store.select_plugin(id.as_str());
                        }
                    },
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_3()
                .child(ui::secondary_button(
                    "Install Plugin",
                    move || store.install_plugin_disabled(),
                    move || store.request_install_plugin(),
                ))
                .child(ui::secondary_button(
                    "Import Config",
                    move || store.import_config_disabled(),
                    move || store.request_import_config(),
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_3()
                .child(
                    text("Mode")
                        .text_sm()
                        .text_color(move || theme().muted_foreground),
                )
                .child(ui::mode_switch(
                    move || store.mode() == RouteMode::Tun,
                    move || store.mode_switch_disabled(),
                    move || store.mode_label(),
                    move |next: &bool| {
                        store.set_mode(if *next {
                            RouteMode::Tun
                        } else {
                            RouteMode::ProxyOnly
                        });
                    },
                )),
        )
        .child(
            text(move || format!("Status: {}", store.status().label()))
                .text_color(move || match store.status() {
                    crate::connection::ConnectionStatus::Error => theme().destructive,
                    crate::connection::ConnectionStatus::Connected => theme().foreground,
                    _ => theme().muted_foreground,
                })
                .transition_colors()
                .duration(ui::motion_duration(ui::MOTION_FAST_MS)),
        )
        .child(when(
            move || store.error_detail().is_some(),
            move || {
                view()
                    .gap_2()
                    .items_center()
                    .child(
                        text(move || {
                            store
                                .error_detail()
                                .unwrap_or_else(|| SharedString::from(""))
                        })
                        .text_sm()
                        .text_center()
                        .text_color(move || theme().destructive),
                    )
                    .child(when(
                        move || store.show_proxy_fallback(),
                        move || {
                            view()
                                .flex_row()
                                .items_center()
                                .gap_3()
                                .child(ui::secondary_button(
                                    "Use Proxy",
                                    move || !store.can_use_proxy(),
                                    move || store.request_use_proxy(),
                                ))
                                .child(when(
                                    move || store.helper_visible(),
                                    move || {
                                        ui::secondary_button(
                                            "Install / Update Helper",
                                            move || store.helper_disabled(),
                                            move || store.request_install_helper(),
                                        )
                                    },
                                ))
                        },
                    ))
            },
        ))
        .child(when(
            move || store.show_proactive_helper(),
            move || {
                ui::secondary_button(
                    "Install / Update Helper",
                    move || store.helper_disabled(),
                    move || store.request_install_helper(),
                )
            },
        ))
        .child(when(
            move || store.notice().is_some(),
            move || {
                text(move || store.notice().unwrap_or_default())
                    .text_sm()
                    .text_center()
                    .text_color(move || {
                        if store.notice_is_error() {
                            theme().destructive
                        } else {
                            theme().muted_foreground
                        }
                    })
                    .transition_colors()
                    .duration(ui::motion_duration(ui::MOTION_FAST_MS))
            },
        ))
        .child(ui::connection_button(
            move || store.action_label(),
            move || store.action_disabled(),
            move || match store.action() {
                ConnectionAction::Connect => store.request_connect(),
                ConnectionAction::Disconnect => store.request_disconnect(),
            },
        ))
}
