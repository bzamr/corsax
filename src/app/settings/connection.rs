use corsax_storage::mode::RouteMode;
use corsax_ui::theme::{font_size, mono_font, on_surface_variant, success};
use corsax_ui::{
    CardPadding, SelectOption, SelectSize, card, field_label, labeled_input, select_field,
    setting_row, switch_row,
};
use nsh_core::prelude::*;

use crate::store::AppStore;

pub(super) fn connection_tab(store: AppStore) -> impl IntoElement {
    let ping_draft = signal(SharedString::from(store.ping_target_setting()));
    let ip_draft = signal(SharedString::from(store.ip_endpoint_setting()));
    view()
        .flex_col()
        .gap_3()
        .child(card(CardPadding::Md).child(setting_row(
            "Default mode",
            None,
            view().w(px(124.0)).child(select_field(
                move || {
                    let proxy = if store.mode_override() == Some(RouteMode::ProxyOnly) {
                        "Proxy (CLI)"
                    } else {
                        "Proxy"
                    };
                    let tun = if store.mode_override() == Some(RouteMode::Tun) {
                        "TUN (CLI)"
                    } else {
                        "TUN"
                    };
                    vec![
                        SelectOption {
                            value: SharedString::from("proxy"),
                            title: SharedString::from(proxy),
                        },
                        SelectOption {
                            value: SharedString::from("tun"),
                            title: SharedString::from(tun),
                        },
                    ]
                },
                move || {
                    Some(SharedString::from(match store.mode() {
                        RouteMode::ProxyOnly => "proxy",
                        RouteMode::Tun => "tun",
                    }))
                },
                "Default mode",
                move || store.mode_switch_disabled(),
                SelectSize::Sm,
                None,
                move |next: &Option<SharedString>| {
                    let mode = if next.as_ref().is_some_and(|value| value.as_str() == "tun") {
                        RouteMode::Tun
                    } else {
                        RouteMode::ProxyOnly
                    };
                    store.set_mode(mode);
                },
            )),
        )))
        .child(card(CardPadding::Md).child(setting_row(
            "Allow mode switch while connected",
            None,
            switch_row(
                move || store.allow_live_mode_switch(),
                "Allow mode switch while connected",
                || false,
                move |value| {
                    store.update_settings(move |settings| {
                        settings.allow_live_mode_switch = value;
                    });
                },
            ),
        )))
        .child(card(CardPadding::Md).child(setting_row(
            "Auto-reconnect",
            None,
            switch_row(
                move || store.auto_reconnect_setting(),
                "Auto-reconnect",
                || false,
                move |value| {
                    store.update_settings(move |settings| settings.auto_reconnect = value);
                },
            ),
        )))
        .child(
            view()
                .w_full()
                .flex_row()
                .items_start()
                .gap_3()
                .child(
                    card(CardPadding::Sm)
                        .flex_1()
                        .min_w_0()
                        .gap_1()
                        .child(labeled_input(
                            "Ping target",
                            move || ping_draft.get(),
                            "1.1.1.1:443",
                            || false,
                            move |value| ping_draft.set(SharedString::from(value.to_owned())),
                            move |value| {
                                let trimmed = value.trim();
                                let next = if trimmed.is_empty() {
                                    None
                                } else {
                                    Some(trimmed.to_owned())
                                };
                                store.update_settings(move |settings| {
                                    settings.ping_target = next;
                                });
                            },
                        )),
                )
                .child(
                    card(CardPadding::Sm)
                        .flex_1()
                        .min_w_0()
                        .gap_1()
                        .child(labeled_input(
                            "Exit IP URL",
                            move || ip_draft.get(),
                            "https://www.cloudflare.com/cdn-cgi/trace",
                            || false,
                            move |value| ip_draft.set(SharedString::from(value.to_owned())),
                            move |value| {
                                let trimmed = value.trim();
                                let next = if trimmed.is_empty() {
                                    None
                                } else {
                                    Some(trimmed.to_owned())
                                };
                                store.update_settings(move |settings| {
                                    settings.ip_endpoint = next;
                                });
                            },
                        )),
                ),
        )
        .child(
            card(CardPadding::Md).child(
                view()
                    .w_full()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        view()
                            .flex_col()
                            .child(field_label("corsax-netd Helper"))
                            .child(
                                text(move || {
                                    if cfg!(target_os = "linux") {
                                        if store.netd_available() {
                                            SharedString::from("Installed")
                                        } else {
                                            SharedString::from("Not installed")
                                        }
                                    } else {
                                        SharedString::from("Unavailable")
                                    }
                                })
                                .text_size(font_size("text-mono-sm", 12.0))
                                .font_family(mono_font())
                                .text_color(move || {
                                    if store.netd_available() {
                                        success()
                                    } else {
                                        on_surface_variant()
                                    }
                                }),
                            ),
                    )
                    .child(helper_button(store)),
            ),
        )
        .child(
            card(CardPadding::Md).child(setting_row(
                "Interface",
                None,
                text(move || {
                    store
                        .telemetry_interface_label()
                        .unwrap_or_else(|| SharedString::from("Detecting…"))
                })
                .text_size(font_size("text-mono-sm", 12.0))
                .font_family(mono_font())
                .text_color(on_surface_variant),
            )),
        )
}

#[cfg(target_os = "linux")]
fn helper_button(store: AppStore) -> impl IntoElement {
    use corsax_ui::{ButtonContent, ButtonSize, ButtonVariant, button};

    button(
        ButtonContent::label(move || {
            SharedString::from(if store.netd_available() {
                "Update"
            } else {
                "Install"
            })
        }),
        ButtonVariant::Outline,
        ButtonSize::Sm,
        move || store.helper_disabled(),
        move || store.request_update_helper(),
    )
}

#[cfg(not(target_os = "linux"))]
fn helper_button(_store: AppStore) -> impl IntoElement {
    text("TUN mode requires Linux corsax-netd")
        .text_size(font_size("text-body-sm", 12.0))
        .text_color(move || on_surface_variant())
}
