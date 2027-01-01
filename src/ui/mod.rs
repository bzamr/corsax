//! Store-bound adapters for presentational `corsax-ui` components.

mod location;

pub(crate) use location::location_selector;

use corsax_ui::{ExitIpCardStatus, IconName, SelectOption, SelectSize};
use nsh_core::prelude::*;

use crate::store::AppStore;
use corsax_storage::mode::RouteMode;
use corsax_telemetry::ExitIpState;

pub(crate) fn plugin_scope_select(
    store: AppStore,
    scope: Signal<SharedString>,
) -> impl IntoElement {
    corsax_ui::select_field(
        move || {
            let mut items = vec![SelectOption {
                value: SharedString::from(""),
                title: SharedString::from("All Plugins"),
            }];
            items.extend(store.plugins().into_iter().map(|plugin| {
                let name = plugin.name.trim();
                let title = if name.is_empty() {
                    plugin.id.clone()
                } else {
                    name.to_owned()
                };
                SelectOption {
                    value: SharedString::from(plugin.id),
                    title: SharedString::from(title),
                }
            }));
            items
        },
        move || {
            let current = scope.get();
            let exists = current.is_empty()
                || store
                    .plugins()
                    .iter()
                    .any(|plugin| plugin.id == current.as_str());
            Some(if exists {
                current
            } else {
                SharedString::from("")
            })
        },
        "Filter by plugin",
        move || store.plugins().is_empty(),
        SelectSize::Scope,
        Some(IconName::Plug),
        move |next: &Option<SharedString>| {
            if let Some(value) = next {
                scope.set(value.clone());
            }
        },
    )
}

pub(crate) fn mode_selector(store: AppStore) -> impl IntoElement {
    let proxy_label = if store.mode_override() == Some(RouteMode::ProxyOnly) {
        "Proxy (CLI)"
    } else {
        "Proxy"
    };
    let tun_label = if store.mode_override() == Some(RouteMode::Tun) {
        "TUN (CLI)"
    } else {
        "TUN"
    };
    corsax_ui::mode_selector(
        proxy_label,
        tun_label,
        move || {
            SharedString::from(match store.mode() {
                RouteMode::ProxyOnly => "proxy",
                RouteMode::Tun => "tun",
            })
        },
        move || store.mode_switch_disabled(),
        move |value| {
            store.set_mode(if value == "tun" {
                RouteMode::Tun
            } else {
                RouteMode::ProxyOnly
            });
        },
    )
}

pub(crate) fn exit_ip_card(store: AppStore) -> View {
    corsax_ui::exit_ip_card(
        move || SharedString::from(store.telemetry_exit_ip().label()),
        move || match store.telemetry_exit_ip() {
            ExitIpState::Loading => ExitIpCardStatus::Loading,
            ExitIpState::Available(_) => ExitIpCardStatus::Available,
            _ => ExitIpCardStatus::Unavailable,
        },
        move || store.refresh_exit_ip(),
        move || {
            store.copy_exit_ip();
        },
    )
}
