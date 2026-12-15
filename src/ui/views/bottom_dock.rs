//! Bottom dock: tunnel-mode segmented selector, DNS status badge, and
//! the Diag / Plugins quick actions.

use corsax_domain::TunnelMode;
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::app::settings::dns_mode_name;
use crate::app::store::{AppStore, SheetKind};
use crate::ui::controls::{BadgeVariant, badge, labeled_icon_button, segmented_control};
use crate::ui::icons::{IconKind, icon};

/// Segment titles in `TunnelMode` order.
const MODE_TITLES: [&str; 3] = ["Local proxy", "System proxy", "TUN"];

/// Maps a segment index to its tunnel mode.
const fn mode_at(index: usize) -> TunnelMode {
    match index {
        1 => TunnelMode::SystemProxy,
        2 => TunnelMode::Tun,
        _ => TunnelMode::LocalProxy,
    }
}

/// The dock pinned under the hero.
pub fn bottom_dock(store: AppStore) -> View {
    let selected = computed(move || match store.mode.get() {
        TunnelMode::SystemProxy => 1,
        TunnelMode::Tun => 2,
        _ => 0,
    });
    let mode_store = store;
    let diag_store = store;
    let plugins_store = store;
    view()
        .gap_2()
        .px_3()
        .py_2()
        .border_t_1()
        .border_color(move || theme().border)
        .bg(move || theme().card)
        .child(view().flex_row().child(segmented_control(
            "Tunnel mode",
            &MODE_TITLES,
            selected,
            move |index| {
                mode_store.set_mode(mode_at(index));
            },
        )))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    view()
                        .text_color(move || theme().muted_foreground)
                        .child(icon(IconKind::Globe)),
                )
                .child(badge(
                    move || {
                        let mode = store.settings.with(|s| {
                            s.dns_config().map_or_else(
                                |_| s.dns_mode.clone(),
                                |dns| dns_mode_name(dns.mode).to_owned(),
                            )
                        });
                        SharedString::from(format!("DNS {mode}"))
                    },
                    move || {
                        if store.settings.with(|s| s.dns_mode == "system") {
                            BadgeVariant::Neutral
                        } else {
                            BadgeVariant::Info
                        }
                    },
                ))
                .child(view().flex_1())
                .child(labeled_icon_button(IconKind::Activity, "Diag", move || {
                    diag_store.open_sheet(SheetKind::Diag);
                }))
                .child(labeled_icon_button(
                    IconKind::Blocks,
                    "Plugins",
                    move || {
                        plugins_store.open_sheet(SheetKind::Plugins);
                    },
                )),
        )
}
