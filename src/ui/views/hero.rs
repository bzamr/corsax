//! Center hero: the tactile power button, live speedometer, and the
//! hop chain strip. The primary task of the window, at full weight.

use corsax_domain::ConnectionState;
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::app::format::{format_bytes, format_rate, format_uptime};
use crate::app::store::{AppStore, state_word};
use crate::ui::controls::{card_view, power_button};
use crate::ui::icons::{IconKind, icon};
use crate::ui::theme;

use super::hop_strip::hop_strip;
use super::top_bar::state_variant;

/// The hero column: power, state, speeds, hops.
pub fn hero(store: AppStore) -> View {
    let power_store = store;
    let tone_store = store;
    let disabled_store = store;
    let error_store = store;
    let uptime_store = store;
    view()
        .flex_1()
        .items_center()
        .justify_center()
        .gap_4()
        .p_4()
        .child(power_button(
            move || state_variant(&tone_store.connection.get()),
            move || {
                matches!(
                    disabled_store.connection.get(),
                    ConnectionState::Connecting | ConnectionState::Disconnecting
                )
            },
            move || power_store.toggle_power(),
        ))
        .child(
            text(move || SharedString::from(state_word(&store.connection.get())))
                .text_base()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().foreground),
        )
        .child(when(
            move || matches!(error_store.connection.get(), ConnectionState::Error(_)),
            move || {
                text(move || match error_store.connection.get() {
                    ConnectionState::Error(message) => SharedString::from(message),
                    _ => SharedString::from(""),
                })
                .text_sm()
                .text_color(move || theme().destructive)
                .number_of_lines(3)
            },
        ))
        .child(
            card_view()
                .w_full()
                .max_w(px(320.0))
                .child(
                    view()
                        .flex_row()
                        .justify_between()
                        .gap_4()
                        .child(speed_block(store, true))
                        .child(speed_block(store, false)),
                )
                .child(
                    text(move || {
                        let snapshot = uptime_store.telemetry.get();
                        if snapshot.uptime_secs > 0 {
                            format!("Up {}", format_uptime(snapshot.uptime_secs))
                        } else {
                            "Not connected".to_owned()
                        }
                    })
                    .text_sm()
                    .text_color(move || theme().muted_foreground),
                )
                .child(when(
                    move || store.proxy_addr.get().is_some(),
                    move || {
                        text(move || match store.proxy_addr.get() {
                            Some(addr) => format!("Proxy {addr}"),
                            None => String::new(),
                        })
                        .text_sm()
                        .tabular_nums()
                        .text_color(move || theme().muted_foreground)
                    },
                )),
        )
        .child(view().w_full().max_w(px(340.0)).child(hop_strip(store)))
}

/// One direction of the speedometer: rate over total.
fn speed_block(store: AppStore, download: bool) -> View {
    let meter = store.telemetry;
    let (icon_kind, label) = if download {
        (IconKind::ArrowDown, "RX")
    } else {
        (IconKind::ArrowUp, "TX")
    };
    view()
        .gap_1()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_1()
                .text_color(move || {
                    if download {
                        theme::success()
                    } else {
                        theme::info()
                    }
                })
                .child(icon(icon_kind))
                .child(
                    text(label)
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().foreground),
                )
                .child(
                    text(move || {
                        let snapshot = meter.get();
                        let rate = if download {
                            snapshot.rx_bytes_per_sec
                        } else {
                            snapshot.tx_bytes_per_sec
                        };
                        SharedString::from(format_rate(rate))
                    })
                    .text_sm()
                    .tabular_nums()
                    .text_color(move || theme().foreground),
                ),
        )
        .child(
            text(move || {
                let snapshot = meter.get();
                let total = if download {
                    snapshot.total_rx_bytes
                } else {
                    snapshot.total_tx_bytes
                };
                format!("total {}", format_bytes(total))
            })
            .text_sm()
            .tabular_nums()
            .text_color(move || theme().muted_foreground),
        )
}
