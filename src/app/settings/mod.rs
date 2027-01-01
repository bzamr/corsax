use corsax_ui::{TabItem, TabsVariant, tabs_bar};
use nsh_base::theme;
use nsh_core::prelude::*;

use super::navigation::Route;
use crate::store::AppStore;

mod connection;
mod general;
mod plugin_settings;
mod plugins;

pub(crate) fn settings_view(store: AppStore, route: Signal<Route>) -> impl IntoElement {
    let tab = signal(SharedString::from("general"));
    scroll().flex_1().min_h_0().child(
        view()
            .flex_col()
            .gap_4()
            .px(px(16.0))
            .pt(px(8.0))
            .pb(px(16.0))
            .child(
                text("Settings")
                    .text_size(corsax_ui::theme::font_size("text-headline-md", 22.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().foreground),
            )
            .child(
                view()
                    .flex_col()
                    .gap_4()
                    .child(tabs_bar(
                        vec![
                            TabItem {
                                value: SharedString::from("general"),
                                label: SharedString::from("General"),
                            },
                            TabItem {
                                value: SharedString::from("connection"),
                                label: SharedString::from("Connection"),
                            },
                            TabItem {
                                value: SharedString::from("plugins"),
                                label: SharedString::from("Plugins"),
                            },
                        ],
                        move || tab.get(),
                        || false,
                        TabsVariant::Segmented,
                        "Settings sections",
                        move |value| tab.set(SharedString::from(value.to_owned())),
                    ))
                    .child(when(
                        move || store.notice().is_some(),
                        move || {
                            text(move || store.notice().unwrap_or_default())
                                .text_size(corsax_ui::theme::font_size("text-body-sm", 12.0))
                                .text_color(move || {
                                    if store.notice_is_error() {
                                        theme().destructive
                                    } else {
                                        theme().muted_foreground
                                    }
                                })
                        },
                    ))
                    .child(when(
                        move || tab.get() == "general",
                        move || general::general_tab(store, route),
                    ))
                    .child(when(
                        move || tab.get() == "connection",
                        move || connection::connection_tab(store),
                    ))
                    .child(when(
                        move || tab.get() == "plugins",
                        move || plugins::plugins_tab(store),
                    )),
            ),
    )
}
