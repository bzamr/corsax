use corsax_ui::{ButtonContent, ButtonSize, ButtonVariant, DrawerDetent, button, power_button};
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::connection::ConnectionStatus;
use crate::store::AppStore;
use crate::store::ConnectionAction;

pub(crate) fn main_view(store: AppStore) -> impl IntoElement {
    let drawer_detent = signal(DrawerDetent::Half);
    view()
        .relative()
        .flex_1()
        .min_h_0()
        .flex_col()
        .child(
            view()
                .h(relative(0.74))
                .min_h_0()
                .flex_col()
                .child(
                    view()
                        .flex_1()
                        .min_h_0()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .gap_4()
                        .px(px(24.0))
                        .child(power_button(
                            move || SharedString::from(store.action_label()),
                            move || store.status() == ConnectionStatus::Connected,
                            move || store.action_disabled(),
                            move || match store.action() {
                                ConnectionAction::Connect => store.request_connect(),
                                ConnectionAction::Disconnect => store.request_disconnect(),
                            },
                        ))
                        .child(when(
                            move || store.error_detail().is_some(),
                            move || {
                                view()
                                    .gap_2()
                                    .items_center()
                                    .child(
                                        text(move || store.error_detail().unwrap_or_default())
                                            .text_sm()
                                            .text_center()
                                            .text_color(move || theme().destructive),
                                    )
                                    .child(when(
                                        move || store.show_proxy_fallback(),
                                        move || {
                                            view()
                                                .flex_row()
                                                .gap_2()
                                                .child(button(
                                                    ButtonContent::label("Use Proxy"),
                                                    ButtonVariant::Secondary,
                                                    ButtonSize::Sm,
                                                    move || !store.can_use_proxy(),
                                                    move || store.request_use_proxy(),
                                                ))
                                                .child(when(
                                                    move || store.helper_visible(),
                                                    move || {
                                                        button(
                                                            ButtonContent::label(
                                                                "Install / Update Helper",
                                                            ),
                                                            ButtonVariant::Secondary,
                                                            ButtonSize::Sm,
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
                            },
                        ))
                        .child(when(
                            move || store.show_proactive_helper(),
                            move || {
                                button(
                                    ButtonContent::label("Install / Update Helper"),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Sm,
                                    move || store.helper_disabled(),
                                    move || store.request_install_helper(),
                                )
                            },
                        )),
                )
                .child(
                    view()
                        .flex_col()
                        .items_center()
                        .pb(px(12.0))
                        .child(crate::ui::mode_selector(store)),
                ),
        )
        .child(corsax_ui::drawer(
            move || drawer_detent.get(),
            move |detent| drawer_detent.set(detent),
            move || super::drawer::drawer_header(store),
            move || super::drawer::drawer_content(store),
        ))
}
