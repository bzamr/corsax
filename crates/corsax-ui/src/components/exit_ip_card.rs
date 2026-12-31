use nsh_core::prelude::*;

use super::ui::{
    button::{icon_button, value_button},
    card::{CardPadding, card},
    icon::IconName,
};

fn value_label(label: &'static str) -> impl IntoElement {
    text(label)
        .text_size(px(12.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(crate::theme::on_surface_variant())
}

/// Display state for the exit IP card's refresh and copy actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitIpCardStatus {
    /// A refresh is in flight.
    Loading,
    /// An exit IP is available to copy.
    Available,
    /// No exit IP is available to copy.
    Unavailable,
}

/// Renders the exit IP card without owning application state.
pub fn exit_ip_card(
    exit_ip: impl Fn() -> SharedString + 'static,
    status: impl Fn() -> ExitIpCardStatus + Clone + 'static,
    on_refresh: impl Fn() + 'static,
    on_copy: impl Fn() + 'static,
) -> View {
    let refresh_status = status.clone();
    let copy_status = status;
    card(CardPadding::Sm)
        .flex_row()
        .gap_4()
        .items_center()
        .bg(crate::theme::surface_container)
        .border_color(crate::theme::outline_variant)
        .child(
            view()
                .flex_1()
                .min_w_0()
                .flex_col()
                .items_start()
                .gap_1()
                .child(value_label("Exit IP"))
                .child(value_button(
                    exit_ip,
                    "Copy exit IP",
                    move || copy_status() != ExitIpCardStatus::Available,
                    on_copy,
                )),
        )
        .child(
            view()
                .flex_1()
                .items_end()
                .justify_center()
                .child(icon_button(
                    IconName::Refresh,
                    "Refresh exit IP",
                    || false,
                    move || refresh_status() == ExitIpCardStatus::Loading,
                    on_refresh,
                )),
        )
}
