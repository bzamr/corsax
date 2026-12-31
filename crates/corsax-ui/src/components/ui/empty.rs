use nsh_base::theme;
use nsh_core::prelude::*;

use super::icon::{IconName, icon};

pub fn empty_state(
    icon_name: IconName,
    title: impl IntoReactive<SharedString>,
    description: impl IntoReactive<SharedString>,
) -> impl IntoElement {
    view()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_2()
        .p(px(24.0))
        .w_full()
        .child(
            view()
                .text_color(move || theme().muted_foreground)
                .child(icon(icon_name, 32.0)),
        )
        .child(
            text(title)
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().foreground),
        )
        .child(
            text(description)
                .text_sm()
                .text_center()
                .number_of_lines(3)
                .w(px(280.0))
                .text_color(move || theme().muted_foreground),
        )
}
