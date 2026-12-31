use corsax_ui::theme::font_size;
use corsax_ui::{IconName, icon_button};
use nsh_base::theme;
use nsh_core::prelude::*;

use super::navigation::Route;
use crate::store::AppStore;

mod hero;
mod plugins;
mod resources;

pub(crate) fn about_view(store: AppStore, route: Signal<Route>) -> impl IntoElement {
    view()
        .flex_1()
        .min_h_0()
        .flex_col()
        .child(
            view()
                .px(px(16.0))
                .pt(px(8.0))
                .pb(px(4.0))
                .flex_row()
                .items_center()
                .gap_2()
                .child(icon_button(
                    IconName::ArrowLeft,
                    "Back to Settings",
                    || false,
                    || false,
                    move || route.set(Route::Settings),
                ))
                .child(
                    text("About")
                        .text_size(font_size("text-headline-md", 22.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().foreground),
                ),
        )
        .child(
            scroll().flex_1().min_h_0().child(
                view()
                    .flex_col()
                    .gap_4()
                    .px(px(16.0))
                    .pt(px(8.0))
                    .pb(px(16.0))
                    .child(hero::hero_card())
                    .child(plugins::runtime_plugins(store))
                    .child(resources::resources()),
            ),
        )
}

pub(super) fn section_heading(title: &'static str) -> impl IntoElement {
    view().px(px(4.0)).child(
        text(title)
            .text_size(font_size("text-label-md", 12.0))
            .font_weight(FontWeight::MEDIUM)
            .uppercase()
            .letter_spacing(px(0.6))
            .text_color(corsax_ui::theme::on_surface_variant),
    )
}
