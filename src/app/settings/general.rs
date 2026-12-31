use corsax_ui::theme::{font_size, mono_font, on_surface_variant};
use corsax_ui::{
    ButtonContent, ButtonSize, ButtonVariant, CardPadding, IconName, SelectOption, SelectSize,
    button, card, field_label, icon_button, select_field, setting_row, switch_row,
};
use nsh_core::prelude::*;

use super::super::navigation::Route;
use crate::store::AppStore;
use corsax_storage::settings::CloseBehavior;
use corsax_storage::theme::AppearancePreference;

pub(super) fn general_tab(store: AppStore, route: Signal<Route>) -> impl IntoElement {
    view()
        .flex_col()
        .gap_3()
        .child(card(CardPadding::Md).child(setting_row(
            "Start minimized",
            Some("Launch hidden in the system tray."),
            switch_row(
                move || store.start_minimized_setting(),
                "Start minimized",
                || false,
                move |value| {
                    store.update_settings(move |settings| settings.start_minimized = value);
                },
            ),
        )))
        .child(card(CardPadding::Md).child(setting_row(
            "Auto-connect",
            Some("Connect last active plugin on launch."),
            switch_row(
                move || store.auto_connect_setting(),
                "Auto-connect",
                || false,
                move |value| {
                    store.update_settings(move |settings| settings.auto_connect = value);
                },
            ),
        )))
        .child(
            card(CardPadding::Md)
                .child(field_label("Close behavior"))
                .child(select_field(
                    || {
                        vec![
                            SelectOption {
                                value: SharedString::from("hide_to_tray"),
                                title: SharedString::from("Close to tray (default)"),
                            },
                            SelectOption {
                                value: SharedString::from("quit"),
                                title: SharedString::from("Quit application"),
                            },
                        ]
                    },
                    move || Some(SharedString::from(store.close_behavior_setting().as_str())),
                    "Close behavior",
                    || false,
                    SelectSize::Md,
                    None,
                    move |next: &Option<SharedString>| {
                        let behavior =
                            if next.as_ref().is_some_and(|value| value.as_str() == "quit") {
                                CloseBehavior::Quit
                            } else {
                                CloseBehavior::HideToTray
                            };
                        store.update_settings(move |settings| settings.close_behavior = behavior);
                    },
                )),
        )
        .child(
            card(CardPadding::Md).child(field_label("Theme")).child(
                view()
                    .w_full()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(view().flex_1().min_w_0().child(select_field(
                        || {
                            vec![
                                SelectOption {
                                    value: SharedString::from("gruvbox"),
                                    title: SharedString::from("Gruvbox"),
                                },
                                SelectOption {
                                    value: SharedString::from("neutral"),
                                    title: SharedString::from("Neutral"),
                                },
                            ]
                        },
                        move || Some(SharedString::from(store.theme_preference().as_str())),
                        "Theme",
                        || false,
                        SelectSize::Md,
                        None,
                        move |next: &Option<SharedString>| {
                            let preference = if next
                                .as_ref()
                                .is_some_and(|value| value.as_str() == "neutral")
                            {
                                corsax_storage::theme::ThemePreference::Neutral
                            } else {
                                corsax_storage::theme::ThemePreference::Gruvbox
                            };
                            store.update_settings(move |settings| settings.theme = preference);
                        },
                    )))
                    .child(appearance_toggle(store)),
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
                            .gap(px(2.0))
                            .child(field_label("CORSAX Client"))
                            .child(
                                text(concat!("v", env!("CARGO_PKG_VERSION")))
                                    .text_size(font_size("text-mono-sm", 12.0))
                                    .font_family(mono_font())
                                    .text_color(on_surface_variant),
                            ),
                    )
                    .child(button(
                        ButtonContent::label("About"),
                        ButtonVariant::Outline,
                        ButtonSize::Sm,
                        || false,
                        move || route.set(Route::About),
                    )),
            ),
        )
}

fn appearance_toggle(store: AppStore) -> impl IntoElement {
    let light = move || store.appearance_preference() == AppearancePreference::Light;
    when(light, move || {
        icon_button(
            IconName::Sun,
            "Switch to dark theme",
            light,
            || false,
            move || set_appearance(store, false),
        )
    })
    .otherwise(move || {
        icon_button(
            IconName::Moon,
            "Switch to light theme",
            || false,
            || false,
            move || set_appearance(store, true),
        )
    })
}

fn set_appearance(store: AppStore, light: bool) {
    let appearance = if light {
        AppearancePreference::Light
    } else {
        AppearancePreference::Dark
    };
    store.update_settings(move |settings| settings.appearance = appearance);
}
