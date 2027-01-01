use corsax_ui::theme::{font_size, mono_font, on_surface_variant};
use corsax_ui::{
    ButtonContent, ButtonSize, ButtonVariant, CardPadding, IconName, SelectOption, SelectSize,
    block_button, card, checkbox, empty_state, section_label, select_field,
};
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::store::AppStore;

pub(super) fn plugins_tab(store: AppStore) -> impl IntoElement {
    let delete_data = signal(false);
    view()
        .flex_col()
        .gap_3()
        .child(
            card(CardPadding::Md)
                .child(section_label("Selected Plugin"))
                .child(plugin_select(store))
                .child(selected_plugin_meta(store)),
        )
        .child(when(
            move || store.selected_plugin_id_signal().get().is_some(),
            move || super::plugin_settings::plugin_settings_panel(store),
        ))
        .child(when(
            move || store.plugins().is_empty(),
            move || {
                empty_state(
                    IconName::Plug,
                    "No plugins found",
                    "Install a .cxp package or a plugin folder to get started.",
                )
            },
        ))
        .child(
            card(CardPadding::Md)
                .gap_3()
                .child(
                    view()
                        .w_full()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            text("Plugin Management")
                                .text_size(font_size("text-title-sm", 14.0))
                                .text_color(move || theme().foreground),
                        )
                        .child(
                            view().flex_1().min_w_0().flex_row().justify_end().child(
                                text(move || {
                                    store
                                        .selected_plugin_id_signal()
                                        .get()
                                        .unwrap_or_else(|| "No plugin selected".to_owned())
                                })
                                .text_size(font_size("text-mono-sm", 12.0))
                                .font_family(mono_font())
                                .text_color(on_surface_variant)
                                .truncate(),
                            ),
                        ),
                )
                .child(
                    view()
                        .w_full()
                        .flex_row()
                        .gap_3()
                        .child(view().flex_1().min_w_0().child(block_button(
                            ButtonContent::label("Install Package"),
                            ButtonVariant::Default,
                            ButtonSize::Default,
                            move || store.install_cxp_disabled(),
                            move || store.request_install_cxp(),
                        )))
                        .child(view().flex_1().min_w_0().child(block_button(
                            ButtonContent::label("Update Package"),
                            ButtonVariant::Outline,
                            ButtonSize::Default,
                            move || store.update_cxp_disabled(),
                            move || store.request_update_cxp(),
                        ))),
                )
                .child(
                    view()
                        .w_full()
                        .flex_row()
                        .gap_3()
                        .child(view().flex_1().min_w_0().child(block_button(
                            ButtonContent::label("Install Plugin"),
                            ButtonVariant::Outline,
                            ButtonSize::Default,
                            move || store.install_plugin_disabled(),
                            move || store.request_install_plugin(),
                        )))
                        .child(view().flex_1().min_w_0().child(block_button(
                            ButtonContent::label("Import Config"),
                            ButtonVariant::Outline,
                            ButtonSize::Default,
                            move || store.import_config_disabled(),
                            move || store.request_import_config(),
                        ))),
                )
                .child(block_button(
                    ButtonContent::label("Remove Plugin"),
                    ButtonVariant::Destructive,
                    ButtonSize::Default,
                    move || store.remove_plugin_disabled(),
                    move || store.request_remove_plugin(delete_data.get()),
                ))
                .child(checkbox(
                    move || delete_data.get(),
                    "Delete plugin data",
                    || false,
                    move |value| delete_data.set(value),
                )),
        )
}

fn selected_plugin_meta(store: AppStore) -> impl IntoElement {
    view()
        .flex_col()
        .gap_1()
        .child(
            text(move || {
                SharedString::from(format!(
                    "ID: {}",
                    store
                        .selected_plugin_id_signal()
                        .get()
                        .unwrap_or_else(|| "none".to_owned())
                ))
            })
            .text_size(font_size("text-body-sm", 12.0))
            .text_color(move || theme().foreground),
        )
        .child(
            text(move || {
                let version = store
                    .selected_plugin_id_signal()
                    .get()
                    .and_then(|selected| {
                        store
                            .plugins()
                            .into_iter()
                            .find(|plugin| corsax_core::plugin_id_eq(&selected, &plugin.id))
                            .map(|plugin| plugin.version)
                    })
                    .map(|version| version.trim().to_owned())
                    .filter(|version| !version.is_empty())
                    .unwrap_or_else(|| "—".to_owned());
                SharedString::from(format!("Version: {version}"))
            })
            .text_size(font_size("text-body-sm", 12.0))
            .text_color(move || theme().muted_foreground),
        )
}

fn plugin_select(store: AppStore) -> impl IntoElement {
    select_field(
        move || {
            store
                .plugins()
                .into_iter()
                .map(|plugin| {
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
                })
                .collect()
        },
        move || {
            store
                .selected_plugin_id_signal()
                .get()
                .map(SharedString::from)
        },
        "Selected Plugin",
        move || store.plugin_picker_disabled(),
        SelectSize::Md,
        None,
        move |next: &Option<SharedString>| {
            if let Some(id) = next {
                store.select_plugin(id.as_str());
            }
        },
    )
}
