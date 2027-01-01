use corsax_ui::{SelectOption, location_selector as location_selector_component};
use nsh_core::prelude::*;

use crate::store::AppStore;

pub(crate) fn location_selector(store: AppStore) -> impl IntoElement {
    location_selector_component(
        move || store.location_groups(),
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
        move || store.location_mode(),
        move || store.location_selected_plugin(),
        move || store.location_query(),
        move || store.location_disabled(),
        move |mode| store.set_location_mode(mode),
        move |plugin| store.set_location_plugin(plugin),
        move |query| store.set_location_query(query),
        move |target| store.select_location(target),
        move |target, code| store.set_location_country(target, code),
        move || store.refresh_locations(),
    )
}
