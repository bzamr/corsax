use std::collections::{BTreeMap, BTreeSet};

use corsax_storage::locations::CountrySource;
use corsax_ui::{LocationSelectorGroup, LocationSelectorItem, LocationViewMode};

use super::model::{IMPORTED_CUSTOM_TITLE, LocationEntry, entries};
use crate::discovery::DiscoveredPlugin;

/// Builds merged-country or per-plugin groups after applying search filtering.
pub(crate) fn location_groups(
    plugins: &[DiscoveredPlugin],
    state: &super::model::LocationState,
    selected_plugin_id: Option<&str>,
    mode: LocationViewMode,
    selected_plugin: &str,
    query: &str,
) -> Vec<LocationSelectorGroup> {
    let entries = entries(plugins, state, selected_plugin_id)
        .into_iter()
        .filter(|entry| entry.matches_query(query))
        .collect::<Vec<_>>();
    match mode {
        LocationViewMode::All => merged_groups(entries),
        LocationViewMode::PerPlugin => plugin_group(plugins, entries, selected_plugin),
    }
}

fn merged_groups(entries: Vec<LocationEntry>) -> Vec<LocationSelectorGroup> {
    let mut grouped = BTreeMap::<String, Vec<LocationEntry>>::new();
    for entry in entries {
        let key = entry
            .country_code
            .clone()
            .unwrap_or_else(|| IMPORTED_CUSTOM_TITLE.to_owned());
        grouped.entry(key).or_default().push(entry);
    }
    grouped
        .into_iter()
        .map(|(key, mut items)| {
            let untagged = key == IMPORTED_CUSTOM_TITLE;
            let title = if untagged {
                IMPORTED_CUSTOM_TITLE.to_owned()
            } else {
                items
                    .first()
                    .and_then(|item| item.country_name.clone())
                    .unwrap_or_else(|| key.clone())
            };
            let plugin_count = items
                .iter()
                .map(|item| item.plugin_id.as_str())
                .collect::<BTreeSet<_>>()
                .len();
            items.sort_by(|left, right| {
                left.label
                    .to_lowercase()
                    .cmp(&right.label.to_lowercase())
                    .then_with(|| left.plugin_id.cmp(&right.plugin_id))
            });
            LocationSelectorGroup {
                key: if untagged {
                    "imported-custom".into()
                } else {
                    format!("country:{key}").into()
                },
                title: title.into(),
                show_plugin_names: plugin_count > 1,
                items: items.into_iter().map(into_item).collect(),
            }
        })
        .collect()
}

fn plugin_group(
    plugins: &[DiscoveredPlugin],
    entries: Vec<LocationEntry>,
    selected_plugin: &str,
) -> Vec<LocationSelectorGroup> {
    let selected = if selected_plugin.is_empty() {
        plugins.first().map(|plugin| plugin.id.as_str())
    } else {
        Some(selected_plugin)
    };
    let Some(selected) = selected else {
        return Vec::new();
    };
    let plugin = plugins
        .iter()
        .find(|plugin| corsax_core::plugin_id_eq(&plugin.id, selected));
    let items = entries
        .into_iter()
        .filter(|entry| corsax_core::plugin_id_eq(&entry.plugin_id, selected))
        .collect::<Vec<_>>();
    if items.is_empty() {
        return Vec::new();
    }
    let title = plugin.map_or_else(
        || selected.to_owned(),
        |plugin| {
            if plugin.name.trim().is_empty() {
                plugin.id.clone()
            } else {
                plugin.name.clone()
            }
        },
    );
    vec![LocationSelectorGroup {
        key: format!("plugin:{selected}").into(),
        title: title.into(),
        show_plugin_names: false,
        items: items.into_iter().map(into_item).collect(),
    }]
}

fn into_item(entry: LocationEntry) -> LocationSelectorItem {
    LocationSelectorItem {
        target: entry.target(),
        label: entry.label.into(),
        plugin_name: entry.plugin_name.into(),
        country_code: entry.country_code.map(Into::into),
        country_name: entry.country_name.map(Into::into),
        city: entry.city.map(Into::into),
        tags: entry.tags.into_iter().map(Into::into).collect(),
        detected: entry.source == CountrySource::Detected,
        selected: entry.selected,
        user_country_code: entry.user_country_code.map(Into::into),
    }
}
