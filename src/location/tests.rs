use std::path::PathBuf;

use corsax_core::Location;
use corsax_storage::locations::{
    CountryMap, CountrySource, LocationSelection, resolve_country, set_detected_country,
    set_user_country,
};
use corsax_ui::LocationViewMode;

use super::{
    DEFAULT_PROFILE_LABEL, IMPORTED_CUSTOM_TITLE, LocationState, PluginLocations, location_groups,
};
use crate::discovery::DiscoveredPlugin;

fn plugin(id: &str, name: &str) -> DiscoveredPlugin {
    DiscoveredPlugin {
        id: id.to_owned(),
        name: name.to_owned(),
        version: "1.0.0".to_owned(),
        path: PathBuf::from(format!("/tmp/{id}")),
    }
}

fn location(id: &str, label: &str, country_code: Option<&str>) -> Location {
    Location {
        id: id.to_owned(),
        label: label.to_owned(),
        country_code: country_code.map(str::to_owned),
        ..Location::default()
    }
}

fn item_count(groups: &[corsax_ui::LocationSelectorGroup]) -> usize {
    groups.iter().map(|group| group.items.len()).sum()
}

#[test]
fn merged_view_groups_countries_and_imported_profiles() {
    let first = plugin("io.example.first", "First");
    let second = plugin("io.example.second", "Second");
    let state = LocationState {
        plugins: vec![
            PluginLocations::discovered(
                &first,
                true,
                vec![
                    location("us", "US East", Some("us")),
                    location("custom", "Custom profile", None),
                ],
            ),
            PluginLocations::discovered(&second, false, Vec::new()),
        ],
        ..LocationState::default()
    };
    let groups = location_groups(
        &[first, second],
        &state,
        Some("io.example.first"),
        LocationViewMode::All,
        "io.example.first",
        "",
    );
    let imported = groups
        .iter()
        .find(|group| group.title.as_str() == IMPORTED_CUSTOM_TITLE)
        .expect("imported group");
    assert!(imported.items.iter().any(|item| {
        item.label.as_str() == DEFAULT_PROFILE_LABEL && item.target.location_id.is_none()
    }));
    let us = groups
        .iter()
        .find(|group| group.title.as_str() == "US")
        .expect("US group");
    assert_eq!(us.items[0].country_code.as_deref(), Some("US"));
}

#[test]
fn merged_view_names_plugins_sharing_a_country() {
    let first = plugin("io.example.first", "First");
    let second = plugin("io.example.second", "Second");
    let state = LocationState {
        plugins: vec![
            PluginLocations::discovered(&first, true, vec![location("one", "One", Some("US"))]),
            PluginLocations::discovered(&second, true, vec![location("two", "Two", Some("US"))]),
        ],
        ..LocationState::default()
    };
    let groups = location_groups(
        &[first, second],
        &state,
        None,
        LocationViewMode::All,
        "",
        "",
    );
    let us = groups
        .iter()
        .find(|group| group.title.as_str() == "US")
        .expect("US group");
    assert!(us.show_plugin_names);
    assert_eq!(us.items.len(), 2);
}

#[test]
fn per_plugin_view_uses_default_only_for_plugins_without_locations() {
    let legacy = plugin("io.example.legacy", "Legacy");
    let empty = plugin("io.example.empty", "Empty");
    let state = LocationState {
        plugins: vec![
            PluginLocations::discovered(&legacy, false, Vec::new()),
            PluginLocations::discovered(&empty, true, Vec::new()),
        ],
        ..LocationState::default()
    };
    let plugins = [legacy, empty];
    let legacy_groups = location_groups(
        &plugins,
        &state,
        Some("io.example.legacy"),
        LocationViewMode::PerPlugin,
        "io.example.legacy",
        "",
    );
    assert_eq!(item_count(&legacy_groups), 1);
    assert_eq!(
        legacy_groups[0].items[0].label.as_str(),
        DEFAULT_PROFILE_LABEL
    );
    let empty_groups = location_groups(
        &plugins,
        &state,
        Some("io.example.empty"),
        LocationViewMode::PerPlugin,
        "io.example.empty",
        "",
    );
    assert!(empty_groups.is_empty());
}

#[test]
fn pending_discovery_does_not_assume_a_legacy_profile() {
    let plugin = plugin("io.example.pending", "Pending");
    let state = LocationState {
        plugins: vec![PluginLocations::pending(&plugin)],
        ..LocationState::default()
    };
    let groups = location_groups(
        std::slice::from_ref(&plugin),
        &state,
        Some("io.example.pending"),
        LocationViewMode::All,
        "io.example.pending",
        "",
    );
    assert!(groups.is_empty());
}

#[test]
fn failed_discovery_does_not_fall_back_to_default_profile() {
    let plugin = plugin("io.example.failed", "Failed");
    let state = LocationState {
        plugins: vec![PluginLocations::failed(&plugin, "RPC failed".to_owned())],
        ..LocationState::default()
    };
    let groups = location_groups(
        std::slice::from_ref(&plugin),
        &state,
        Some("io.example.failed"),
        LocationViewMode::PerPlugin,
        "io.example.failed",
        "",
    );
    assert!(groups.is_empty());
}

#[test]
fn search_covers_country_city_label_tags_and_plugin_name() {
    let plugin = plugin("io.example.acme", "Acme VPN");
    let mut tagged = location("de", "Berlin", Some("DE"));
    tagged.city = Some("Berlin City".to_owned());
    tagged.country_name = Some("Germany".to_owned());
    tagged.tags = vec!["finance".to_owned()];
    let state = LocationState {
        plugins: vec![PluginLocations::discovered(
            &plugin,
            true,
            vec![tagged, location("us", "New York", Some("US"))],
        )],
        ..LocationState::default()
    };
    for query in [
        "de",
        "berlin city",
        "new york",
        "finance",
        "acme",
        "germany",
    ] {
        let groups = location_groups(
            std::slice::from_ref(&plugin),
            &state,
            Some("io.example.acme"),
            LocationViewMode::All,
            "io.example.acme",
            query,
        );
        assert!(item_count(&groups) > 0, "query {query:?} did not match");
    }
}

#[test]
fn country_precedence_and_override_clearing_are_stable() {
    let selection = LocationSelection::new("io.example.acme", "de");
    let mut overrides = CountryMap::new();
    let mut detected = CountryMap::new();
    set_detected_country(&mut detected, &selection, "de").expect("detected country");
    assert_eq!(
        resolve_country(&selection, Some("us"), &overrides, &detected).source,
        CountrySource::Provider
    );
    set_user_country(&mut overrides, &selection, Some("fr")).expect("user override");
    let resolved = resolve_country(&selection, Some("us"), &overrides, &detected);
    assert_eq!(resolved.code.as_deref(), Some("FR"));
    assert_eq!(resolved.source, CountrySource::User);
    set_user_country(&mut overrides, &selection, None).expect("clear override");
    assert_eq!(
        resolve_country(&selection, Some("us"), &overrides, &detected).source,
        CountrySource::Provider
    );
}
