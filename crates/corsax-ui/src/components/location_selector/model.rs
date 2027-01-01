//! Presentation-only location selector data types.

use nsh_core::prelude::SharedString;

/// A plugin/location identity passed back to the app shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationTarget {
    pub plugin_id: SharedString,
    pub location_id: Option<SharedString>,
}

impl LocationTarget {
    /// Stable identity for a row, including the default-profile distinction.
    #[must_use]
    pub fn key(&self) -> String {
        let location = match &self.location_id {
            Some(id) => format!("id{}:{id}", id.len()),
            None => "default".to_owned(),
        };
        format!(
            "plugin{}:{}:{location}",
            self.plugin_id.len(),
            self.plugin_id
        )
    }
}

/// One selectable location row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationSelectorItem {
    pub target: LocationTarget,
    pub label: SharedString,
    pub plugin_name: SharedString,
    pub country_code: Option<SharedString>,
    pub country_name: Option<SharedString>,
    pub city: Option<SharedString>,
    pub tags: Vec<SharedString>,
    pub detected: bool,
    pub selected: bool,
    pub user_country_code: Option<SharedString>,
}

/// A country or per-plugin group of rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationSelectorGroup {
    pub key: SharedString,
    pub title: SharedString,
    pub items: Vec<LocationSelectorItem>,
    pub show_plugin_names: bool,
}

/// Merged country view or per-plugin view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationViewMode {
    All,
    PerPlugin,
}
