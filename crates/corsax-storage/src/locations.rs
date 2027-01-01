//! Country resolution and lightweight persistence for plugin locations.
//!
//! Detected countries are disposable cache data; user overrides and the last
//! selected location are persistent data. Both maps use nested JSON objects
//! keyed by plugin id and location id. An empty location key represents the
//! plugin's default/configured profile.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

mod persistence;

pub use persistence::{
    clear_location_selection, load_country_overrides, load_detected_countries,
    load_location_selection, save_country_overrides, save_detected_countries,
    save_location_selection,
};

/// Country codes keyed by `(plugin_id, location_id)`.
///
/// The inner empty key is the default/configured profile.
pub type CountryMap = BTreeMap<String, BTreeMap<String, String>>;

/// A plugin location selection, or `location_id: None` for its default profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationSelection {
    /// Stable plugin identifier.
    pub plugin_id: String,
    /// Plugin-provided location identifier, when the plugin has locations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_id: Option<String>,
}

impl LocationSelection {
    /// Creates a selection for a plugin's default/configured profile.
    #[must_use]
    pub fn for_plugin(plugin_id: impl Into<String>) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            location_id: None,
        }
    }

    /// Creates a selection for one plugin-provided location.
    #[must_use]
    pub fn new(plugin_id: impl Into<String>, location_id: impl Into<String>) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            location_id: Some(location_id.into()),
        }
    }

    fn is_valid(&self) -> bool {
        corsax_core::is_safe_plugin_id(&self.plugin_id)
            && self
                .location_id
                .as_deref()
                .is_none_or(|id| !id.is_empty() && !id.chars().any(char::is_control))
    }
}

/// Origin of a resolved country code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountrySource {
    /// Explicit user override.
    User,
    /// Country reported by the plugin.
    Provider,
    /// Country passively detected from the exit trace.
    Detected,
    /// No country is available.
    Untagged,
}

/// A country code and the source that won precedence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCountry {
    /// Normalized ISO code, or `None` for an untagged profile.
    pub code: Option<String>,
    /// Winning source.
    pub source: CountrySource,
}

/// Returns the storage key for a selection.
///
/// The empty inner key is only a serialization representation of `None`; it is
/// never sent to a plugin as a location id.
#[must_use]
pub fn location_key(selection: &LocationSelection) -> (&str, &str) {
    (
        selection.plugin_id.as_str(),
        selection.location_id.as_deref().unwrap_or(""),
    )
}

/// Normalizes an ISO alpha-2 code, rejecting invalid and unknown values.
#[must_use]
pub fn normalize_country_code(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    let valid = value.len() == 2
        && value.bytes().all(|byte| byte.is_ascii_alphabetic())
        && !value.eq_ignore_ascii_case("XX");
    valid.then(|| value.to_ascii_uppercase())
}

/// Resolves `user > provider > detected > untagged` for one selection.
#[must_use]
pub fn resolve_country(
    selection: &LocationSelection,
    provider: Option<&str>,
    overrides: &CountryMap,
    detected: &CountryMap,
) -> ResolvedCountry {
    let (plugin_id, location_id) = location_key(selection);
    let user = overrides
        .get(plugin_id)
        .and_then(|countries| countries.get(location_id))
        .and_then(|code| normalize_country_code(Some(code)));
    if let Some(code) = user {
        return ResolvedCountry {
            code: Some(code),
            source: CountrySource::User,
        };
    }
    if let Some(code) = normalize_country_code(provider) {
        return ResolvedCountry {
            code: Some(code),
            source: CountrySource::Provider,
        };
    }
    let detected = detected
        .get(plugin_id)
        .and_then(|countries| countries.get(location_id))
        .and_then(|code| normalize_country_code(Some(code)));
    if let Some(code) = detected {
        return ResolvedCountry {
            code: Some(code),
            source: CountrySource::Detected,
        };
    }
    ResolvedCountry {
        code: None,
        source: CountrySource::Untagged,
    }
}

/// Sets or clears a user country override.
///
/// # Errors
///
/// Returns an error for an unsafe selection or invalid country code.
pub fn set_user_country(
    countries: &mut CountryMap,
    selection: &LocationSelection,
    country_code: Option<&str>,
) -> Result<(), String> {
    validate_selection(selection)?;
    let (plugin_id, location_id) = location_key(selection);
    let Some(code) = country_code else {
        remove_country(countries, plugin_id, location_id);
        return Ok(());
    };
    let code = normalize_country_code(Some(code))
        .ok_or_else(|| "country code must be an ISO alpha-2 code".to_owned())?;
    countries
        .entry(plugin_id.to_owned())
        .or_default()
        .insert(location_id.to_owned(), code);
    Ok(())
}

/// Records a passively detected country for a selection.
///
/// # Errors
///
/// Returns an error for an unsafe selection or invalid country code.
pub fn set_detected_country(
    countries: &mut CountryMap,
    selection: &LocationSelection,
    country_code: &str,
) -> Result<(), String> {
    validate_selection(selection)?;
    let code = normalize_country_code(Some(country_code))
        .ok_or_else(|| "detected country code is invalid".to_owned())?;
    let (plugin_id, location_id) = location_key(selection);
    countries
        .entry(plugin_id.to_owned())
        .or_default()
        .insert(location_id.to_owned(), code);
    Ok(())
}

pub(super) fn validate_selection(selection: &LocationSelection) -> Result<(), String> {
    if selection.is_valid() {
        Ok(())
    } else {
        Err("refusing to persist an unsafe location selection".to_owned())
    }
}

fn remove_country(countries: &mut CountryMap, plugin_id: &str, location_id: &str) {
    if let Some(plugin_countries) = countries.get_mut(plugin_id) {
        plugin_countries.remove(location_id);
        if plugin_countries.is_empty() {
            countries.remove(plugin_id);
        }
    }
}

#[cfg(test)]
mod tests;
