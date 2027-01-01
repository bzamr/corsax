//! Pure location selection, country resolution, grouping, and search models.

mod groups;
mod model;

pub(crate) use groups::location_groups;
#[cfg(test)]
pub(crate) use model::{DEFAULT_PROFILE_LABEL, IMPORTED_CUSTOM_TITLE};
pub(crate) use model::{LocationState, PluginLocations};

#[cfg(test)]
mod tests;
