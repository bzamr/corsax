//! Dumb location selector components; domain state belongs to the app shell.

mod model;
mod rows;
mod view;

pub use model::{LocationSelectorGroup, LocationSelectorItem, LocationTarget, LocationViewMode};
pub use view::location_selector;
