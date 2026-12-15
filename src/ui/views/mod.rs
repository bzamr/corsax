//! Focused views of the shell, composed only from `ui` controls and
//! layout primitives. State lives in `crate::app::store::AppStore`.

pub mod bottom_dock;
pub mod diag_sheet;
pub mod hero;
pub mod hop_strip;
pub mod logs_sheet;
pub mod plugins_sheet;
pub mod settings_sheet;
pub mod top_bar;

pub use bottom_dock::bottom_dock;
pub use diag_sheet::diag_sheet;
pub use hero::hero;
pub use logs_sheet::logs_sheet;
pub use plugins_sheet::plugins_sheet;
pub use settings_sheet::settings_sheet;
pub use top_bar::top_bar;
