//! Presentational NSH components for Corsax.

use nsh_core::prelude::*;

pub mod components;
pub mod theme;

/// Ships this crate's `assets/` (the icon SVGs) with the app: `nsh run`
/// serves them and `nsh package` copies them into the app.
pub fn register_assets(registry: &mut Registry) {
    registry.assets(assets!());
}

// Preserve the original crate-root module paths during the folder restructure.
pub use components::bottom_nav;
pub use components::ui::{
    badge, button, card, checkbox, dialog, empty, field, file_picker, icon, input, link, row,
    select, switch, tabs, top_bar,
};

pub use components::bottom_nav::{NavItem, bottom_nav};
pub use components::exit_ip_card::{ExitIpCardStatus, exit_ip_card};
pub use components::location_selector::{
    LocationSelectorGroup, LocationSelectorItem, LocationTarget, LocationViewMode,
    location_selector,
};
pub use components::mode_selector::mode_selector;
pub use components::ui::{
    badge::{BadgeTone, badge},
    button::{
        ButtonContent, ButtonSize, ButtonVariant, block_button, button, icon_button, power_button,
        value_button,
    },
    card::{CardPadding, card, field_label, group_header, section_label},
    checkbox::checkbox,
    dialog::modal_dialog,
    drawer::{DrawerDetent, drawer},
    empty::empty_state,
    field::{FormInputOptions, form_checkbox, form_field, form_input},
    file_picker::file_picker_row,
    icon::{IconName, icon},
    input::{labeled_input, text_input},
    link::external_link,
    row::{radio_row, setting_row},
    select::{SelectOption, SelectSize, select_field},
    switch::{switch_row, toggle_icon},
    tabs::{TabItem, TabsVariant, tabs_bar},
    top_bar::top_bar,
};
pub use theme::ThemePreset;

#[cfg(test)]
mod tests;
