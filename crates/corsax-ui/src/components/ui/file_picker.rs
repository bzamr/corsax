use nsh_core::prelude::*;

use super::button::{ButtonContent, ButtonSize, ButtonVariant, button};
use crate::theme::{font_size, on_surface_variant};

/// A presentational file row with the current relative names and a picker action.
pub fn file_picker_row(
    file_names: impl Fn() -> Vec<SharedString> + 'static,
    disabled: impl Fn() -> bool + 'static,
    on_choose: impl Fn() + 'static,
) -> impl IntoElement {
    view()
        .w_full()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            text(move || {
                let names = file_names();
                if names.is_empty() {
                    SharedString::from("No file selected")
                } else {
                    SharedString::from(names.join(", "))
                }
            })
            .text_size(font_size("text-body-sm", 12.0))
            .text_color(on_surface_variant)
            .flex_1()
            .min_w_0(),
        )
        .child(button(
            ButtonContent::label("Choose file…"),
            ButtonVariant::Outline,
            ButtonSize::Sm,
            disabled,
            on_choose,
        ))
}
