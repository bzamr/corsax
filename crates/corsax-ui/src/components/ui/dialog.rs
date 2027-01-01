use std::rc::Rc;

use nsh_base::{dialog, theme};
use nsh_core::prelude::*;

use crate::theme::font_size;

/// A themed native modal with a title, safe-area content, and cancel handling.
pub fn modal_dialog(
    title: impl Fn() -> SharedString + 'static,
    on_cancel: impl Fn() + 'static,
    children: impl IntoElement,
) -> impl IntoElement {
    let title: Rc<dyn Fn() -> SharedString> = Rc::new(title);
    let dialog_title = title.clone();
    dialog()
        .presentation(ModalPresentation::FormSheet)
        .on_cancel(move |_: &()| on_cancel())
        .label(move || dialog_title())
        .flex_1()
        .bg(move || theme().background)
        .text_color(move || theme().foreground)
        .child(
            view()
                .w_full()
                .p_safe_area()
                .p_4()
                .flex_col()
                .gap_3()
                .child(
                    text(move || title())
                        .text_size(font_size("text-title-sm", 16.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().foreground),
                )
                .child(children),
        )
}
