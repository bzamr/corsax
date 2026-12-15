//! Diag sheet: run exit-IP and DNS-leak diagnostics and read clean
//! result lines. One run at a time; the button disables while running.

use nsh_base::theme;
use nsh_core::prelude::*;

use crate::app::store::{AppStore, SheetKind};
use crate::ui::controls::{primary_button, sheet_panel};

/// The diagnostics sheet.
pub fn diag_sheet(store: AppStore) -> impl IntoElement {
    let open = computed(move || store.open_sheet.get() == Some(SheetKind::Diag));
    let close_store = store;
    let run_store = store;
    let lines = computed(move || {
        store
            .diag
            .with(|state| state.lines.iter().cloned().enumerate().collect::<Vec<_>>())
    });
    sheet_panel(
        "Diagnostics",
        open,
        move || close_store.close_sheet(),
        view()
            .flex_1()
            .min_h(px(0.0))
            .gap_3()
            .child(
                text("Exit IP and DNS leak check through the current path (direct while disconnected).")
                    .text_sm()
                    .text_color(move || theme().muted_foreground),
            )
            .child(
                primary_button(
                    move || {
                        if store.diag.with(|state| state.running) {
                            SharedString::from("Running…")
                        } else {
                            SharedString::from("Run diagnostics")
                        }
                    },
                    move || run_store.run_diag_pressed(),
                )
                .disabled(move || store.diag.with(|state| state.running)),
            )
            .child(
                scroll()
                    .flex_1()
                    .child(
                        view()
                            .gap_2()
                            .child(each(
                                lines,
                                |(index, _line): &(usize, String)| *index,
                                move |line, _index| {
                                    text(move || line.with(|(_, text)| text.clone()))
                                        .text_sm()
                                        .text_color(move || theme().popover_foreground)
                                },
                            )),
                    ),
            ),
    )
}
