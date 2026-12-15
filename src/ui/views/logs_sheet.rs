//! Logs sheet: the live `EventBus`/`LogEvent` viewer with filter and
//! clear. Rows are keyed by log id; the filter is a store-owned draft.

use nsh_base::theme;
use nsh_core::prelude::*;

use crate::app::store::{AppStore, LogLine, SheetKind};
use crate::ui::controls::{bound_field, labeled_icon_button, sheet_panel};
use crate::ui::icons::IconKind;

/// The logs sheet.
pub fn logs_sheet(store: AppStore) -> impl IntoElement {
    let open = computed(move || store.open_sheet.get() == Some(SheetKind::Logs));
    let close_store = store;
    let filter_store = store;
    let clear_store = store;
    let filtered = computed(move || {
        let query = store.logs_filter.get().to_lowercase();
        store.logs.with(|logs| {
            logs.iter()
                .filter(|line| {
                    query.is_empty()
                        || line.message.to_lowercase().contains(&query)
                        || line.target.to_lowercase().contains(&query)
                })
                .cloned()
                .collect::<Vec<LogLine>>()
        })
    });
    let empty = computed(move || filtered.with(Vec::is_empty));
    sheet_panel(
        "Logs",
        open,
        move || close_store.close_sheet(),
        view()
            .flex_1()
            .min_h(px(0.0))
            .gap_2()
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(view().flex_1().child(bound_field(
                        "Filter logs",
                        move || filter_store.logs_filter.get(),
                        move |text: &str| filter_store.set_logs_filter(text),
                    )))
                    .child(labeled_icon_button(
                        IconKind::Trash,
                        "Clear logs",
                        move || {
                            clear_store.clear_logs();
                        },
                    )),
            )
            .child(when(empty, || {
                text("No log lines yet.")
                    .text_sm()
                    .text_color(move || theme().muted_foreground)
            }))
            .child(scroll().flex_1().child(view().gap_1().p_1().child(each(
                filtered,
                |line: &LogLine| line.id,
                move |line, _index| {
                    text(move || line.with(LogLine::text))
                        .text_sm()
                        .font_family("monospace")
                        .text_color(move || theme().popover_foreground)
                        .number_of_lines(3)
                },
            )))),
    )
}
