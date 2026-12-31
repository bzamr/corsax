use nsh_base::theme;
use nsh_core::prelude::*;

use crate::store::AppStore;

mod helpers;
mod parts;

use helpers::{log_file_label, log_filter, matches_filter};
use parts::{diagnostics_card, filter_row, header_row, log_buffer};

pub(crate) fn logs_view(store: AppStore) -> impl IntoElement {
    let source = signal(SharedString::from("all"));
    let tail = signal(true);
    let buffer = element_ref();

    let total = computed(move || store.log_entries_signal().with(|entries| entries.len()));
    let visible = computed(move || {
        let source = source.get();
        let plugin = store.selected_plugin_id_signal().get();
        let filter = log_filter(source.as_str(), plugin.as_deref());
        store.log_entries_signal().with(|entries| {
            entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| matches_filter(&filter, &entry.source))
                .map(|(index, entry)| (index, entry.clone()))
                .collect::<Vec<_>>()
        })
    });

    let log_path = log_file_label(store.log_file_path());

    view()
        .flex_1()
        .min_h_0()
        .flex_col()
        .gap_3()
        .px(px(16.0))
        .pt(px(16.0))
        .pb(px(12.0))
        .child(header_row(store, total, visible, source))
        .child(filter_row(source, tail, buffer))
        .child(log_buffer(visible, tail, buffer))
        .child(diagnostics_card(store, log_path))
        .child(when(
            move || store.notice().is_some(),
            move || {
                text(move || store.notice().unwrap_or_default())
                    .text_sm()
                    .text_color(move || {
                        if store.notice_is_error() {
                            theme().destructive
                        } else {
                            theme().muted_foreground
                        }
                    })
            },
        ))
}
