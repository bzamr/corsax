use corsax_storage::logging::LogEntry;
use corsax_ui::theme::{font_size, mono_font, outline_variant, radius, surface_container};
use corsax_ui::{
    BadgeTone, ButtonContent, ButtonSize, ButtonVariant, CardPadding, IconName, TabItem,
    TabsVariant, badge, button, card, empty_state, section_label, switch_row, tabs_bar,
    toggle_icon,
};
use nsh_base::theme;
use nsh_core::prelude::*;

use super::helpers::{display_time, level_color, log_filter};
use crate::store::AppStore;

pub(super) fn header_row(
    store: AppStore,
    total: Memo<usize>,
    visible: Memo<Vec<(usize, LogEntry)>>,
    source: Signal<SharedString>,
) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(text("Logs").text_xl().font_weight(FontWeight::SEMIBOLD))
                .child(badge(
                    move || SharedString::from(format!("{} / 1,000", total.get())),
                    BadgeTone::Neutral,
                    true,
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(button(
                    ButtonContent::label_and_icon("Copy", IconName::Copy),
                    ButtonVariant::Outline,
                    ButtonSize::Sm,
                    move || visible.with(|rows| rows.is_empty()),
                    move || {
                        let plugin = store.selected_plugin_id_signal().get_untracked();
                        let filter = log_filter(source.get_untracked().as_str(), plugin.as_deref());
                        store.copy_logs(filter);
                    },
                ))
                .child(button(
                    ButtonContent::label_and_icon("Clear", IconName::Trash),
                    ButtonVariant::Outline,
                    ButtonSize::Sm,
                    move || total.get() == 0,
                    move || store.clear_logs(),
                )),
        )
}

pub(super) fn filter_row(
    source: Signal<SharedString>,
    tail: Signal<bool>,
    buffer: ElementRef,
) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(view().flex_1().min_w_0().child(tabs_bar(
            vec![
                TabItem {
                    value: SharedString::from("all"),
                    label: SharedString::from("All"),
                },
                TabItem {
                    value: SharedString::from("host"),
                    label: SharedString::from("Host"),
                },
                TabItem {
                    value: SharedString::from("plugin"),
                    label: SharedString::from("Plugin"),
                },
            ],
            move || source.get(),
            || false,
            TabsVariant::Segmented,
            "Log sources",
            move |value| source.set(SharedString::from(value.to_owned())),
        )))
        .child(toggle_icon(
            IconName::Tail,
            "Tail",
            move || tail.get(),
            || false,
            move |value| {
                tail.set(value);
                if value {
                    buffer.scroll_to_end(false);
                }
            },
        ))
}

pub(super) fn log_buffer(
    visible: Memo<Vec<(usize, LogEntry)>>,
    tail: Signal<bool>,
    buffer: ElementRef,
) -> impl IntoElement {
    view()
        .relative()
        .flex_1()
        .min_h_0()
        .flex_col()
        .overflow_hidden()
        .rounded(radius("radius-card-sm", 10.0))
        .border_1()
        .border_color(outline_variant)
        .bg(surface_container)
        .child(
            scroll()
                .flex_1()
                .min_h_0()
                .element_ref(&buffer)
                .test_id("logs-buffer")
                .child(
                    view()
                        .flex_col()
                        .gap_1()
                        .p_3()
                        .font_family(mono_font())
                        .text_size(font_size("text-mono-sm", 12.0))
                        .on_layout(move |_: &Bounds<Points>| {
                            if tail.get_untracked() {
                                buffer.scroll_to_end(false);
                            }
                        })
                        .child(each(visible, |(index, _)| *index, |row, _| log_row(row))),
                ),
        )
        .child(when(
            move || visible.with(|rows| rows.is_empty()),
            move || {
                view()
                    .absolute()
                    .inset_0()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .child(empty_state(
                        IconName::Terminal,
                        "No logs yet",
                        "Connect or change a setting to generate logs.",
                    ))
            },
        ))
}

fn log_row(row: ReadSignal<(usize, LogEntry)>) -> impl IntoElement {
    let time = move || {
        row.with(|(_, entry)| SharedString::from(display_time(&entry.timestamp).to_owned()))
    };
    let level_color = move || row.with(|(_, entry)| level_color(entry.level));
    let message = move || row.with(|(_, entry)| SharedString::from(entry.message.clone()));
    view()
        .flex_row()
        .w_full()
        .items_start()
        .gap_2()
        .child(
            text(time)
                .flex_shrink_0()
                .whitespace_nowrap()
                .font_weight(FontWeight::MEDIUM)
                .text_color(level_color),
        )
        .child(
            text(message)
                .flex_1()
                .min_w_0()
                .whitespace_normal()
                .text_color(move || theme().foreground),
        )
}

pub(super) fn diagnostics_card(store: AppStore, log_path: SharedString) -> impl IntoElement {
    card(CardPadding::Md)
        .rounded(radius("radius-card-sm", 10.0))
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(section_label("Diagnostics"))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(button(
                            ButtonContent::label_and_icon("Ping", IconName::Ping),
                            ButtonVariant::Outline,
                            ButtonSize::Sm,
                            move || store.diagnostics_disabled(),
                            move || store.run_ping(),
                        ))
                        .child(button(
                            ButtonContent::label_and_icon("DNS", IconName::Dns),
                            ButtonVariant::Outline,
                            ButtonSize::Sm,
                            move || store.diagnostics_disabled(),
                            move || store.run_dns(),
                        )),
                ),
        )
        .child(view().h(px(1.0)).w_full().bg(outline_variant))
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    view()
                        .flex_1()
                        .min_w_0()
                        .flex_col()
                        .gap_1()
                        .child(text("Write to log file").text_sm())
                        .child(
                            text(log_path)
                                .text_xs()
                                .font_family(mono_font())
                                .truncate()
                                .text_color(move || theme().muted_foreground),
                        ),
                )
                .child(switch_row(
                    move || store.disk_logging_setting(),
                    "Write to log file",
                    || false,
                    move |value| {
                        store.update_settings(move |settings| settings.disk_logging = value);
                    },
                )),
        )
}
