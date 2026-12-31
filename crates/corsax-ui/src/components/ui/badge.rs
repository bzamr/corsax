use nsh_base::theme;
use nsh_core::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeTone {
    Neutral,
    Primary,
    Success,
    Warning,
    Destructive,
}

pub fn badge(
    label: impl IntoReactive<SharedString>,
    tone: BadgeTone,
    monospace: bool,
) -> impl IntoElement {
    let success = matches!(tone, BadgeTone::Success);
    let warning = matches!(tone, BadgeTone::Warning);
    let destructive = matches!(tone, BadgeTone::Destructive);
    let primary = matches!(tone, BadgeTone::Primary);
    view()
        .flex_row()
        .items_center()
        .h(px(20.0))
        .px(px(8.0))
        .rounded_full()
        .border_1()
        .bg(move || {
            if primary {
                theme().primary
            } else if success {
                crate::theme::success()
            } else if warning {
                crate::theme::warning()
            } else if destructive {
                crate::theme::destructive_container()
            } else {
                crate::theme::surface_container()
            }
        })
        .border_color(move || {
            if primary {
                theme().primary
            } else if success {
                crate::theme::success()
            } else if warning {
                crate::theme::warning()
            } else if destructive {
                theme().destructive
            } else {
                theme().border
            }
        })
        .text_color(move || {
            if primary {
                theme().primary_foreground
            } else if success {
                crate::theme::on_success()
            } else if warning {
                crate::theme::on_warning()
            } else if destructive {
                crate::theme::on_destructive_container()
            } else {
                theme().foreground
            }
        })
        .child(if monospace {
            text(label).font_family(crate::theme::mono_font()).text_sm()
        } else {
            text(label).text_sm()
        })
}
