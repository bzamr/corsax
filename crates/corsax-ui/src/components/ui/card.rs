use nsh_base::theme;
use nsh_core::prelude::*;

use crate::theme::{font_size, on_surface_variant, outline_variant, radius};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardPadding {
    None,
    Sm,
    Md,
}

pub fn card(padding: CardPadding) -> View {
    let mut view = view()
        .flex_col()
        .bg(move || theme().card)
        .text_color(move || theme().card_foreground)
        .border_1()
        .border_color(outline_variant)
        .rounded(radius("radius-card", 12.0));
    view = match padding {
        CardPadding::None => view,
        CardPadding::Sm => view.p_3(),
        CardPadding::Md => view.p_4(),
    };
    view.gap_2()
}

pub fn section_label(label: impl IntoReactive<SharedString>) -> impl IntoElement {
    text(label)
        .text_size(px(12.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(move || theme().muted_foreground)
}

pub fn field_label(label: &'static str) -> impl IntoElement {
    text(label)
        .text_size(font_size("text-label-lg", 14.0))
        .text_color(move || theme().foreground)
}

/// A group heading row: uppercase title on the left, count label on the right.
pub fn group_header(
    title: impl IntoReactive<SharedString>,
    count_label: impl IntoReactive<SharedString>,
) -> impl IntoElement {
    view()
        .w_full()
        .flex_row()
        .items_center()
        .justify_between()
        .px(px(4.0))
        .child(
            text(title)
                .text_size(font_size("text-label-md", 12.0))
                .font_weight(FontWeight::MEDIUM)
                .uppercase()
                .letter_spacing(px(0.6))
                .text_color(on_surface_variant()),
        )
        .child(
            text(count_label)
                .text_size(font_size("text-label-sm", 12.0))
                .text_color(on_surface_variant()),
        )
}
