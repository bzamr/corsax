use nsh_base::{link, theme};
use nsh_core::prelude::*;

use super::icon::{IconName, icon};

pub fn external_link(
    label: impl IntoReactive<SharedString>,
    url: &'static str,
) -> impl IntoElement {
    link()
        .href(url)
        .text_color(move || theme().secondary)
        .hover(|s| s.underline())
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .flex_row()
        .items_center()
        .gap_1()
        .child(text(label).text_sm())
        .child(icon(IconName::ExternalLink, 14.0))
}
