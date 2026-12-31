use corsax_ui::theme::{
    font_size, on_surface_variant, outline_variant, radius, surface_container_high, surface_low,
};
use corsax_ui::{IconName, icon};
use nsh_base::{link, theme};
use nsh_core::prelude::*;

use super::section_heading;

const REPO_URL: &str = "https://github.com/bzamr/corsax";
const DOCS_URL: &str = "https://github.com/bzamr/corsax/blob/main/docs/plugin-protocol.md";
const ISSUES_URL: &str = "https://github.com/bzamr/corsax/issues";

pub(super) fn resources() -> impl IntoElement {
    view()
        .flex_col()
        .gap_1()
        .child(section_heading("Resources"))
        .child(
            view()
                .w_full()
                .flex_col()
                .overflow_hidden()
                .rounded(radius("radius-card", 12.0))
                .bg(surface_low)
                .border_1()
                .border_color(outline_variant)
                .child(resource_link(
                    IconName::Github,
                    "Source Repository",
                    REPO_URL,
                    false,
                ))
                .child(resource_link(
                    IconName::Book,
                    "Plugin SDK Docs",
                    DOCS_URL,
                    true,
                ))
                .child(resource_link(
                    IconName::Bug,
                    "Report an Issue",
                    ISSUES_URL,
                    true,
                )),
        )
}

fn resource_link(
    leading: IconName,
    label: &'static str,
    url: &'static str,
    divider: bool,
) -> impl IntoElement {
    let row = link()
        .href(url)
        .w_full()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_3()
        .px(px(12.0))
        .py(px(8.0))
        .text_color(move || theme().foreground)
        .hover(|s| s.bg(surface_container_high()))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .transition_colors()
        .duration(150.0)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_3()
                .min_w_0()
                .child(
                    view()
                        .text_color(on_surface_variant)
                        .child(icon(leading, 18.0)),
                )
                .child(
                    text(label)
                        .text_size(font_size("text-body-md", 13.0))
                        .text_color(move || theme().foreground),
                ),
        )
        .child(
            view()
                .text_color(on_surface_variant)
                .child(icon(IconName::ExternalLink, 16.0)),
        );
    let mut container = view().flex_col();
    if divider {
        container = container.child(view().h(px(1.0)).w_full().bg(outline_variant));
    }
    container.child(row)
}
