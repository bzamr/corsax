use nsh_base::theme;
use nsh_core::prelude::*;

use super::ui::button::icon_button;
use super::ui::icon::IconName;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavItem {
    Main,
    Logs,
    Settings,
}

pub fn bottom_nav(
    selected: impl Fn() -> NavItem + Clone + 'static,
    settings_dot: impl Fn() -> bool + Clone + 'static,
    on_select: impl Fn(NavItem) + Clone + 'static,
) -> impl IntoElement {
    let selected_main = selected.clone();
    let selected_logs = selected.clone();
    let selected_settings = selected;
    let on_main = on_select.clone();
    let on_logs = on_select.clone();
    let on_settings = on_select;
    let dot = settings_dot;
    view()
        .h(px(64.0))
        .w_full()
        .flex_row()
        .items_center()
        .justify_center()
        .gap_10()
        .px(px(16.0))
        .bg(move || theme().background)
        .border_t_1()
        .border_color(move || theme().border)
        .child(icon_button(
            IconName::Home,
            "Main",
            move || selected_main() == NavItem::Main,
            || false,
            move || on_main(NavItem::Main),
        ))
        .child(icon_button(
            IconName::Terminal,
            "Logs",
            move || selected_logs() == NavItem::Logs,
            || false,
            move || on_logs(NavItem::Logs),
        ))
        .child(
            view()
                .relative()
                .child(icon_button(
                    IconName::Settings,
                    "Settings",
                    move || selected_settings() == NavItem::Settings,
                    || false,
                    move || on_settings(NavItem::Settings),
                ))
                .child(
                    view()
                        .absolute()
                        .top(px(4.0))
                        .right(px(4.0))
                        .size(px(6.0))
                        .rounded_full()
                        .bg(move || theme().primary)
                        .opacity(move || if dot() { 1.0_f32 } else { 0.0_f32 }),
                ),
        )
}
