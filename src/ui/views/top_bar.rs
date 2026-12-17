//! Top bar: the brand mark and logs (left), connection badge and exit IP
//! (center), and settings plus the quick theme/appearance cycle (right).

use corsax_domain::ConnectionState;
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::app::store::{AppStore, SheetKind, exit_ip_text, state_word};
use crate::ui::branding::mark;
use crate::ui::controls::{
    BadgeVariant, badge, icon_button, icon_button_bound, labeled_icon_button,
};
use crate::ui::icons::IconKind;
use crate::ui::theme::preset_name;

/// The badge variant for a connection state.
#[must_use]
pub const fn state_variant(state: &ConnectionState) -> BadgeVariant {
    match state {
        ConnectionState::Connecting | ConnectionState::Disconnecting => BadgeVariant::Warning,
        ConnectionState::Connected { .. } => BadgeVariant::Success,
        ConnectionState::Error(_) => BadgeVariant::Danger,
        _ => BadgeVariant::Neutral,
    }
}

/// The app's own top bar (the system title bar stays the window's).
pub fn top_bar(store: AppStore) -> View {
    let logs_store = store;
    let settings_store = store;
    let cycle_store = store;
    let appearance_store = store;
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .px_3()
        .h(px(52.0))
        .border_b_1()
        .border_color(move || theme().border)
        .bg(move || theme().card)
        .child(mark(26.0))
        .child(labeled_icon_button(IconKind::Terminal, "Logs", move || {
            logs_store.open_sheet(SheetKind::Logs);
        }))
        .child(
            view()
                .flex_1()
                .min_w(px(0.0))
                .items_center()
                .gap_1()
                .child(badge(
                    move || SharedString::from(state_word(&store.connection.get())),
                    move || state_variant(&store.connection.get()),
                ))
                .child(
                    text(move || {
                        format!(
                            "{} · Exit {}",
                            preset_name(&store.settings.with(|s| s.theme_id.clone())),
                            exit_ip_text(&store.connection.get())
                        )
                    })
                    .text_sm()
                    .text_color(move || theme().muted_foreground)
                    .number_of_lines(1),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_1()
                .child(icon_button("Settings", IconKind::Gear, move || {
                    settings_store.open_sheet(SheetKind::Settings);
                }))
                .child(icon_button("Cycle theme", IconKind::Palette, move || {
                    cycle_store.cycle_theme();
                }))
                .child(icon_button_bound(
                    "Toggle appearance",
                    move || {
                        if appearance_store.settings.with(|s| s.appearance == "light") {
                            IconKind::Sun
                        } else {
                            IconKind::Moon
                        }
                    },
                    move || {
                        appearance_store.toggle_appearance();
                    },
                )),
        )
}
