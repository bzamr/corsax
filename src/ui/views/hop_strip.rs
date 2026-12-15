//! The compact hop chain strip under the hero: one chip per hop joined
//! by direction chevrons, a trash remove button per chip, and a
//! trailing add button. The row scrolls horizontally so a long chain
//! stays reachable at the window's minimum width instead of pushing
//! the add button off screen.

use nsh_base::theme;
use nsh_core::prelude::*;

use crate::app::settings::HopDraft;
use crate::app::store::{AppStore, SheetKind};
use crate::ui::controls::{icon_button, icon_button_named, section_header};
use crate::ui::icons::{IconKind, icon};

/// The hop chain: `[hop 1] -> [hop 2] +`, each chip removable in place.
pub fn hop_strip(store: AppStore) -> View {
    let add_store = store;
    let empty = computed(move || store.hops.with(Vec::is_empty));
    view()
        .w_full()
        .gap_2()
        .child(section_header("Hop chain"))
        .child(
            scroll().horizontal().w_full().child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .child(when(empty, move || {
                        text("No hops configured")
                            .text_sm()
                            .text_color(move || theme().muted_foreground)
                    }))
                    .child(each(
                        store.hops,
                        |hop: &HopDraft| hop.id,
                        move |hop, index| {
                            let remove_id = hop.get_untracked().id;
                            let remove_store = store;
                            view()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    view()
                                        .text_color(move || theme().muted_foreground)
                                        .style_when(
                                            move || index.get() == 0,
                                            nsh_core::element::Styled::hidden,
                                        )
                                        .child(icon(IconKind::ChevronRight)),
                                )
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_1()
                                        .px_2()
                                        .py_1()
                                        .rounded(move || theme().radius)
                                        .border_1()
                                        .border_color(move || theme().border)
                                        .bg(move || theme().secondary)
                                        .child(
                                            view()
                                                .text_color(move || theme().secondary_foreground)
                                                .child(icon(IconKind::Blocks)),
                                        )
                                        .child(
                                            text(move || hop.with(HopDraft::label))
                                                .text_sm()
                                                .text_color(move || theme().secondary_foreground)
                                                .number_of_lines(1),
                                        ),
                                )
                                .child(icon_button_named(
                                    move || {
                                        SharedString::from(remove_store.hop_remove_name(remove_id))
                                    },
                                    IconKind::Trash,
                                    move || remove_store.remove_hop(remove_id),
                                ))
                        },
                    ))
                    .child(icon_button("Add a hop", IconKind::Plus, move || {
                        add_store.add_hop();
                        add_store.open_sheet(SheetKind::Plugins);
                    })),
            ),
        )
}
