//! Plugins sheet: the hop chain editor. Per hop: `.cxp` bundle path
//! (typed or picked), verifying pubkey path, JSON params, the
//! `config_schema`-driven fields once verified, and verify / move /
//! remove actions.

use corsax_domain::LogLevel;
use nsh_base::theme;
use nsh_core::file_dialog::OpenDialog;
use nsh_core::prelude::*;

use crate::app::settings::{HopDraft, SchemaField, schema_fields};
use crate::app::store::{AppStore, SheetKind};
use crate::ui::controls::{
    bound_field, bound_text_area, card_view, empty_state, field, ghost_button, icon_button,
    remove_hop_button, secondary_button, section_header, sheet_panel, switch_row,
};
use crate::ui::icons::{IconKind, icon};
use crate::ui::theme::success as success_color;

/// The plugins sheet.
pub fn plugins_sheet(store: AppStore) -> impl IntoElement {
    let open = computed(move || store.open_sheet.get() == Some(SheetKind::Plugins));
    let close_store = store;
    let add_store = store;
    let empty = computed(move || store.hops.with(Vec::is_empty));
    sheet_panel(
        "Plugins",
        open,
        move || close_store.close_sheet(),
        scroll()
            .flex_1()
            .child(
                view()
                    .gap_3()
                    .pb_2()
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(secondary_button("Add hop", move || add_store.add_hop()))
                            .child(
                                text("Verify each bundle before connecting.")
                                    .text_sm()
                                    .text_color(move || theme().muted_foreground),
                            ),
                    )
                    .child(when(empty, || {
                        empty_state(
                            "No hops yet",
                            "Add a hop, pick its signed .cxp bundle, and verify it with the publisher key.",
                        )
                    }))
                    .child(each(
                        store.hops,
                        |hop: &HopDraft| hop.id,
                        move |hop, _index| hop_card(store, hop.get_untracked().id),
                    )),
            ),
    )
}

/// One hop editor card, keyed by the draft's stable id.
fn hop_card(store: AppStore, id: u64) -> View {
    // Narrow memo: the schema region rebuilds only when this hop's
    // schema text actually changes, not on every keystroke elsewhere
    // in the hops vec (which would drop input focus mid-typing).
    let schema_memo = computed(move || {
        store
            .hop(id)
            .map_or_else(String::new, |hop| hop.schema_json)
    });
    card_view()
        .w_full()
        .child(hop_header(store, id))
        .child(bundle_row(store, id))
        .child(pubkey_field(store, id))
        .child(status_row(store, id))
        .child(actions_row(store, id))
        .child(config_field(store, id))
        .child(dynamic(move || {
            let schema_json = schema_memo.get();
            schema_fields_view(store, id, &schema_json).into_element()
        }))
}

/// Label plus move/remove actions for one hop.
fn hop_header(store: AppStore, id: u64) -> View {
    let up_store = store;
    let down_store = store;
    let remove_store = store;
    view()
        .flex_row()
        .items_center()
        .gap_1()
        .child(
            text(move || {
                SharedString::from(
                    store
                        .hop(id)
                        .map_or_else(|| "hop".to_owned(), |hop| hop.label()),
                )
            })
            .text_sm()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(move || theme().card_foreground)
            .number_of_lines(1),
        )
        .child(view().flex_1())
        .child(icon_button("Move hop up", IconKind::ChevronUp, move || {
            up_store.move_hop(id, -1);
        }))
        .child(icon_button(
            "Move hop down",
            IconKind::ChevronDown,
            move || {
                down_store.move_hop(id, 1);
            },
        ))
        .child(remove_hop_button(
            move || SharedString::from(store.hop_remove_name(id)),
            move || remove_store.remove_hop(id),
        ))
}

/// Bundle path field with its Browse button.
fn bundle_row(store: AppStore, id: u64) -> View {
    let browse_store = store;
    view()
        .flex_row()
        .items_start()
        .gap_2()
        .child(view().flex_1().child(field(
            SharedString::from("Bundle (.cxp)"),
            "",
            bound_field(
                "path/to/geph5.cxp",
                move || {
                    store
                        .hop(id)
                        .map_or_else(String::new, |hop| hop.bundle_path)
                },
                move |text: &str| {
                    store.edit_hop(id, |hop| {
                        text.clone_into(&mut hop.bundle_path);
                        hop.plugin_id.clear();
                        hop.schema_json.clear();
                        hop.status.clear();
                    });
                },
            ),
        )))
        .child(ghost_button("Browse…", move || {
            browse_for_hop(browse_store, id);
        }))
}

/// Verifying-key path field for one hop.
fn pubkey_field(store: AppStore, id: u64) -> View {
    field(
        SharedString::from("Verifying pubkey"),
        "32-byte Ed25519 public key file (.pub).",
        bound_field(
            "path/to/verifying.pub",
            move || {
                store
                    .hop(id)
                    .map_or_else(String::new, |hop| hop.pubkey_path)
            },
            move |text: &str| {
                store.edit_hop(id, |hop| text.clone_into(&mut hop.pubkey_path));
            },
        ),
    )
}

/// Verification status line for one hop (hidden until there is one;
/// shield tone follows whether the status reads as verified).
fn status_row(store: AppStore, id: u64) -> AnyElement {
    let has_status = computed(move || store.hop(id).is_some_and(|hop| !hop.status.is_empty()));
    when(has_status, move || {
        view()
            .flex_row()
            .items_center()
            .gap_1()
            .text_color(move || {
                let status = store.hop(id).map_or_else(String::new, |hop| hop.status);
                if status.contains("Verified") {
                    success_color()
                } else {
                    crate::ui::theme::warning()
                }
            })
            .child(icon(IconKind::Shield))
            .child(
                text(move || {
                    SharedString::from(store.hop(id).map_or_else(String::new, |hop| hop.status))
                })
                .text_sm()
                .text_color(move || theme().muted_foreground)
                .number_of_lines(2),
            )
    })
    .into_element()
}

/// Verify action for one hop.
fn actions_row(store: AppStore, id: u64) -> View {
    let verify_store = store;
    view()
        .flex_row()
        .gap_2()
        .child(secondary_button("Verify", move || {
            verify_store.verify_hop(id);
        }))
}

/// Free-form JSON params field for one hop.
fn config_field(store: AppStore, id: u64) -> View {
    field(
        SharedString::from("Config JSON"),
        "Plugin params, as JSON.",
        bound_text_area(
            "{}",
            move || {
                store
                    .hop(id)
                    .map_or_else(String::new, |hop| hop.config_json)
            },
            move |text: &str| {
                store.edit_hop(id, |hop| text.clone_into(&mut hop.config_json));
            },
        ),
    )
}

/// The schema-driven editors for one hop (rebuilt when its schema lands).
fn schema_fields_view(store: AppStore, id: u64, schema_json: &str) -> View {
    let fields = schema_fields(schema_json);
    if fields.is_empty() {
        return view().child(
            text("No schema fields yet — verify the bundle, or edit the JSON above.")
                .text_sm()
                .text_color(move || theme().muted_foreground),
        );
    }
    let mut column = view().gap_2().child(section_header("Config fields"));
    for schema_field in &fields {
        column = column.child(schema_field_row(store, id, schema_field));
    }
    column
}

/// The current JSON value of one config key, for field bindings.
fn config_value(store: AppStore, id: u64, name: &str) -> serde_json::Value {
    let Some(hop) = store.hop(id) else {
        return serde_json::Value::Null;
    };
    serde_json::from_str::<serde_json::Value>(&hop.config_json)
        .ok()
        .and_then(|value| value.get(name).cloned())
        .unwrap_or(serde_json::Value::Null)
}

/// One schema field editor, typed by the schema's `type`.
fn schema_field_row(store: AppStore, id: u64, schema_field: &SchemaField) -> View {
    let title = if schema_field.required {
        format!("{} *", schema_field.name)
    } else {
        schema_field.name.clone()
    };
    let mut column = view().gap_1().child(
        text(title)
            .text_sm()
            .font_weight(FontWeight::MEDIUM)
            .text_color(move || theme().card_foreground),
    );
    if !schema_field.description.is_empty() {
        let description = schema_field.description.clone();
        column = column.child(
            text(description)
                .text_sm()
                .text_color(move || theme().muted_foreground),
        );
    }
    column.child(schema_control(store, id, schema_field))
}

/// The typed control for one schema field.
fn schema_control(store: AppStore, id: u64, schema_field: &SchemaField) -> AnyElement {
    let name = schema_field.name.clone();
    match schema_field.kind.as_str() {
        "boolean" => {
            let set_name = name.clone();
            let get_name = name.clone();
            switch_row(
                SharedString::from(name),
                move || config_value(store, id, &get_name) == serde_json::Value::Bool(true),
                || false,
                move |on: bool| {
                    store.set_hop_schema_field(id, &set_name, serde_json::Value::Bool(on));
                },
            )
            .into_element()
        }
        "integer" => {
            let get_name = name.clone();
            bound_field(
                "0",
                move || match config_value(store, id, &get_name) {
                    serde_json::Value::Number(number) => number.to_string(),
                    _ => String::new(),
                },
                move |text: &str| match text.trim().parse::<i64>() {
                    Ok(parsed) => {
                        store.set_hop_schema_field(id, &name, serde_json::json!(parsed));
                    }
                    Err(_) => {
                        if !text.trim().is_empty() {
                            store.set_hop_status(id, format!("{name} is not an integer"));
                        }
                    }
                },
            )
            .into_element()
        }
        "number" => {
            let get_name = name.clone();
            bound_field(
                "0",
                move || match config_value(store, id, &get_name) {
                    serde_json::Value::Number(number) => number.to_string(),
                    _ => String::new(),
                },
                move |text: &str| match text.trim().parse::<f64>() {
                    Ok(parsed) if parsed.is_finite() => {
                        if let Some(number) = serde_json::Number::from_f64(parsed) {
                            store.set_hop_schema_field(
                                id,
                                &name,
                                serde_json::Value::Number(number),
                            );
                        }
                    }
                    _ => {
                        if !text.trim().is_empty() {
                            store.set_hop_status(id, format!("{name} is not a number"));
                        }
                    }
                },
            )
            .into_element()
        }
        _ => {
            let get_name = name.clone();
            bound_field(
                "",
                move || match config_value(store, id, &get_name) {
                    serde_json::Value::String(text) => text,
                    serde_json::Value::Number(number) => number.to_string(),
                    serde_json::Value::Bool(flag) => flag.to_string(),
                    _ => String::new(),
                },
                move |text: &str| {
                    store.set_hop_schema_field(
                        id,
                        &name,
                        serde_json::Value::String(text.to_owned()),
                    );
                },
            )
            .into_element()
        }
    }
}

/// Opens the system file picker for one hop's bundle path.
fn browse_for_hop(store: AppStore, id: u64) {
    spawn(async move {
        let mut dialog = OpenDialog::files();
        dialog.title = Some("Choose a .cxp bundle".to_owned());
        dialog.button_label = Some("Open bundle".to_owned());
        match pick_paths(dialog).await {
            Ok(Some(mut paths)) => {
                if let Some(path) = paths.pop() {
                    store.edit_hop(id, |hop| {
                        hop.bundle_path = path.display().to_string();
                        hop.plugin_id.clear();
                        hop.schema_json.clear();
                        hop.status.clear();
                    });
                    store.append_log(
                        LogLevel::Info,
                        "plugins",
                        format!("bundle picked: {}", path.display()),
                    );
                }
            }
            Ok(None) => {}
            Err(error) => {
                store.set_hop_status(id, format!("file picker unavailable: {error}"));
            }
        }
    });
}
