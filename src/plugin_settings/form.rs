use std::collections::BTreeMap;

use corsax_core::{ConfigSchema, UiElement, UiSchema};
use serde_json::Value;

use super::model::{FormItem, FormItemKind};
use super::{Draft, form_control};

/// Flattens the JSON Forms tree while retaining stable paths and effective
/// parent/child rule state. Unsupported controls trigger the generated form.
pub(crate) fn form_items(
    schema: &ConfigSchema,
    ui: &UiSchema,
    draft: &Draft,
    file_selections: &BTreeMap<String, Vec<String>>,
) -> Vec<FormItem> {
    let values = Value::Object(draft.values().clone());
    let mut items = Vec::new();
    if flatten(
        ui,
        &ui.root,
        &[],
        "root",
        0,
        &values,
        schema,
        draft,
        file_selections,
        &mut items,
    )
    .is_ok()
    {
        return items;
    }

    items.clear();
    let fallback = UiSchema::default_from_config_schema(schema);
    if flatten(
        &fallback,
        &fallback.root,
        &[],
        "root",
        0,
        &values,
        schema,
        draft,
        file_selections,
        &mut items,
    )
    .is_err()
    {
        items.clear();
    }
    items
}

#[allow(clippy::too_many_arguments)]
fn flatten(
    ui: &UiSchema,
    element: &UiElement,
    indices: &[usize],
    path: &str,
    depth: usize,
    values: &Value,
    schema: &ConfigSchema,
    draft: &Draft,
    file_selections: &BTreeMap<String, Vec<String>>,
    out: &mut Vec<FormItem>,
) -> Result<(), ()> {
    let state = ui.evaluate_at(indices, values).ok_or(())?;
    match element {
        UiElement::VerticalLayout { elements, .. } => {
            for (index, child) in elements.iter().enumerate() {
                flatten(
                    ui,
                    child,
                    &with_index(indices, index),
                    &format!("{path}.{index}"),
                    depth,
                    values,
                    schema,
                    draft,
                    file_selections,
                    out,
                )?;
            }
        }
        UiElement::Group {
            label, elements, ..
        } => {
            if let Some(label) = label.as_ref().filter(|label| !label.is_empty()) {
                out.push(FormItem {
                    path: path.to_owned(),
                    depth,
                    visible: state.visible,
                    enabled: state.enabled,
                    kind: FormItemKind::Group(label.clone()),
                });
            }
            for (index, child) in elements.iter().enumerate() {
                flatten(
                    ui,
                    child,
                    &with_index(indices, index),
                    &format!("{path}.{index}"),
                    depth + 1,
                    values,
                    schema,
                    draft,
                    file_selections,
                    out,
                )?;
            }
        }
        UiElement::Control {
            scope,
            label,
            options,
            ..
        } => {
            let control = form_control::control_view(
                scope,
                label.as_deref(),
                options,
                schema,
                draft,
                file_selections,
            )?;
            out.push(FormItem {
                path: path.to_owned(),
                depth,
                visible: state.visible,
                enabled: state.enabled,
                kind: FormItemKind::Control(control),
            });
        }
    }
    Ok(())
}

fn with_index(indices: &[usize], index: usize) -> Vec<usize> {
    let mut next = indices.to_vec();
    next.push(index);
    next
}
