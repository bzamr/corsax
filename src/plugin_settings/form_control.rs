use corsax_core::{ConfigSchema, scope_to_data_pointer};
use serde_json::{Map, Value};

use super::Draft;
use super::model::{ControlView, FieldKind, SelectChoice};

pub(crate) fn control_view(
    scope: &str,
    label: Option<&str>,
    options: &Map<String, Value>,
    schema: &ConfigSchema,
    draft: &Draft,
    file_selections: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<ControlView, ()> {
    let field = field_for_scope(schema, scope)?;
    let metadata = schema.field(&field).ok_or(())?;
    let property = schema
        .raw()
        .get("properties")
        .and_then(Value::as_object)
        .and_then(|properties| properties.get(&field))
        .ok_or(())?;
    let (kind, masked, multiline) =
        field_kind(metadata.secret, metadata.file.is_some(), property, options)?;
    let choices = enum_choices(property)?;
    let file_names = if metadata.file.is_some() {
        file_selections
            .get(&field)
            .cloned()
            .or_else(|| draft.value(&field).map(file_names))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let value = if metadata.secret {
        None
    } else {
        draft.value(&field).cloned()
    };
    let secret_saved = draft.secret_saved(&field);
    let secret_edit = draft.secret_edit(&field);
    let errors = draft.field_errors(&field);
    Ok(ControlView {
        label: label
            .map(str::to_owned)
            .or_else(|| {
                property
                    .get("title")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| field.clone()),
        description: property
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_owned),
        placeholder: options
            .get("placeholder")
            .and_then(Value::as_str)
            .map(str::to_owned),
        field,
        kind,
        value,
        choices,
        secret_saved,
        secret_edit,
        file_names,
        errors,
        masked: masked || metadata.secret,
        multiline,
    })
}

fn field_for_scope(schema: &ConfigSchema, scope: &str) -> Result<String, ()> {
    let pointer = scope_to_data_pointer(scope).ok_or(())?;
    let actual = pointer.strip_prefix('/').ok_or(())?;
    schema
        .fields()
        .iter()
        .find(|field| field.schema_pointer.strip_prefix("/properties/") == Some(actual))
        .map(|field| field.name.clone())
        .ok_or(())
}

fn field_kind(
    secret: bool,
    file: bool,
    property: &Value,
    options: &Map<String, Value>,
) -> Result<(FieldKind, bool, bool), ()> {
    if secret {
        return Ok((FieldKind::Secret, true, false));
    }
    if file {
        return Ok((FieldKind::File, false, false));
    }
    let widget = options.get("format").or_else(|| options.get("widget"));
    let widget = match widget {
        None => None,
        Some(Value::String(widget)) => Some(widget.to_ascii_lowercase()),
        Some(_) => return Err(()),
    };
    let mut masked = false;
    let mut multiline = false;
    if let Some(widget) = widget.as_deref() {
        match widget {
            "text" | "input" | "date" | "date-time" => {}
            "textarea" => multiline = true,
            "password" => masked = true,
            "select" | "enum" | "radio" => {
                if property.get("enum").is_none() {
                    return Err(());
                }
            }
            "checkbox" | "switch" | "boolean" => {
                if property.get("type").and_then(Value::as_str) != Some("boolean") {
                    return Err(());
                }
            }
            "number" | "integer" => {}
            "file" => return Err(()),
            _ => return Err(()),
        }
    }
    let kind = match property.get("type").and_then(Value::as_str) {
        Some("boolean") => FieldKind::Boolean,
        Some("number" | "integer") => FieldKind::Number,
        Some("string") if property.get("enum").is_some() => FieldKind::Enum,
        _ => FieldKind::Text,
    };
    Ok((kind, masked, multiline))
}

fn enum_choices(property: &Value) -> Result<Vec<SelectChoice>, ()> {
    let Some(values) = property.get("enum").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    values
        .iter()
        .map(|value| {
            let text = match value {
                Value::String(text) => text.clone(),
                Value::Number(_) | Value::Bool(_) => value.to_string(),
                _ => return Err(()),
            };
            Ok(SelectChoice {
                value: text.clone(),
                label: text,
                json: value.clone(),
            })
        })
        .collect()
}

pub(crate) fn file_names(value: &Value) -> Vec<String> {
    match value {
        Value::String(name) => vec![name.clone()],
        Value::Array(values) => values
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}
