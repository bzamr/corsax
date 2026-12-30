//! JSON Forms scope to form-data pointer resolution.

use serde_json::Value;

/// Resolves the value referenced by a JSON Forms scope pointer.
///
/// Scopes such as `#/properties/region` refer to the `region` value in form
/// data; `"properties"` and `"items"` schema keywords are skipped when
/// converting the scope to a data pointer.
#[must_use]
pub fn scope_value<'a>(values: &'a Value, scope: &str) -> Option<&'a Value> {
    let pointer = scope_to_data_pointer(scope)?;
    value_at_pointer(values, &pointer)
}

/// Converts a JSON Forms schema scope to a JSON pointer into form data.
///
/// Returns `None` when the scope is not a JSON pointer.
#[must_use]
pub fn scope_to_data_pointer(scope: &str) -> Option<String> {
    let pointer = scope.strip_prefix('#').unwrap_or(scope);
    if pointer.is_empty() {
        return Some(String::new());
    }
    if !pointer.starts_with('/') {
        return None;
    }

    let mut segments = Vec::new();
    let mut tokens = pointer
        .split('/')
        .skip(1)
        .map(unescape_pointer_segment)
        .peekable();
    while let Some(token) = tokens.next() {
        match token.as_str() {
            "properties" => {
                if let Some(name) = tokens.next() {
                    segments.push(escape_pointer_segment(&name));
                }
            }
            "items" | "additionalProperties" => {}
            _ => segments.push(escape_pointer_segment(&token)),
        }
    }
    if segments.is_empty() {
        Some(String::new())
    } else {
        Some(format!("/{}", segments.join("/")))
    }
}

fn value_at_pointer<'a>(values: &'a Value, pointer: &str) -> Option<&'a Value> {
    if pointer.is_empty() {
        return Some(values);
    }
    let mut current = values;
    for segment in pointer.strip_prefix('/')?.split('/') {
        let key = unescape_pointer_segment(segment);
        current = match current {
            Value::Object(object) => object.get(&key)?,
            Value::Array(items) => items.get(key.parse::<usize>().ok()?)?,
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => return None,
        };
    }
    Some(current)
}

pub(super) fn escape_pointer_segment(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn unescape_pointer_segment(segment: &str) -> String {
    segment.replace("~1", "/").replace("~0", "~")
}
