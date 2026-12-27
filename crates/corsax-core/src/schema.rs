//! Plugin configuration JSON Schema validation and field metadata.
//!
//! The Host validates non-secret configuration with JSON Schema Draft 2020-12
//! and reads the `x-corsax-secret` and `x-corsax-file` property annotations
//! described in ADR-0006.

use std::collections::HashSet;

use jsonschema::error::ValidationErrorKind;
use jsonschema::{Validator, draft202012};
use serde_json::{Map, Value};
use thiserror::Error;

/// Property annotation marking a field whose value belongs in `SecretStore`.
pub const X_CORSAX_SECRET: &str = "x-corsax-secret";
/// Property annotation marking a field as a file reference.
pub const X_CORSAX_FILE: &str = "x-corsax-file";

/// Errors returned while loading a config schema.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SchemaError {
    /// The schema JSON could not be parsed.
    #[error("failed to parse config schema JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    /// The schema document is not a JSON object.
    #[error("config schema must be a JSON object")]
    NotAnObject,
    /// The document is not a valid Draft 2020-12 schema.
    #[error("invalid config schema: {0}")]
    InvalidSchema(String),
}

/// One validation failure tied to a configuration field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    /// RFC 6901 JSON Pointer into the configuration value, such as `/port`.
    pub pointer: String,
    /// Top-level configuration field key, when the error belongs to one.
    pub field: Option<String>,
    /// Human-readable validation message.
    pub message: String,
}

/// File-import metadata extracted from `x-corsax-file`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileField {
    /// Accepted extensions or MIME types advertised by the annotation.
    pub accept: Vec<String>,
    /// Whether the field accepts more than one file.
    pub multiple: bool,
}

/// Metadata extracted from one top-level property of `config_schema.json`.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldMetadata {
    /// Top-level property key.
    pub name: String,
    /// JSON Pointer to the property schema, such as `/properties/port`.
    pub schema_pointer: String,
    /// Whether the property is marked `x-corsax-secret: true`.
    pub secret: bool,
    /// File-import metadata when the property is marked `x-corsax-file`.
    pub file: Option<FileField>,
    /// Property-level `default` value, when present.
    pub default: Option<Value>,
    /// Whether the property is listed in the schema's `required` array.
    pub required: bool,
}

/// Configuration split into plain `config.json` values and in-memory secrets.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SplitConfig {
    /// Non-secret values safe to persist in `config.json`.
    pub config: Map<String, Value>,
    /// Secret values keyed by field name; route these to `SecretStore` only.
    pub secrets: Map<String, Value>,
}

/// A compiled configuration schema with extracted field metadata.
#[derive(Debug, Clone)]
pub struct ConfigSchema {
    raw: Value,
    validator: Validator,
    fields: Vec<FieldMetadata>,
}

impl ConfigSchema {
    /// Parses and compiles a `config_schema.json` document.
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError`] when the JSON is malformed, is not an object, or
    /// is not a valid Draft 2020-12 schema.
    pub fn from_json_str(json: &str) -> Result<Self, SchemaError> {
        let value: Value = serde_json::from_str(json)?;
        Self::from_value(value)
    }

    /// Compiles a parsed `config_schema.json` value.
    ///
    /// # Errors
    ///
    /// Returns [`SchemaError`] when the value is not an object or is not a
    /// valid Draft 2020-12 schema.
    pub fn from_value(schema: Value) -> Result<Self, SchemaError> {
        let Some(object) = schema.as_object() else {
            return Err(SchemaError::NotAnObject);
        };
        let validator = draft202012::new(&schema)
            .map_err(|error| SchemaError::InvalidSchema(error.to_string()))?;

        let properties = object
            .get("properties")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let required: HashSet<&str> = object
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();

        let mut fields: Vec<FieldMetadata> = properties
            .iter()
            .map(|(name, property)| FieldMetadata {
                name: name.clone(),
                schema_pointer: format!("/properties/{}", escape_pointer_segment(name)),
                secret: property
                    .get(X_CORSAX_SECRET)
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                file: property.get(X_CORSAX_FILE).and_then(parse_file_annotation),
                default: property.get("default").cloned(),
                required: required.contains(name.as_str()),
            })
            .collect();
        // Keep deterministic ordering regardless of serde_json's map backend.
        fields.sort_by(|left, right| left.name.cmp(&right.name));

        Ok(Self {
            raw: schema,
            validator,
            fields,
        })
    }

    /// Returns the original schema document.
    #[must_use]
    pub fn raw(&self) -> &Value {
        &self.raw
    }

    /// Returns top-level field metadata in stable (sorted) property order.
    #[must_use]
    pub fn fields(&self) -> &[FieldMetadata] {
        &self.fields
    }

    /// Returns metadata for one top-level field.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&FieldMetadata> {
        self.fields.iter().find(|field| field.name == name)
    }

    /// Returns whether a field is marked `x-corsax-secret: true`.
    #[must_use]
    pub fn is_secret_field(&self, name: &str) -> bool {
        self.field(name).is_some_and(|field| field.secret)
    }

    /// Collects schema `default` values into a new configuration map.
    #[must_use]
    pub fn defaults(&self) -> Map<String, Value> {
        self.fields
            .iter()
            .filter_map(|field| {
                field
                    .default
                    .as_ref()
                    .map(|value| (field.name.clone(), value.clone()))
            })
            .collect()
    }

    /// Splits values into plain configuration and secret fields.
    ///
    /// Fields marked `x-corsax-secret: true` go to [`SplitConfig::secrets`];
    /// all other values (including unknown keys) stay in [`SplitConfig::config`].
    #[must_use]
    pub fn split_config(&self, values: &Map<String, Value>) -> SplitConfig {
        let mut split = SplitConfig::default();
        for (key, value) in values {
            if self.is_secret_field(key) {
                split.secrets.insert(key.clone(), value.clone());
            } else {
                split.config.insert(key.clone(), value.clone());
            }
        }
        split
    }

    /// Validates a configuration value against the compiled schema.
    ///
    /// On failure returns one [`FieldError`] per violation, each carrying a
    /// JSON Pointer, the top-level field key when applicable, and a readable
    /// message.
    ///
    /// # Errors
    ///
    /// Returns the list of field errors when the value does not satisfy the
    /// schema.
    pub fn validate(&self, value: &Value) -> Result<(), Vec<FieldError>> {
        let mut errors = Vec::new();
        for error in self.validator.iter_errors(value) {
            let base_pointer = error.instance_path().as_str();
            let mut pointer = base_pointer.to_owned();
            let mut field = top_level_field(base_pointer);

            if let ValidationErrorKind::Required { property } = error.kind() {
                let name = property
                    .as_str()
                    .map_or_else(|| property.to_string(), str::to_owned);
                pointer = join_pointer(base_pointer, &name);
                field = top_level_field(&pointer);
            }

            errors.push(FieldError {
                pointer,
                field,
                message: error.to_string(),
            });
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Validates a non-secret configuration map against the compiled schema.
    ///
    /// # Errors
    ///
    /// Returns the list of field errors when the value does not satisfy the
    /// schema.
    pub fn validate_config(&self, config: &Map<String, Value>) -> Result<(), Vec<FieldError>> {
        self.validate(&Value::Object(config.clone()))
    }
}

fn parse_file_annotation(annotation: &Value) -> Option<FileField> {
    match annotation {
        Value::Bool(true) => Some(FileField::default()),
        Value::Bool(false) | Value::Null => None,
        Value::Object(object) => {
            let accept = match object.get("accept") {
                Some(Value::Array(items)) => items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
                Some(Value::String(item)) => vec![item.clone()],
                _ => Vec::new(),
            };
            let multiple = object
                .get("multiple")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Some(FileField { accept, multiple })
        }
        _ => None,
    }
}

fn top_level_field(pointer: &str) -> Option<String> {
    let segment = pointer.strip_prefix('/')?.split('/').next()?;
    if segment.is_empty() {
        None
    } else {
        Some(unescape_pointer_segment(segment))
    }
}

fn join_pointer(base: &str, segment: &str) -> String {
    format!("{base}/{}", escape_pointer_segment(segment))
}

fn escape_pointer_segment(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn unescape_pointer_segment(segment: &str) -> String {
    segment.replace("~1", "/").replace("~0", "~")
}
