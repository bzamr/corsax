use std::collections::BTreeMap;
use std::fmt;

use corsax_core::{ConfigSchema, FieldError};
use serde_json::{Map, Value};

mod action;

/// Whether a secret field has a new typed value or an explicit clear request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretEditKind {
    Typed,
    Cleared,
}

/// In-memory configuration draft. Saved secrets are retained only for reset,
/// validation, and action requests; debug output never includes values.
#[derive(Clone, PartialEq)]
pub(crate) struct Draft {
    values: Map<String, Value>,
    saved_config: Map<String, Value>,
    saved_secrets: BTreeMap<String, String>,
    secret_edits: BTreeMap<String, SecretEditKind>,
    errors: BTreeMap<String, Vec<FieldError>>,
}

impl fmt::Debug for Draft {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Draft")
            .field("fields", &self.values.keys().collect::<Vec<_>>())
            .field("saved_secret_count", &self.saved_secrets.len())
            .field(
                "secret_edits",
                &self.secret_edits.keys().collect::<Vec<_>>(),
            )
            .field("error_count", &self.errors.len())
            .finish()
    }
}

impl Draft {
    pub(crate) fn new(
        schema: &ConfigSchema,
        saved: Map<String, Value>,
        saved_secrets: BTreeMap<String, String>,
    ) -> Self {
        let split = schema.split_config(&saved);
        let mut values = split.config.clone();
        for (field, value) in &saved_secrets {
            values.insert(field.clone(), Value::String(value.clone()));
        }
        let mut draft = Self {
            values,
            saved_config: split.config,
            saved_secrets,
            secret_edits: BTreeMap::new(),
            errors: BTreeMap::new(),
        };
        draft.validate(schema);
        draft
    }

    pub(crate) fn from_saved_without_schema(saved: Map<String, Value>) -> Self {
        Self {
            values: saved.clone(),
            saved_config: saved,
            saved_secrets: BTreeMap::new(),
            secret_edits: BTreeMap::new(),
            errors: BTreeMap::new(),
        }
    }

    pub(crate) fn values(&self) -> &Map<String, Value> {
        &self.values
    }

    pub(crate) fn value(&self, field: &str) -> Option<&Value> {
        self.values.get(field)
    }

    pub(crate) fn config(&self, schema: &ConfigSchema) -> Map<String, Value> {
        schema.split_config(&self.values).config
    }

    pub(crate) fn secrets(&self, schema: &ConfigSchema) -> Map<String, Value> {
        schema.split_config(&self.values).secrets
    }

    pub(crate) fn set_value(
        &mut self,
        schema: &ConfigSchema,
        field: &str,
        value: Value,
    ) -> Result<(), String> {
        if schema.is_secret_field(field) {
            let Some(secret) = value.as_str() else {
                return Err(format!("secret field {field} must be a string"));
            };
            return self.set_secret(schema, field, Some(secret.to_owned()));
        }
        self.values.insert(field.to_owned(), value);
        self.validate(schema);
        Ok(())
    }

    pub(crate) fn set_secret(
        &mut self,
        schema: &ConfigSchema,
        field: &str,
        value: Option<String>,
    ) -> Result<(), String> {
        if !schema.is_secret_field(field) {
            return Err(format!("field {field} is not a secret field"));
        }
        match value {
            Some(value) => {
                self.values
                    .insert(field.to_owned(), Value::String(value.clone()));
                if self.saved_secrets.get(field) == Some(&value) {
                    self.secret_edits.remove(field);
                } else {
                    self.secret_edits
                        .insert(field.to_owned(), SecretEditKind::Typed);
                }
            }
            None => {
                self.values.remove(field);
                if self.saved_secrets.contains_key(field) {
                    self.secret_edits
                        .insert(field.to_owned(), SecretEditKind::Cleared);
                } else {
                    self.secret_edits.remove(field);
                }
            }
        }
        self.validate(schema);
        Ok(())
    }

    pub(crate) fn clear_secret(
        &mut self,
        schema: &ConfigSchema,
        field: &str,
    ) -> Result<(), String> {
        self.set_secret(schema, field, None)
    }

    pub(crate) fn restore_secret(
        &mut self,
        schema: &ConfigSchema,
        field: &str,
    ) -> Result<(), String> {
        let saved = self.saved_secrets.get(field).cloned();
        self.set_secret(schema, field, saved)
    }

    pub(crate) fn reset(&mut self, schema: &ConfigSchema) {
        self.values = self.saved_config.clone();
        for (field, value) in &self.saved_secrets {
            self.values
                .insert(field.clone(), Value::String(value.clone()));
        }
        self.secret_edits.clear();
        self.validate(schema);
    }

    pub(crate) fn mark_saved(&mut self, schema: &ConfigSchema) {
        let split = schema.split_config(&self.values);
        self.saved_config = split.config;
        self.saved_secrets = split
            .secrets
            .into_iter()
            .filter_map(|(field, value)| value.as_str().map(|value| (field, value.to_owned())))
            .collect();
        self.secret_edits.clear();
        self.validate(schema);
    }

    pub(crate) fn is_dirty(&self, schema: &ConfigSchema) -> bool {
        !self.secret_edits.is_empty()
            || schema.split_config(&self.values).config != self.saved_config
    }

    pub(crate) fn secret_saved(&self, field: &str) -> bool {
        self.saved_secrets.contains_key(field)
    }

    pub(crate) fn secret_edit(&self, field: &str) -> Option<SecretEditKind> {
        self.secret_edits.get(field).copied()
    }

    pub(crate) fn secret_string(&self, field: &str) -> Option<&str> {
        self.values.get(field).and_then(Value::as_str)
    }

    pub(crate) fn secret_edits(&self) -> &BTreeMap<String, SecretEditKind> {
        &self.secret_edits
    }

    pub(crate) fn general_errors(&self) -> Vec<FieldError> {
        self.errors.get("").cloned().unwrap_or_default()
    }

    pub(crate) fn field_errors(&self, field: &str) -> Vec<FieldError> {
        self.errors.get(field).cloned().unwrap_or_default()
    }

    pub(crate) fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }

    fn validate(&mut self, schema: &ConfigSchema) {
        let result = schema.validate(&Value::Object(self.values.clone()));
        self.errors = match result {
            Ok(()) => BTreeMap::new(),
            Err(errors) => {
                let mut grouped: BTreeMap<String, Vec<FieldError>> = BTreeMap::new();
                for error in errors {
                    let field = error.field.clone().unwrap_or_else(|| error.pointer.clone());
                    let message = if schema.is_secret_field(&field) {
                        "secret value does not satisfy the schema".to_owned()
                    } else {
                        error.message.clone()
                    };
                    grouped.entry(field).or_default().push(FieldError {
                        pointer: error.pointer,
                        field: error.field,
                        message,
                    });
                }
                grouped
            }
        };
    }
}
