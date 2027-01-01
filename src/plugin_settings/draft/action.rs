use corsax_core::ConfigSchema;
use serde_json::{Map, Value};

use super::{Draft, SecretEditKind};

impl Draft {
    /// Merges plugin-returned values into the current draft without changing
    /// the saved baseline. Validation remains available for the UI draft.
    pub(crate) fn merge_updated_values(
        &mut self,
        schema: &ConfigSchema,
        updates: Map<String, Value>,
    ) -> Result<(), String> {
        if let Some(field) = updates.keys().find(|field| {
            schema.is_secret_field(field)
                && updates.get(*field).is_some_and(|value| !value.is_string())
        }) {
            return Err(format!("secret field {field} must be a string"));
        }
        for (field, value) in updates {
            if schema.is_secret_field(&field) {
                let Some(secret) = value.as_str() else {
                    return Err(format!("secret field {field} must be a string"));
                };
                self.values
                    .insert(field.clone(), Value::String(secret.to_owned()));
                if self
                    .saved_secrets
                    .get(&field)
                    .is_some_and(|saved| saved == secret)
                {
                    self.secret_edits.remove(&field);
                } else {
                    self.secret_edits.insert(field, SecretEditKind::Typed);
                }
            } else {
                self.values.insert(field, value);
            }
        }
        self.validate(schema);
        Ok(())
    }

    /// Marks only plugin-returned fields as saved, leaving unrelated edits
    /// dirty and preserving their secret-edit intentions.
    pub(crate) fn mark_action_updates_saved(
        &mut self,
        schema: &ConfigSchema,
        updates: &Map<String, Value>,
    ) {
        for (field, value) in updates {
            if schema.is_secret_field(field) {
                if let Some(secret) = value.as_str() {
                    self.saved_secrets.insert(field.clone(), secret.to_owned());
                } else {
                    self.saved_secrets.remove(field);
                }
                self.secret_edits.remove(field);
            } else {
                self.saved_config.insert(field.clone(), value.clone());
            }
        }
    }

    pub(crate) fn saved_config(&self) -> &Map<String, Value> {
        &self.saved_config
    }

    /// Validates the state that would be persisted, excluding unrelated
    /// unsaved draft edits.
    pub(crate) fn validate_persisted(&self, schema: &ConfigSchema) -> Result<(), String> {
        let mut values = self.saved_config.clone();
        for (field, value) in &self.saved_secrets {
            values.insert(field.clone(), Value::String(value.clone()));
        }
        schema
            .validate(&Value::Object(values))
            .map_err(|_| "updated values do not satisfy the config schema".to_owned())
    }
}
