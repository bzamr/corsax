//! Parsing and fallback generation for JSON Forms UI Schemas.

use jsonschema::draft202012;
use serde_json::{Map, Value};

use crate::schema::ConfigSchema;

use super::model::{Rule, RuleCondition, RuleEffect, UiElement, UiSchema};
use super::pointer::escape_pointer_segment;

impl UiSchema {
    /// Parses a JSON Forms UI Schema, falling back to a generated layout when
    /// the schema is omitted, malformed, or contains unknown element types.
    #[must_use]
    pub fn parse(ui_schema: Option<&Value>, config_schema: &ConfigSchema) -> Self {
        match ui_schema {
            None | Some(Value::Null) => Self::default_from_config_schema(config_schema),
            Some(value) => match parse_element(value) {
                Ok(root) => Self {
                    root,
                    fallback: false,
                },
                Err(()) => Self::default_from_config_schema(config_schema),
            },
        }
    }

    /// Parses a non-null JSON Forms UI Schema value with fallback behavior.
    #[must_use]
    pub fn from_value(ui_schema: &Value, config_schema: &ConfigSchema) -> Self {
        Self::parse(Some(ui_schema), config_schema)
    }

    /// Generates a clean default `VerticalLayout` with one `Control` per
    /// property in `config_schema.json`, in stable order.
    #[must_use]
    pub fn default_from_config_schema(config_schema: &ConfigSchema) -> Self {
        let elements = config_schema
            .fields()
            .iter()
            .map(|field| UiElement::Control {
                scope: format!("#/properties/{}", escape_pointer_segment(&field.name)),
                label: None,
                options: Map::new(),
                rule: None,
            })
            .collect();
        Self {
            root: UiElement::VerticalLayout {
                elements,
                rule: None,
            },
            fallback: true,
        }
    }
}

/// Parses an optional JSON Forms UI Schema value with fallback behavior.
#[must_use]
pub fn parse_ui_schema(ui_schema: Option<&Value>, config_schema: &ConfigSchema) -> UiSchema {
    UiSchema::parse(ui_schema, config_schema)
}

/// Generates the default UI Schema for a config schema.
#[must_use]
pub fn default_ui_schema(config_schema: &ConfigSchema) -> UiSchema {
    UiSchema::default_from_config_schema(config_schema)
}

fn parse_element(value: &Value) -> Result<UiElement, ()> {
    let object = value.as_object().ok_or(())?;
    let kind = object.get("type").and_then(Value::as_str).ok_or(())?;
    let rule = parse_rule(object.get("rule"));

    match kind {
        "VerticalLayout" => Ok(UiElement::VerticalLayout {
            elements: parse_elements(object.get("elements"))?,
            rule,
        }),
        "Group" => Ok(UiElement::Group {
            label: object
                .get("label")
                .and_then(Value::as_str)
                .map(str::to_owned),
            elements: parse_elements(object.get("elements"))?,
            rule,
        }),
        "Control" => {
            let scope = object.get("scope").and_then(Value::as_str).ok_or(())?;
            if scope.is_empty() {
                return Err(());
            }
            let options = match object.get("options") {
                Some(Value::Object(options)) => options.clone(),
                Some(Value::Null) | None => Map::new(),
                Some(_) => Map::new(),
            };
            Ok(UiElement::Control {
                scope: scope.to_owned(),
                label: object
                    .get("label")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                options,
                rule,
            })
        }
        _ => Err(()),
    }
}

fn parse_elements(value: Option<&Value>) -> Result<Vec<UiElement>, ()> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items.iter().map(parse_element).collect(),
        Some(_) => Err(()),
    }
}

fn parse_rule(value: Option<&Value>) -> Option<Rule> {
    let object = value?.as_object()?;
    let effect = RuleEffect::parse(object.get("effect")?.as_str()?)?;
    let condition = object.get("condition")?.as_object()?;
    let scope = condition.get("scope")?.as_str()?;
    if scope.is_empty() {
        return None;
    }
    let schema = condition.get("schema")?.clone();
    if draft202012::new(&schema).is_err() {
        return None;
    }
    Some(Rule {
        effect,
        condition: RuleCondition {
            scope: scope.to_owned(),
            schema,
        },
    })
}
