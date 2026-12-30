//! JSON Forms UI Schema parsing, fallback generation, and rule evaluation.

mod model;
mod parse;
mod pointer;

pub use model::{
    ElementState, EvaluatedElement, Rule, RuleCondition, RuleEffect, UiElement, UiSchema,
};
pub use parse::{default_ui_schema, parse_ui_schema};
pub use pointer::{scope_to_data_pointer, scope_value};
