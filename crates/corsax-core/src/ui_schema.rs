//! JSON Forms UI Schema parsing, fallback generation, and rule evaluation.
//!
//! The Host supports the `VerticalLayout`, `Group`, and `Control` elements
//! together with `Rule` conditions using the `SHOW`, `HIDE`, `ENABLE`, and
//! `DISABLE` effects. Omitted, malformed, or unknown UI schemas fall back to a
//! generated default layout instead of failing.

use jsonschema::draft202012;
use serde_json::{Map, Value};

use crate::schema::ConfigSchema;

/// Effect of a JSON Forms rule.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleEffect {
    /// Show the element when the condition matches, hide it otherwise.
    Show,
    /// Hide the element when the condition matches, show it otherwise.
    Hide,
    /// Enable the element when the condition matches, disable it otherwise.
    Enable,
    /// Disable the element when the condition matches, enable it otherwise.
    Disable,
}

impl RuleEffect {
    fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("SHOW") {
            Some(Self::Show)
        } else if value.eq_ignore_ascii_case("HIDE") {
            Some(Self::Hide)
        } else if value.eq_ignore_ascii_case("ENABLE") {
            Some(Self::Enable)
        } else if value.eq_ignore_ascii_case("DISABLE") {
            Some(Self::Disable)
        } else {
            None
        }
    }
}

/// Condition of a JSON Forms rule.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleCondition {
    /// JSON pointer to the schema property being tested, e.g. `#/properties/mode`.
    pub scope: String,
    /// JSON Schema (Draft 2020-12) evaluated against the scoped value.
    pub schema: Value,
}

/// A JSON Forms rule controlling visibility or interactivity.
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    /// How the condition affects the element.
    pub effect: RuleEffect,
    /// Scope and schema condition to evaluate.
    pub condition: RuleCondition,
}

impl Rule {
    /// Returns whether the condition schema accepts the scoped form value.
    ///
    /// A missing scoped value is evaluated as JSON `null`.
    #[must_use]
    pub fn condition_met(&self, values: &Value) -> bool {
        let null = Value::Null;
        let scoped = scope_value(values, &self.condition.scope).unwrap_or(&null);
        match draft202012::new(&self.condition.schema) {
            Ok(validator) => validator.is_valid(scoped),
            Err(_) => false,
        }
    }

    /// Evaluates the rule for the current form values.
    #[must_use]
    pub fn evaluate(&self, values: &Value) -> ElementState {
        let met = self.condition_met(values);
        match self.effect {
            RuleEffect::Show => ElementState {
                visible: met,
                enabled: true,
            },
            RuleEffect::Hide => ElementState {
                visible: !met,
                enabled: true,
            },
            RuleEffect::Enable => ElementState {
                visible: true,
                enabled: met,
            },
            RuleEffect::Disable => ElementState {
                visible: true,
                enabled: !met,
            },
        }
    }
}

/// Visibility and interactivity state of one UI element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElementState {
    /// Whether the element should be rendered.
    pub visible: bool,
    /// Whether the element accepts user interaction.
    pub enabled: bool,
}

impl Default for ElementState {
    fn default() -> Self {
        Self {
            visible: true,
            enabled: true,
        }
    }
}

impl ElementState {
    /// Combines a parent state with a child state.
    ///
    /// The child is visible and enabled only when both states allow it.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        Self {
            visible: self.visible && other.visible,
            enabled: self.enabled && other.enabled,
        }
    }
}

/// One supported JSON Forms UI Schema element.
#[derive(Debug, Clone, PartialEq)]
pub enum UiElement {
    /// `VerticalLayout`: ordered child elements.
    VerticalLayout {
        /// Ordered child elements.
        elements: Vec<UiElement>,
        /// Optional visibility or interactivity rule.
        rule: Option<Rule>,
    },
    /// `Group`: labeled ordered child elements.
    Group {
        /// Optional group label.
        label: Option<String>,
        /// Ordered child elements.
        elements: Vec<UiElement>,
        /// Optional visibility or interactivity rule.
        rule: Option<Rule>,
    },
    /// `Control`: binds a form field identified by its schema scope.
    Control {
        /// JSON pointer to the config schema property, e.g. `#/properties/port`.
        scope: String,
        /// Optional label overriding the schema title.
        label: Option<String>,
        /// Optional renderer hints preserved verbatim.
        options: Map<String, Value>,
        /// Optional visibility or interactivity rule.
        rule: Option<Rule>,
    },
}

impl UiElement {
    /// Returns the element's rule, if any.
    #[must_use]
    pub fn rule(&self) -> Option<&Rule> {
        match self {
            Self::VerticalLayout { rule, .. }
            | Self::Group { rule, .. }
            | Self::Control { rule, .. } => rule.as_ref(),
        }
    }

    /// Returns the ordered child elements for layout and group elements.
    #[must_use]
    pub fn children(&self) -> Option<&[UiElement]> {
        match self {
            Self::VerticalLayout { elements, .. } | Self::Group { elements, .. } => Some(elements),
            Self::Control { .. } => None,
        }
    }

    /// Returns the schema scope for a control element.
    #[must_use]
    pub fn scope(&self) -> Option<&str> {
        match self {
            Self::Control { scope, .. } => Some(scope),
            Self::VerticalLayout { .. } | Self::Group { .. } => None,
        }
    }

    /// Evaluates this element's own rule for the current form values.
    ///
    /// Elements without a rule are visible and enabled. Parent rules are
    /// applied by [`UiSchema::evaluate_all`] and [`UiSchema::evaluate_at`].
    #[must_use]
    pub fn evaluate(&self, values: &Value) -> ElementState {
        self.rule()
            .map_or_else(ElementState::default, |rule| rule.evaluate(values))
    }
}

/// A parsed or generated UI Schema tree.
#[derive(Debug, Clone, PartialEq)]
pub struct UiSchema {
    /// Root element of the form.
    pub root: UiElement,
    /// Whether this schema was generated by the fallback path.
    pub fallback: bool,
}

/// A flattened evaluation result for one element.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EvaluatedElement<'a> {
    /// Element being evaluated.
    pub element: &'a UiElement,
    /// Effective state, including any parent rules.
    pub state: ElementState,
}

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

    /// Returns whether this schema came from the fallback path.
    #[must_use]
    pub fn is_fallback(&self) -> bool {
        self.fallback
    }

    /// Evaluates every element in document order, applying parent rules.
    #[must_use]
    pub fn evaluate_all<'a>(&'a self, values: &Value) -> Vec<EvaluatedElement<'a>> {
        let mut evaluated = Vec::new();
        collect_evaluated(&self.root, values, ElementState::default(), &mut evaluated);
        evaluated
    }

    /// Evaluates the element at an index path, applying parent rules.
    ///
    /// `path` contains child indices from the root; an empty path refers to
    /// the root element. Returns `None` when any index is out of range.
    #[must_use]
    pub fn evaluate_at(&self, path: &[usize], values: &Value) -> Option<ElementState> {
        let mut current = &self.root;
        let mut state = current.evaluate(values);
        for &index in path {
            current = current.children()?.get(index)?;
            state = state.and(current.evaluate(values));
        }
        Some(state)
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

fn collect_evaluated<'a>(
    element: &'a UiElement,
    values: &Value,
    parent: ElementState,
    out: &mut Vec<EvaluatedElement<'a>>,
) {
    let state = parent.and(element.evaluate(values));
    out.push(EvaluatedElement { element, state });
    if let Some(children) = element.children() {
        for child in children {
            collect_evaluated(child, values, state, out);
        }
    }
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

fn escape_pointer_segment(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn unescape_pointer_segment(segment: &str) -> String {
    segment.replace("~1", "/").replace("~0", "~")
}
