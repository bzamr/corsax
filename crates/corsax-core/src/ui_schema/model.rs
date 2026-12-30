//! UI Schema data model and rule evaluation.

use jsonschema::draft202012;
use serde_json::{Map, Value};

use super::pointer::scope_value;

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
    pub(super) fn parse(value: &str) -> Option<Self> {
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
