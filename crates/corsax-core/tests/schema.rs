use corsax_core::{
    ConfigSchema, ElementState, FileField, RuleEffect, SchemaError, UiElement, UiSchema,
    parse_ui_schema, scope_to_data_pointer, scope_value,
};
use serde_json::{Value, json};

fn sample_config_schema() -> ConfigSchema {
    ConfigSchema::from_json_str(
        r#"{
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "default": "127.0.0.1"
                },
                "port": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 65535,
                    "default": 1080
                },
                "mode": {
                    "type": "string",
                    "enum": ["fast", "safe"],
                    "default": "fast"
                },
                "label": {
                    "type": "string",
                    "pattern": "^[a-z][a-z0-9-]*$"
                },
                "token": {
                    "type": "string",
                    "x-corsax-secret": true
                },
                "config_file": {
                    "type": "string",
                    "x-corsax-file": {
                        "accept": [".conf", ".json"],
                        "multiple": false
                    }
                },
                "certs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "x-corsax-file": {
                        "accept": [".pem"],
                        "multiple": true
                    }
                },
                "legacy_file": {
                    "type": "string",
                    "x-corsax-file": true
                }
            },
            "required": ["host", "port"]
        }"#,
    )
    .expect("valid sample schema")
}

#[test]
fn valid_config_passes_draft_2020_12_validation() {
    let schema = sample_config_schema();
    let config = json!({
        "host": "vpn.example.com",
        "port": 443,
        "mode": "safe",
        "label": "server-1",
        "token": "secret-token",
        "config_file": "client.conf",
        "certs": ["ca.pem", "client.pem"],
        "legacy_file": "legacy.ovpn",
    });
    assert_eq!(schema.validate(&config), Ok(()));
}

#[test]
fn validation_reports_structured_field_errors() {
    let schema = sample_config_schema();

    let missing = schema
        .validate(&json!({"port": 1080}))
        .expect_err("missing required host");
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].pointer, "/host");
    assert_eq!(missing[0].field.as_deref(), Some("host"));
    assert!(
        missing[0].message.contains("required"),
        "{}",
        missing[0].message
    );

    let type_mismatch = schema
        .validate(&json!({"host": "vpn.example.com", "port": "not-a-number"}))
        .expect_err("port must be an integer");
    assert_eq!(type_mismatch.len(), 1);
    assert_eq!(type_mismatch[0].pointer, "/port");
    assert_eq!(type_mismatch[0].field.as_deref(), Some("port"));
    assert!(
        type_mismatch[0].message.contains("integer"),
        "{}",
        type_mismatch[0].message
    );

    let too_small = schema
        .validate(&json!({"host": "vpn.example.com", "port": 0}))
        .expect_err("port below minimum");
    assert_eq!(too_small[0].pointer, "/port");
    assert_eq!(too_small[0].field.as_deref(), Some("port"));
    assert!(
        too_small[0].message.contains("minimum"),
        "{}",
        too_small[0].message
    );

    let too_large = schema
        .validate(&json!({"host": "vpn.example.com", "port": 70000}))
        .expect_err("port above maximum");
    assert_eq!(too_large[0].pointer, "/port");
    assert!(
        too_large[0].message.contains("maximum"),
        "{}",
        too_large[0].message
    );

    let bad_enum = schema
        .validate(&json!({"host": "vpn.example.com", "port": 1080, "mode": "turbo"}))
        .expect_err("mode must match enum");
    assert_eq!(bad_enum[0].pointer, "/mode");
    assert_eq!(bad_enum[0].field.as_deref(), Some("mode"));
    assert!(
        bad_enum[0].message.contains("not one of"),
        "{}",
        bad_enum[0].message
    );

    let bad_pattern = schema
        .validate(&json!({"host": "vpn.example.com", "port": 1080, "label": "Bad Label"}))
        .expect_err("label must match pattern");
    assert_eq!(bad_pattern[0].pointer, "/label");
    assert_eq!(bad_pattern[0].field.as_deref(), Some("label"));
    assert!(
        bad_pattern[0].message.contains("does not match"),
        "{}",
        bad_pattern[0].message
    );

    let multiple = schema
        .validate(&json!({"port": "bad", "mode": "turbo"}))
        .expect_err("multiple errors");
    assert!(multiple.len() >= 3, "{multiple:?}");
    assert!(
        multiple
            .iter()
            .any(|error| error.field.as_deref() == Some("host"))
    );
    assert!(
        multiple
            .iter()
            .any(|error| error.field.as_deref() == Some("port"))
    );
    assert!(
        multiple
            .iter()
            .any(|error| error.field.as_deref() == Some("mode"))
    );
}

#[test]
fn field_metadata_extracts_annotations_defaults_and_required() {
    let schema = sample_config_schema();
    let names: Vec<&str> = schema
        .fields()
        .iter()
        .map(|field| field.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "certs",
            "config_file",
            "host",
            "label",
            "legacy_file",
            "mode",
            "port",
            "token",
        ]
    );

    let token = schema.field("token").expect("token field");
    assert!(token.secret);
    assert!(schema.is_secret_field("token"));
    assert!(!schema.is_secret_field("host"));
    assert_eq!(token.schema_pointer, "/properties/token");

    let config_file = schema.field("config_file").expect("config_file field");
    assert!(!config_file.secret);
    assert_eq!(
        config_file.file,
        Some(FileField {
            accept: vec![".conf".to_owned(), ".json".to_owned()],
            multiple: false,
        })
    );

    let certs = schema.field("certs").expect("certs field");
    assert_eq!(
        certs.file,
        Some(FileField {
            accept: vec![".pem".to_owned()],
            multiple: true,
        })
    );

    let legacy_file = schema.field("legacy_file").expect("legacy_file field");
    assert_eq!(legacy_file.file, Some(FileField::default()));

    let host = schema.field("host").expect("host field");
    assert!(host.required);
    assert_eq!(host.default, Some(Value::from("127.0.0.1")));
    assert!(!schema.field("mode").expect("mode field").secret);

    let defaults = schema.defaults();
    assert_eq!(
        defaults,
        json!({
            "host": "127.0.0.1",
            "port": 1080,
            "mode": "fast",
        })
        .as_object()
        .expect("defaults object")
        .clone()
    );
}

#[test]
fn split_config_routes_secrets_away_from_plain_config() {
    let schema = sample_config_schema();
    let values = json!({
        "host": "vpn.example.com",
        "port": 443,
        "token": "super-secret",
        "unknown": true,
    });
    let values = values.as_object().expect("values object");

    let split = schema.split_config(values);
    assert_eq!(
        split.secrets,
        json!({"token": "super-secret"})
            .as_object()
            .expect("secrets object")
            .clone()
    );
    assert_eq!(
        split.config,
        json!({
            "host": "vpn.example.com",
            "port": 443,
            "unknown": true,
        })
        .as_object()
        .expect("config object")
        .clone()
    );
    assert!(!split.config.contains_key("token"));
}

#[test]
fn schema_loading_rejects_malformed_documents() {
    assert!(matches!(
        ConfigSchema::from_value(json!("not an object")),
        Err(SchemaError::NotAnObject)
    ));
    assert!(matches!(
        ConfigSchema::from_json_str("{"),
        Err(SchemaError::InvalidJson(_))
    ));
    assert!(matches!(
        ConfigSchema::from_value(json!({"type": "nonsense"})),
        Err(SchemaError::InvalidSchema(_))
    ));
}

fn rich_ui_schema() -> Value {
    json!({
        "type": "VerticalLayout",
        "rule": {
            "effect": "ENABLE",
            "condition": {
                "scope": "#/properties/host",
                "schema": {"const": "127.0.0.1"}
            }
        },
        "elements": [
            {
                "type": "Group",
                "label": "Connection",
                "elements": [
                    {
                        "type": "Control",
                        "scope": "#/properties/host",
                        "label": "Server",
                        "options": {"placeholder": "vpn.example.com"}
                    },
                    {
                        "type": "Control",
                        "scope": "#/properties/port",
                        "rule": {
                            "effect": "SHOW",
                            "condition": {
                                "scope": "#/properties/host",
                                "schema": {"type": "string", "minLength": 1}
                            }
                        }
                    }
                ]
            },
            {
                "type": "Control",
                "scope": "#/properties/token",
                "options": {"format": "password"}
            }
        ]
    })
}

#[test]
fn json_forms_ui_schema_parses_supported_elements_and_rules() {
    let config_schema = sample_config_schema();
    let ui = UiSchema::parse(Some(&rich_ui_schema()), &config_schema);
    assert!(!ui.is_fallback());

    let UiElement::VerticalLayout { elements, rule } = &ui.root else {
        panic!("expected VerticalLayout root, got {:?}", ui.root);
    };
    let rule = rule.as_ref().expect("layout rule");
    assert_eq!(rule.effect, RuleEffect::Enable);
    assert_eq!(rule.condition.scope, "#/properties/host");
    assert_eq!(rule.condition.schema, json!({"const": "127.0.0.1"}));
    assert_eq!(elements.len(), 2);

    let UiElement::Group {
        label,
        elements: group_elements,
        rule: group_rule,
    } = &elements[0]
    else {
        panic!("expected Group, got {:?}", elements[0]);
    };
    assert_eq!(label.as_deref(), Some("Connection"));
    assert!(group_rule.is_none());
    assert_eq!(group_elements.len(), 2);

    let UiElement::Control {
        scope,
        label,
        options,
        rule: control_rule,
    } = &group_elements[0]
    else {
        panic!("expected Control, got {:?}", group_elements[0]);
    };
    assert_eq!(scope, "#/properties/host");
    assert_eq!(label.as_deref(), Some("Server"));
    assert_eq!(
        options.get("placeholder"),
        Some(&Value::from("vpn.example.com"))
    );
    assert!(control_rule.is_none());

    let UiElement::Control {
        scope,
        rule: port_rule,
        ..
    } = &group_elements[1]
    else {
        panic!("expected Control, got {:?}", group_elements[1]);
    };
    assert_eq!(scope, "#/properties/port");
    let port_rule = port_rule.as_ref().expect("port rule");
    assert_eq!(port_rule.effect, RuleEffect::Show);
    assert_eq!(
        port_rule.condition.schema,
        json!({"type": "string", "minLength": 1})
    );

    let UiElement::Control { scope, options, .. } = &elements[1] else {
        panic!("expected Control, got {:?}", elements[1]);
    };
    assert_eq!(scope, "#/properties/token");
    assert_eq!(options.get("format"), Some(&Value::from("password")));
}

#[test]
fn rule_effects_toggle_with_current_values() {
    let condition = json!({
        "scope": "#/properties/mode",
        "schema": {"const": "fast"}
    });
    let cases = [
        ("SHOW", RuleEffect::Show),
        ("HIDE", RuleEffect::Hide),
        ("ENABLE", RuleEffect::Enable),
        ("DISABLE", RuleEffect::Disable),
    ];
    let config_schema = sample_config_schema();
    let fast = json!({"mode": "fast"});
    let safe = json!({"mode": "safe"});

    for (wire, effect) in cases {
        let ui_value = json!({
            "type": "VerticalLayout",
            "elements": [
                {
                    "type": "Control",
                    "scope": "#/properties/port",
                    "rule": {
                        "effect": wire,
                        "condition": condition.clone(),
                    }
                }
            ]
        });
        let ui = UiSchema::parse(Some(&ui_value), &config_schema);
        assert!(!ui.is_fallback(), "{wire} should parse");

        let UiElement::VerticalLayout { elements, .. } = &ui.root else {
            panic!("expected layout");
        };
        let child = &elements[0];
        let UiElement::Control { rule, .. } = child else {
            panic!("expected control");
        };
        let rule = rule.as_ref().expect("rule");
        assert_eq!(rule.effect, effect);

        let expected_fast = match effect {
            RuleEffect::Show => ElementState {
                visible: true,
                enabled: true,
            },
            RuleEffect::Hide => ElementState {
                visible: false,
                enabled: true,
            },
            RuleEffect::Enable => ElementState {
                visible: true,
                enabled: true,
            },
            RuleEffect::Disable => ElementState {
                visible: true,
                enabled: false,
            },
            _ => unreachable!(),
        };
        let expected_safe = match effect {
            RuleEffect::Show => ElementState {
                visible: false,
                enabled: true,
            },
            RuleEffect::Hide => ElementState {
                visible: true,
                enabled: true,
            },
            RuleEffect::Enable => ElementState {
                visible: true,
                enabled: false,
            },
            RuleEffect::Disable => ElementState {
                visible: true,
                enabled: true,
            },
            _ => unreachable!(),
        };

        assert_eq!(rule.evaluate(&fast), expected_fast, "{wire} on fast");
        assert_eq!(rule.evaluate(&safe), expected_safe, "{wire} on safe");
        assert_eq!(child.evaluate(&fast), expected_fast, "{wire} child on fast");
        assert_eq!(child.evaluate(&safe), expected_safe, "{wire} child on safe");
    }
}

#[test]
fn parent_rules_apply_to_child_elements() {
    let config_schema = sample_config_schema();
    let ui_value = json!({
        "type": "VerticalLayout",
        "elements": [
            {
                "type": "Group",
                "label": "Advanced",
                "rule": {
                    "effect": "HIDE",
                    "condition": {
                        "scope": "#/properties/mode",
                        "schema": {"const": "fast"}
                    }
                },
                "elements": [
                    {"type": "Control", "scope": "#/properties/port"}
                ]
            }
        ]
    });
    let ui = UiSchema::parse(Some(&ui_value), &config_schema);
    assert!(!ui.is_fallback());

    let hidden = ui
        .evaluate_at(&[0], &json!({"mode": "fast"}))
        .expect("group state");
    assert!(!hidden.visible);
    assert!(hidden.enabled);
    let child_hidden = ui
        .evaluate_at(&[0, 0], &json!({"mode": "fast"}))
        .expect("control state");
    assert!(!child_hidden.visible);
    assert!(child_hidden.enabled);

    let shown = ui
        .evaluate_at(&[0], &json!({"mode": "safe"}))
        .expect("group state");
    assert!(shown.visible);
    let child_shown = ui
        .evaluate_at(&[0, 0], &json!({"mode": "safe"}))
        .expect("control state");
    assert!(child_shown.visible);
    assert!(child_shown.enabled);
    assert!(ui.evaluate_at(&[9], &json!({"mode": "safe"})).is_none());

    let all = ui.evaluate_all(&json!({"mode": "fast"}));
    assert_eq!(all.len(), 3);
    let control = all
        .iter()
        .find(|entry| entry.element.scope() == Some("#/properties/port"))
        .expect("port control");
    assert!(!control.state.visible);
}

#[test]
fn missing_or_unknown_ui_schema_falls_back_to_default_layout() {
    let config_schema = sample_config_schema();

    let from_none = UiSchema::parse(None, &config_schema);
    assert!(from_none.is_fallback());
    let expected_scopes: Vec<String> = config_schema
        .fields()
        .iter()
        .map(|field| format!("#/properties/{}", field.name))
        .collect();
    assert!(!expected_scopes.is_empty());

    let UiElement::VerticalLayout { elements, rule } = &from_none.root else {
        panic!("expected fallback VerticalLayout");
    };
    assert!(rule.is_none());
    let scopes: Vec<String> = elements
        .iter()
        .map(|element| match element {
            UiElement::Control { scope, .. } => scope.clone(),
            other => panic!("expected fallback Control, got {other:?}"),
        })
        .collect();
    assert_eq!(scopes, expected_scopes);

    let from_null = parse_ui_schema(Some(&Value::Null), &config_schema);
    assert!(from_null.is_fallback());
    assert_eq!(from_null.root, from_none.root);

    let unknown_root = UiSchema::parse(
        Some(&json!({"type": "HorizontalLayout", "elements": []})),
        &config_schema,
    );
    assert!(unknown_root.is_fallback());
    assert_eq!(unknown_root.root, from_none.root);

    let unknown_nested = UiSchema::parse(
        Some(&json!({
            "type": "VerticalLayout",
            "elements": [
                {
                    "type": "Group",
                    "label": "Connection",
                    "elements": [
                        {"type": "CustomWidget", "scope": "#/properties/host"}
                    ]
                }
            ]
        })),
        &config_schema,
    );
    assert!(unknown_nested.is_fallback());
    assert_eq!(unknown_nested.root, from_none.root);

    let malformed_rule = UiSchema::parse(
        Some(&json!({
            "type": "VerticalLayout",
            "elements": [
                {
                    "type": "Control",
                    "scope": "#/properties/port",
                    "rule": {
                        "effect": "NO_SUCH_EFFECT",
                        "condition": {"scope": "#/properties/mode", "schema": {}}
                    }
                }
            ]
        })),
        &config_schema,
    );
    assert!(!malformed_rule.is_fallback());
    assert_eq!(
        malformed_rule.evaluate_at(&[0], &json!({})),
        Some(ElementState::default())
    );
}

#[test]
fn scopes_resolve_nested_form_values() {
    assert_eq!(
        scope_to_data_pointer("#/properties/port").as_deref(),
        Some("/port")
    );
    assert_eq!(
        scope_to_data_pointer("#/properties/nested/properties/port").as_deref(),
        Some("/nested/port")
    );
    assert_eq!(
        scope_to_data_pointer("#/properties/weird~1name").as_deref(),
        Some("/weird~1name")
    );
    assert_eq!(scope_to_data_pointer("not-a-pointer"), None);

    let values = json!({"nested": {"port": 8443}});
    assert_eq!(
        scope_value(&values, "#/properties/nested/properties/port"),
        Some(&Value::from(8443))
    );

    let config_schema = sample_config_schema();
    let ui = UiSchema::parse(
        Some(&json!({
            "type": "VerticalLayout",
            "elements": [
                {
                    "type": "Control",
                    "scope": "#/properties/port",
                    "rule": {
                        "effect": "SHOW",
                        "condition": {
                            "scope": "#/properties/nested/properties/port",
                            "schema": {"type": "integer", "minimum": 8000}
                        }
                    }
                }
            ]
        })),
        &config_schema,
    );
    let visible = ui
        .evaluate_at(&[0], &json!({"nested": {"port": 8443}}))
        .expect("state");
    assert!(visible.visible);
    let hidden = ui
        .evaluate_at(&[0], &json!({"nested": {"port": 53}}))
        .expect("state");
    assert!(!hidden.visible);
}
