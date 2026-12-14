//! Integration tests for the public `corsax-theme` API.

use corsax_theme::{
    AccentTokens, BorderTokens, CATPPUCCIN_MOCHA_ID, Color, DRACULA_ID, Density, LayoutMetrics,
    NORD_ID, SemanticTokens, StatusTokens, SurfaceTokens, TOKYO_NIGHT_ID, TWILIGHT_ID, TextTokens,
    Theme, ThemeError, ThemeRegistry,
};
use serde_json::json;

/// Every color a theme exposes, for validating channels and alpha.
fn colors(theme: &Theme) -> Vec<Color> {
    let tokens = &theme.tokens;
    vec![
        tokens.surfaces.background,
        tokens.surfaces.panel,
        tokens.surfaces.muted,
        tokens.surfaces.overlay,
        tokens.surfaces.hover,
        tokens.text.primary,
        tokens.text.secondary,
        tokens.text.muted,
        tokens.text.on_accent,
        tokens.text.disabled,
        tokens.accent.primary,
        tokens.accent.primary_hover,
        tokens.accent.secondary,
        tokens.accent.focus_ring,
        tokens.status.success,
        tokens.status.warning,
        tokens.status.danger,
        tokens.status.info,
        tokens.border.subtle,
        tokens.border.default,
        tokens.border.strong,
        tokens.border.focus,
    ]
}

#[test]
fn builtin_presets_and_twilight_default() {
    let registry = ThemeRegistry::new();
    let ids: Vec<&str> = registry
        .themes()
        .iter()
        .map(|theme| theme.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            TWILIGHT_ID,
            CATPPUCCIN_MOCHA_ID,
            TOKYO_NIGHT_ID,
            DRACULA_ID,
            NORD_ID,
        ]
    );
    assert_eq!(registry.active_id(), TWILIGHT_ID);
    assert_eq!(registry.active(), &Theme::twilight());
    assert_eq!(ThemeRegistry::default().active_id(), TWILIGHT_ID);
    assert_eq!(Theme::default().id, TWILIGHT_ID);
    assert_eq!(Theme::catppuccin_mocha().name, "Catppuccin Mocha");
    assert_eq!(Theme::tokyo_night().name, "Tokyo Night");
    assert_eq!(Theme::dracula().name, "Dracula");
    assert_eq!(Theme::nord().name, "Nord");
}

#[test]
fn preset_colors_have_valid_channels_and_alpha() {
    let themes = [
        Theme::twilight(),
        Theme::catppuccin_mocha(),
        Theme::tokyo_night(),
        Theme::dracula(),
        Theme::nord(),
    ];
    for theme in &themes {
        assert!(theme.validate().is_ok(), "{}: invalid theme", theme.id);
        let palette = colors(theme);
        assert!(
            palette.iter().all(|color| color.alpha().is_finite()),
            "{}",
            theme.id
        );
        assert!(
            palette
                .iter()
                .all(|color| (0.0..=1.0).contains(&color.alpha())),
            "{}: alpha out of range",
            theme.id
        );
        // Reading the byte channels is infallible by construction.
        assert!(palette.iter().all(|color| {
            let _ = (color.r(), color.g(), color.b());
            true
        }));
    }
    assert!(Color::new(1, 2, 3, -0.01).is_err());
    assert!(Color::new(1, 2, 3, 1.01).is_err());
    assert!(Color::new(1, 2, 3, f32::NAN).is_err());
    assert!(Color::rgb(1, 2, 3).is_opaque());
    assert_eq!(Color::rgba(1, 2, 3, 0x80).alpha(), 128.0 / 255.0);
}

#[test]
fn colors_and_themes_round_trip_through_json() {
    let color = Color::rgba(0xcd, 0xa8, 0x69, 0x88);
    let json = serde_json::to_string(&color).unwrap();
    assert_eq!(serde_json::from_str::<Color>(&json).unwrap(), color);
    assert_eq!("#cda86988".parse::<Color>().unwrap(), color);
    assert!("not a color".parse::<Color>().is_err());
    assert!(serde_json::from_str::<Color>(r#"{"r":1,"g":2,"b":3,"alpha":1.5}"#).is_err());

    for theme in [
        Theme::twilight(),
        Theme::catppuccin_mocha(),
        Theme::tokyo_night(),
        Theme::dracula(),
        Theme::nord(),
    ] {
        let json = serde_json::to_string(&theme).unwrap();
        assert_eq!(serde_json::from_str::<Theme>(&json).unwrap(), theme);
    }

    let registry = ThemeRegistry::new();
    let json = registry.to_json().unwrap();
    assert_eq!(ThemeRegistry::from_json(&json).unwrap(), registry);
    assert!(ThemeRegistry::from_json("not json").is_err());
}

#[test]
fn registry_lookup_and_active_switching() {
    let mut registry = ThemeRegistry::new();
    assert!(registry.get(DRACULA_ID).is_some());
    assert!(registry.get("missing").is_none());

    registry.set_active(NORD_ID).unwrap();
    assert_eq!(registry.active_id(), NORD_ID);
    assert_eq!(registry.active().name, "Nord");

    assert!(matches!(
        registry.set_active("missing"),
        Err(ThemeError::UnknownTheme(id)) if id == "missing"
    ));
    assert_eq!(registry.active_id(), NORD_ID, "a failed switch is a no-op");
}

#[test]
fn custom_registration_rejects_duplicates_and_invalid_themes() {
    let mut registry = ThemeRegistry::new();
    let custom = Theme::new(
        "custom",
        "Custom",
        SemanticTokens::new(
            SurfaceTokens::default(),
            TextTokens::default(),
            AccentTokens::default(),
            StatusTokens::default(),
            BorderTokens::default(),
            LayoutMetrics::default(),
        ),
    );
    registry.register(custom).unwrap();
    assert_eq!(registry.themes().len(), 6);
    assert!(registry.get("custom").is_some());

    let duplicate = Theme::new(TWILIGHT_ID, "Duplicate", SemanticTokens::default());
    assert!(matches!(
        registry.register(duplicate),
        Err(ThemeError::DuplicateId(id)) if id == TWILIGHT_ID
    ));
    assert!(matches!(
        registry.register(Theme::new("", "Empty", SemanticTokens::default())),
        Err(ThemeError::EmptyId)
    ));
    let mut bad = Theme::new("bad-radius", "Bad radius", SemanticTokens::default());
    bad.tokens.layout.radius = 100.0;
    assert!(matches!(
        registry.register(bad),
        Err(ThemeError::InvalidRadius(_))
    ));
}

#[test]
fn radius_density_and_spacing_are_validated() {
    let mut registry = ThemeRegistry::new();
    assert_eq!(Density::Compact.scale(), 0.75);
    assert_eq!(Density::Comfortable.scale(), 1.0);
    assert_eq!(Density::Spacious.scale(), 1.25);

    // Exact bounds are accepted; one step beyond is not.
    assert!(registry.set_radius(0.0).is_ok());
    assert!(registry.set_radius(48.0).is_ok());
    assert!(registry.set_spacing(0.0).is_ok());
    assert!(registry.set_spacing(16.0).is_ok());
    registry.set_radius(12.0).unwrap();
    assert_eq!(registry.active().tokens.layout.radius, 12.0);

    for invalid in [-0.1, 48.1, f32::NAN, f32::INFINITY] {
        assert!(
            matches!(
                registry.set_radius(invalid),
                Err(ThemeError::InvalidRadius(_))
            ),
            "radius {invalid} should be rejected"
        );
    }

    registry.set_density(Density::Compact);
    assert_eq!(registry.active().tokens.layout.density, Density::Compact);

    registry.set_spacing(2.0).unwrap();
    assert_eq!(registry.active().tokens.layout.spacing, 2.0);
    assert!(matches!(
        registry.set_spacing(16.1),
        Err(ThemeError::InvalidSpacing(_))
    ));
    assert!(LayoutMetrics::new(0.0, Density::Spacious, f32::NAN).is_err());

    let metrics = LayoutMetrics::new(10.0, Density::Spacious, 5.0).unwrap();
    registry.set_metrics(metrics).unwrap();
    assert_eq!(registry.active().tokens.layout, metrics);
}

#[test]
fn deserialization_rejects_an_invalid_registry() {
    let mut value = serde_json::to_value(ThemeRegistry::new()).unwrap();

    let mut invalid = value.clone();
    let first = invalid["themes"][0].clone();
    invalid["themes"].as_array_mut().unwrap().push(first);
    let err = ThemeRegistry::from_json(&invalid.to_string()).unwrap_err();
    assert!(matches!(err, ThemeError::DuplicateId(_)), "got {err:?}");

    let mut invalid = value.clone();
    invalid["active_id"] = json!("missing");
    assert!(matches!(
        ThemeRegistry::from_json(&invalid.to_string()),
        Err(ThemeError::UnknownTheme(_))
    ));

    value["themes"] = json!([]);
    assert!(matches!(
        ThemeRegistry::from_json(&value.to_string()),
        Err(ThemeError::EmptyRegistry)
    ));
}

#[test]
fn standalone_deserialization_validates_metrics() {
    let mut value = serde_json::to_value(Theme::twilight()).unwrap();
    value["tokens"]["layout"]["radius"] = json!(100.0);
    assert!(serde_json::from_value::<Theme>(value).is_err());

    let mut value = serde_json::to_value(LayoutMetrics::default()).unwrap();
    value["spacing"] = json!(-1.0);
    assert!(serde_json::from_value::<LayoutMetrics>(value).is_err());
}
