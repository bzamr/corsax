//! Integration tests for the public `corsax-theme` API.

use corsax_theme::{
    Appearance, CATPPUCCIN_MOCHA_ID, ChartTokens, Color, DRACULA_ID, Density, LayoutMetrics,
    NORD_ID, SemanticTokens, TOKYO_NIGHT_ID, TWILIGHT_ID, Theme, ThemeError, ThemeRegistry,
};
use serde_json::json;

/// Every color one token set exposes, for validating channels and alpha.
fn colors(tokens: &SemanticTokens) -> Vec<Color> {
    vec![
        tokens.surfaces.background,
        tokens.surfaces.panel,
        tokens.surfaces.muted,
        tokens.surfaces.overlay,
        tokens.surfaces.hover,
        tokens.surfaces.sidebar,
        tokens.text.primary,
        tokens.text.secondary,
        tokens.text.muted,
        tokens.text.disabled,
        tokens.text.on_panel,
        tokens.text.on_overlay,
        tokens.text.on_sidebar,
        tokens.text.on_accent,
        tokens.text.on_secondary,
        tokens.text.on_hover,
        tokens.text.on_sidebar_primary,
        tokens.accent.primary,
        tokens.accent.primary_hover,
        tokens.accent.secondary,
        tokens.accent.focus_ring,
        tokens.accent.selection,
        tokens.accent.sidebar_primary,
        tokens.accent.sidebar_accent,
        tokens.accent.sidebar_ring,
        tokens.status.success,
        tokens.status.warning,
        tokens.status.danger,
        tokens.status.info,
        tokens.status.on_success,
        tokens.status.on_warning,
        tokens.status.on_danger,
        tokens.status.on_info,
        tokens.border.subtle,
        tokens.border.default,
        tokens.border.strong,
        tokens.border.focus,
        tokens.border.sidebar,
        tokens.charts.chart_1,
        tokens.charts.chart_2,
        tokens.charts.chart_3,
        tokens.charts.chart_4,
        tokens.charts.chart_5,
    ]
}

/// All five built-in presets.
fn presets() -> [Theme; 5] {
    [
        Theme::twilight(),
        Theme::catppuccin_mocha(),
        Theme::tokyo_night(),
        Theme::dracula(),
        Theme::nord(),
    ]
}

/// WCAG 2.x relative luminance of an opaque color.
fn relative_luminance(color: Color) -> f32 {
    let linear = |channel: u8| {
        let c = f32::from(channel) / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * linear(color.r()) + 0.7152 * linear(color.g()) + 0.0722 * linear(color.b())
}

/// WCAG contrast ratio between two colors (1.0 for identical colors).
fn contrast(a: Color, b: Color) -> f32 {
    let (l1, l2) = (relative_luminance(a), relative_luminance(b));
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

/// `surface` alpha-blended over an opaque `backdrop`, as painted.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a blend of two bytes stays within 0..=255"
)]
fn over(surface: Color, backdrop: Color) -> Color {
    let a = surface.alpha();
    let mix = |fg: u8, bg: u8| (f32::from(fg) * a + f32::from(bg) * (1.0 - a)).round() as u8;
    Color::rgb(
        mix(surface.r(), backdrop.r()),
        mix(surface.g(), backdrop.g()),
        mix(surface.b(), backdrop.b()),
    )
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
    for theme in &presets() {
        assert!(theme.validate().is_ok(), "{}: invalid theme", theme.id);
        for appearance in [Appearance::Light, Appearance::Dark] {
            let palette = colors(theme.tokens(appearance));
            assert!(
                palette.iter().all(|color| color.alpha().is_finite()),
                "{} {appearance:?}",
                theme.id
            );
            assert!(
                palette
                    .iter()
                    .all(|color| (0.0..=1.0).contains(&color.alpha())),
                "{} {appearance:?}: alpha out of range",
                theme.id
            );
        }
    }
    assert!(Color::new(1, 2, 3, -0.01).is_err());
    assert!(Color::new(1, 2, 3, 1.01).is_err());
    assert!(Color::new(1, 2, 3, f32::NAN).is_err());
    assert!(Color::rgb(1, 2, 3).is_opaque());
    assert_eq!(Color::rgba(1, 2, 3, 0x80).alpha(), 128.0 / 255.0);
}

#[test]
fn light_and_dark_pairs_are_present_and_distinct() {
    for theme in &presets() {
        assert_eq!(
            theme.tokens(Appearance::Light),
            &theme.light,
            "{}",
            theme.id
        );
        assert_eq!(theme.tokens(Appearance::Dark), &theme.dark, "{}", theme.id);
        assert_ne!(
            theme.light, theme.dark,
            "{}: appearances identical",
            theme.id
        );
        for appearance in [Appearance::Light, Appearance::Dark] {
            let series = theme.tokens(appearance).charts.all();
            let distinct: std::collections::HashSet<i32> = series
                .iter()
                .map(|c| i32::from(c.r()) << 16 | i32::from(c.g()) << 8 | i32::from(c.b()))
                .collect();
            assert_eq!(
                distinct.len(),
                5,
                "{} {appearance:?}: chart series must differ",
                theme.id
            );
        }
    }
    assert_eq!(Appearance::default(), Appearance::Dark);
    // The chart bundle lists every series in order.
    let charts = ChartTokens::default();
    assert_eq!(
        charts.all(),
        [
            charts.chart_1,
            charts.chart_2,
            charts.chart_3,
            charts.chart_4,
            charts.chart_5
        ]
    );
}

#[test]
fn foreground_pairs_meet_wcag_aa() {
    for theme in &presets() {
        for appearance in [Appearance::Light, Appearance::Dark] {
            let t = theme.tokens(appearance);
            // The muted surface may carry alpha (Twilight dark); text on it
            // is painted over the background, so blend first.
            let muted = over(t.surfaces.muted, t.surfaces.background);
            let pairs = [
                ("text.primary/muted", t.text.primary, muted),
                (
                    "text.primary/background",
                    t.text.primary,
                    t.surfaces.background,
                ),
                (
                    "text.secondary/background",
                    t.text.secondary,
                    t.surfaces.background,
                ),
                ("text.muted/background", t.text.muted, t.surfaces.background),
                ("on_panel/panel", t.text.on_panel, t.surfaces.panel),
                ("on_overlay/overlay", t.text.on_overlay, t.surfaces.overlay),
                ("on_sidebar/sidebar", t.text.on_sidebar, t.surfaces.sidebar),
                ("on_accent/primary", t.text.on_accent, t.accent.primary),
                (
                    "on_accent/primary_hover",
                    t.text.on_accent,
                    t.accent.primary_hover,
                ),
                (
                    "on_secondary/secondary",
                    t.text.on_secondary,
                    t.accent.secondary,
                ),
                ("on_hover/hover", t.text.on_hover, t.surfaces.hover),
                (
                    "on_sidebar/sidebar_accent",
                    t.text.on_sidebar,
                    t.accent.sidebar_accent,
                ),
                (
                    "on_sidebar_primary/sidebar_primary",
                    t.text.on_sidebar_primary,
                    t.accent.sidebar_primary,
                ),
                ("on_success/success", t.status.on_success, t.status.success),
                ("on_warning/warning", t.status.on_warning, t.status.warning),
                ("on_danger/danger", t.status.on_danger, t.status.danger),
                ("on_info/info", t.status.on_info, t.status.info),
            ];
            for (label, fg, bg) in pairs {
                assert!(
                    fg.is_opaque() && bg.is_opaque(),
                    "{} {appearance:?} {label}: pair must be opaque to judge contrast",
                    theme.id
                );
                let ratio = contrast(fg, bg);
                assert!(
                    ratio >= 4.5,
                    "{} {appearance:?} {label}: contrast {ratio:.2} < 4.5",
                    theme.id
                );
            }
        }
    }
}

#[test]
fn twilight_danger_and_warning_match_the_palette() {
    let theme = Theme::twilight();
    for appearance in [Appearance::Light, Appearance::Dark] {
        let t = theme.tokens(appearance);
        // gpui-kit's twilight.json `base.red`.
        assert_eq!(
            t.status.danger,
            Color::rgb(0xc0, 0x6d, 0x44),
            "{appearance:?} danger"
        );
        // Warning must stay clearly distinguishable from the amber primary:
        // the published `base.yellow` (#c2a86c) is ~1.0:1 from it.
        let ratio = contrast(t.status.warning, t.accent.primary);
        assert!(
            ratio >= 1.8,
            "{appearance:?} warning/primary contrast {ratio:.2} < 1.8"
        );
    }
}

#[test]
fn selection_wash_is_translucent() {
    for theme in &presets() {
        for appearance in [Appearance::Light, Appearance::Dark] {
            let alpha = theme.tokens(appearance).accent.selection.alpha();
            assert!(
                alpha > 0.0 && alpha < 1.0,
                "{} {appearance:?}: selection alpha {alpha}",
                theme.id
            );
        }
    }
}

#[test]
fn colors_and_themes_round_trip_through_json() {
    let color = Color::rgba(0xcd, 0xa8, 0x69, 0x88);
    let json = serde_json::to_string(&color).unwrap();
    assert_eq!(serde_json::from_str::<Color>(&json).unwrap(), color);
    assert_eq!("#cda86988".parse::<Color>().unwrap(), color);
    assert!("not a color".parse::<Color>().is_err());
    let err = serde_json::from_str::<Color>(r#"{"r":1,"g":2,"b":3,"alpha":1.5}"#).unwrap_err();
    assert!(
        err.to_string().contains("1.5"),
        "error should name the bad alpha: {err}"
    );

    for theme in presets() {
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
        SemanticTokens::default(),
        SemanticTokens::default(),
        LayoutMetrics::default(),
    );
    registry.register(custom).unwrap();
    assert_eq!(registry.themes().len(), 6);
    assert!(registry.get("custom").is_some());

    let duplicate = Theme::new(
        TWILIGHT_ID,
        "Duplicate",
        SemanticTokens::default(),
        SemanticTokens::default(),
        LayoutMetrics::default(),
    );
    assert!(matches!(
        registry.register(duplicate),
        Err(ThemeError::DuplicateId(id)) if id == TWILIGHT_ID
    ));
    assert!(matches!(
        registry.register(Theme::new(
            "",
            "Empty",
            SemanticTokens::default(),
            SemanticTokens::default(),
            LayoutMetrics::default()
        )),
        Err(ThemeError::EmptyId)
    ));
    let mut bad = Theme::new(
        "bad-radius",
        "Bad radius",
        SemanticTokens::default(),
        SemanticTokens::default(),
        LayoutMetrics::default(),
    );
    bad.layout.radius = 100.0;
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
    assert_eq!(registry.active().layout.radius, 12.0);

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
    assert_eq!(registry.active().layout.density, Density::Compact);

    registry.set_spacing(2.0).unwrap();
    assert_eq!(registry.active().layout.spacing, 2.0);
    assert!(matches!(
        registry.set_spacing(16.1),
        Err(ThemeError::InvalidSpacing(_))
    ));
    assert!(LayoutMetrics::new(0.0, Density::Spacious, f32::NAN).is_err());

    let metrics = LayoutMetrics::new(10.0, Density::Spacious, 5.0).unwrap();
    registry.set_metrics(metrics).unwrap();
    assert_eq!(registry.active().layout, metrics);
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
    value["layout"]["radius"] = json!(100.0);
    let err = serde_json::from_value::<Theme>(value).unwrap_err();
    assert!(
        err.to_string().contains("100"),
        "error should name the bad radius: {err}"
    );

    let mut value = serde_json::to_value(LayoutMetrics::default()).unwrap();
    value["spacing"] = json!(-1.0);
    let err = serde_json::from_value::<LayoutMetrics>(value).unwrap_err();
    assert!(
        err.to_string().contains("-1"),
        "error should name the bad spacing: {err}"
    );
}
