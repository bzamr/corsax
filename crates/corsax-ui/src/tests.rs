use super::*;

#[test]
fn gruvbox_theme_parses_expected_tokens() {
    let theme = theme::ThemePreset::Gruvbox.theme();
    assert_eq!(theme.number("text-headline-lg"), Some(28.0));
    assert_eq!(theme.number("text-headline-md"), Some(22.0));
    assert_eq!(theme.number("radius-card"), Some(12.0));
    assert_eq!(theme.number("radius-card-sm"), Some(10.0));
    assert!(theme.color("scrim").is_some());
    assert!(theme.color("success").is_some());
    assert!(theme.color("surface-container-high").is_some());
}

#[test]
fn neutral_theme_keeps_default_core_and_adds_status_tokens() {
    let neutral = theme::ThemePreset::Neutral.theme();
    assert_eq!(neutral.background, nsh_base::Theme::default().background);
    assert_eq!(neutral.number("text-headline-lg"), Some(28.0));
    assert_eq!(neutral.number("radius-card-sm"), Some(10.0));
    assert!(neutral.color("scrim").is_some());
    assert!(neutral.color("success").is_some());
    assert!(neutral.color("surface-container-high").is_some());
}

#[test]
fn theme_preset_ids_round_trip() {
    assert_eq!(
        theme::ThemePreset::from_id("gruvbox"),
        Some(theme::ThemePreset::Gruvbox)
    );
    assert_eq!(
        theme::ThemePreset::from_id("neutral"),
        Some(theme::ThemePreset::Neutral)
    );
    assert_eq!(theme::ThemePreset::from_id("unknown"), None);
}
