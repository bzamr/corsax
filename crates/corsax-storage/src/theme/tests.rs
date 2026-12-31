use super::*;

#[test]
fn default_is_gruvbox() {
    assert_eq!(ThemePreference::default(), ThemePreference::Gruvbox);
}

#[test]
fn deserializes_neutral_and_falls_back_for_unknown() {
    assert_eq!(
        serde_json::from_str::<ThemePreference>("\"neutral\"").expect("neutral"),
        ThemePreference::Neutral
    );
    assert_eq!(
        serde_json::from_str::<ThemePreference>("\"unknown\"").expect("fallback"),
        ThemePreference::Gruvbox
    );
}

#[test]
fn serializes_canonical_ids() {
    assert_eq!(
        serde_json::to_string(&ThemePreference::Gruvbox).expect("gruvbox"),
        "\"gruvbox\""
    );
    assert_eq!(
        serde_json::to_string(&ThemePreference::Neutral).expect("neutral"),
        "\"neutral\""
    );
}

#[test]
fn appearance_defaults_to_dark_and_round_trips() {
    assert_eq!(AppearancePreference::default(), AppearancePreference::Dark);
    assert_eq!(
        serde_json::to_string(&AppearancePreference::Dark).expect("dark"),
        "\"dark\""
    );
    assert_eq!(
        serde_json::to_string(&AppearancePreference::Light).expect("light"),
        "\"light\""
    );
    assert_eq!(
        serde_json::from_str::<AppearancePreference>("\"light\"").expect("light"),
        AppearancePreference::Light
    );
    assert_eq!(
        serde_json::from_str::<AppearancePreference>("\"unknown\"").expect("fallback"),
        AppearancePreference::Dark
    );
    assert_eq!(
        AppearancePreference::Dark.toggled(),
        AppearancePreference::Light
    );
    assert_eq!(
        AppearancePreference::Light.toggled(),
        AppearancePreference::Dark
    );
}
