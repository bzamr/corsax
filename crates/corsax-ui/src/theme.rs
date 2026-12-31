use nsh_base::theme;
use nsh_core::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemePreset {
    Gruvbox,
    Neutral,
}

impl ThemePreset {
    pub const ALL: [ThemePreset; 2] = [ThemePreset::Gruvbox, ThemePreset::Neutral];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Gruvbox => "gruvbox",
            Self::Neutral => "neutral",
        }
    }

    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        match id.to_ascii_lowercase().as_str() {
            "gruvbox" => Some(Self::Gruvbox),
            "neutral" => Some(Self::Neutral),
            _ => None,
        }
    }

    #[must_use]
    pub fn theme(self) -> nsh_base::Theme {
        match self {
            Self::Gruvbox => nsh_base::Theme::from_json(include_str!("../theme/gruvbox.json"))
                .expect("gruvbox theme parses"),
            Self::Neutral => nsh_base::Theme::from_json(include_str!("../theme/neutral.json"))
                .expect("neutral theme parses"),
        }
    }

    pub fn apply(self) {
        nsh_core::element::set_tokens(self.theme().into_tokens());
    }
}

pub fn font_size(name: &'static str, fallback: f32) -> impl Fn() -> Points + 'static {
    move || px(theme().number(name).unwrap_or(fallback))
}

pub fn radius(name: &'static str, fallback: f32) -> impl Fn() -> Points + 'static {
    move || px(theme().number(name).unwrap_or(fallback))
}

pub fn mono_font() -> impl Fn() -> SharedString + 'static {
    move || {
        theme()
            .font_mono
            .clone()
            .unwrap_or_else(|| SharedString::from("monospace"))
    }
}

pub fn success() -> AdaptiveColor {
    theme().color("success").unwrap_or(theme().primary)
}

pub(crate) fn on_success() -> AdaptiveColor {
    theme()
        .color("on-success")
        .unwrap_or(theme().primary_foreground)
}

pub fn warning() -> AdaptiveColor {
    theme().color("warning").unwrap_or(theme().primary)
}

pub(crate) fn on_warning() -> AdaptiveColor {
    theme()
        .color("on-warning")
        .unwrap_or(theme().primary_foreground)
}

pub(crate) fn destructive_container() -> AdaptiveColor {
    theme()
        .color("destructive-container")
        .unwrap_or(theme().card)
}

pub(crate) fn on_destructive_container() -> AdaptiveColor {
    theme()
        .color("on-destructive-container")
        .unwrap_or(theme().card_foreground)
}

pub(crate) fn surface_highest() -> AdaptiveColor {
    theme().color("surface-highest").unwrap_or(theme().muted)
}

pub fn outline_variant() -> AdaptiveColor {
    theme().color("outline-variant").unwrap_or(theme().border)
}

pub fn surface_low() -> AdaptiveColor {
    theme().color("surface-low").unwrap_or(theme().card)
}

pub fn surface_container() -> AdaptiveColor {
    theme().color("surface-container").unwrap_or(theme().muted)
}

pub fn surface_container_high() -> AdaptiveColor {
    theme()
        .color("surface-container-high")
        .unwrap_or(theme().muted)
}

pub fn on_surface_variant() -> AdaptiveColor {
    theme()
        .color("on-surface-variant")
        .unwrap_or(theme().muted_foreground)
}
