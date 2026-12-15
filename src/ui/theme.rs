//! The `corsax-theme` → nsh `Theme` mapping: each preset's light/dark
//! token pairs become nsh `AdaptiveColor` tokens, plus Corsax custom
//! tokens (`success`, `warning`, `info`, `selection`, …) the shadcn set
//! has no field for. This is the one place raw preset colors are read.

use corsax_theme::{Appearance, Color, SemanticTokens, Theme};
use nsh_base::theme;
use nsh_core::element::{AdaptiveColor, Tokens};

/// Converts one `corsax-theme` sRGB color to nsh's `Hsla`.
fn hsla(color: Color) -> nsh_core::color::Hsla {
    nsh_core::color::Hsla::from(nsh_core::color::Rgba {
        r: f32::from(color.r()) / 255.0,
        g: f32::from(color.g()) / 255.0,
        b: f32::from(color.b()) / 255.0,
        a: color.alpha(),
    })
}

/// Pairs a light and a dark token into one adaptive color.
fn pair(light: Color, dark: Color) -> AdaptiveColor {
    AdaptiveColor::new(hsla(light), hsla(dark))
}

/// Builds the nsh token set for `theme` at `radius` points.
#[must_use]
pub fn tokens_for(theme: &Theme, radius: f32) -> Tokens {
    let light = theme.tokens(Appearance::Light);
    let dark = theme.tokens(Appearance::Dark);
    let mut tokens = Tokens::default();
    let color = |tokens: &mut Tokens, name: &str, pick: fn(&SemanticTokens) -> Color| {
        tokens.set_color(name, pair(pick(light), pick(dark)));
    };
    color(&mut tokens, "background", |t| t.surfaces.background);
    color(&mut tokens, "foreground", |t| t.text.primary);
    color(&mut tokens, "card", |t| t.surfaces.panel);
    color(&mut tokens, "card-foreground", |t| t.text.on_panel);
    color(&mut tokens, "popover", |t| t.surfaces.overlay);
    color(&mut tokens, "popover-foreground", |t| t.text.on_overlay);
    color(&mut tokens, "primary", |t| t.accent.primary);
    color(&mut tokens, "primary-foreground", |t| t.text.on_accent);
    color(&mut tokens, "secondary", |t| t.accent.secondary);
    color(&mut tokens, "secondary-foreground", |t| t.text.on_secondary);
    color(&mut tokens, "muted", |t| t.surfaces.muted);
    color(&mut tokens, "muted-foreground", |t| t.text.muted);
    color(&mut tokens, "accent", |t| t.surfaces.hover);
    color(&mut tokens, "accent-foreground", |t| t.text.on_hover);
    color(&mut tokens, "destructive", |t| t.status.danger);
    color(&mut tokens, "border", |t| t.border.default);
    color(&mut tokens, "input", |t| t.border.strong);
    color(&mut tokens, "ring", |t| t.accent.focus_ring);
    color(&mut tokens, "chart-1", |t| t.charts.chart_1);
    color(&mut tokens, "chart-2", |t| t.charts.chart_2);
    color(&mut tokens, "chart-3", |t| t.charts.chart_3);
    color(&mut tokens, "chart-4", |t| t.charts.chart_4);
    color(&mut tokens, "chart-5", |t| t.charts.chart_5);
    color(&mut tokens, "sidebar", |t| t.surfaces.sidebar);
    color(&mut tokens, "sidebar-foreground", |t| t.text.on_sidebar);
    color(&mut tokens, "sidebar-primary", |t| t.accent.sidebar_primary);
    color(&mut tokens, "sidebar-primary-foreground", |t| {
        t.text.on_sidebar_primary
    });
    color(&mut tokens, "sidebar-accent", |t| t.accent.sidebar_accent);
    color(&mut tokens, "sidebar-accent-foreground", |t| {
        t.text.on_sidebar
    });
    color(&mut tokens, "sidebar-border", |t| t.border.sidebar);
    color(&mut tokens, "sidebar-ring", |t| t.accent.sidebar_ring);
    // Corsax custom tokens (the shadcn field set has no name for these).
    color(&mut tokens, "success", |t| t.status.success);
    color(&mut tokens, "success-foreground", |t| t.status.on_success);
    color(&mut tokens, "warning", |t| t.status.warning);
    color(&mut tokens, "warning-foreground", |t| t.status.on_warning);
    color(&mut tokens, "info", |t| t.status.info);
    color(&mut tokens, "info-foreground", |t| t.status.on_info);
    color(&mut tokens, "destructive-foreground", |t| {
        t.status.on_danger
    });
    color(&mut tokens, "selection", |t| t.accent.selection);
    color(&mut tokens, "primary-hover", |t| t.accent.primary_hover);
    color(&mut tokens, "border-subtle", |t| t.border.subtle);
    tokens.set_number("radius", radius);
    tokens
}

/// The custom `success` status color (falls back to `primary`).
#[must_use]
pub fn success() -> AdaptiveColor {
    theme().color("success").unwrap_or_else(|| theme().primary)
}

/// The custom `warning` status color (falls back to `primary`).
#[must_use]
pub fn warning() -> AdaptiveColor {
    theme().color("warning").unwrap_or_else(|| theme().primary)
}

/// The custom `info` status color (falls back to `primary`).
#[must_use]
pub fn info() -> AdaptiveColor {
    theme().color("info").unwrap_or_else(|| theme().primary)
}

/// The foreground drawn on the `destructive` fill.
#[must_use]
pub fn destructive_foreground() -> AdaptiveColor {
    theme()
        .color("destructive-foreground")
        .unwrap_or_else(|| theme().foreground)
}

/// The display name of a preset id, from the registry (the id itself
/// when unknown). The registry is the single source of truth for ids
/// and names.
#[must_use]
pub fn preset_name(id: &str) -> String {
    corsax_theme::ThemeRegistry::new()
        .get(id)
        .map_or_else(|| id.to_owned(), |theme| theme.name.clone())
}

/// The foreground drawn on a custom status fill (`success-foreground` and
/// friends), falling back to the fill's counterpart rule of the caller.
#[must_use]
pub fn status_foreground(name: &str, fallback: AdaptiveColor) -> AdaptiveColor {
    theme().color(name).unwrap_or(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use corsax_theme::ThemeRegistry;

    #[test]
    fn every_preset_maps_with_distinct_light_and_dark() {
        for theme in ThemeRegistry::new().themes() {
            let tokens = tokens_for(theme, 12.0);
            for name in [
                "background",
                "foreground",
                "card",
                "primary",
                "border",
                "ring",
                "success",
                "chart-1",
            ] {
                assert!(tokens.color(name).is_some(), "{name} in {}", theme.id);
            }
            // Backgrounds always differ across appearances; some accents
            // (Twilight primary) intentionally do not.
            let background = tokens.color("background").expect("background");
            assert_ne!(background.light, background.dark, "{}", theme.id);
            assert_eq!(tokens.number("radius"), Some(12.0));
            assert!(tokens.color("destructive-foreground").is_some());
            assert!(tokens.color("chart-5").is_some());
        }
    }

    #[test]
    fn twilight_dark_primary_matches_the_preset() {
        let tokens = tokens_for(&Theme::twilight(), 8.0);
        let primary = tokens.color("primary").expect("primary");
        // Twilight dark primary is #cda869.
        let dark = hsla(Color::rgb(0xCD, 0xA8, 0x69));
        assert_eq!(primary.dark, dark);
    }
}
