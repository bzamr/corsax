//! Corsax's semantic design tokens and theme registry.
//!
//! This crate is pure data: no I/O, no windowing and no GPU runtime. It gives
//! a UI named color roles ([`SurfaceTokens`], [`TextTokens`], [`AccentTokens`],
//! [`StatusTokens`], [`BorderTokens`]), layout metrics ([`LayoutMetrics`]) and
//! a [`ThemeRegistry`] that selects among built-in and custom themes.
//!
//! # Integration with `nsh` / `gpui-kit`
//!
//! A [`Color`] is sRGB channels plus an alpha in `0.0..=1.0`, and can be
//! written as a CSS hex string with [`Color::to_css_hex`] — the form an `nsh`
//! theme file accepts — or read with [`Color::from_css_hex`]. The radii and
//! spacing in [`LayoutMetrics`] are points, matching `nsh`'s numbers and
//! gpui-kit's `px` values. Keeping the conversion at that boundary means
//! neither framework's runtime needs to be a dependency here.
//!
//! # Example
//!
//! ```
//! # fn main() -> Result<(), corsax_theme::ThemeError> {
//! use corsax_theme::{ThemeRegistry, TWILIGHT_ID};
//!
//! let mut registry = ThemeRegistry::new();
//! assert_eq!(registry.active_id(), TWILIGHT_ID);
//! registry.set_active("dracula")?;
//! registry.set_radius(12.0)?;
//! let restored = ThemeRegistry::from_json(&registry.to_json()?)?;
//! assert_eq!(restored.active().id, "dracula");
//! # Ok(())
//! # }
//! ```

mod color;
mod presets;
mod tokens;

pub use color::Color;
pub use tokens::{
    AccentTokens, BorderTokens, Density, LayoutMetrics, MAX_RADIUS, MAX_SPACING, MIN_RADIUS,
    MIN_SPACING, SemanticTokens, StatusTokens, SurfaceTokens, TextTokens, validate_radius,
    validate_spacing,
};

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Identifier of the Twilight preset, the default theme.
pub const TWILIGHT_ID: &str = "twilight";
/// Identifier of the Catppuccin Mocha preset.
pub const CATPPUCCIN_MOCHA_ID: &str = "catppuccin-mocha";
/// Identifier of the Tokyo Night preset.
pub const TOKYO_NIGHT_ID: &str = "tokyo-night";
/// Identifier of the Dracula preset.
pub const DRACULA_ID: &str = "dracula";
/// Identifier of the Nord preset.
pub const NORD_ID: &str = "nord";

/// Why a theme or a registry change was rejected.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ThemeError {
    /// A theme identifier was empty.
    #[error("theme id must not be empty")]
    EmptyId,
    /// A theme with this identifier is already registered.
    #[error("theme id `{0}` is already registered")]
    DuplicateId(String),
    /// No theme with this identifier is registered.
    #[error("no theme registered with id `{0}`")]
    UnknownTheme(String),
    /// A registry was created without any themes.
    #[error("theme registry must contain at least one theme")]
    EmptyRegistry,
    /// A color's alpha is not finite or is outside `0.0..=1.0`.
    #[error("color alpha {0} is outside 0.0..=1.0")]
    InvalidAlpha(f32),
    /// A hex string is not a supported CSS color.
    #[error("invalid CSS hex color `{0}`")]
    InvalidColor(String),
    /// A corner radius is not finite or is outside the permitted range.
    #[error("corner radius {0} is outside {MIN_RADIUS}..={MAX_RADIUS}")]
    InvalidRadius(f32),
    /// A spacing step is not finite or is outside the permitted range.
    #[error("spacing {0} is outside {MIN_SPACING}..={MAX_SPACING}")]
    InvalidSpacing(f32),
    /// Theme JSON could not be read or written.
    #[error("theme JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// A named theme: its semantic tokens plus the metrics a UI lays out with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Theme {
    /// Stable identifier, used for lookup and switching.
    pub id: String,
    /// Human-readable name for pickers and settings.
    pub name: String,
    /// The semantic tokens this theme provides.
    pub tokens: SemanticTokens,
}

impl Theme {
    /// Builds a custom theme.
    #[must_use]
    pub fn new(id: impl Into<String>, name: impl Into<String>, tokens: SemanticTokens) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            tokens,
        }
    }

    /// The Twilight preset, aligned with gpui-kit's Twilight palette.
    #[must_use]
    pub fn twilight() -> Self {
        Self::new(TWILIGHT_ID, "Twilight", presets::twilight_tokens())
    }

    /// The Catppuccin Mocha preset.
    #[must_use]
    pub fn catppuccin_mocha() -> Self {
        Self::new(
            CATPPUCCIN_MOCHA_ID,
            "Catppuccin Mocha",
            presets::catppuccin_mocha_tokens(),
        )
    }

    /// The Tokyo Night preset.
    #[must_use]
    pub fn tokyo_night() -> Self {
        Self::new(TOKYO_NIGHT_ID, "Tokyo Night", presets::tokyo_night_tokens())
    }

    /// The Dracula preset.
    #[must_use]
    pub fn dracula() -> Self {
        Self::new(DRACULA_ID, "Dracula", presets::dracula_tokens())
    }

    /// The Nord preset.
    #[must_use]
    pub fn nord() -> Self {
        Self::new(NORD_ID, "Nord", presets::nord_tokens())
    }

    /// Checks the identifier and the layout metrics.
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::EmptyId`], [`ThemeError::InvalidRadius`] or
    /// [`ThemeError::InvalidSpacing`] for an invalid identifier or metrics.
    pub fn validate(&self) -> Result<(), ThemeError> {
        if self.id.is_empty() {
            return Err(ThemeError::EmptyId);
        }
        self.tokens.validate()
    }
}

impl Default for Theme {
    fn default() -> Self {
        Self::twilight()
    }
}

/// An ordered set of themes with one active, looked up by identifier.
///
/// The registry always holds at least one theme and `active_id` always names
/// one of them. Every constructor and mutation upholds that invariant, so
/// [`Self::active`] can return a reference without an error path.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct ThemeRegistry {
    themes: Vec<Theme>,
    active_id: String,
}

impl ThemeRegistry {
    /// All five built-in presets, with Twilight active.
    #[must_use]
    pub fn new() -> Self {
        Self {
            themes: vec![
                Theme::twilight(),
                Theme::catppuccin_mocha(),
                Theme::tokyo_night(),
                Theme::dracula(),
                Theme::nord(),
            ],
            active_id: TWILIGHT_ID.into(),
        }
    }

    /// The theme named `id`, if one is registered.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Theme> {
        self.themes.iter().find(|theme| theme.id == id)
    }

    /// Every registered theme, in registration order.
    #[must_use]
    pub fn themes(&self) -> &[Theme] {
        &self.themes
    }

    /// The active theme.
    #[must_use]
    pub fn active(&self) -> &Theme {
        &self.themes[self.active_index()]
    }

    /// The active theme's identifier.
    #[must_use]
    pub fn active_id(&self) -> &str {
        &self.active_id
    }

    /// Registers `theme`, rejecting a duplicate identifier or invalid metrics.
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::EmptyId`] when the identifier is empty,
    /// [`ThemeError::DuplicateId`] when it is already in use, or a metric
    /// error from [`Theme::validate`].
    pub fn register(&mut self, theme: Theme) -> Result<(), ThemeError> {
        theme.validate()?;
        if self.get(&theme.id).is_some() {
            return Err(ThemeError::DuplicateId(theme.id));
        }
        self.themes.push(theme);
        Ok(())
    }

    /// Makes the theme named `id` active.
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::UnknownTheme`] when no such theme is registered.
    pub fn set_active(&mut self, id: &str) -> Result<(), ThemeError> {
        let index = self
            .themes
            .iter()
            .position(|theme| theme.id == id)
            .ok_or_else(|| ThemeError::UnknownTheme(id.into()))?;
        self.active_id.clear();
        self.active_id.push_str(&self.themes[index].id);
        Ok(())
    }

    /// Sets the active theme's corner radius, in points.
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::InvalidRadius`] for a non-finite or out-of-range
    /// value.
    pub fn set_radius(&mut self, radius: f32) -> Result<(), ThemeError> {
        validate_radius(radius)?;
        let index = self.active_index();
        self.themes[index].tokens.layout.radius = radius;
        Ok(())
    }

    /// Sets the active theme's density. Density is an enum, so it cannot be
    /// invalid.
    pub fn set_density(&mut self, density: Density) {
        let index = self.active_index();
        self.themes[index].tokens.layout.density = density;
    }

    /// Sets the active theme's base spacing, in points.
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::InvalidSpacing`] for a non-finite or out-of-range
    /// value.
    pub fn set_spacing(&mut self, spacing: f32) -> Result<(), ThemeError> {
        validate_spacing(spacing)?;
        let index = self.active_index();
        self.themes[index].tokens.layout.spacing = spacing;
        Ok(())
    }

    /// Replaces the active theme's layout metrics after validating them.
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::InvalidRadius`] or [`ThemeError::InvalidSpacing`]
    /// for non-finite or out-of-range metrics.
    pub fn set_metrics(&mut self, metrics: LayoutMetrics) -> Result<(), ThemeError> {
        metrics.validate()?;
        let index = self.active_index();
        self.themes[index].tokens.layout = metrics;
        Ok(())
    }

    /// Serializes the registry for persistence.
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::Json`] when serialization fails.
    pub fn to_json(&self) -> Result<String, ThemeError> {
        serde_json::to_string(self).map_err(ThemeError::Json)
    }

    /// Reads a registry previously written by [`Self::to_json`].
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::Json`] for malformed input, or a validation error
    /// for duplicate identifiers, an unknown active theme or invalid metrics.
    pub fn from_json(json: &str) -> Result<Self, ThemeError> {
        let repr: RegistryRepr = serde_json::from_str(json).map_err(ThemeError::Json)?;
        Self::from_parts(repr.themes, repr.active_id)
    }

    /// Index of the active theme. `active_id` always names a theme; the zero
    /// fallback covers a stale id only, since an empty registry is impossible
    /// by construction.
    fn active_index(&self) -> usize {
        let index = self
            .themes
            .iter()
            .position(|theme| theme.id == self.active_id)
            .unwrap_or(0);
        debug_assert!(
            self.themes[index].id == self.active_id,
            "active_id must name a registered theme"
        );
        index
    }

    /// Builds a validated registry from its parts.
    fn from_parts(themes: Vec<Theme>, active_id: String) -> Result<Self, ThemeError> {
        if themes.is_empty() {
            return Err(ThemeError::EmptyRegistry);
        }
        let mut ids = HashSet::new();
        for theme in &themes {
            theme.validate()?;
            if !ids.insert(theme.id.as_str()) {
                return Err(ThemeError::DuplicateId(theme.id.clone()));
            }
        }
        if !ids.contains(active_id.as_str()) {
            return Err(ThemeError::UnknownTheme(active_id));
        }
        Ok(Self { themes, active_id })
    }
}

impl Default for ThemeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// The serialized form of a [`ThemeRegistry`], validated on the way in.
#[derive(Deserialize)]
struct RegistryRepr {
    themes: Vec<Theme>,
    active_id: String,
}

impl<'de> Deserialize<'de> for ThemeRegistry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let repr = RegistryRepr::deserialize(deserializer)?;
        Self::from_parts(repr.themes, repr.active_id).map_err(serde::de::Error::custom)
    }
}
