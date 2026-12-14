//! Semantic design tokens: named color roles and layout metrics.
//!
//! These mirror the roles a UI draws with (`nsh-base`'s shadcn tokens and
//! gpui-kit's semantic palette) rather than palette positions. Every token is
//! a [`Color`]; [`LayoutMetrics`] carries the corner radius and the density
//! and spacing a UI lays out with.

use serde::{Deserialize, Serialize};

use super::{Color, ThemeError};

/// The smallest permitted corner radius, in points.
pub const MIN_RADIUS: f32 = 0.0;
/// The largest permitted corner radius, in points.
pub const MAX_RADIUS: f32 = 48.0;
/// The smallest permitted base spacing step, in points.
pub const MIN_SPACING: f32 = 0.0;
/// The largest permitted base spacing step, in points.
pub const MAX_SPACING: f32 = 16.0;

/// Surfaces a UI paints: the canvas, raised panels and interactive washes.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SurfaceTokens {
    /// The application's background canvas.
    pub background: Color,
    /// Cards and other raised content panels.
    pub panel: Color,
    /// Subtly filled areas such as disabled or inset regions.
    pub muted: Color,
    /// Floating surfaces: popovers, menus and dialogs.
    pub overlay: Color,
    /// The wash applied to a hovered surface.
    pub hover: Color,
}

impl SurfaceTokens {
    /// Builds a set of surface roles.
    #[must_use]
    pub const fn new(
        background: Color,
        panel: Color,
        muted: Color,
        overlay: Color,
        hover: Color,
    ) -> Self {
        Self {
            background,
            panel,
            muted,
            overlay,
            hover,
        }
    }
}

impl Default for SurfaceTokens {
    fn default() -> Self {
        super::presets::twilight_tokens().surfaces
    }
}

/// Text roles, including the foreground for each filled surface.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TextTokens {
    /// Body text and icons.
    pub primary: Color,
    /// Secondary text such as labels and supporting copy.
    pub secondary: Color,
    /// Hints, captions and placeholders.
    pub muted: Color,
    /// Text drawn on an accent or primary fill.
    pub on_accent: Color,
    /// Text of disabled controls.
    pub disabled: Color,
}

impl TextTokens {
    /// Builds a set of text roles.
    #[must_use]
    pub const fn new(
        primary: Color,
        secondary: Color,
        muted: Color,
        on_accent: Color,
        disabled: Color,
    ) -> Self {
        Self {
            primary,
            secondary,
            muted,
            on_accent,
            disabled,
        }
    }
}

impl Default for TextTokens {
    fn default() -> Self {
        super::presets::twilight_tokens().text
    }
}

/// Accent and interactive roles: primary actions, secondary actions and focus.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AccentTokens {
    /// The main action's fill.
    pub primary: Color,
    /// The main action's hover fill.
    pub primary_hover: Color,
    /// A secondary action's fill.
    pub secondary: Color,
    /// The focus ring and selection highlight.
    pub focus_ring: Color,
}

impl AccentTokens {
    /// Builds a set of accent roles.
    #[must_use]
    pub const fn new(
        primary: Color,
        primary_hover: Color,
        secondary: Color,
        focus_ring: Color,
    ) -> Self {
        Self {
            primary,
            primary_hover,
            secondary,
            focus_ring,
        }
    }
}

impl Default for AccentTokens {
    fn default() -> Self {
        super::presets::twilight_tokens().accent
    }
}

/// Status colors for success, warning, danger and informational feedback.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StatusTokens {
    /// A successful or completed state.
    pub success: Color,
    /// A warning state.
    pub warning: Color,
    /// An error or destructive action.
    pub danger: Color,
    /// Neutral informational feedback.
    pub info: Color,
}

impl StatusTokens {
    /// Builds a set of status roles.
    #[must_use]
    pub const fn new(success: Color, warning: Color, danger: Color, info: Color) -> Self {
        Self {
            success,
            warning,
            danger,
            info,
        }
    }
}

impl Default for StatusTokens {
    fn default() -> Self {
        super::presets::twilight_tokens().status
    }
}

/// Border roles, from dividers to focus outlines.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BorderTokens {
    /// Quiet dividers and low-emphasis borders.
    pub subtle: Color,
    /// The ordinary border of controls and panels.
    pub default: Color,
    /// High-emphasis borders, such as inputs.
    pub strong: Color,
    /// The border shown while a control has focus.
    pub focus: Color,
}

impl BorderTokens {
    /// Builds a set of border roles.
    #[must_use]
    pub const fn new(subtle: Color, default: Color, strong: Color, focus: Color) -> Self {
        Self {
            subtle,
            default,
            strong,
            focus,
        }
    }
}

impl Default for BorderTokens {
    fn default() -> Self {
        super::presets::twilight_tokens().border
    }
}

/// How dense a UI is: the multiplier applied to its spacing scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum Density {
    /// Tighter spacing for data-dense views.
    Compact,
    /// The default spacing for ordinary applications.
    #[default]
    Comfortable,
    /// Looser spacing for touch and presentation surfaces.
    Spacious,
}

impl Density {
    /// The multiplier this density applies to the spacing scale.
    #[must_use]
    pub const fn scale(self) -> f32 {
        match self {
            Self::Compact => 0.75,
            Self::Comfortable => 1.0,
            Self::Spacious => 1.25,
        }
    }
}

/// Corner radius and spacing metrics a UI lays out with.
///
/// `radius` and `spacing` are points. `spacing` is the base grid step;
/// [`Density::scale`] scales it for the active density.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "LayoutRepr")]
#[non_exhaustive]
pub struct LayoutMetrics {
    /// The corner radius used for controls and panels, in points.
    pub radius: f32,
    /// The density of the layout.
    pub density: Density,
    /// The base spacing step, in points.
    pub spacing: f32,
}

/// The wire form of [`LayoutMetrics`], validated on the way in.
#[derive(Deserialize)]
struct LayoutRepr {
    radius: f32,
    density: Density,
    spacing: f32,
}

impl TryFrom<LayoutRepr> for LayoutMetrics {
    type Error = &'static str;

    fn try_from(value: LayoutRepr) -> Result<Self, Self::Error> {
        Self::new(value.radius, value.density, value.spacing)
            .map_err(|_| "layout metrics must be finite and in range")
    }
}

impl LayoutMetrics {
    /// Builds a set of layout metrics.
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::InvalidRadius`] or [`ThemeError::InvalidSpacing`]
    /// when `radius` or `spacing` is not finite or outside its permitted
    /// range.
    pub fn new(radius: f32, density: Density, spacing: f32) -> Result<Self, ThemeError> {
        validate_radius(radius)?;
        validate_spacing(spacing)?;
        Ok(Self {
            radius,
            density,
            spacing,
        })
    }

    /// The default metrics for `density`.
    #[must_use]
    pub const fn for_density(density: Density) -> Self {
        let spacing = match density {
            Density::Compact => 3.0,
            Density::Comfortable => 4.0,
            Density::Spacious => 6.0,
        };
        Self {
            radius: 8.0,
            density,
            spacing,
        }
    }

    /// Checks that radius and spacing are finite and in range.
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::InvalidRadius`] or [`ThemeError::InvalidSpacing`]
    /// for a non-finite or out-of-range value.
    pub fn validate(&self) -> Result<(), ThemeError> {
        validate_radius(self.radius)?;
        validate_spacing(self.spacing)
    }
}

impl Default for LayoutMetrics {
    fn default() -> Self {
        Self::for_density(Density::default())
    }
}

/// Checks a corner radius against [`MIN_RADIUS`] and [`MAX_RADIUS`].
///
/// # Errors
///
/// Returns [`ThemeError::InvalidRadius`] for a non-finite or out-of-range
/// value.
pub fn validate_radius(radius: f32) -> Result<(), ThemeError> {
    if radius.is_finite() && (MIN_RADIUS..=MAX_RADIUS).contains(&radius) {
        Ok(())
    } else {
        Err(ThemeError::InvalidRadius(radius))
    }
}

/// Checks a spacing step against [`MIN_SPACING`] and [`MAX_SPACING`].
///
/// # Errors
///
/// Returns [`ThemeError::InvalidSpacing`] for a non-finite or out-of-range
/// value.
pub fn validate_spacing(spacing: f32) -> Result<(), ThemeError> {
    if spacing.is_finite() && (MIN_SPACING..=MAX_SPACING).contains(&spacing) {
        Ok(())
    } else {
        Err(ThemeError::InvalidSpacing(spacing))
    }
}

/// The complete set of semantic tokens a theme provides.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SemanticTokens {
    /// Surfaces a UI paints.
    pub surfaces: SurfaceTokens,
    /// Text roles.
    pub text: TextTokens,
    /// Accent and interactive roles.
    pub accent: AccentTokens,
    /// Status colors.
    pub status: StatusTokens,
    /// Border roles.
    pub border: BorderTokens,
    /// Corner radius, density and spacing.
    pub layout: LayoutMetrics,
}

impl SemanticTokens {
    /// Builds a complete set of semantic tokens.
    #[must_use]
    pub const fn new(
        surfaces: SurfaceTokens,
        text: TextTokens,
        accent: AccentTokens,
        status: StatusTokens,
        border: BorderTokens,
        layout: LayoutMetrics,
    ) -> Self {
        Self {
            surfaces,
            text,
            accent,
            status,
            border,
            layout,
        }
    }

    /// Checks the layout metrics.
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::InvalidRadius`] or [`ThemeError::InvalidSpacing`]
    /// for non-finite or out-of-range metrics.
    pub fn validate(&self) -> Result<(), ThemeError> {
        self.layout.validate()
    }
}

impl Default for SemanticTokens {
    fn default() -> Self {
        super::presets::twilight_tokens()
    }
}
