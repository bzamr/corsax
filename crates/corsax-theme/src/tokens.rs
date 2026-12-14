//! Semantic design tokens: named color roles in light and dark pairs.
//!
//! The roles mirror the ones a UI draws with — `nsh-base`'s shadcn tokens
//! (`background`, `card`, `popover`, `primary`, `muted`, `accent`,
//! `destructive`, `border`, `input`, `ring`, `chart-*`, `sidebar-*`) and
//! gpui-kit's semantic palette (`background`, `surface`, `primary`,
//! `secondary`, `muted`, `accent`, `destructive`, `border`, `input`,
//! `ring`, `selection`) — under Corsax names (`panel` for `card`/`surface`,
//! `overlay` for `popover`, `hover` for the `accent` surface, `danger` for
//! `destructive`). Every foreground role is paired with the fill it is drawn
//! on (`on_panel`, `on_accent`, `on_danger`, …) and every preset pairs a
//! light [`SemanticTokens`] with a dark one ([`Appearance`]), so a consumer
//! maps each role onto an `nsh` `AdaptiveColor` (light value, dark value)
//! one-to-one. [`LayoutMetrics`] is appearance-independent and lives on the
//! theme, not in a token set.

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

/// Which appearance of a theme a token set belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum Appearance {
    /// The light appearance.
    Light,
    /// The dark appearance (the default: every built-in preset ships a
    /// dark palette first).
    #[default]
    Dark,
}

/// Surfaces a UI paints: the canvas, raised panels and interactive washes.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SurfaceTokens {
    /// The application's background canvas (`background`).
    pub background: Color,
    /// Cards and other raised content panels (`card`, gpui-kit `surface`).
    pub panel: Color,
    /// Subtly filled areas such as disabled or inset regions (`muted`).
    pub muted: Color,
    /// Floating surfaces: popovers, menus and dialogs (`popover`).
    pub overlay: Color,
    /// The wash applied when a row or control is hovered or focused
    /// (`accent` in shadcn's naming).
    pub hover: Color,
    /// The navigation sidebar's canvas (`sidebar`).
    pub sidebar: Color,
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
        sidebar: Color,
    ) -> Self {
        Self {
            background,
            panel,
            muted,
            overlay,
            hover,
            sidebar,
        }
    }
}

impl Default for SurfaceTokens {
    fn default() -> Self {
        super::presets::twilight_dark_tokens().surfaces
    }
}

/// Text roles: body copy plus the foreground of every filled surface a UI
/// paints text on, so each pair meets WCAG AA contrast for normal text.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TextTokens {
    /// Body text and icons on [`SurfaceTokens::background`] (`foreground`).
    pub primary: Color,
    /// Secondary text such as labels and supporting copy.
    pub secondary: Color,
    /// Hints, captions and placeholders (`muted-foreground`).
    pub muted: Color,
    /// Text of disabled controls (exempt from contrast minimums).
    pub disabled: Color,
    /// Text drawn on [`SurfaceTokens::panel`] (`card-foreground`).
    pub on_panel: Color,
    /// Text drawn on [`SurfaceTokens::overlay`] (`popover-foreground`).
    pub on_overlay: Color,
    /// Text drawn on [`SurfaceTokens::sidebar`] (`sidebar-foreground`).
    pub on_sidebar: Color,
    /// Text drawn on the primary accent fill (`primary-foreground`).
    pub on_accent: Color,
    /// Text drawn on the secondary accent fill (`secondary-foreground`).
    pub on_secondary: Color,
    /// Text drawn on the hover wash (`accent-foreground`).
    pub on_hover: Color,
    /// Text drawn on the sidebar's primary fill
    /// (`sidebar-primary-foreground`).
    pub on_sidebar_primary: Color,
}

impl TextTokens {
    /// Builds a set of text roles.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "token roles are supplied as a complete set by presets and custom themes"
    )]
    pub const fn new(
        primary: Color,
        secondary: Color,
        muted: Color,
        disabled: Color,
        on_panel: Color,
        on_overlay: Color,
        on_sidebar: Color,
        on_accent: Color,
        on_secondary: Color,
        on_hover: Color,
        on_sidebar_primary: Color,
    ) -> Self {
        Self {
            primary,
            secondary,
            muted,
            disabled,
            on_panel,
            on_overlay,
            on_sidebar,
            on_accent,
            on_secondary,
            on_hover,
            on_sidebar_primary,
        }
    }
}

impl Default for TextTokens {
    fn default() -> Self {
        super::presets::twilight_dark_tokens().text
    }
}

/// Accent and interactive roles: primary actions, secondary actions, focus,
/// selection and the sidebar's accents.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AccentTokens {
    /// The main action's fill (`primary`).
    pub primary: Color,
    /// The main action's hover fill.
    pub primary_hover: Color,
    /// A secondary action's fill (`secondary`).
    pub secondary: Color,
    /// The focus ring (`ring`).
    pub focus_ring: Color,
    /// The translucent wash behind selected text (`selection`): drawn under
    /// the glyphs, so it is deliberately transparent.
    pub selection: Color,
    /// The sidebar's main action fill (`sidebar-primary`).
    pub sidebar_primary: Color,
    /// The sidebar's hovered-row wash (`sidebar-accent`).
    pub sidebar_accent: Color,
    /// The sidebar's focus ring (`sidebar-ring`).
    pub sidebar_ring: Color,
}

impl AccentTokens {
    /// Builds a set of accent roles.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "token roles are supplied as a complete set by presets and custom themes"
    )]
    pub const fn new(
        primary: Color,
        primary_hover: Color,
        secondary: Color,
        focus_ring: Color,
        selection: Color,
        sidebar_primary: Color,
        sidebar_accent: Color,
        sidebar_ring: Color,
    ) -> Self {
        Self {
            primary,
            primary_hover,
            secondary,
            focus_ring,
            selection,
            sidebar_primary,
            sidebar_accent,
            sidebar_ring,
        }
    }
}

impl Default for AccentTokens {
    fn default() -> Self {
        super::presets::twilight_dark_tokens().accent
    }
}

/// Status colors for success, warning, danger and informational feedback,
/// each paired with the text drawn on it.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StatusTokens {
    /// A successful or completed state.
    pub success: Color,
    /// A warning state (kept clearly distinguishable from the primary
    /// accent: never reuse the primary hue for warnings).
    pub warning: Color,
    /// An error or destructive action (`destructive`).
    pub danger: Color,
    /// Neutral informational feedback.
    pub info: Color,
    /// Text drawn on [`Self::success`].
    pub on_success: Color,
    /// Text drawn on [`Self::warning`].
    pub on_warning: Color,
    /// Text drawn on [`Self::danger`] (`destructive-foreground`).
    pub on_danger: Color,
    /// Text drawn on [`Self::info`].
    pub on_info: Color,
}

impl StatusTokens {
    /// Builds a set of status roles.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "token roles are supplied as a complete set by presets and custom themes"
    )]
    pub const fn new(
        success: Color,
        warning: Color,
        danger: Color,
        info: Color,
        on_success: Color,
        on_warning: Color,
        on_danger: Color,
        on_info: Color,
    ) -> Self {
        Self {
            success,
            warning,
            danger,
            info,
            on_success,
            on_warning,
            on_danger,
            on_info,
        }
    }
}

impl Default for StatusTokens {
    fn default() -> Self {
        super::presets::twilight_dark_tokens().status
    }
}

/// Border roles, from dividers to focus outlines.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BorderTokens {
    /// Quiet dividers and low-emphasis borders.
    pub subtle: Color,
    /// The ordinary border of controls and panels (`border`).
    pub default: Color,
    /// The border of inputs (`input`).
    pub strong: Color,
    /// The border shown while a control has focus.
    pub focus: Color,
    /// The sidebar's borders (`sidebar-border`).
    pub sidebar: Color,
}

impl BorderTokens {
    /// Builds a set of border roles.
    #[must_use]
    pub const fn new(
        subtle: Color,
        default: Color,
        strong: Color,
        focus: Color,
        sidebar: Color,
    ) -> Self {
        Self {
            subtle,
            default,
            strong,
            focus,
            sidebar,
        }
    }
}

impl Default for BorderTokens {
    fn default() -> Self {
        super::presets::twilight_dark_tokens().border
    }
}

/// Data-series colors for plots (speedometer, throughput and latency
/// charts): `chart-1` … `chart-5` in shadcn's naming.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ChartTokens {
    /// The first data series.
    pub chart_1: Color,
    /// The second data series.
    pub chart_2: Color,
    /// The third data series.
    pub chart_3: Color,
    /// The fourth data series.
    pub chart_4: Color,
    /// The fifth data series.
    pub chart_5: Color,
}

impl ChartTokens {
    /// Builds a set of chart roles.
    #[must_use]
    pub const fn new(
        chart_1: Color,
        chart_2: Color,
        chart_3: Color,
        chart_4: Color,
        chart_5: Color,
    ) -> Self {
        Self {
            chart_1,
            chart_2,
            chart_3,
            chart_4,
            chart_5,
        }
    }

    /// Every series color, in order.
    #[must_use]
    pub const fn all(self) -> [Color; 5] {
        [
            self.chart_1,
            self.chart_2,
            self.chart_3,
            self.chart_4,
            self.chart_5,
        ]
    }
}

impl Default for ChartTokens {
    fn default() -> Self {
        super::presets::twilight_dark_tokens().charts
    }
}

/// How dense a UI is: the multiplier applied to its spacing scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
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
    type Error = String;

    fn try_from(value: LayoutRepr) -> Result<Self, Self::Error> {
        let (radius, spacing) = (value.radius, value.spacing);
        Self::new(value.radius, value.density, value.spacing).map_err(|error| {
            format!("invalid layout metrics (radius {radius}, spacing {spacing}): {error}")
        })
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

/// The complete set of semantic color tokens for one appearance.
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
    /// Data-series colors.
    pub charts: ChartTokens,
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
        charts: ChartTokens,
    ) -> Self {
        Self {
            surfaces,
            text,
            accent,
            status,
            border,
            charts,
        }
    }
}

impl Default for SemanticTokens {
    fn default() -> Self {
        super::presets::twilight_dark_tokens()
    }
}
