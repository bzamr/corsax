//! Motion tokens, beside the theme. Durations are milliseconds for the
//! style `duration` setter; easings are the style helpers at call sites.
//! Sheets, tab indicators, and select popups keep their native springs.

/// Quick feedback: hovers, chip color changes, small state swaps.
pub const FAST_MS: f32 = 120.0;
/// Standard transitions: power state color, shell surfaces on theme change.
pub const STANDARD_MS: f32 = 200.0;
/// Slow emphasis, reserved for the hero power surface.
pub const SLOW_MS: f32 = 320.0;
