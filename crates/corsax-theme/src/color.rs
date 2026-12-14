//! Lightweight sRGB colors with an alpha channel.
//!
//! Colors here are plain data: eight-bit sRGB channels and a floating-point
//! alpha in `0.0..=1.0`. The crate deliberately has no `nsh`, GPUI or windowing
//! dependency. A consumer that has those crates can turn a [`Color`] into an
//! `nsh_core::color::Hsla` (or into the CSS hex string a theme file uses)
//! without any conversion layer in this crate.

use serde::{Deserialize, Serialize};

use super::ThemeError;

/// An sRGB color with an alpha channel in `0.0..=1.0`.
///
/// Alpha is validated on construction and on deserialization, so a `Color`
/// always carries a finite, in-range value. Channels are eight-bit values,
/// matching the packed `0xRRGGBBAA` form used by `nsh`'s style system.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ColorRepr", into = "ColorRepr")]
pub struct Color {
    r: u8,
    g: u8,
    b: u8,
    alpha: f32,
}

/// The wire form of a [`Color`], validated on the way in.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
struct ColorRepr {
    r: u8,
    g: u8,
    b: u8,
    alpha: f32,
}

impl TryFrom<ColorRepr> for Color {
    type Error = String;

    fn try_from(value: ColorRepr) -> Result<Self, Self::Error> {
        if valid_alpha(value.alpha) {
            Ok(Self {
                r: value.r,
                g: value.g,
                b: value.b,
                alpha: value.alpha,
            })
        } else {
            Err(format!(
                "color alpha {} is not a finite value in 0.0..=1.0",
                value.alpha
            ))
        }
    }
}

impl From<Color> for ColorRepr {
    fn from(color: Color) -> Self {
        Self {
            r: color.r,
            g: color.g,
            b: color.b,
            alpha: color.alpha,
        }
    }
}

/// Whether `alpha` is finite and within `0.0..=1.0`.
///
/// `const`, and written as comparisons rather than `Range::contains` so it
/// works in constant contexts and rejects `NaN` (both comparisons are false).
const fn valid_alpha(alpha: f32) -> bool {
    alpha >= 0.0 && alpha <= 1.0
}

impl Color {
    /// An opaque color from eight-bit sRGB channels.
    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self {
            r,
            g,
            b,
            alpha: 1.0,
        }
    }

    /// A color from eight-bit sRGB channels and an eight-bit alpha.
    ///
    /// The alpha byte is scaled into `0.0..=1.0`, so this constructor cannot
    /// fail.
    #[must_use]
    pub const fn rgba(r: u8, g: u8, b: u8, alpha: u8) -> Self {
        Self {
            r,
            g,
            b,
            // `as` is exact for u8; `f32::from(u8)` is not const-stable yet
            // (rust#143874) and this constructor is const.
            alpha: alpha as f32 / 255.0,
        }
    }

    /// A color from eight-bit sRGB channels and an alpha in `0.0..=1.0`.
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::InvalidAlpha`] when `alpha` is not finite or
    /// falls outside `0.0..=1.0`.
    pub const fn new(r: u8, g: u8, b: u8, alpha: f32) -> Result<Self, ThemeError> {
        if valid_alpha(alpha) {
            Ok(Self { r, g, b, alpha })
        } else {
            Err(ThemeError::InvalidAlpha(alpha))
        }
    }

    /// Parses a CSS hex color: `#rrggbb` or `#rrggbbaa`, with the `#` optional.
    ///
    /// # Errors
    ///
    /// Returns [`ThemeError::InvalidColor`] when `hex` is neither form or a
    /// channel is not hexadecimal.
    pub fn from_css_hex(hex: &str) -> Result<Self, ThemeError> {
        let digits = hex.strip_prefix('#').unwrap_or(hex);
        let channel = |range: std::ops::Range<usize>| {
            digits
                .get(range)
                .and_then(|part| u8::from_str_radix(part, 16).ok())
        };
        match digits.len() {
            6 => Ok(Self::rgb(
                channel(0..2).ok_or_else(|| ThemeError::InvalidColor(hex.into()))?,
                channel(2..4).ok_or_else(|| ThemeError::InvalidColor(hex.into()))?,
                channel(4..6).ok_or_else(|| ThemeError::InvalidColor(hex.into()))?,
            )),
            8 => Self::new(
                channel(0..2).ok_or_else(|| ThemeError::InvalidColor(hex.into()))?,
                channel(2..4).ok_or_else(|| ThemeError::InvalidColor(hex.into()))?,
                channel(4..6).ok_or_else(|| ThemeError::InvalidColor(hex.into()))?,
                f32::from(channel(6..8).ok_or_else(|| ThemeError::InvalidColor(hex.into()))?)
                    / 255.0,
            ),
            _ => Err(ThemeError::InvalidColor(hex.into())),
        }
    }

    /// The red channel.
    #[must_use]
    pub const fn r(self) -> u8 {
        self.r
    }

    /// The green channel.
    #[must_use]
    pub const fn g(self) -> u8 {
        self.g
    }

    /// The blue channel.
    #[must_use]
    pub const fn b(self) -> u8 {
        self.b
    }

    /// The alpha channel, in `0.0..=1.0`.
    #[must_use]
    pub const fn alpha(self) -> f32 {
        self.alpha
    }

    /// Whether the color is fully opaque.
    #[must_use]
    pub const fn is_opaque(self) -> bool {
        self.alpha >= 1.0
    }

    /// The color as `#rrggbbaa`, the form an `nsh` theme file accepts.
    #[must_use]
    pub fn to_css_hex(self) -> String {
        format!(
            "#{:02x}{:02x}{:02x}{:02x}",
            self.r,
            self.g,
            self.b,
            alpha_byte(self.alpha)
        )
    }
}

/// The alpha channel as a byte, rounded as `nsh` packs colors.
fn alpha_byte(alpha: f32) -> u8 {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "alpha is validated to 0.0..=1.0, so scaling by 255 fits in u8"
    )]
    let byte = (alpha * 255.0).round() as u8;
    byte
}

impl std::fmt::Display for Color {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_css_hex())
    }
}

impl std::str::FromStr for Color {
    type Err = ThemeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_css_hex(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpha_is_validated() {
        assert!(Color::new(1, 2, 3, -0.01).is_err());
        assert!(Color::new(1, 2, 3, 1.01).is_err());
        assert!(Color::new(1, 2, 3, f32::NAN).is_err());
        assert_eq!(Color::new(1, 2, 3, 0.5).unwrap().alpha(), 0.5);
        assert!(Color::rgb(1, 2, 3).is_opaque());
    }

    #[test]
    fn hex_round_trips() {
        for hex in ["#141414", "#CDA86980", "282a36", "#00000000"] {
            assert_eq!(Color::from_css_hex(hex).unwrap().to_css_hex().len(), 9);
        }
        let color = Color::from_css_hex("#CDA86980").unwrap();
        assert_eq!((color.r(), color.g(), color.b()), (0xCD, 0xA8, 0x69));
        assert!((color.alpha() - 128.0 / 255.0).abs() < f32::EPSILON);
        assert!(Color::from_css_hex("#12345").is_err());
        assert!(Color::from_css_hex("#zzzzzz").is_err());
    }
}
