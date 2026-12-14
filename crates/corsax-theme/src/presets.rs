//! Built-in theme presets.
//!
//! Twilight follows gpui-kit's `Twilight` semantic palette; the other four
//! follow each community palette's published colors. Every preset uses the
//! same default [`LayoutMetrics`] so switching themes keeps the layout steady.

use super::Color;
use super::tokens::{
    AccentTokens, BorderTokens, LayoutMetrics, SemanticTokens, StatusTokens, SurfaceTokens,
    TextTokens,
};

/// The token set of the Twilight preset.
///
/// Values come from gpui-kit's `themes/twilight.json`: the dark surfaces
/// (`#141414`, `#262626`, `#2e2e2e`), its amber primary (`#CDA869`) and its
/// base status colors.
pub(crate) fn twilight_tokens() -> SemanticTokens {
    SemanticTokens::new(
        SurfaceTokens::new(
            Color::rgb(0x14, 0x14, 0x14),
            Color::rgb(0x26, 0x26, 0x26),
            Color::rgba(0x2e, 0x2e, 0x2e, 0x88),
            Color::rgb(0x1e, 0x1e, 0x1e),
            Color::rgb(0x2b, 0x2b, 0x2b),
        ),
        TextTokens::new(
            Color::rgb(0xdc, 0xdc, 0xdc),
            Color::rgb(0xa9, 0xa9, 0xa9),
            Color::rgb(0x82, 0x82, 0x82),
            Color::rgb(0x1e, 0x1e, 0x1e),
            Color::rgb(0x6f, 0x6d, 0x66),
        ),
        AccentTokens::new(
            Color::rgb(0xcd, 0xa8, 0x69),
            Color::rgb(0xe2, 0xc4, 0x7e),
            Color::rgb(0x26, 0x26, 0x26),
            Color::rgb(0xcd, 0xa8, 0x69),
        ),
        StatusTokens::new(
            Color::rgb(0xaf, 0xb9, 0x7a),
            Color::rgb(0xc2, 0xa8, 0x6c),
            Color::rgb(0xd2, 0x60, 0x2d),
            Color::rgb(0x77, 0x83, 0x85),
        ),
        BorderTokens::new(
            Color::rgb(0x26, 0x26, 0x26),
            Color::rgb(0x34, 0x34, 0x34),
            Color::rgb(0x3e, 0x3e, 0x3e),
            Color::rgb(0xcd, 0xa8, 0x69),
        ),
        LayoutMetrics::default(),
    )
}

/// The token set of the Catppuccin Mocha preset.
pub(crate) fn catppuccin_mocha_tokens() -> SemanticTokens {
    SemanticTokens::new(
        SurfaceTokens::new(
            Color::rgb(0x1e, 0x1e, 0x2e),
            Color::rgb(0x31, 0x32, 0x44),
            Color::rgb(0x45, 0x47, 0x5a),
            Color::rgb(0x18, 0x18, 0x25),
            Color::rgb(0x58, 0x5b, 0x70),
        ),
        TextTokens::new(
            Color::rgb(0xcd, 0xd6, 0xf4),
            Color::rgb(0xba, 0xc2, 0xde),
            Color::rgb(0xa6, 0xad, 0xc8),
            Color::rgb(0x1e, 0x1e, 0x2e),
            Color::rgb(0x6c, 0x70, 0x86),
        ),
        AccentTokens::new(
            Color::rgb(0x89, 0xb4, 0xfa),
            Color::rgb(0xb4, 0xbe, 0xfe),
            Color::rgb(0x58, 0x5b, 0x70),
            Color::rgb(0x89, 0xb4, 0xfa),
        ),
        StatusTokens::new(
            Color::rgb(0xa6, 0xe3, 0xa1),
            Color::rgb(0xf9, 0xe2, 0xaf),
            Color::rgb(0xf3, 0x8b, 0xa8),
            Color::rgb(0x94, 0xe2, 0xd5),
        ),
        BorderTokens::new(
            Color::rgb(0x31, 0x32, 0x44),
            Color::rgb(0x45, 0x47, 0x5a),
            Color::rgb(0x58, 0x5b, 0x70),
            Color::rgb(0x89, 0xb4, 0xfa),
        ),
        LayoutMetrics::default(),
    )
}

/// The token set of the Tokyo Night preset.
pub(crate) fn tokyo_night_tokens() -> SemanticTokens {
    SemanticTokens::new(
        SurfaceTokens::new(
            Color::rgb(0x1a, 0x1b, 0x26),
            Color::rgb(0x1f, 0x23, 0x35),
            Color::rgb(0x29, 0x2e, 0x42),
            Color::rgb(0x16, 0x16, 0x1e),
            Color::rgb(0x29, 0x2e, 0x42),
        ),
        TextTokens::new(
            Color::rgb(0xc0, 0xca, 0xf5),
            Color::rgb(0xa9, 0xb1, 0xd6),
            Color::rgb(0x56, 0x5f, 0x89),
            Color::rgb(0x1a, 0x1b, 0x26),
            Color::rgb(0x56, 0x5f, 0x89),
        ),
        AccentTokens::new(
            Color::rgb(0x7a, 0xa2, 0xf7),
            Color::rgb(0x9a, 0xb3, 0xff),
            Color::rgb(0x29, 0x2e, 0x42),
            Color::rgb(0x7a, 0xa2, 0xf7),
        ),
        StatusTokens::new(
            Color::rgb(0x9e, 0xce, 0x6a),
            Color::rgb(0xe0, 0xaf, 0x68),
            Color::rgb(0xf7, 0x76, 0x8e),
            Color::rgb(0x7d, 0xcf, 0xff),
        ),
        BorderTokens::new(
            Color::rgb(0x1f, 0x23, 0x35),
            Color::rgb(0x29, 0x2e, 0x42),
            Color::rgb(0x3b, 0x42, 0x61),
            Color::rgb(0x7a, 0xa2, 0xf7),
        ),
        LayoutMetrics::default(),
    )
}

/// The token set of the Dracula preset.
pub(crate) fn dracula_tokens() -> SemanticTokens {
    SemanticTokens::new(
        SurfaceTokens::new(
            Color::rgb(0x28, 0x2a, 0x36),
            Color::rgb(0x44, 0x47, 0x5a),
            Color::rgb(0x44, 0x47, 0x5a),
            Color::rgb(0x21, 0x22, 0x2c),
            Color::rgb(0x44, 0x47, 0x5a),
        ),
        TextTokens::new(
            Color::rgb(0xf8, 0xf8, 0xf2),
            Color::rgb(0xbd, 0x93, 0xf9),
            Color::rgb(0x62, 0x72, 0xa4),
            Color::rgb(0x28, 0x2a, 0x36),
            Color::rgb(0x62, 0x72, 0xa4),
        ),
        AccentTokens::new(
            Color::rgb(0xbd, 0x93, 0xf9),
            Color::rgb(0xd5, 0xb2, 0xff),
            Color::rgb(0x44, 0x47, 0x5a),
            Color::rgb(0xbd, 0x93, 0xf9),
        ),
        StatusTokens::new(
            Color::rgb(0x50, 0xfa, 0x7b),
            Color::rgb(0xf1, 0xfa, 0x8c),
            Color::rgb(0xff, 0x55, 0x55),
            Color::rgb(0x8b, 0xe9, 0xfd),
        ),
        BorderTokens::new(
            Color::rgb(0x34, 0x37, 0x46),
            Color::rgb(0x44, 0x47, 0x5a),
            Color::rgb(0x62, 0x72, 0xa4),
            Color::rgb(0xbd, 0x93, 0xf9),
        ),
        LayoutMetrics::default(),
    )
}

/// The token set of the Nord preset.
pub(crate) fn nord_tokens() -> SemanticTokens {
    SemanticTokens::new(
        SurfaceTokens::new(
            Color::rgb(0x2e, 0x34, 0x40),
            Color::rgb(0x3b, 0x42, 0x52),
            Color::rgb(0x43, 0x4c, 0x5e),
            Color::rgb(0x4c, 0x56, 0x6a),
            Color::rgb(0x4c, 0x56, 0x6a),
        ),
        TextTokens::new(
            Color::rgb(0xd8, 0xde, 0xe9),
            Color::rgb(0xe5, 0xe9, 0xf0),
            Color::rgb(0x7b, 0x88, 0xa1),
            Color::rgb(0x2e, 0x34, 0x40),
            Color::rgb(0x61, 0x6e, 0x88),
        ),
        AccentTokens::new(
            Color::rgb(0x5e, 0x81, 0xac),
            Color::rgb(0x81, 0xa1, 0xc1),
            Color::rgb(0x4c, 0x56, 0x6a),
            Color::rgb(0x88, 0xc0, 0xd0),
        ),
        StatusTokens::new(
            Color::rgb(0xa3, 0xbe, 0x8c),
            Color::rgb(0xeb, 0xcb, 0x8b),
            Color::rgb(0xbf, 0x61, 0x6a),
            Color::rgb(0x88, 0xc0, 0xd0),
        ),
        BorderTokens::new(
            Color::rgb(0x3b, 0x42, 0x52),
            Color::rgb(0x4c, 0x56, 0x6a),
            Color::rgb(0x61, 0x6e, 0x88),
            Color::rgb(0x88, 0xc0, 0xd0),
        ),
        LayoutMetrics::default(),
    )
}
