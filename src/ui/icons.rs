//! The one icon family: stroke SVG on a 24pt grid, drawn with
//! `currentColor` so token text colors tint them. Wrapped once here;
//! views never hand-write SVG or use glyph characters as icons.

use nsh_core::element::ImageSrc;
use nsh_core::prelude::*;

/// An icon in the family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IconKind {
    /// Terminal prompt window (the logs button).
    Terminal,
    /// Cog (settings).
    Gear,
    /// Artist palette (theme cycle).
    Palette,
    /// Power symbol (the hero connect button).
    Power,
    /// Close cross.
    Close,
    /// Plus (add).
    Plus,
    /// Trash can (remove).
    Trash,
    /// Chevron pointing up.
    ChevronUp,
    /// Chevron pointing down.
    ChevronDown,
    /// Chevron pointing right (hop chain direction).
    ChevronRight,
    /// Arrow up (upload/TX).
    ArrowUp,
    /// Arrow down (download/RX).
    ArrowDown,
    /// Activity pulse (diagnostics).
    Activity,
    /// Blocks grid (plugins).
    Blocks,
    /// Globe (DNS).
    Globe,
    /// Shield check (verified).
    Shield,
    /// Sun (switch to light appearance).
    Sun,
    /// Crescent moon (switch to dark appearance).
    Moon,
}

/// Common SVG framing for every icon in the family.
const OPEN: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"24\" height=\"24\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\">";
/// Common SVG closing tag.
const CLOSE: &str = "</svg>";

/// The path markup for `kind`.
#[must_use]
pub fn markup(kind: IconKind) -> String {
    let body = match kind {
        IconKind::Terminal => {
            "<rect x=\"3\" y=\"4\" width=\"18\" height=\"16\" rx=\"2\"/><path d=\"m7 9 3 3-3 3\"/><path d=\"M13 15h4\"/>"
        }
        IconKind::Gear => {
            "<path d=\"M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/>"
        }
        IconKind::Palette => {
            "<path d=\"M12 3a9 9 0 1 0 0 18c1.2 0 2-.9 2-2 0-.6-.2-1-.5-1.4-.3-.4-.5-.9-.5-1.4 0-1.1.9-2 2-2H17a7 7 0 0 0 7-7c0-3.9-3.6-7-8-7z\" transform=\"translate(-2 0)\"/><circle cx=\"7.5\" cy=\"10.5\" r=\"0.6\" fill=\"currentColor\"/><circle cx=\"12\" cy=\"7.5\" r=\"0.6\" fill=\"currentColor\"/><circle cx=\"16.5\" cy=\"10.5\" r=\"0.6\" fill=\"currentColor\"/>"
        }
        IconKind::Power => "<path d=\"M12 2v10\"/><path d=\"M18.4 6.6a9 9 0 1 1-12.8 0\"/>",
        IconKind::Close => "<path d=\"M18 6 6 18\"/><path d=\"m6 6 12 12\"/>",
        IconKind::Plus => "<path d=\"M12 5v14\"/><path d=\"M5 12h14\"/>",
        IconKind::Trash => {
            "<path d=\"M3 6h18\"/><path d=\"M8 6V4h8v2\"/><path d=\"M19 6l-1 14H6L5 6\"/><path d=\"M10 11v6\"/><path d=\"M14 11v6\"/>"
        }
        IconKind::ChevronUp => "<path d=\"m18 15-6-6-6 6\"/>",
        IconKind::ChevronDown => "<path d=\"m6 9 6 6 6-6\"/>",
        IconKind::ChevronRight => "<path d=\"m9 18 6-6-6-6\"/>",
        IconKind::ArrowUp => "<path d=\"M12 19V5\"/><path d=\"m5 12 7-7 7 7\"/>",
        IconKind::ArrowDown => "<path d=\"M12 5v14\"/><path d=\"m19 12-7 7-7-7\"/>",
        IconKind::Activity => "<path d=\"M22 12h-4l-3 9L9 3l-3 9H2\"/>",
        IconKind::Blocks => {
            "<rect x=\"3\" y=\"3\" width=\"8\" height=\"8\" rx=\"1.5\"/><rect x=\"13\" y=\"3\" width=\"8\" height=\"8\" rx=\"1.5\"/><rect x=\"3\" y=\"13\" width=\"8\" height=\"8\" rx=\"1.5\"/><path d=\"M17 13v8\"/><path d=\"M13 17h8\"/>"
        }
        IconKind::Globe => {
            "<circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M3 12h18\"/><ellipse cx=\"12\" cy=\"12\" rx=\"4\" ry=\"9\"/>"
        }
        IconKind::Shield => {
            "<path d=\"M12 3l7 3v5c0 5-3.5 8-7 10-3.5-2-7-5-7-10V6l7-3z\"/><path d=\"m9 12 2 2 4-4\"/>"
        }
        IconKind::Sun => {
            "<circle cx=\"12\" cy=\"12\" r=\"4\"/><path d=\"M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4\"/>"
        }
        IconKind::Moon => "<path d=\"M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9z\"/>",
    };
    format!("{OPEN}{body}{CLOSE}")
}

/// An icon at the default 18pt size, tinted by the inherited text color.
pub fn icon(kind: IconKind) -> Svg {
    icon_sized(kind, 18.0)
}

/// An icon at `size` points square.
pub fn icon_sized(kind: IconKind, size: f32) -> Svg {
    svg(ImageSrc::svg_markup(&markup(kind)))
        .w(px(size))
        .h(px(size))
}

/// An icon whose kind follows a binding (e.g. sun/moon appearance).
pub fn icon_bound(kind: impl Fn() -> IconKind + 'static, size: f32) -> Svg {
    svg(move || ImageSrc::svg_markup(&markup(kind())))
        .w(px(size))
        .h(px(size))
}

/// The `svg` element type `icon` returns.
pub type Svg = nsh_core::element::Svg;
