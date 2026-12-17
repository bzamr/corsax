//! The Corsax brand mark: the app icon embedded from `assets/`.

use nsh_core::element::{ImageSrc, Svg};
use nsh_core::prelude::*;

/// The app icon, embedded at build time so the UI needs no runtime assets.
const CORSAX_MARK: &str = include_str!("../../assets/corsax.svg");

/// The Corsax mark at `size` points square.
pub fn mark(size: f32) -> Svg {
    svg(ImageSrc::svg_markup(CORSAX_MARK))
        .w(px(size))
        .h(px(size))
}
