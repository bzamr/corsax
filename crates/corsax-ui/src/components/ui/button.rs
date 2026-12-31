use nsh_base::{button as base_button, theme};
use nsh_core::prelude::*;

use super::icon::{IconName, icon};
use crate::theme::radius;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    Default,
    Icon,
    Outline,
    Secondary,
    Ghost,
    Destructive,
    Link,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonSize {
    Default,
    Xs,
    Sm,
    Lg,
    Icon,
    IconXs,
    IconSm,
    IconLg,
}

/// The content of a button. Icon-only content requires an accessible name.
#[derive(Debug, Clone)]
pub enum ButtonContent {
    Label(Reactive<SharedString>),
    Icon {
        name: IconName,
        accessibility_label: &'static str,
    },
    LabelAndIcon {
        label: Reactive<SharedString>,
        name: IconName,
    },
}

impl ButtonContent {
    pub fn label(label: impl IntoReactive<SharedString>) -> Self {
        Self::Label(label.into_reactive())
    }

    pub fn icon(name: IconName, accessibility_label: &'static str) -> Self {
        Self::Icon {
            name,
            accessibility_label,
        }
    }

    pub fn label_and_icon(label: impl IntoReactive<SharedString>, name: IconName) -> Self {
        Self::LabelAndIcon {
            label: label.into_reactive(),
            name,
        }
    }

    fn accessibility_label(&self) -> Option<&'static str> {
        match self {
            Self::Icon {
                accessibility_label,
                ..
            } => Some(*accessibility_label),
            _ => None,
        }
    }

    fn is_icon(&self) -> bool {
        matches!(self, Self::Icon { .. })
    }
}

#[derive(Debug, Clone, Copy)]
struct ButtonMetrics {
    frame: f32,
    horizontal: f32,
    icon: f32,
    radius_name: &'static str,
    radius_fallback: f32,
    extra_small: bool,
}

impl ButtonSize {
    fn metrics(self, icon_only: bool) -> ButtonMetrics {
        let (frame, horizontal, icon_size, radius_name, radius_fallback, extra_small) = match self {
            Self::Default | Self::Icon => (32.0, 10.0, 24.0, "radius", 8.0, false),
            Self::Xs | Self::IconXs => (24.0, 8.0, 12.0, "radius-icon", 6.0, true),
            Self::Sm | Self::IconSm => (28.0, 10.0, 14.0, "radius", 8.0, false),
            Self::Lg | Self::IconLg => (36.0, 10.0, 24.0, "radius", 8.0, false),
        };
        ButtonMetrics {
            frame,
            horizontal: if icon_only { 0.0 } else { horizontal },
            icon: icon_size,
            radius_name,
            radius_fallback,
            extra_small,
        }
    }
}

impl ButtonVariant {
    fn background(self) -> AdaptiveColor {
        match self {
            Self::Default => theme().primary,
            Self::Icon => theme().muted.opacity(0.0),
            Self::Outline => crate::theme::surface_container(),
            Self::Secondary => theme().secondary,
            Self::Ghost | Self::Link => theme().muted.opacity(0.0),
            Self::Destructive => crate::theme::destructive_container(),
        }
    }

    fn foreground(self) -> AdaptiveColor {
        match self {
            Self::Default => theme().primary_foreground,
            Self::Icon | Self::Ghost => theme().muted_foreground,
            Self::Outline => theme().foreground,
            Self::Secondary => theme().secondary_foreground,
            Self::Destructive => crate::theme::on_destructive_container(),
            Self::Link => theme().primary,
        }
    }

    fn hover_background(self) -> AdaptiveColor {
        match self {
            Self::Default => theme().primary.opacity(0.8),
            Self::Icon => theme().muted.opacity(0.0),
            Self::Outline => crate::theme::surface_container_high(),
            Self::Secondary => theme().muted,
            Self::Ghost | Self::Link => theme().accent,
            Self::Destructive => theme().destructive.opacity(0.2),
        }
    }

    fn has_border(self) -> bool {
        matches!(self, Self::Outline | Self::Destructive)
    }

    fn border_color(self) -> AdaptiveColor {
        match self {
            Self::Outline | Self::Destructive => crate::theme::outline_variant(),
            _ => theme().muted.opacity(0.0),
        }
    }
}

fn button_label(
    label: Reactive<SharedString>,
    variant: ButtonVariant,
    extra_small: bool,
) -> impl IntoElement {
    let label = text(label);
    let label = if extra_small {
        label.text_xs()
    } else {
        label.text_sm()
    };
    if variant == ButtonVariant::Link {
        label.underline()
    } else {
        label
    }
}

fn effective_variant(icon_only: bool, variant: ButtonVariant) -> ButtonVariant {
    if icon_only {
        ButtonVariant::Icon
    } else {
        variant
    }
}

/// Builds a labeled, icon+label, or accessible icon-only button.
pub fn button(
    content: ButtonContent,
    variant: ButtonVariant,
    size: ButtonSize,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button_with_state(content, variant, size, || false, disabled, on_press, false)
}

/// Builds a button that fills its container's width, for stacked or grid actions.
pub fn block_button(
    content: ButtonContent,
    variant: ButtonVariant,
    size: ButtonSize,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button_with_state(content, variant, size, || false, disabled, on_press, true)
}

fn button_with_state(
    content: ButtonContent,
    variant: ButtonVariant,
    size: ButtonSize,
    selected: impl Fn() -> bool + Clone + 'static,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
    block: bool,
) -> impl IntoElement {
    let icon_only = content.is_icon();
    let variant = effective_variant(icon_only, variant);
    let accessibility_label = content.accessibility_label();
    let metrics = size.metrics(icon_only);
    let selected_color = selected.clone();
    let content = match content {
        ButtonContent::Label(label) => {
            view().child(button_label(label, variant, metrics.extra_small))
        }
        ButtonContent::Icon { name, .. } => view().child(icon(name, metrics.icon)),
        ButtonContent::LabelAndIcon { label, name } => {
            let content = view().flex_row().items_center();
            let content = if metrics.extra_small {
                content.gap_1()
            } else {
                content.gap_2()
            };
            content.child(icon(name, metrics.icon)).child(button_label(
                label,
                variant,
                metrics.extra_small,
            ))
        }
    };
    let button = base_button()
        .selected(selected)
        .selected_style(|s| {
            s.bg(move || {
                if icon_only {
                    theme().muted.opacity(0.0)
                } else {
                    theme().accent
                }
            })
        })
        .disabled(disabled)
        .on_press(move |_: &()| on_press())
        .items_center()
        .justify_center()
        .rounded(radius(metrics.radius_name, metrics.radius_fallback))
        .bg(move || variant.background())
        .text_color(move || {
            if selected_color() {
                theme().primary
            } else {
                variant.foreground()
            }
        })
        .hover(|s| {
            s.bg(move || variant.hover_background())
                .text_color(move || {
                    if variant == ButtonVariant::Icon {
                        theme().primary
                    } else {
                        variant.foreground()
                    }
                })
        })
        .active(|s| s.scale(0.97))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.5))
        .transition_colors()
        .duration(150.0)
        .child(content);
    let button = if icon_only {
        button.size(px(metrics.frame))
    } else {
        button.h(px(metrics.frame)).px(px(metrics.horizontal))
    };
    let button = if variant.has_border() {
        button
            .border_1()
            .border_color(move || variant.border_color())
    } else {
        button
    };
    let button = if block { button.w_full() } else { button };
    if let Some(label) = accessibility_label {
        button.accessibility_label(label)
    } else {
        button
    }
}

/// Builds an icon-only button with a selected state for navigation.
pub fn icon_button(
    icon_name: IconName,
    accessibility_label: &'static str,
    selected: impl Fn() -> bool + Clone + 'static,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    button_with_state(
        ButtonContent::icon(icon_name, accessibility_label),
        ButtonVariant::Icon,
        ButtonSize::Icon,
        selected,
        disabled,
        on_press,
        false,
    )
}

pub fn power_button(
    accessibility_label: impl Fn() -> SharedString + 'static,
    connected: impl Fn() -> bool + 'static,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    base_button()
        .size(px(208.0))
        .rounded_full()
        .disabled(disabled)
        .on_press(move |_: &()| on_press())
        .accessibility_label(accessibility_label)
        .items_center()
        .justify_center()
        .text_color(move || {
            if connected() {
                theme().primary
            } else {
                theme().muted_foreground
            }
        })
        .hover(|s| s.opacity(0.9))
        .active(|s| s.scale(0.97))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.5))
        .transition_colors()
        .duration(200.0)
        .child(icon(IconName::Power, 208.0))
}

pub fn value_button(
    value: impl IntoReactive<SharedString>,
    accessibility_label: &'static str,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> impl IntoElement {
    base_button()
        .h(px(24.0))
        .gap_1()
        .disabled(disabled)
        .on_press(move |_: &()| on_press())
        .accessibility_label(accessibility_label)
        .items_center()
        .rounded(radius("radius", 8.0))
        .hover(|s| s.bg(move || theme().accent))
        .active(|s| s.opacity(0.85))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.5))
        .child(
            text(value)
                .text_sm()
                .font_family(crate::theme::mono_font())
                .text_color(move || theme().foreground),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_only_content_uses_icon_variant() {
        assert_eq!(
            effective_variant(true, ButtonVariant::Ghost),
            ButtonVariant::Icon
        );
        assert_eq!(
            effective_variant(false, ButtonVariant::Ghost),
            ButtonVariant::Ghost
        );
    }
}
