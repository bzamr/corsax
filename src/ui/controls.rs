//! The app's styled controls: each wraps its `nsh/base` counterpart once
//! and owns the look (tokens, states, motion). Features compose these
//! and layout primitives only; a new look is a new variant here.

use nsh_base::{
    ButtonElement, Input, SelectEntry, SelectItem, SheetElement, SliderValue, SwitchElement,
    TabElement, TabsElement, button, input, select, sheet, slider, switch, tab, tabs, theme,
};
use nsh_core::prelude::*;

use super::icons::{IconKind, icon};
use super::motion::{FAST_MS, STANDARD_MS};
use super::theme;

/// Button meaning, not color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ButtonVariant {
    /// The principal action of a surface.
    Primary,
    /// A quiet bordered action.
    Secondary,
    /// Borderless, for toolbars and trailing actions.
    Ghost,
    /// Destructive commitment.
    Danger,
}

/// Foreground token binding for a button variant's content.
fn button_foreground(variant: ButtonVariant) -> impl Fn() -> AdaptiveColor + Clone {
    move || match variant {
        ButtonVariant::Primary => theme().primary_foreground,
        ButtonVariant::Danger => theme::destructive_foreground(),
        ButtonVariant::Secondary => theme().secondary_foreground,
        ButtonVariant::Ghost => theme().foreground,
    }
}

/// The shared styled shell (states, motion, variant fill) with no
/// content; `ui_button` and `remove_hop_button` add their children.
fn styled_button(variant: ButtonVariant, on_press: impl Fn() + 'static) -> ButtonElement {
    let mut el = button()
        .on_press(on_press)
        .h(px(32.0))
        .px_3()
        .flex_row()
        .items_center()
        .justify_center()
        .gap_2()
        .rounded(move || theme().radius)
        .transition_colors()
        .duration(STANDARD_MS)
        .active(|s| s.opacity(0.82))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.45));
    el = match variant {
        ButtonVariant::Primary => el.bg(move || theme().primary).hover(|s| {
            s.bg(move || {
                theme()
                    .color("primary-hover")
                    .unwrap_or_else(|| theme().primary)
            })
        }),
        ButtonVariant::Secondary => el
            .bg(move || theme().secondary)
            .border_1()
            .border_color(move || theme().input)
            .hover(|s| s.bg(move || theme().accent)),
        ButtonVariant::Ghost => el
            .bg(AdaptiveColor::TRANSPARENT)
            .hover(|s| s.bg(move || theme().accent)),
        ButtonVariant::Danger => el.bg(move || theme().destructive).hover(|s| s.opacity(0.9)),
    };
    el
}

/// A styled `nsh/base` button: `label` may be text, a signal, or a
/// closure returning either. Callers add only layout and state
/// (`.flex_1()`, `.disabled(..)`, `.test_id(..)`), never look.
pub fn ui_button(
    label: impl IntoReactive<SharedString>,
    variant: ButtonVariant,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    styled_button(variant, on_press)
        .child(text(label).text_sm().text_color(button_foreground(variant)))
}

/// The principal commit button.
pub fn primary_button(
    label: impl IntoReactive<SharedString>,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    ui_button(label, ButtonVariant::Primary, on_press)
}

/// A quiet bordered button.
pub fn secondary_button(
    label: impl IntoReactive<SharedString>,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    ui_button(label, ButtonVariant::Secondary, on_press)
}

/// The per-hop remove button: trash icon plus visible "Remove" in the
/// danger variant. `name` is a binding accessible name that identifies
/// the hop (e.g. "Remove hop geph5 (1)"), so repeated remove buttons stay
/// distinguishable to keyboard and screen-reader users and tests can
/// target one hop by name; presses report through `on_press`.
pub fn remove_hop_button(
    name: impl Fn() -> SharedString + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    let foreground = button_foreground(ButtonVariant::Danger);
    styled_button(ButtonVariant::Danger, on_press)
        .accessibility_label(move || Some(name()))
        .child(
            view()
                .text_color(foreground.clone())
                .child(icon(IconKind::Trash)),
        )
        .child(text("Remove").text_sm().text_color(foreground))
}

/// A borderless toolbar button.
pub fn ghost_button(
    label: impl IntoReactive<SharedString>,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    ui_button(label, ButtonVariant::Ghost, on_press)
}

/// An icon-only ghost button with its accessible name (always required).
pub fn icon_button(
    name: &'static str,
    kind: IconKind,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    icon_button_named(move || SharedString::from(name), kind, on_press)
}

/// An icon-only ghost button whose accessible name is a binding (for
/// repeated per-item actions, e.g. "Remove hop geph5 (1)" on each chip in
/// the hop strip).
pub fn icon_button_named(
    name: impl Fn() -> SharedString + 'static,
    kind: IconKind,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    button()
        .accessibility_label(move || Some(name()))
        .on_press(on_press)
        .w(px(32.0))
        .h(px(32.0))
        .items_center()
        .justify_center()
        .rounded(move || theme().radius)
        .text_color(move || theme().foreground)
        .hover(|s| s.bg(move || theme().accent))
        .active(|s| s.opacity(0.8))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.45))
        .transition_colors()
        .duration(FAST_MS)
        .child(icon(kind))
}

/// An icon-only ghost button whose icon follows a binding.
pub fn icon_button_bound(
    name: &'static str,
    kind: impl Fn() -> IconKind + Clone + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    button()
        .accessibility_label(name)
        .on_press(on_press)
        .w(px(32.0))
        .h(px(32.0))
        .items_center()
        .justify_center()
        .rounded(move || theme().radius)
        .text_color(move || theme().foreground)
        .hover(|s| s.bg(move || theme().accent))
        .active(|s| s.opacity(0.8))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.45))
        .transition_colors()
        .duration(FAST_MS)
        .child(super::icons::icon_bound(kind, 18.0))
}

/// A ghost button with a leading icon and a text label.
pub fn labeled_icon_button(
    kind: IconKind,
    label: &'static str,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    button()
        .accessibility_label(label)
        .on_press(on_press)
        .h(px(32.0))
        .px_2()
        .flex_row()
        .items_center()
        .justify_center()
        .gap_1()
        .rounded(move || theme().radius)
        .text_color(move || theme().foreground)
        .hover(|s| s.bg(move || theme().accent))
        .active(|s| s.opacity(0.8))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.45))
        .transition_colors()
        .duration(FAST_MS)
        .child(icon(kind))
        .child(text(label).text_sm())
}

/// A one-line text field bound through `get`/`set` closures (the store
/// stays the owner; the field only mirrors it).
pub fn bound_field(
    placeholder: &'static str,
    get: impl Fn() -> String + 'static,
    set: impl Fn(&str) + 'static,
) -> Input {
    input()
        .value(get)
        .on_change(set)
        .placeholder(placeholder)
        .placeholder_color(move || color(theme().muted_foreground))
        .caret_color(move || color(theme().primary))
        .h(px(32.0))
        .px_3()
        .text_sm()
        .rounded(move || theme().radius)
        .border_1()
        .border_color(move || theme().input)
        .bg(move || theme().card)
        .focus(|s| s.border_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.5))
}

/// A multi-line variant of `bound_field` for JSON config editing.
pub fn bound_text_area(
    placeholder: &'static str,
    get: impl Fn() -> String + 'static,
    set: impl Fn(&str) + 'static,
) -> Input {
    bound_field(placeholder, get, set)
        .multiline(true)
        .h(px(72.0))
        .py_2()
}

/// A labelled field column: label above the control, optional hint below.
pub fn field(label: SharedString, hint: &'static str, control: impl IntoElement) -> View {
    let mut column = view()
        .gap_1()
        .child(
            text(label)
                .text_sm()
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || theme().foreground),
        )
        .child(control);
    if !hint.is_empty() {
        column = column.child(
            text(hint.to_owned())
                .text_sm()
                .text_color(move || theme().muted_foreground),
        );
    }
    column
}

/// A `Select` with a styled trigger, popup, and rows. `value` is the
/// chosen item's value; the trigger shows its title.
pub fn select_field(
    label: &'static str,
    items: Vec<SelectItem>,
    value: Memo<Option<SharedString>>,
    on_change: impl Fn(&Option<SharedString>) + Clone + 'static,
) -> View {
    let trigger_items = items.clone();
    let trigger_value = value;
    view()
        .gap_1()
        .child(
            text(label)
                .text_sm()
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || theme().foreground),
        )
        .child(
            select()
                .items(items)
                .value(move || trigger_value.get())
                .on_change(on_change)
                .accessibility_label(label)
                .offset(px(4.0))
                .popup_style(|s| {
                    s.p_1()
                        .rounded(move || theme().radius)
                        .border_1()
                        .border_color(move || theme().border)
                        .bg(move || theme().popover)
                        .shadow_md()
                })
                .item_class(
                    "rounded-md px-2 py-1.5 focus:bg-accent selected:font-medium disabled:opacity-50",
                )
                .render_item(|entry: &SelectEntry| {
                    text(entry.title.clone())
                        .text_sm()
                        .text_color(move || theme().popover_foreground)
                })
                .trigger(
                    view()
                        .h(px(32.0))
                        .px_3()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .rounded(move || theme().radius)
                        .border_1()
                        .border_color(move || theme().input)
                        .bg(move || theme().card)
                        .child(
                            text(move || {
                                let chosen = trigger_value.get();
                                trigger_items
                                    .iter()
                                    .find(|item| Some(&item.value) == chosen.as_ref())
                                    .map_or_else(
                                        || SharedString::from("Choose…"),
                                        |item| item.title.clone(),
                                    )
                            })
                            .text_sm()
                            .text_color(move || theme().foreground)
                            .number_of_lines(1),
                        )
                        .child(icon(IconKind::ChevronDown)),
                ),
        )
}

/// A segmented control wrapping `Tabs`: the native indicator springs
/// between segments. `selected` is the chosen index as a memo.
pub fn segmented_control(
    label: &'static str,
    titles: &[&'static str],
    selected: Memo<usize>,
    on_select: impl Fn(usize) + Clone + 'static,
) -> TabsElement {
    let mut el = tabs()
        .accessibility_label(label)
        .flex_row()
        .gap_1()
        .p_1()
        .rounded(move || theme().radius)
        .bg(move || theme().muted)
        .indicator_style(|s| {
            s.top_1()
                .bottom_1()
                .rounded_md()
                .bg(move || theme().background)
                .shadow_sm()
        });
    for (index, title) in titles.iter().enumerate() {
        let picked = on_select.clone();
        let title_text = text(*title).text_sm();
        let tab_el: TabElement = tab()
            .selected(move || selected.get() == index)
            .on_press(move || picked(index))
            .px_3()
            .py_1()
            .rounded_md()
            .text_color(move || {
                if selected.get() == index {
                    theme().foreground
                } else {
                    theme().muted_foreground
                }
            })
            .hover(|s| s.opacity(0.85))
            .active(|s| s.opacity(0.7))
            .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
            .transition_colors()
            .duration(FAST_MS)
            .child(title_text);
        el = el.child(tab_el);
    }
    el
}

/// Converts a slider's `f64` to the app's `f32` radius, saturating
/// non-finite values to 0 (the slider range is finite by construction).
#[expect(
    clippy::cast_possible_truncation,
    reason = "slider values are clamped to the theme radius range before this conversion"
)]
fn slider_to_f32(raw: f64) -> f32 {
    if raw.is_finite() { raw as f32 } else { 0.0 }
}

/// A styled radius-style slider: track, filled range, and thumb parts
/// all drawn here. `value` is the app-owned memo; changes report back.
pub fn slider_field(
    label: &'static str,
    value: Memo<f32>,
    min: f64,
    max: f64,
    step: f64,
    on_change: impl Fn(f32) + Clone + 'static,
) -> View {
    view()
        .gap_1()
        .child(
            text(label)
                .text_sm()
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || theme().foreground),
        )
        .child(
            slider()
                .value(move || SliderValue::Single(f64::from(value.get())))
                .min(min)
                .max(max)
                .step(step)
                .accessibility_label(label)
                .track_style(|s| s.h(px(24.0)).justify_center())
                .indicator_style(|s| s.h(px(6.0)).rounded_full().bg(move || theme().muted))
                .range_style(|s| s.rounded_full().bg(move || theme().primary))
                .thumb_style(|s| {
                    s.size(px(18.0))
                        .rounded_full()
                        .bg(move || theme().background)
                        .border_1()
                        .border_color(move || theme().primary)
                        .shadow_sm()
                })
                .on_change(move |next: &SliderValue| {
                    if let SliderValue::Single(raw) = next {
                        on_change(slider_to_f32(*raw));
                    }
                }),
        )
}

/// The hero power button: a large tactile circle whose fill follows the
/// connection tone. Its accessible name stays "Power" in every state so
/// keyboard and test selectors never move; the state word sits under it.
pub fn power_button(
    tone: impl Fn() -> BadgeVariant + Clone + 'static,
    disabled: impl Fn() -> bool + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    let bg_tone = tone.clone();
    let fg_tone = tone.clone();
    button()
        .accessibility_label("Power")
        .disabled(disabled)
        .on_press(on_press)
        .w(px(112.0))
        .h(px(112.0))
        .rounded_full()
        .items_center()
        .justify_center()
        .border_2()
        .border_color(move || badge_colors(tone()).0)
        .bg(move || badge_colors(bg_tone()).0)
        .text_color(move || badge_colors(fg_tone()).1)
        .transition_colors()
        .duration(super::motion::SLOW_MS)
        .hover(|s| s.opacity(0.92))
        .active(|s| s.opacity(0.8))
        .focus_visible(|s| s.outline(px(3.0)).outline_color(move || theme().ring))
        .disabled_style(|s| s.opacity(0.55))
        .child(super::icons::icon_sized(IconKind::Power, 40.0))
}

/// A labelled switch row (track and thumb styled here, motion included).
/// `disabled` greys the row and blocks activation (an in-flight or
/// unavailable setting), while `checked` keeps showing the confirmed
/// value.
pub fn switch_row(
    label: SharedString,
    checked: impl Fn() -> bool + 'static,
    disabled: impl Fn() -> bool + 'static,
    on_change: impl Fn(bool) + Clone + 'static,
) -> SwitchElement {
    switch()
        .checked(checked)
        .disabled(disabled)
        .disabled_style(|s| s.opacity(0.55))
        .on_change(move |next: &bool| on_change(*next))
        .accessibility_label(label.clone())
        .flex_row()
        .items_center()
        .gap_3()
        .track_style(|s| {
            s.w(px(44.0))
                .p(px(2.0))
                .rounded_full()
                .bg(move || theme().muted)
                .border_1()
                .border_color(move || theme().input)
                .transition_colors()
                .duration(FAST_MS)
                .checked(|s| {
                    s.bg(move || theme().primary)
                        .border_color(move || theme().primary)
                })
        })
        .thumb_style(|s| {
            s.size(px(20.0))
                .rounded_full()
                .bg(move || theme().background)
                .shadow_sm()
                .transition_transform()
                .duration(FAST_MS)
                .checked(|s| s.translate_x(px(20.0)))
        })
        .child(text(label).text_sm().text_color(move || theme().foreground))
}

/// A bottom sheet panel: styled backdrop and panel, a header row with
/// the title and a Close button, and `content` filling the rest. The
/// sheet is always in the tree; `open` decides when it shows.
pub fn sheet_panel(
    title: &'static str,
    open: Memo<bool>,
    on_close: impl Fn() + Clone + 'static,
    content: impl IntoElement,
) -> SheetElement {
    let close_header = on_close.clone();
    let close_event = on_close;
    sheet()
        .open(move || Some(open.get()))
        .accessibility_label(title)
        .on_open_change(move |event: &nsh_base::SheetEvent| {
            if let nsh_base::SheetEvent::OpenChange(next, _) = event
                && !*next
            {
                close_event();
            }
        })
        .backdrop_style(|s| s.bg(move || theme().foreground.opacity(0.4)))
        .popup_style(|s| {
            s.bg(move || theme().popover)
                .rounded_t(move || theme().radius)
                .shadow_lg()
        })
        .child(
            view()
                .h(px(480.0))
                .p_4()
                .gap_3()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            text(title)
                                .text_base()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().popover_foreground),
                        )
                        .child(icon_button("Close", IconKind::Close, close_header)),
                )
                .child(content),
        )
}

/// Badge meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BadgeVariant {
    /// Neutral state or classification.
    Neutral,
    /// Connected / passing.
    Success,
    /// Transitional or cautionary.
    Warning,
    /// Error.
    Danger,
    /// Informational.
    Info,
}

/// Badge colors read live from the theme, so a preset switch recolors
/// badges already on screen.
fn badge_colors(variant: BadgeVariant) -> (AdaptiveColor, AdaptiveColor) {
    match variant {
        BadgeVariant::Neutral => (theme().muted, theme().muted_foreground),
        BadgeVariant::Success => (
            theme::success(),
            theme::status_foreground("success-foreground", theme().foreground),
        ),
        BadgeVariant::Warning => (
            theme::warning(),
            theme::status_foreground("warning-foreground", theme().foreground),
        ),
        BadgeVariant::Danger => (theme().destructive, theme::destructive_foreground()),
        BadgeVariant::Info => (
            theme::info(),
            theme::status_foreground("info-foreground", theme().foreground),
        ),
    }
}

/// A short state badge: text always carries the meaning, color supports
/// it. `variant` is read in a binding, so state-driven badges recolor.
pub fn badge(
    label: impl IntoReactive<SharedString>,
    variant: impl Fn() -> BadgeVariant + Clone + 'static,
) -> View {
    let bg_variant = variant.clone();
    let fg_variant = variant;
    view()
        .px_2()
        .py(px(2.0))
        .rounded_full()
        .bg(move || badge_colors(bg_variant()).0)
        .items_center()
        .justify_center()
        .transition_colors()
        .duration(STANDARD_MS)
        .child(
            text(label)
                .text_sm()
                .text_color(move || badge_colors(fg_variant()).1)
                .number_of_lines(1),
        )
}

/// A hairline divider owned by this layer (never drawn twice by neighbors).
pub fn separator() -> View {
    view().h(px(1.0)).bg(move || theme().border)
}

/// A card surface to compose into: callers add children and layout only.
pub fn card_view() -> View {
    view()
        .rounded(move || theme().radius)
        .border_1()
        .border_color(move || theme().border)
        .bg(move || theme().card)
        .p_3()
        .gap_2()
        .transition_colors()
        .duration(STANDARD_MS)
}

/// A section heading row label.
pub fn section_header(title: &'static str) -> Text {
    text(title)
        .text_sm()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(move || theme().muted_foreground)
}

/// An empty-state block for lists with nothing to show yet.
pub fn empty_state(title: &'static str, hint: &'static str) -> View {
    view()
        .items_center()
        .gap_1()
        .p_4()
        .child(
            text(title)
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || theme().foreground),
        )
        .child(
            text(hint.to_owned())
                .text_sm()
                .text_color(move || theme().muted_foreground),
        )
}
