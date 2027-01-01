use std::rc::Rc;

use nsh_base::{SelectEntry, SelectEvent, SelectItem, select, theme};
use nsh_core::prelude::*;

use super::icon::{IconName, icon};
use crate::theme::{
    font_size, on_surface_variant, outline_variant, radius, surface_container,
    surface_container_high,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectOption {
    pub value: SharedString,
    pub title: SharedString,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectSize {
    Sm,
    Md,
    MdMono,
    Scope,
}

#[derive(Clone, Copy)]
struct Metrics {
    height: f32,
    radius_name: &'static str,
    radius_fallback: f32,
    label_token: &'static str,
    label_fallback: f32,
    icon_size: f32,
    chevron_size: f32,
    pl: f32,
    pr: f32,
    gap: f32,
    check_size: f32,
    item_class: &'static str,
    overlay_icons: bool,
    surface_high: bool,
}

const ITEM_CLASS_MD: &str = "group mt-[2px] rounded-[4px] px-3 py-2 transition-colors duration-150 text-on-surface-variant focus:bg-surface-container-high/60 focus:text-on-surface selected:bg-surface-container-high selected:text-primary selected:focus:bg-surface-container-high selected:focus:text-primary disabled:opacity-50";
const ITEM_CLASS_SM: &str = "group mt-[2px] rounded-[2px] px-3 py-1.5 transition-colors duration-150 text-on-surface-variant focus:bg-surface-container-high/60 focus:text-on-surface selected:bg-surface-container-high selected:text-primary selected:focus:bg-surface-container-high selected:focus:text-primary disabled:opacity-50";

impl SelectSize {
    const fn monospace(self) -> bool {
        matches!(self, Self::MdMono)
    }

    const fn metrics(self) -> Metrics {
        match self {
            Self::Md | Self::MdMono => Metrics {
                height: 40.0,
                radius_name: "radius",
                radius_fallback: 8.0,
                label_token: "text-label-lg",
                label_fallback: 14.0,
                icon_size: 18.0,
                chevron_size: 18.0,
                pl: 14.0,
                pr: 14.0,
                gap: 8.0,
                check_size: 16.0,
                item_class: ITEM_CLASS_MD,
                overlay_icons: false,
                surface_high: false,
            },
            Self::Scope => Metrics {
                height: 40.0,
                radius_name: "radius",
                radius_fallback: 8.0,
                label_token: "text-label-lg",
                label_fallback: 14.0,
                icon_size: 18.0,
                chevron_size: 18.0,
                pl: 40.0,
                pr: 40.0,
                gap: 0.0,
                check_size: 16.0,
                item_class: ITEM_CLASS_MD,
                overlay_icons: true,
                surface_high: true,
            },
            Self::Sm => Metrics {
                height: 32.0,
                radius_name: "radius-icon",
                radius_fallback: 6.0,
                label_token: "text-label-md",
                label_fallback: 12.0,
                icon_size: 18.0,
                chevron_size: 16.0,
                pl: 12.0,
                pr: 10.0,
                gap: 8.0,
                check_size: 15.0,
                item_class: ITEM_CLASS_SM,
                overlay_icons: false,
                surface_high: false,
            },
        }
    }
}

pub fn select_field(
    items: impl Fn() -> Vec<SelectOption> + 'static,
    value: impl Fn() -> Option<SharedString> + 'static,
    accessibility_label: impl IntoReactive<SharedString>,
    disabled: impl Fn() -> bool + 'static,
    size: SelectSize,
    leading_icon: Option<IconName>,
    on_change: impl Fn(&Option<SharedString>) + 'static,
) -> impl IntoElement {
    let accessibility_label = accessibility_label.into_reactive().map(Some);
    let metrics = size.metrics();
    let monospace = size.monospace();
    let items: Rc<dyn Fn() -> Vec<SelectOption>> = Rc::new(items);
    let value: Rc<dyn Fn() -> Option<SharedString>> = Rc::new(value);
    let open = signal(false);

    let title_items = items.clone();
    let title_value = value.clone();
    let title = move || {
        title_value()
            .and_then(|selected| {
                title_items()
                    .into_iter()
                    .find(|option| option.value == selected)
                    .map(|option| option.title)
            })
            .unwrap_or_default()
    };

    let control_icon_class = move || {
        Some(SharedString::from(if open.get() {
            "text-primary"
        } else {
            "text-on-surface-variant group-focus-visible:text-primary"
        }))
    };

    let mut trigger = view()
        .h(px(metrics.height))
        .w_full()
        .flex_row()
        .items_center()
        .justify_between()
        .gap(px(metrics.gap))
        .pl(px(metrics.pl))
        .pr(px(metrics.pr))
        .rounded(radius(metrics.radius_name, metrics.radius_fallback))
        .border_1()
        .border_color(move || {
            if open.get() {
                theme().primary
            } else {
                outline_variant()
            }
        })
        .bg(move || {
            if metrics.surface_high {
                surface_container_high()
            } else {
                surface_container()
            }
        })
        .app_class("group")
        .transition_colors()
        .duration(150.0)
        .hover(move |s| {
            s.border_color(move || {
                if open.get() {
                    theme().primary
                } else {
                    on_surface_variant()
                }
            })
        })
        .focus_visible(|s| {
            s.border_color(move || theme().primary)
                .outline(px(2.0))
                .outline_color(move || theme().ring.opacity(0.4))
        })
        .style_when(
            move || open.get(),
            |s| {
                s.outline(px(2.0))
                    .outline_color(move || theme().ring.opacity(0.4))
            },
        )
        .disabled_style(|s| s.opacity(0.5));

    if metrics.overlay_icons {
        trigger = trigger.relative();
    }

    if let Some(name) = leading_icon {
        let leading = view()
            .app_class(control_icon_class)
            .child(icon(name, metrics.icon_size));
        let leading = if metrics.overlay_icons {
            leading
                .absolute()
                .left(px(14.0))
                .top(px(0.0))
                .bottom(px(0.0))
                .items_center()
                .justify_center()
        } else {
            leading
        };
        trigger = trigger.child(leading);
    }

    let title_text = text(title)
        .text_size(font_size(metrics.label_token, metrics.label_fallback))
        .text_color(move || theme().foreground)
        .flex_auto()
        .min_w(px(0.0));
    let title_text = if monospace {
        title_text.font_family(crate::theme::mono_font())
    } else {
        title_text
    };
    let chevron = view().app_class(control_icon_class).child(
        when(
            move || open.get(),
            move || icon(IconName::ChevronUp, metrics.chevron_size),
        )
        .otherwise(move || icon(IconName::ChevronDown, metrics.chevron_size)),
    );
    let chevron = if metrics.overlay_icons {
        chevron
            .absolute()
            .right(px(14.0))
            .top(px(0.0))
            .bottom(px(0.0))
            .items_center()
            .justify_center()
    } else {
        chevron
    };
    let trigger = trigger.child(title_text).child(chevron);

    let entry_items = items;
    let entry_value = value;

    select()
        .items(move || {
            entry_items()
                .into_iter()
                .map(|item| SelectItem::new(item.value, item.title))
                .collect::<Vec<_>>()
        })
        .value(move || entry_value())
        .disabled(disabled)
        .on_change(on_change)
        .on_open_change(move |event: &SelectEvent| {
            if let SelectEvent::OpenChange(next, _) = event {
                open.set(*next);
            }
        })
        .accessibility_label(accessibility_label)
        .offset(px(6.0))
        .popup_style(move |s| {
            s.p_1()
                .rounded(radius(metrics.radius_name, metrics.radius_fallback))
                .border_1()
                .border_color(outline_variant)
                .bg(surface_container)
                .shadow_lg()
        })
        .item_class(metrics.item_class)
        .render_item(move |item: &SelectEntry| {
            let item_title = text(item.title.clone())
                .text_size(font_size("text-label-md", 12.0))
                .flex_auto()
                .min_w(px(0.0));
            let item_title = if monospace {
                item_title.font_family(crate::theme::mono_font())
            } else {
                item_title
            };
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .w_full()
                .gap(px(8.0))
                .child(item_title)
                .child(
                    view()
                        .app_class("opacity-0 group-selected:opacity-100")
                        .child(icon(IconName::Check, metrics.check_size)),
                )
        })
        .trigger(trigger)
}
