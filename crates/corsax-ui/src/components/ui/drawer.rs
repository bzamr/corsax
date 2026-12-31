use std::rc::Rc;
use std::sync::Arc;

use nsh_base::theme;
use nsh_core::{AccessibilityActionDef, AccessibilityValue, prelude::*};

use crate::theme::radius;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrawerDetent {
    Half,
    Full,
}

pub fn drawer<Header, Content>(
    detent: impl Fn() -> DrawerDetent + Clone + 'static,
    on_detent_change: impl Fn(DrawerDetent) + 'static,
    header: impl Fn() -> Header + 'static,
    content: impl Fn() -> Content + 'static,
) -> impl IntoElement
where
    Header: IntoElement + 'static,
    Content: IntoElement + 'static,
{
    let detent_for_layout = detent.clone();
    let on_detent_change = Rc::new(move |next| {
        if !reduce_motion() {
            animate_layout(nsh_core::LayoutAnimation::SPRING);
        }
        on_detent_change(next);
    });
    let drag_offset = animated_value(0.0);

    on_back_press(|| true);

    view()
        .absolute()
        .inset_0()
        .flex_col()
        .justify_end()
        .pointer_events(PointerEvents::BoxNone)
        .child(
            view()
                .relative()
                .min_h_0()
                .h(move || {
                    relative(match detent_for_layout() {
                        DrawerDetent::Half => 0.26,
                        DrawerDetent::Full => 1.0,
                    })
                })
                .shadow_lg()
                .bind_motion(&motion().entering(MotionPreset::SlideInUp))
                .test_id("drawer-panel")
                .child(
                    drawer_surface()
                        .flex_1()
                        .min_h_0()
                        .child({
                            let detent_for_drag = detent.clone();
                            let detent_for_grabber = detent;
                            let change_for_pan = Rc::clone(&on_detent_change);
                            let change_for_grabber = Rc::clone(&on_detent_change);
                            let drag_offset_for_end = drag_offset;
                            view()
                                .flex_col()
                                .pan_values(None, Some(&drag_offset))
                                .on_pan_end(move |event: &PanEvent| {
                                    let current = detent_for_drag();
                                    let next = if event.cancelled {
                                        current
                                    } else {
                                        settle_detent(
                                            current,
                                            event.value_y.unwrap_or(0.0),
                                            event.velocity_y,
                                            window().height.0,
                                        )
                                    };
                                    drag_offset_for_end.set(0.0);
                                    change_for_pan(next);
                                })
                                .test_id("drawer-pan-area")
                                .child(drawer_grabber(detent_for_grabber, move |next| {
                                    change_for_grabber(next)
                                }))
                                .child(header())
                        })
                        .child(content()),
                ),
        )
}

fn drawer_grabber<Change>(
    detent: impl Fn() -> DrawerDetent + Clone + 'static,
    on_detent_change: Change,
) -> View
where
    Change: Fn(DrawerDetent) + Clone + 'static,
{
    let detent_for_value = detent.clone();
    let detent_for_action = detent.clone();
    let detent_for_press = detent;
    let change_for_action = on_detent_change.clone();
    let change_for_press = on_detent_change;

    view()
        .w_full()
        .py(px(12.0))
        .items_center()
        .accessible(true)
        .role(AccessibilityRole::Adjustable)
        .label("Resize drawer")
        .accessibility_value(move || {
            let current = detent_for_value();
            let now = match current {
                DrawerDetent::Half => 50.0,
                DrawerDetent::Full => 90.0,
            };
            Some(AccessibilityValue {
                min: Some(50.0),
                max: Some(90.0),
                now: Some(now),
                text: Some(Arc::from(current.label())),
                ..AccessibilityValue::default()
            })
        })
        .accessibility_actions(vec![
            AccessibilityActionDef {
                name: "increment".into(),
                label: None,
            },
            AccessibilityActionDef {
                name: "decrement".into(),
                label: None,
            },
        ])
        .on_accessibility_action(move |name: &str| {
            let current = detent_for_action();
            let next = match (current, name) {
                (DrawerDetent::Half, "increment") => DrawerDetent::Full,
                (DrawerDetent::Full, "decrement") => DrawerDetent::Half,
                _ => current,
            };
            change_for_action(next);
        })
        .on_press(move || {
            let next = match detent_for_press() {
                DrawerDetent::Half => DrawerDetent::Full,
                DrawerDetent::Full => DrawerDetent::Half,
            };
            change_for_press(next);
        })
        .child(
            view()
                .w(px(32.0))
                .h(px(4.0))
                .rounded_full()
                .bg(move || theme().muted_foreground),
        )
}

impl DrawerDetent {
    fn label(self) -> &'static str {
        match self {
            Self::Half => "21%",
            Self::Full => "90%",
        }
    }
}

fn settle_detent(
    current: DrawerDetent,
    offset: f32,
    velocity: f32,
    screen_height: f32,
) -> DrawerDetent {
    let screen_height = screen_height.max(1.0);
    let threshold = screen_height * 0.2;
    match current {
        DrawerDetent::Full if velocity >= 500.0 || offset >= threshold => DrawerDetent::Half,
        DrawerDetent::Full => DrawerDetent::Full,
        DrawerDetent::Half if velocity <= -500.0 || offset <= -threshold => DrawerDetent::Full,
        DrawerDetent::Half => DrawerDetent::Half,
    }
}

fn drawer_surface() -> View {
    view()
        .flex_col()
        .bg(move || theme().popover)
        .text_color(move || theme().popover_foreground)
        .border_1()
        .border_color(move || theme().border)
        .rounded_t(radius("radius-sheet", 16.0))
}
