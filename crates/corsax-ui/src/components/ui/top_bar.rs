use nsh_base::theme;
use nsh_core::prelude::*;

use super::button::icon_button;
use super::icon::IconName;

pub fn top_bar(
    title: impl IntoReactive<SharedString>,
    center_title: bool,
    show_close: bool,
    on_close: impl Fn() + 'static,
) -> impl IntoElement {
    let title = title.into_reactive();
    let left_title = title.clone();
    let centered_title = title;
    let on_close = std::rc::Rc::new(on_close);
    view()
        .window_drag(true)
        .h(px(48.0))
        .w_full()
        .flex_row()
        .items_center()
        .justify_between()
        .px(px(16.0))
        .bg(move || theme().background)
        .child(when(move || center_title, || view().size(px(32.0))))
        .child(when(
            move || !center_title,
            move || {
                text(left_title.clone())
                    .window_drag(false)
                    .text_size(crate::theme::font_size("text-headline-sm", 18.0))
                    .font_family("system-ui")
                    .font_weight(FontWeight::BOLD)
                    .text_color(move || theme().foreground)
            },
        ))
        .child(when(
            move || center_title,
            move || {
                view().flex_1().items_center().justify_center().child(
                    text(centered_title.clone())
                        .window_drag(false)
                        .text_size(crate::theme::font_size("text-headline-sm", 18.0))
                        .font_family("system-ui")
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || theme().foreground),
                )
            },
        ))
        .child(when(move || center_title, || view().size(px(32.0))))
        .child(when(
            move || show_close,
            move || {
                let on_close = on_close.clone();
                icon_button(
                    IconName::X,
                    "Close window",
                    || false,
                    || false,
                    move || on_close(),
                )
            },
        ))
}
