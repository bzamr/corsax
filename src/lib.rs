use nsh_base::theme;
use nsh_core::element::desktop::window as app_window;
use nsh_core::prelude::*;

/// Required by `nsh` for crates listed in `nsh.json` "rust".
#[native_module("corsax/native")]
fn native(registry: &mut Registry) {
    registry.register::<Root>();
}

#[component]
pub fn Root() -> impl IntoElement {
    // One declaration everywhere: off the desktops `window()` shows its
    // content in the app's one surface.
    app_window().id("main").content(move || {
        view()
            .flex_1()
            .p_safe_area()
            .items_center()
            .justify_center()
            .bg(move || theme().background)
            .text_color(move || theme().foreground)
            .child(text("Hello, World!").text_size(px(28.0)))
    })
}
