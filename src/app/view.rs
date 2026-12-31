//! Main app shell: top bar, routed page, and bottom navigation.

use nsh_base::theme;
use nsh_core::prelude::*;

use super::navigation::{Route, tab_route};
use super::{about, logs, main, settings};
use crate::store::AppStore;

pub(crate) fn app_shell(store: AppStore) -> impl IntoElement {
    let route = signal(Route::Main);
    let page = view()
        .relative()
        .flex_1()
        .min_h_0()
        .flex_col()
        .child(when(
            move || route.get() == Route::Main,
            move || main::main_view(store),
        ))
        .child(when(
            move || route.get() == Route::Logs,
            move || logs::logs_view(store),
        ))
        .child(when(
            move || route.get() == Route::Settings,
            move || settings::settings_view(store, route),
        ))
        .child(when(
            move || route.get() == Route::About,
            move || about::about_view(store, route),
        ));

    view()
        .flex_col()
        .w_full()
        .h_full()
        .bg(move || theme().background)
        .text_color(move || theme().foreground)
        .p_safe_area()
        .child(corsax_ui::top_bar(
            "CORSAX",
            crate::platform::is_android(),
            !crate::platform::is_android(),
            move || store.execute_window_close(),
        ))
        .child(page)
        .child(corsax_ui::bottom_nav(
            move || route.get().tab(),
            move || store.notice().is_some(),
            move |tab| route.set(tab_route(tab)),
        ))
}
