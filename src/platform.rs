//! Small platform boundary for desktop tray integration and application quit.

use crate::store::AppStore;

pub(crate) const fn is_android() -> bool {
    cfg!(target_os = "android")
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use nsh_core::desktop::TrayTitleRun;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use nsh_core::element::ImageSrc;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use nsh_core::element::desktop::{MenuItem, set_tray, tray};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use nsh_core::prelude::*;

/// The transparent glyph used by the system tray icon.
///
/// NSH treats SVG icons as templates and paints them in the panel's text
/// color, so the tray glyph must not carry an opaque background.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const TRAY_ICON_SVG: &str = include_str!("../assets/tray-icon.svg");

/// Keeps the app alive when its last window is hidden or closed.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn configure() {
    nsh_core::element::desktop::set_quit_mode(nsh_core::desktop::QuitMode::Explicit);
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn configure() {}

/// Installs the native tray adapter on desktop platforms.
///
/// Android intentionally has no tray implementation here. Its future
/// background equivalent is a foreground-service notification, which can be
/// added behind this same boundary without changing the connection store.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn install_tray(store: AppStore) {
    effect(move || {
        let status = store.status();
        let connect_disabled = store.connect_disabled();
        let disconnect_disabled = store.disconnect_disabled();
        let quit_disabled = store.quit_disabled();

        let connect_store = store;
        let disconnect_store = store;
        let open_store = store;
        let quit_store = store;
        let click_store = store;
        set_tray(
            tray()
                .icon(ImageSrc::svg_markup(TRAY_ICON_SVG))
                .tooltip(format!("Corsax — {}", status.label()))
                .title([TrayTitleRun::new(status.label())])
                .menu([
                    MenuItem::new("Connect")
                        .disabled(connect_disabled)
                        .on_select(move || connect_store.request_connect()),
                    MenuItem::new("Disconnect")
                        .disabled(disconnect_disabled)
                        .on_select(move || disconnect_store.request_disconnect()),
                    MenuItem::new("Open window").on_select(move || open_store.show_window()),
                    MenuItem::new("Quit")
                        .disabled(quit_disabled)
                        .on_select(move || {
                            if quit_store.request_quit() {
                                quit();
                            }
                        }),
                ])
                .on_click(move |_| click_store.show_window()),
        );
    });
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn install_tray(_store: AppStore) {}

/// Quits only after the worker has acknowledged cleanup.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn quit() {
    nsh_core::element::desktop::quit();
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn quit() {}
