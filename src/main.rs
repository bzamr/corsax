//! Runs the Rust application in a GPUI Kit window: GPUI apps embed
//! their NSH root with `nsh_platform_gpui::AppView`, drawn by GPUI on
//! every desktop OS (no OS-native GTK/AppKit/Win32 window).

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

/// The window's title.
const WINDOW_TITLE: &str = "Corsax";

/// The app id (`nsh.json` `"id"`): it names where the app keeps its data.
const APP_ID: &str = "com.example.corsax";

/// The window's default size, in points: the compact utility size the
/// shell declares for its first window.
const DEFAULT_SIZE_POINTS: (f32, f32) = (420.0, 600.0);

/// [`DEFAULT_SIZE_POINTS`] as the integer points `AppOptions::size` takes.
const DEFAULT_SIZE: (i32, i32) = (420, 600);

/// The window's minimum size, in points.
const MIN_SIZE_POINTS: (f32, f32) = (360.0, 520.0);

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn main() {
    use gpui_kit::{
        AppContext, Bounds, Focusable, TitlebarOptions, WindowBounds, WindowOptions, px, size,
    };
    use nsh_platform_gpui::{App as NshApp, AppOptions, AppView, Root};

    if let Err(err) = env_logger::try_init() {
        eprintln!("warning: logging already initialized: {err}");
    }

    // Once, before the first view: the UI sets the apps import (NSH's
    // and this crate's own `corsax/native` set).
    nsh_platform_gpui::set_ui_sets(vec![nsh_base::registry(), nsh_app_corsax::registry()]);

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
            gpui_kit::init(cx);

            // The app ends when its last window closes.
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();

            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(DEFAULT_SIZE_POINTS.0), px(DEFAULT_SIZE_POINTS.1)),
                    cx,
                ))),
                window_min_size: Some(size(px(MIN_SIZE_POINTS.0), px(MIN_SIZE_POINTS.1))),
                titlebar: Some(TitlebarOptions {
                    title: Some(WINDOW_TITLE.into()),
                    ..Default::default()
                }),
                is_resizable: true,
                // GPUI draws unfocused windows at a reduced frame rate
                // by default, which would slow the shell's animations
                // whenever another window has the keyboard.
                inactive_frame_interval: None,
                ..Default::default()
            };

            let opened = gpui_kit::open_window(options, cx, |window, cx| {
                cx.new(|cx| {
                    let view = AppView::new(
                        AppOptions {
                            // Render the root in this window, not in a
                            // separate implicit GPUI window.
                            inline_root: true,
                            app_id: APP_ID.to_owned(),
                            title: WINDOW_TITLE.to_owned(),
                            size: DEFAULT_SIZE,
                            ..AppOptions::default()
                        },
                        window,
                        cx,
                    );
                    // The host window is the app's own: it takes the
                    // view's title and chrome.
                    view.own_window(window, cx);
                    // The root carries the app's id and info, as the
                    // generated runners attach them: the id names where
                    // the app keeps its data under every host.
                    let app_info = format!(
                        "{{\"id\":\"{APP_ID}\",\"name\":\"corsax\",\"version\":\"{version}\",\"build\":1,\"development\":{development}}}",
                        version = env!("CARGO_PKG_VERSION"),
                        development = cfg!(debug_assertions),
                    );
                    view.load(NshApp::Rust(
                        Root::of::<nsh_app_corsax::App>()
                            .app_id(APP_ID)
                            .app_info_json(&app_info),
                    ));
                    view
                })
            });

            match opened {
                Ok((handle, view)) => {
                    cx.activate(true);
                    // Put the keyboard in the shell at launch.
                    let focus = view.read(cx).focus_handle(cx);
                    if let Err(err) = handle.update(cx, |_, window, cx| {
                        window.focus(&focus, cx);
                    }) {
                        log::error!("cannot focus the Corsax window: {err}");
                    }
                }
                Err(err) => {
                    log::error!("cannot open the Corsax window: {err}");
                    cx.quit();
                }
            }
        });
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
compile_error!(
    "Run this binary on macOS, Windows or Linux; use the TSX entry with nsh run for iOS and Android."
);
