//! The minimal Corsax connection window: root component and module wiring.
//!
//! - `props.rs` — `StartupOptions`, `RootProps`, `root_with_*` builders
//! - `paths.rs` — path encoding and desktop path resolution
//! - `startup.rs` — platform startup defaults (Android/desktop)
//! - `view.rs` — connection window view rendering

use nsh_core::desktop::{
    TitleBarControls, TitleBarOptions, TitleBarStyle, WindowAttributes, WindowFrameStyle,
    WindowLevel,
};
use nsh_core::element::desktop::{OpenChange, window as app_window};
use nsh_core::prelude::*;
use serde_json::{Map, Value};

use crate::connection::WorkerOptions;
use crate::platform;
use crate::store::{AppStore, HelperOptions};

mod about;
mod drawer;
mod logs;
mod main;
mod navigation;
mod paths;
mod props;
mod settings;
mod startup;
mod view;

#[cfg(test)]
mod tests;

pub(crate) use paths::path_from_shared;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub use paths::{DesktopPaths, desktop_paths};
pub use props::{
    RootProps, StartupOptions, root_with_config, root_with_config_and_mode, root_with_mode,
    root_with_plugin, root_with_startup,
};
#[cfg(target_os = "android")]
pub(crate) use startup::apply_android_startup_defaults;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) use startup::apply_desktop_startup_defaults;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub use startup::{DesktopStartup, desktop_startup};
pub(crate) use view::app_shell;

/// The app's root component, registered by `#[native_module]` in `lib.rs`.
///
/// Without startup props on desktop, this also initializes tracing and resolves
/// managed paths and persisted state through `desktop_startup`.
#[component]
pub fn Root(props: RootProps) -> impl IntoElement {
    let plugin_path = props
        .plugin_path
        .get_untracked()
        .map(|path| path_from_shared(&path));
    let config = props
        .config_json
        .get_untracked()
        .map(|json| parse_config_json(json.as_str()));
    let mode_override = props.mode_override.get_untracked();
    #[cfg_attr(
        not(any(
            target_os = "android",
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )),
        allow(unused_mut)
    )]
    let mut mode = mode_override.unwrap_or_else(|| props.mode.get_untracked());
    let netd_socket = props
        .netd_socket
        .get_untracked()
        .map(|path| path_from_shared(&path));
    #[cfg(target_os = "linux")]
    let pkexec_program = props
        .pkexec_program
        .get_untracked()
        .map(|path| path_from_shared(&path));
    #[cfg(target_os = "linux")]
    let helper_binary = props
        .helper_binary
        .get_untracked()
        .map(|path| path_from_shared(&path));
    #[cfg(target_os = "linux")]
    let helper_user = props
        .helper_user
        .get_untracked()
        .map(|user| user.as_str().to_owned());
    #[cfg_attr(
        not(any(
            target_os = "android",
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )),
        allow(unused_mut)
    )]
    let mut state_path = props
        .state_path
        .get_untracked()
        .map(|path| path_from_shared(&path));
    #[cfg_attr(
        not(any(
            target_os = "android",
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )),
        allow(unused_mut)
    )]
    let mut settings_path = props
        .settings_path
        .get_untracked()
        .map(|path| path_from_shared(&path));
    #[cfg_attr(
        not(any(
            target_os = "android",
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )),
        allow(unused_mut)
    )]
    let mut discovery_root = props
        .discovery_root
        .get_untracked()
        .map(|path| path_from_shared(&path));
    #[cfg_attr(
        not(any(
            target_os = "android",
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )),
        allow(unused_mut)
    )]
    let mut selected_plugin_id = props
        .selected_plugin_id
        .get_untracked()
        .map(|id| id.as_str().to_owned());
    let plugin_override = props
        .plugin_override
        .get_untracked()
        .map(|path| path_from_shared(&path));
    #[cfg(any(
        target_os = "android",
        target_os = "linux",
        target_os = "macos",
        target_os = "windows"
    ))]
    let no_startup_props = plugin_path.is_none()
        && config.is_none()
        && state_path.is_none()
        && settings_path.is_none()
        && discovery_root.is_none()
        && selected_plugin_id.is_none()
        && plugin_override.is_none();
    #[cfg(target_os = "android")]
    if no_startup_props {
        apply_android_startup_defaults(
            &mut discovery_root,
            &mut state_path,
            &mut settings_path,
            &mut selected_plugin_id,
            &mut mode,
            mode_override,
        );
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if no_startup_props {
        apply_desktop_startup_defaults(
            &mut discovery_root,
            &mut state_path,
            &mut settings_path,
            &mut selected_plugin_id,
            &mut mode,
            mode_override,
        );
    }
    let store = AppStore::new(
        WorkerOptions {
            plugin_path,
            config,
            mode,
            netd_socket,
            state_path,
            settings_path,
            discovery_root,
            selected_plugin_id,
            selected_location: None,
            secret_store: crate::store::app_secret_store(),
            plugin_override,
            mode_override,
            logs: corsax_storage::logging::LogService::disabled(),
        },
        HelperOptions {
            #[cfg(target_os = "linux")]
            pkexec_program,
            #[cfg(target_os = "linux")]
            helper_binary,
            #[cfg(target_os = "linux")]
            helper_user,
        },
    );
    store.start_polling();
    platform::configure();
    platform::install_tray(store);
    effect(move || {
        let preset = match store.theme_preference() {
            corsax_storage::theme::ThemePreference::Gruvbox => corsax_ui::ThemePreset::Gruvbox,
            corsax_storage::theme::ThemePreference::Neutral => corsax_ui::ThemePreset::Neutral,
        };
        preset.apply();
        let appearance = match store.appearance_preference() {
            corsax_storage::theme::AppearancePreference::Dark => Appearance::Dark,
            corsax_storage::theme::AppearancePreference::Light => Appearance::Light,
        };
        set_color_scheme(appearance);
    });

    let mut attributes = WindowAttributes::default();
    attributes.title = Some("Corsax".to_owned());
    let mut title_bar = TitleBarOptions::default();
    title_bar.style = TitleBarStyle::Hidden;
    title_bar.controls = TitleBarControls::App;
    title_bar.height = Some(px(48.0));
    attributes.title_bar = Some(title_bar);
    attributes.frame = Some(WindowFrameStyle::None);
    attributes.min_size = Some(Some(size(px(380.0), px(715.0))));
    attributes.max_size = Some(Some(size(px(380.0), px(715.0))));
    attributes.resizable = Some(false);
    attributes.movable = Some(true);
    attributes.minimizable = Some(false);
    attributes.maximizable = Some(false);
    attributes.closable = Some(true);
    attributes.close_on_press = Some(false);
    attributes.close_on_escape = Some(false);
    attributes.level = Some(WindowLevel::Floating);
    attributes.transparent = Some(false);

    app_window()
        .id("main")
        .title("Corsax")
        .default_size(size(px(380.0), px(715.0)))
        .attributes(attributes)
        .open(store.window_open_signal())
        .on_open_change(move |event: &OpenChange| {
            if !event.open {
                store.mark_window_closed();
            }
        })
        .content(move || {
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            {
                let window = nsh_core::element::desktop::current_window();
                store.set_window_ref(window.clone());
                let close_store = store;
                window.on_close_press(move |_| close_store.execute_window_close());
                let visibility_window = window.clone();
                effect(move || {
                    if let Some(state) = visibility_window.state() {
                        store.set_window_visible(state.visible);
                    }
                });
            }
            app_shell(store)
        })
}

/// Parses the config JSON built by `root_with_config`. The builder only
/// emits a serialized JSON object, so a parse failure is a programming error.
fn parse_config_json(json: &str) -> Map<String, Value> {
    serde_json::from_str(json).expect("config_json is built from a JSON object")
}
