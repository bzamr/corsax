//! The minimal Corsax connection window.

use std::path::PathBuf;

use nsh_base::theme;
use nsh_core::desktop::WindowAttributes;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use nsh_core::element::desktop::current_window;
use nsh_core::element::desktop::{OpenChange, window as app_window};
use nsh_core::prelude::*;
use serde_json::{Map, Value};

use crate::mode::RouteMode;
use crate::platform;
use crate::store::{AppStore, ConnectionAction};
use crate::ui;

/// Props for the root component. Android and headless tests can use the
/// default empty path; the desktop CLI supplies a plugin folder.
#[derive(Clone, PartialEq, Props)]
#[non_exhaustive]
pub struct RootProps {
    /// Optional plugin folder passed to the connection worker.
    #[prop(default)]
    pub plugin_path: Prop<Option<SharedString>>,
    /// Serialized JSON object passed as the plugin `start` config; `None`
    /// means `{}`.
    #[prop(default)]
    pub config_json: Prop<Option<SharedString>>,
    /// Routing mode for connections; defaults to `proxy_only`.
    #[prop(default)]
    pub mode: Prop<RouteMode>,
}

/// Builds the NSH root with an optional CLI-provided plugin folder.
#[must_use]
pub fn root_with_plugin(plugin_path: Option<PathBuf>) -> nsh_core::element::Root {
    build_root(plugin_path, None, RouteMode::ProxyOnly)
}

/// Builds the NSH root with a plugin folder and a `start` config object.
#[must_use]
pub fn root_with_config(
    plugin_path: Option<PathBuf>,
    config: Map<String, Value>,
) -> nsh_core::element::Root {
    build_root(
        plugin_path,
        Some(Value::Object(config).to_string()),
        RouteMode::ProxyOnly,
    )
}

/// Builds the NSH root with a plugin folder and a routing mode.
#[must_use]
pub fn root_with_mode(plugin_path: Option<PathBuf>, mode: RouteMode) -> nsh_core::element::Root {
    build_root(plugin_path, None, mode)
}

/// Builds the NSH root with a plugin folder, `start` config, and routing mode.
#[must_use]
pub fn root_with_config_and_mode(
    plugin_path: Option<PathBuf>,
    config: Map<String, Value>,
    mode: RouteMode,
) -> nsh_core::element::Root {
    build_root(plugin_path, Some(Value::Object(config).to_string()), mode)
}

fn build_root(
    plugin_path: Option<PathBuf>,
    config_json: Option<String>,
    mode: RouteMode,
) -> nsh_core::element::Root {
    nsh_core::element::Root::new::<Root>(move || RootProps {
        plugin_path: plugin_path
            .as_ref()
            .map(|path| SharedString::from(path.to_string_lossy().into_owned()))
            .into(),
        config_json: config_json
            .as_ref()
            .map(|json| SharedString::from(json.clone()))
            .into(),
        mode: mode.into(),
    })
}

/// The app's root component, registered by `#[native_module]` in `lib.rs`.
#[component]
pub fn Root(props: RootProps) -> impl IntoElement {
    let plugin_path = props
        .plugin_path
        .get_untracked()
        .map(|path| PathBuf::from(path.as_str()));
    let config = props
        .config_json
        .get_untracked()
        .map(|json| parse_config_json(json.as_str()));
    let mode = props.mode.get_untracked();
    let store = match (config, mode) {
        (Some(config), RouteMode::ProxyOnly) => AppStore::new_with_config(plugin_path, config),
        (None, RouteMode::ProxyOnly) => AppStore::new(plugin_path),
        (Some(config), mode) => AppStore::new_with_config_and_mode(plugin_path, config, mode),
        (None, mode) => AppStore::new_with_mode(plugin_path, mode),
    };
    store.start_polling();
    platform::configure();
    platform::install_tray(store);

    let mut attributes = WindowAttributes::default();
    // The close button is handled by the window content so it can hide the
    // native window instead of disposing the connection UI.
    attributes.close_on_press = Some(false);

    app_window()
        .id("main")
        .title("Corsax")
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
                let window = current_window();
                store.set_window_ref(window.clone());
                let close_window = window.clone();
                window.on_close_press(move |_| {
                    close_window.hide();
                });
            }
            connection_view(store)
        })
}

/// Parses the config JSON built by [`root_with_config`]. The builder only
/// emits a serialized JSON object, so a parse failure is a programming error.
fn parse_config_json(json: &str) -> Map<String, Value> {
    serde_json::from_str(json).expect("config_json is built from a JSON object")
}

fn connection_view(store: AppStore) -> impl IntoElement {
    view()
        .flex_1()
        .p_safe_area()
        .p_6()
        .gap_4()
        .items_center()
        .justify_center()
        .bg(move || theme().background)
        .text_color(move || theme().foreground)
        .child(text("Corsax").text_xl().font_weight(FontWeight::SEMIBOLD))
        .child(
            text(move || format!("Status: {}", store.status().label()))
                .text_color(move || match store.status() {
                    crate::connection::ConnectionStatus::Error => theme().destructive,
                    crate::connection::ConnectionStatus::Connected => theme().foreground,
                    _ => theme().muted_foreground,
                })
                .transition_colors()
                .duration(ui::motion_duration(ui::MOTION_FAST_MS)),
        )
        .child(ui::connection_button(
            move || store.action_label(),
            move || store.action_disabled(),
            move || match store.action() {
                ConnectionAction::Connect => store.request_connect(),
                ConnectionAction::Disconnect => store.request_disconnect(),
            },
        ))
}
