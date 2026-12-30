//! Props and builder functions for the Corsax root component.
//!
//! `StartupOptions` and `RootProps` carry startup choices across the NSH
//! boundary; `root_with_*` builders construct the NSH `Root` from them.

use std::fmt;
use std::path::PathBuf;

use nsh_core::prelude::*;
use serde_json::{Map, Value};

use corsax_storage::mode::RouteMode;

use super::paths::shared_path;

/// Startup choices for plugin discovery, configuration, and persisted state.
///
/// The default value disables automatic config and state I/O. Desktop startup
/// fills in the paths after resolving the user's home directory.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct StartupOptions {
    /// Initial plugin folder, selected from discovery unless an override is set.
    pub plugin_path: Option<PathBuf>,
    /// Optional explicit start config; takes precedence over automatic config.
    pub config: Option<Map<String, Value>>,
    /// Effective routing mode for connections.
    pub mode: RouteMode,
    /// Optional netd socket path override, primarily for isolated tests.
    /// `None` uses `/run/corsax-netd/netd.sock`.
    pub netd_socket: Option<PathBuf>,
    /// Optional pkexec executable override for isolated helper tests.
    pub pkexec_program: Option<PathBuf>,
    /// Optional corsax-netd binary override for isolated helper tests.
    pub helper_binary: Option<PathBuf>,
    /// Optional desktop user override for isolated helper tests.
    pub helper_user: Option<String>,
    /// Optional file used to persist the last-used selection and mode.
    pub state_path: Option<PathBuf>,
    /// Optional `settings.json` path; takes precedence over `state_path`.
    pub settings_path: Option<PathBuf>,
    /// Optional directory containing installed plugin subfolders.
    pub discovery_root: Option<PathBuf>,
    /// Persisted plugin id used to choose the initial selection.
    pub selected_plugin_id: Option<String>,
    /// Fixed development plugin path; disables the picker for this run.
    pub plugin_override: Option<PathBuf>,
    /// Explicit CLI mode; disables the mode switch for this run.
    pub mode_override: Option<RouteMode>,
}

impl fmt::Debug for StartupOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let selected_plugin_id = self.selected_plugin_id.as_deref().map(|id| {
            if corsax_core::is_safe_plugin_id(id) {
                id
            } else {
                "<invalid>"
            }
        });
        formatter
            .debug_struct("StartupOptions")
            .field("plugin_path", &self.plugin_path)
            .field("config", &self.config.as_ref().map(|_| "<redacted>"))
            .field("mode", &self.mode)
            .field("netd_socket", &self.netd_socket)
            .field("pkexec_program", &self.pkexec_program)
            .field("helper_binary", &self.helper_binary)
            .field("helper_user", &self.helper_user)
            .field("state_path", &self.state_path)
            .field("settings_path", &self.settings_path)
            .field("discovery_root", &self.discovery_root)
            .field("selected_plugin_id", &selected_plugin_id)
            .field("plugin_override", &self.plugin_override)
            .field("mode_override", &self.mode_override)
            .finish()
    }
}

/// Props for the root component. Android and headless tests can use the
/// default empty path; desktop startup supplies a discovered or override folder.
#[derive(Clone, PartialEq, Props)]
#[non_exhaustive]
pub struct RootProps {
    /// Optional plugin folder passed to the connection worker.
    #[prop(default)]
    pub plugin_path: Prop<Option<SharedString>>,
    /// Serialized JSON object passed as the plugin `start` config; `None`
    /// means `{}` unless the plugin folder supplies `config.json`.
    #[prop(default)]
    pub config_json: Prop<Option<SharedString>>,
    /// Routing mode for connections; defaults to `proxy_only`.
    #[prop(default)]
    pub mode: Prop<RouteMode>,
    /// Optional netd socket path override, primarily for isolated tests.
    #[prop(default)]
    pub netd_socket: Prop<Option<SharedString>>,
    /// Optional pkexec executable override for isolated helper tests.
    #[prop(default)]
    pub pkexec_program: Prop<Option<SharedString>>,
    /// Optional corsax-netd binary override for isolated helper tests.
    #[prop(default)]
    pub helper_binary: Prop<Option<SharedString>>,
    /// Optional desktop user override for isolated helper tests.
    #[prop(default)]
    pub helper_user: Prop<Option<SharedString>>,
    /// Optional file used to persist the last-used selection and mode.
    #[prop(default)]
    pub state_path: Prop<Option<SharedString>>,
    /// Optional `settings.json` path; takes precedence over `state_path`.
    #[prop(default)]
    pub settings_path: Prop<Option<SharedString>>,
    /// Optional directory containing installed plugin subfolders.
    #[prop(default)]
    pub discovery_root: Prop<Option<SharedString>>,
    /// Persisted plugin id used to choose the initial selection.
    #[prop(default)]
    pub selected_plugin_id: Prop<Option<SharedString>>,
    /// Fixed development plugin path; disables the picker for this run.
    #[prop(default)]
    pub plugin_override: Prop<Option<SharedString>>,
    /// Explicit CLI mode; disables the mode switch for this run.
    #[prop(default)]
    pub mode_override: Prop<Option<RouteMode>>,
}

/// Builds the NSH root with an optional CLI-provided plugin folder.
#[must_use]
pub fn root_with_plugin(plugin_path: Option<PathBuf>) -> nsh_core::element::Root {
    build_root(RootOptions::new(plugin_path, None, RouteMode::ProxyOnly))
}

/// Builds the NSH root with a plugin folder and a `start` config object.
#[must_use]
pub fn root_with_config(
    plugin_path: Option<PathBuf>,
    config: Map<String, Value>,
) -> nsh_core::element::Root {
    build_root(RootOptions::new(
        plugin_path,
        Some(Value::Object(config).to_string()),
        RouteMode::ProxyOnly,
    ))
}

/// Builds the NSH root with a plugin folder and a routing mode.
#[must_use]
pub fn root_with_mode(plugin_path: Option<PathBuf>, mode: RouteMode) -> nsh_core::element::Root {
    build_root(RootOptions::new(plugin_path, None, mode))
}

/// Builds the NSH root with a plugin folder, `start` config, and routing mode.
#[must_use]
pub fn root_with_config_and_mode(
    plugin_path: Option<PathBuf>,
    config: Map<String, Value>,
    mode: RouteMode,
) -> nsh_core::element::Root {
    build_root(RootOptions::new(
        plugin_path,
        Some(Value::Object(config).to_string()),
        mode,
    ))
}

/// Builds the NSH root with desktop discovery, automatic config, and state I/O.
#[must_use]
pub fn root_with_startup(mut options: StartupOptions) -> nsh_core::element::Root {
    options.mode = options.mode_override.unwrap_or(options.mode);
    let plugin_override = options.plugin_override.clone().or_else(|| {
        if options.config.is_some() {
            options.plugin_path.clone()
        } else {
            None
        }
    });
    let config_json = options
        .config
        .map(|config| Value::Object(config).to_string());
    build_root(RootOptions {
        plugin_path: options.plugin_path,
        config_json,
        mode: options.mode,
        netd_socket: options.netd_socket,
        pkexec_program: options.pkexec_program,
        helper_binary: options.helper_binary,
        helper_user: options.helper_user,
        state_path: options.state_path,
        settings_path: options.settings_path,
        discovery_root: options.discovery_root,
        selected_plugin_id: options.selected_plugin_id,
        plugin_override,
        mode_override: options.mode_override,
    })
}

pub(crate) struct RootOptions {
    plugin_path: Option<PathBuf>,
    config_json: Option<String>,
    mode: RouteMode,
    netd_socket: Option<PathBuf>,
    pkexec_program: Option<PathBuf>,
    helper_binary: Option<PathBuf>,
    helper_user: Option<String>,
    state_path: Option<PathBuf>,
    settings_path: Option<PathBuf>,
    discovery_root: Option<PathBuf>,
    selected_plugin_id: Option<String>,
    plugin_override: Option<PathBuf>,
    mode_override: Option<RouteMode>,
}

impl RootOptions {
    fn new(plugin_path: Option<PathBuf>, config_json: Option<String>, mode: RouteMode) -> Self {
        Self {
            plugin_path,
            config_json,
            mode,
            netd_socket: None,
            pkexec_program: None,
            helper_binary: None,
            helper_user: None,
            state_path: None,
            settings_path: None,
            discovery_root: None,
            selected_plugin_id: None,
            plugin_override: None,
            mode_override: None,
        }
    }
}

pub(crate) fn build_root(options: RootOptions) -> nsh_core::element::Root {
    nsh_core::element::Root::new::<super::Root>(move || RootProps {
        plugin_path: options
            .plugin_path
            .as_ref()
            .map(|path| shared_path(path))
            .into(),
        config_json: options
            .config_json
            .as_ref()
            .map(|json| SharedString::from(json.clone()))
            .into(),
        mode: options.mode.into(),
        netd_socket: options
            .netd_socket
            .as_ref()
            .map(|path| shared_path(path))
            .into(),
        pkexec_program: options
            .pkexec_program
            .as_ref()
            .map(|path| shared_path(path))
            .into(),
        helper_binary: options
            .helper_binary
            .as_ref()
            .map(|path| shared_path(path))
            .into(),
        helper_user: options
            .helper_user
            .as_ref()
            .map(|user| SharedString::from(user.clone()))
            .into(),
        state_path: options
            .state_path
            .as_ref()
            .map(|path| shared_path(path))
            .into(),
        settings_path: options
            .settings_path
            .as_ref()
            .map(|path| shared_path(path))
            .into(),
        discovery_root: options
            .discovery_root
            .as_ref()
            .map(|path| shared_path(path))
            .into(),
        selected_plugin_id: options
            .selected_plugin_id
            .as_ref()
            .filter(|id| corsax_core::is_safe_plugin_id(id.as_str()))
            .map(|id| SharedString::from(id.clone()))
            .into(),
        plugin_override: options
            .plugin_override
            .as_ref()
            .map(|path| shared_path(path))
            .into(),
        mode_override: options.mode_override.into(),
    })
}
