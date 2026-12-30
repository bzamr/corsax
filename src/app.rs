//! The minimal Corsax connection window.

use std::fmt;
use std::path::{Path, PathBuf};

use nsh_base::{SelectItem, theme};
use nsh_core::desktop::WindowAttributes;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use nsh_core::element::desktop::current_window;
use nsh_core::element::desktop::{OpenChange, window as app_window};
use nsh_core::prelude::*;
use serde_json::{Map, Value};

use crate::connection::WorkerOptions;
use crate::platform;
use crate::store::{AppStore, ConnectionAction, HelperOptions};
use crate::ui;
use corsax_storage::mode::RouteMode;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use corsax_storage::state::PersistedState;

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

struct RootOptions {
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

fn build_root(options: RootOptions) -> nsh_core::element::Root {
    nsh_core::element::Root::new::<Root>(move || RootProps {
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

// RootProps uses UTF-8 strings. Keep ordinary UTF-8 paths unchanged for
// compatibility, and reversibly encode other OS strings instead of replacing
// bytes. The prefix contains NUL, which cannot occur in a native path, so it
// cannot collide with an unencoded path.
const PATH_PROP_PREFIX: &str = "\0corsax-path-v1:";
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

fn shared_path(path: &Path) -> SharedString {
    if let Some(text) = path.to_str()
        && !text.contains('\0')
    {
        return SharedString::from(text.to_owned());
    }
    let mut encoded = String::from(PATH_PROP_PREFIX);
    encoded.push_str(&encode_path(path));
    SharedString::from(encoded)
}

fn path_from_shared(path: &SharedString) -> PathBuf {
    let text = path.as_str();
    let Some(encoded) = text.strip_prefix(PATH_PROP_PREFIX) else {
        // Hand-built RootProps values may still use the original UTF-8 form.
        return PathBuf::from(text);
    };
    decode_hex(encoded)
        .and_then(|bytes| path_from_bytes(&bytes))
        .unwrap_or_else(|| {
            // A malformed hand-built value is kept as exact UTF-8 text. It can
            // fail at the filesystem boundary, but is never lossy converted.
            PathBuf::from(text)
        })
}

#[cfg(unix)]
fn encode_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;

    encode_hex(path.as_os_str().as_bytes())
}

#[cfg(windows)]
fn encode_path(path: &Path) -> String {
    use std::os::windows::ffi::OsStrExt;

    let wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
    let mut bytes = Vec::with_capacity(wide.len() * 2);
    for unit in wide {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    encode_hex(&bytes)
}

#[cfg(not(any(unix, windows)))]
fn encode_path(path: &Path) -> String {
    let text = path
        .to_str()
        .expect("non-UTF-8 paths require Unix or Windows OS strings");
    encode_hex(text.as_bytes())
}

#[cfg(unix)]
fn path_from_bytes(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;

    Some(PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec())))
}

#[cfg(windows)]
fn path_from_bytes(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;

    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let wide = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    Some(PathBuf::from(std::ffi::OsString::from_wide(&wide)))
}

#[cfg(not(any(unix, windows)))]
fn path_from_bytes(bytes: &[u8]) -> Option<PathBuf> {
    let text = std::str::from_utf8(bytes).ok()?;
    Some(PathBuf::from(text))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        encoded.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn decode_hex(encoded: &str) -> Option<Vec<u8>> {
    if !encoded.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.as_bytes().as_chunks::<2>().0 {
        bytes.push((hex_value(pair[0])? << 4) | hex_value(pair[1])?);
    }
    Some(bytes)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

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
                let close_store = store;
                window.on_close_press(move |_| {
                    if close_store.close_should_quit() {
                        if close_store.request_quit() {
                            platform::quit();
                        }
                    } else {
                        close_window.hide();
                    }
                });
            }
            connection_view(store)
        })
}

/// Fills Android's private storage paths and persisted startup choices when no
/// startup props were supplied. Failures fall back to the prop defaults.
#[cfg(target_os = "android")]
fn apply_android_startup_defaults(
    discovery_root: &mut Option<PathBuf>,
    state_path: &mut Option<PathBuf>,
    settings_path: &mut Option<PathBuf>,
    selected_plugin_id: &mut Option<String>,
    mode: &mut RouteMode,
    mode_override: Option<RouteMode>,
) {
    let files_dir = match crate::android::jni::files_dir() {
        Ok(files_dir) => files_dir,
        Err(error) => {
            tracing::warn!(
                target: "corsax",
                "Android app files directory is unavailable: {error}"
            );
            return;
        }
    };
    let paths = corsax_storage::paths::CorsaxPaths::new(&files_dir);
    if let Err(error) = paths.ensure_dirs() {
        tracing::warn!(
            target: "corsax",
            "could not create Android storage directories under {}: {error}",
            paths.root.display()
        );
    }
    if let Err(error) = corsax_storage::settings::migrate_legacy_layout(&paths) {
        tracing::warn!(
            target: "corsax",
            "could not migrate Android legacy storage: {error}"
        );
    }
    let settings = corsax_storage::settings::load_settings(&paths.settings_file);
    if let Some(id) = settings.selected_plugin() {
        *selected_plugin_id = Some(id.to_owned());
    }
    if mode_override.is_none() {
        *mode = settings.active_mode();
    }
    *discovery_root = Some(paths.plugins_dir.clone());
    *settings_path = Some(paths.settings_file.clone());
    *state_path = Some(paths.legacy_state_file());
}

/// Initializes desktop tracing and fills desktop discovery and state paths and
/// persisted startup choices when no startup props were supplied. Missing or
/// relative HOME leaves them unset.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn apply_desktop_startup_defaults(
    discovery_root: &mut Option<PathBuf>,
    state_path: &mut Option<PathBuf>,
    settings_path: &mut Option<PathBuf>,
    selected_plugin_id: &mut Option<String>,
    mode: &mut RouteMode,
    mode_override: Option<RouteMode>,
) {
    let DesktopStartup {
        paths, persisted, ..
    } = desktop_startup();
    if paths.settings_file.is_some() {
        if let Some(id) = persisted.selected_plugin_id() {
            *selected_plugin_id = Some(id.to_owned());
        }
        if mode_override.is_none() {
            *mode = persisted.mode();
        }
    }
    *discovery_root = paths.discovery_root;
    *state_path = paths.state_path;
    *settings_path = paths.settings_file;
}

/// Filesystem locations used by the desktop app for plugins, settings, and data.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DesktopPaths {
    /// Data root directory (`~/.corsax/`).
    pub root: Option<PathBuf>,
    /// Disposable plugin runtime bundle directory (`<root>/plugins/`).
    pub plugins_dir: Option<PathBuf>,
    /// Persistent per-plugin data directory (`<root>/data/`).
    pub data_dir: Option<PathBuf>,
    /// Opt-in log directory (`<root>/logs/`).
    pub logs_dir: Option<PathBuf>,
    /// Disposable cache directory (`<root>/cache/`).
    pub cache_dir: Option<PathBuf>,
    /// Host preferences file (`<root>/settings.json`).
    pub settings_file: Option<PathBuf>,
    /// Directory containing installed plugin subfolders.
    pub discovery_root: Option<PathBuf>,
    /// Legacy state file that stores last-used selection and mode.
    pub state_path: Option<PathBuf>,
}

/// Resolves the desktop paths from the environment.
///
/// The home directory must be absolute so the managed layout cannot depend on
/// the process working directory.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[must_use]
pub fn desktop_paths() -> DesktopPaths {
    paths_from(home_dir().as_deref())
}

/// Desktop startup environment resolved from paths and persisted state.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DesktopStartup {
    /// Filesystem locations for plugins, settings, and data.
    pub paths: DesktopPaths,
    /// Persisted last-used plugin selection and routing mode.
    pub persisted: PersistedState,
    /// Host preferences loaded from `settings.json`.
    pub settings: corsax_storage::settings::Settings,
}

/// Initializes desktop tracing and resolves paths, migration, and settings.
///
/// Tracing initialization is skipped when a subscriber is already installed, so
/// repeated calls are harmless. Both the direct desktop binary in `src/main.rs`
/// and [`Root`]'s default-props path use this helper. The generated NSH package
/// runner (`nsh package --target linux`) builds [`Root`] directly and does not
/// execute `src/main.rs`, so CLI flags (`--plugin`, `--config`, `--mode`,
/// `--help`) and `main`'s `AppOptions` (title, app id, size) are not applied
/// there; paths, migration, persisted state, and tracing initialization are
/// shared.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[must_use]
pub fn desktop_startup() -> DesktopStartup {
    init_desktop_tracing();
    let paths = desktop_paths();
    let mut settings = corsax_storage::settings::Settings::default();
    if let Some(root) = paths.root.as_deref() {
        let resolver = corsax_storage::paths::CorsaxPaths::new(root);
        if let Err(error) = resolver.ensure_dirs() {
            tracing::warn!(
                target: "corsax",
                "could not create Corsax storage directories under {}: {error}",
                resolver.root.display()
            );
        }
        if let Err(error) = corsax_storage::settings::migrate_legacy_layout(&resolver) {
            tracing::warn!(
                target: "corsax",
                "could not migrate legacy Corsax storage: {error}"
            );
        }
        if let Some(settings_file) = paths.settings_file.as_deref() {
            settings = corsax_storage::settings::load_settings(settings_file);
        }
    }
    let persisted = PersistedState::from(&settings);
    DesktopStartup {
        paths,
        persisted,
        settings,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn init_desktop_tracing() {
    // Leave an already-installed subscriber untouched; repeated Root
    // construction in headless tests must not panic.
    let _ = tracing_subscriber::fmt::try_init();
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn paths_from(home: Option<&Path>) -> DesktopPaths {
    let Some(home) = home.and_then(corsax_storage::paths::CorsaxPaths::from_home) else {
        return DesktopPaths::default();
    };
    DesktopPaths {
        root: Some(home.root.clone()),
        plugins_dir: Some(home.plugins_dir.clone()),
        data_dir: Some(home.data_dir.clone()),
        logs_dir: Some(home.logs_dir.clone()),
        cache_dir: Some(home.cache_dir.clone()),
        settings_file: Some(home.settings_file.clone()),
        discovery_root: Some(home.plugins_dir.clone()),
        state_path: Some(home.legacy_state_file()),
    }
}

#[cfg(target_os = "windows")]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .or_else(|| {
            let drive = std::env::var_os("HOMEDRIVE")?;
            let path = std::env::var_os("HOMEPATH")?;
            let mut home = std::ffi::OsString::from(drive);
            home.push(path);
            Some(PathBuf::from(home))
        })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn home_dir() -> Option<PathBuf> {
    for variable in ["HOME", "USERPROFILE"] {
        if let Some(path) = std::env::var_os(variable)
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty())
        {
            return Some(path);
        }
    }
    None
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
            view()
                .flex_row()
                .items_center()
                .gap_3()
                .child(
                    text("Plugin")
                        .text_sm()
                        .text_color(move || theme().muted_foreground),
                )
                .child(ui::plugin_picker(
                    move || {
                        store
                            .plugins()
                            .into_iter()
                            .map(|plugin| SelectItem::new(plugin.id.clone(), plugin.id))
                            .collect::<Vec<_>>()
                    },
                    store.selected_plugin_id_signal(),
                    move || store.plugin_label(),
                    move || store.plugin_picker_disabled(),
                    move |next: &Option<SharedString>| {
                        if let Some(id) = next {
                            store.select_plugin(id.as_str());
                        }
                    },
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_3()
                .child(ui::secondary_button(
                    "Install Plugin",
                    move || store.install_plugin_disabled(),
                    move || store.request_install_plugin(),
                ))
                .child(ui::secondary_button(
                    "Import Config",
                    move || store.import_config_disabled(),
                    move || store.request_import_config(),
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_3()
                .child(
                    text("Mode")
                        .text_sm()
                        .text_color(move || theme().muted_foreground),
                )
                .child(ui::mode_switch(
                    move || store.mode() == RouteMode::Tun,
                    move || store.mode_switch_disabled(),
                    move || store.mode_label(),
                    move |next: &bool| {
                        store.set_mode(if *next {
                            RouteMode::Tun
                        } else {
                            RouteMode::ProxyOnly
                        });
                    },
                )),
        )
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
        .child(when(
            move || store.error_detail().is_some(),
            move || {
                view()
                    .gap_2()
                    .items_center()
                    .child(
                        text(move || {
                            store
                                .error_detail()
                                .unwrap_or_else(|| SharedString::from(""))
                        })
                        .text_sm()
                        .text_center()
                        .text_color(move || theme().destructive),
                    )
                    .child(when(
                        move || store.show_proxy_fallback(),
                        move || {
                            view()
                                .flex_row()
                                .items_center()
                                .gap_3()
                                .child(ui::secondary_button(
                                    "Use Proxy",
                                    move || !store.can_use_proxy(),
                                    move || store.request_use_proxy(),
                                ))
                                .child(when(
                                    move || store.helper_visible(),
                                    move || {
                                        ui::secondary_button(
                                            "Install / Update Helper",
                                            move || store.helper_disabled(),
                                            move || store.request_install_helper(),
                                        )
                                    },
                                ))
                        },
                    ))
            },
        ))
        .child(when(
            move || store.show_proactive_helper(),
            move || {
                ui::secondary_button(
                    "Install / Update Helper",
                    move || store.helper_disabled(),
                    move || store.request_install_helper(),
                )
            },
        ))
        .child(when(
            move || store.notice().is_some(),
            move || {
                text(move || store.notice().unwrap_or_default())
                    .text_sm()
                    .text_center()
                    .text_color(move || {
                        if store.notice_is_error() {
                            theme().destructive
                        } else {
                            theme().muted_foreground
                        }
                    })
                    .transition_colors()
                    .duration(ui::motion_duration(ui::MOTION_FAST_MS))
            },
        ))
        .child(ui::connection_button(
            move || store.action_label(),
            move || store.action_disabled(),
            move || match store.action() {
                ConnectionAction::Connect => store.request_connect(),
                ConnectionAction::Disconnect => store.request_disconnect(),
            },
        ))
}

#[cfg(all(test, target_os = "linux"))]
mod desktop_path_tests {
    use super::*;

    #[test]
    fn absolute_home_uses_the_single_corsax_layout() {
        let home = PathBuf::from("/home/test");
        let root = home.join(".corsax");
        let paths = paths_from(Some(&home));
        assert_eq!(paths.root, Some(root.clone()));
        assert_eq!(paths.plugins_dir, Some(root.join("plugins")));
        assert_eq!(paths.data_dir, Some(root.join("data")));
        assert_eq!(paths.logs_dir, Some(root.join("logs")));
        assert_eq!(paths.cache_dir, Some(root.join("cache")));
        assert_eq!(paths.settings_file, Some(root.join("settings.json")));
        assert_eq!(
            paths.discovery_root,
            Some(root.join("plugins")),
            "discovered plugins live under the managed .corsax directory"
        );
        assert_eq!(
            paths.state_path,
            Some(root.join("state.json")),
            "legacy state stays alongside the managed directory for migration"
        );
    }

    #[test]
    fn relative_or_missing_home_disables_managed_paths() {
        for home in [None, Some(Path::new("relative-home")), Some(Path::new(""))] {
            let paths = paths_from(home);
            assert_eq!(paths.root, None);
            assert_eq!(paths.settings_file, None);
            assert_eq!(paths.discovery_root, None);
            assert_eq!(paths.state_path, None);
        }
    }
}

#[cfg(all(test, unix))]
mod path_tests {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    use super::*;

    #[test]
    fn non_utf8_path_properties_round_trip_without_replacement() {
        let path = PathBuf::from(OsString::from_vec(b"/tmp/corsax-plugin-\xff\x80".to_vec()));
        let encoded = shared_path(&path);

        assert!(!encoded.as_str().contains('\u{fffd}'));
        assert_eq!(path_from_shared(&encoded), path);
    }

    #[test]
    fn ordinary_utf8_paths_keep_their_existing_representation() {
        let path = PathBuf::from("/tmp/corsax plugin");
        let encoded = shared_path(&path);

        assert_eq!(encoded.as_str(), "/tmp/corsax plugin");
        assert_eq!(path_from_shared(&encoded), path);
    }
}
