//! Platform startup defaults: Android private storage and desktop paths.
//!
//! When no startup props are supplied, these functions fill in discovery
//! roots, settings/state paths, and persisted selection/mode from the
//! platform's storage layout.

use std::path::PathBuf;

use corsax_storage::mode::RouteMode;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use corsax_storage::state::PersistedState;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use super::paths::{DesktopPaths, desktop_paths};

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

/// Fills Android's private storage paths and persisted startup choices when no
/// startup props were supplied. Failures fall back to the prop defaults.
#[cfg(target_os = "android")]
pub(crate) fn apply_android_startup_defaults(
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
pub(crate) fn apply_desktop_startup_defaults(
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
