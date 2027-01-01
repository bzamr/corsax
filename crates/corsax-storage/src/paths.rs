//! Filesystem layout for the Corsax data root.
//!
//! Desktop uses `~/.corsax/` and Android uses the app-private `filesDir`. Both
//! roots share the same layout relative to the root:
//!
//! - `settings.json`
//! - `plugins/<plugin_id>/` (disposable runtime bundles)
//! - `data/<plugin_id>/config.json` and `data/<plugin_id>/files/`
//! - `logs/`
//! - `cache/`

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Name of the managed root directory under a desktop home directory.
pub const ROOT_DIR_NAME: &str = ".corsax";
/// Host preferences file name inside the data root.
pub const SETTINGS_FILE_NAME: &str = "settings.json";
/// Legacy host state file name, kept as a migration backup.
pub const LEGACY_STATE_FILE_NAME: &str = "state.json";
/// Directory holding disposable plugin runtime bundles.
pub const PLUGINS_DIR_NAME: &str = "plugins";
/// Directory holding persistent per-plugin user data.
pub const DATA_DIR_NAME: &str = "data";
/// Directory holding copied user files for one plugin.
pub const FILES_DIR_NAME: &str = "files";
/// Directory reserved for opt-in logs.
pub const LOGS_DIR_NAME: &str = "logs";
/// Directory reserved for disposable caches.
pub const CACHE_DIR_NAME: &str = "cache";
/// Name of the per-plugin configuration file inside `data/<plugin_id>/`.
pub const PLUGIN_CONFIG_FILE_NAME: &str = "config.json";
/// Name of the disposable detected-country cache.
pub const DETECTED_COUNTRIES_FILE_NAME: &str = "detected_countries.json";
/// Name of persistent user country overrides.
pub const COUNTRY_OVERRIDES_FILE_NAME: &str = "country_overrides.json";
/// Name of the last selected plugin location.
pub const LOCATION_SELECTION_FILE_NAME: &str = "location_selection.json";

/// Resolved paths below one Corsax data root.
///
/// The root is injected so tests can use a temporary directory and Android can
/// pass its app-private `filesDir` without changing any other path logic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorsaxPaths {
    /// Data root directory (`~/.corsax/` on desktop).
    pub root: PathBuf,
    /// Host preferences file (`<root>/settings.json`).
    pub settings_file: PathBuf,
    /// Disposable plugin runtime bundles (`<root>/plugins/`).
    pub plugins_dir: PathBuf,
    /// Persistent per-plugin data (`<root>/data/`).
    pub data_dir: PathBuf,
    /// Opt-in log files (`<root>/logs/`).
    pub logs_dir: PathBuf,
    /// Disposable cache data (`<root>/cache/`).
    pub cache_dir: PathBuf,
}

impl CorsaxPaths {
    /// Resolves every managed path below `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let settings_file = root.join(SETTINGS_FILE_NAME);
        let plugins_dir = root.join(PLUGINS_DIR_NAME);
        let data_dir = root.join(DATA_DIR_NAME);
        let logs_dir = root.join(LOGS_DIR_NAME);
        let cache_dir = root.join(CACHE_DIR_NAME);
        Self {
            root,
            settings_file,
            plugins_dir,
            data_dir,
            logs_dir,
            cache_dir,
        }
    }

    /// Resolves the managed desktop layout below an absolute home directory.
    ///
    /// A relative or empty home returns `None` so managed paths never depend on
    /// the process working directory.
    #[must_use]
    pub fn from_home(home: &Path) -> Option<Self> {
        if !home.is_absolute() {
            return None;
        }
        Some(Self::new(home.join(ROOT_DIR_NAME)))
    }

    /// Returns the data root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the host preferences file path.
    #[must_use]
    pub fn settings_file(&self) -> PathBuf {
        self.settings_file.clone()
    }

    /// Returns the plugin runtime bundle root.
    #[must_use]
    pub fn plugins_dir(&self) -> PathBuf {
        self.plugins_dir.clone()
    }

    /// Returns the persistent plugin data root.
    #[must_use]
    pub fn data_dir(&self) -> PathBuf {
        self.data_dir.clone()
    }

    /// Returns the logs directory.
    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.logs_dir.clone()
    }

    /// Returns the cache directory.
    #[must_use]
    pub fn cache_dir(&self) -> PathBuf {
        self.cache_dir.clone()
    }

    /// Returns the legacy `<root>/state.json` backup path.
    #[must_use]
    pub fn legacy_state_file(&self) -> PathBuf {
        self.root.join(LEGACY_STATE_FILE_NAME)
    }

    /// Returns `<root>/plugins/<plugin_id>`.
    ///
    /// `plugin_id` must already be a safe plugin folder name; callers validate
    /// ids before creating or removing directories.
    #[must_use]
    pub fn plugin_dir(&self, plugin_id: &str) -> PathBuf {
        self.plugins_dir.join(plugin_id)
    }

    /// Returns `<root>/data/<plugin_id>`.
    ///
    /// `plugin_id` must already be a safe plugin folder name.
    #[must_use]
    pub fn plugin_data_dir(&self, plugin_id: &str) -> PathBuf {
        self.data_dir.join(plugin_id)
    }

    /// Returns `<root>/data/<plugin_id>/files/`.
    ///
    /// `plugin_id` must already be a safe plugin folder name.
    #[must_use]
    pub fn plugin_files_dir(&self, plugin_id: &str) -> PathBuf {
        self.plugin_data_dir(plugin_id).join(FILES_DIR_NAME)
    }

    /// Returns the canonical `<root>/data/<plugin_id>/config.json` path.
    ///
    /// `plugin_id` must already be a safe plugin folder name.
    #[must_use]
    pub fn plugin_config_file(&self, plugin_id: &str) -> PathBuf {
        self.plugin_data_dir(plugin_id)
            .join(PLUGIN_CONFIG_FILE_NAME)
    }

    /// Returns the legacy `<root>/plugins/<plugin_id>/config.json` path.
    ///
    /// `plugin_id` must already be a safe plugin folder name.
    #[must_use]
    pub fn legacy_plugin_config_file(&self, plugin_id: &str) -> PathBuf {
        self.plugin_dir(plugin_id).join(PLUGIN_CONFIG_FILE_NAME)
    }

    /// Returns the disposable detected-country cache path.
    #[must_use]
    pub fn detected_countries_file(&self) -> PathBuf {
        self.cache_dir.join(DETECTED_COUNTRIES_FILE_NAME)
    }

    /// Returns the persistent user country override path.
    #[must_use]
    pub fn country_overrides_file(&self) -> PathBuf {
        self.data_dir.join(COUNTRY_OVERRIDES_FILE_NAME)
    }

    /// Returns the last selected location path.
    #[must_use]
    pub fn location_selection_file(&self) -> PathBuf {
        self.data_dir.join(LOCATION_SELECTION_FILE_NAME)
    }

    /// Creates the root and every managed directory below it.
    ///
    /// # Errors
    ///
    /// Returns an error when any directory cannot be created.
    pub fn ensure_dirs(&self) -> io::Result<()> {
        for directory in [
            &self.root,
            &self.plugins_dir,
            &self.data_dir,
            &self.logs_dir,
            &self.cache_dir,
        ] {
            fs::create_dir_all(directory)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
