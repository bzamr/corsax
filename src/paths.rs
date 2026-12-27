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
mod tests {
    use std::env;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let index = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                env::temp_dir().join(format!("corsax-paths-test-{}-{index}", std::process::id()));
            if path.exists() {
                fs::remove_dir_all(&path).expect("remove stale paths test dir");
            }
            fs::create_dir_all(&path).expect("create paths test dir");
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn layout_matches_the_adr_0006_paths() {
        let root = PathBuf::from("/tmp/corsax-root");
        let paths = CorsaxPaths::new(&root);
        assert_eq!(paths.root(), root);
        assert_eq!(paths.root, root);
        assert_eq!(paths.settings_file(), root.join("settings.json"));
        assert_eq!(paths.plugins_dir(), root.join("plugins"));
        assert_eq!(paths.data_dir(), root.join("data"));
        assert_eq!(paths.logs_dir(), root.join("logs"));
        assert_eq!(paths.cache_dir(), root.join("cache"));
        assert_eq!(paths.legacy_state_file(), root.join("state.json"));

        let id = "io.example.vpn";
        assert_eq!(paths.plugin_dir(id), root.join("plugins").join(id));
        assert_eq!(paths.plugin_data_dir(id), root.join("data").join(id));
        assert_eq!(
            paths.plugin_files_dir(id),
            root.join("data").join(id).join("files")
        );
        assert_eq!(
            paths.plugin_config_file(id),
            root.join("data").join(id).join("config.json")
        );
        assert_eq!(
            paths.legacy_plugin_config_file(id),
            root.join("plugins").join(id).join("config.json")
        );
    }

    #[test]
    fn ensure_dirs_creates_every_managed_directory() {
        let temp = TestDir::new();
        let paths = CorsaxPaths::new(temp.0.join("nested").join(".corsax"));
        paths.ensure_dirs().expect("create managed directories");
        for directory in [
            &paths.root,
            &paths.plugins_dir,
            &paths.data_dir,
            &paths.logs_dir,
            &paths.cache_dir,
        ] {
            assert!(
                directory.is_dir(),
                "{} was not created",
                directory.display()
            );
        }
    }

    #[test]
    fn home_resolution_requires_an_absolute_path() {
        let home = Path::new("/home/test");
        let paths = CorsaxPaths::from_home(home).expect("absolute home");
        assert_eq!(paths.root, home.join(".corsax"));
        assert!(
            CorsaxPaths::from_home(Path::new("relative-home")).is_none(),
            "relative home must not resolve managed paths"
        );
    }
}
