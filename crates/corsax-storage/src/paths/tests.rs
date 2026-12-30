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
