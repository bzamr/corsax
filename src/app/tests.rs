//! Unit tests for app path encoding and desktop path resolution.

#[cfg(all(test, target_os = "linux"))]
mod desktop_path_tests {
    use std::path::{Path, PathBuf};

    use super::super::paths::paths_from;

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
    use std::path::PathBuf;

    use super::super::paths::{path_from_shared, shared_path};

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
