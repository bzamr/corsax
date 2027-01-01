use std::env;
use std::fs;
use std::path::PathBuf;

use crate::paths::CorsaxPaths;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "corsax-locations-test-{}-{index}",
            std::process::id()
        ));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale location test dir");
        }
        fs::create_dir_all(&path).expect("create location test dir");
        Self(path)
    }

    fn paths(&self) -> CorsaxPaths {
        CorsaxPaths::new(self.0.join(".corsax"))
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn precedence_is_user_provider_detected_untagged() {
    let selection = LocationSelection::new("io.example.vpn", "berlin");
    let mut overrides = CountryMap::new();
    let mut detected = CountryMap::new();
    set_detected_country(&mut detected, &selection, "ca").expect("detected country");

    let resolved = resolve_country(&selection, Some("de"), &overrides, &detected);
    assert_eq!(resolved.code.as_deref(), Some("DE"));
    assert_eq!(resolved.source, CountrySource::Provider);

    set_user_country(&mut overrides, &selection, Some("us")).expect("user override");
    let resolved = resolve_country(&selection, Some("de"), &overrides, &detected);
    assert_eq!(resolved.code.as_deref(), Some("US"));
    assert_eq!(resolved.source, CountrySource::User);

    set_user_country(&mut overrides, &selection, None).expect("clear override");
    let resolved = resolve_country(&selection, None, &overrides, &detected);
    assert_eq!(resolved.code.as_deref(), Some("CA"));
    assert_eq!(resolved.source, CountrySource::Detected);

    let resolved = resolve_country(&selection, None, &overrides, &CountryMap::new());
    assert_eq!(resolved.code, None);
    assert_eq!(resolved.source, CountrySource::Untagged);
}

#[test]
fn default_profile_and_override_clearing_use_the_same_key() {
    let selection = LocationSelection::for_plugin("io.example.vpn");
    let mut overrides = CountryMap::new();
    set_user_country(&mut overrides, &selection, Some("gb")).expect("default override");
    assert_eq!(location_key(&selection), ("io.example.vpn", ""));
    assert_eq!(
        resolve_country(&selection, None, &overrides, &CountryMap::new())
            .code
            .as_deref(),
        Some("GB")
    );
    set_user_country(&mut overrides, &selection, None).expect("clear default override");
    assert!(overrides.is_empty());
}

#[test]
fn detected_and_override_files_round_trip_independently() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let selection = LocationSelection::new("io.example.vpn", "berlin");
    let mut detected = CountryMap::new();
    let mut overrides = CountryMap::new();
    set_detected_country(&mut detected, &selection, "de").expect("detected");
    set_user_country(&mut overrides, &selection, Some("fr")).expect("override");

    save_detected_countries(&paths, &detected).expect("save detected");
    save_country_overrides(&paths, &overrides).expect("save overrides");
    assert!(
        paths
            .detected_countries_file()
            .starts_with(&paths.cache_dir)
    );
    assert!(paths.country_overrides_file().starts_with(&paths.data_dir));
    assert_eq!(load_detected_countries(&paths), detected);
    assert_eq!(load_country_overrides(&paths), overrides);
}

#[test]
fn selection_round_trip_and_clear() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let selection = LocationSelection::new("io.example.vpn", "berlin");
    save_location_selection(&paths, &selection).expect("save selection");
    assert_eq!(load_location_selection(&paths), Some(selection.clone()));
    clear_location_selection(&paths).expect("clear selection");
    assert_eq!(load_location_selection(&paths), None);
    clear_location_selection(&paths).expect("clear is idempotent");
}

#[test]
fn invalid_codes_and_unsafe_selections_are_rejected() {
    let selection = LocationSelection::new("io.example.vpn", "berlin");
    let mut countries = CountryMap::new();
    assert!(set_user_country(&mut countries, &selection, Some("USA")).is_err());
    assert!(set_detected_country(&mut countries, &selection, "XX").is_err());
    let unsafe_selection = LocationSelection::for_plugin("bad:id");
    assert!(set_user_country(&mut countries, &unsafe_selection, Some("US")).is_err());
    assert!(countries.is_empty());
    assert_eq!(normalize_country_code(Some(" us ")), Some("US".to_owned()));
    assert_eq!(normalize_country_code(Some("U1")), None);
}

#[test]
fn malformed_cache_data_is_ignored_without_touching_other_files() {
    let temp = TestDir::new();
    let paths = temp.paths();
    fs::create_dir_all(&paths.cache_dir).expect("create cache");
    fs::write(paths.detected_countries_file(), "not json").expect("write malformed cache");
    assert!(load_detected_countries(&paths).is_empty());
}
