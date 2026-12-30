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
            env::temp_dir().join(format!("corsax-atomic-test-{}-{index}", std::process::id()));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale atomic test dir");
        }
        fs::create_dir_all(&path).expect("create atomic test dir");
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn write_atomic_replaces_target_and_leaves_no_temp_file() {
    let temp = TestDir::new();
    let target = temp.0.join("nested").join("settings.json");
    write_atomic(&target, b"first", "settings").expect("first write");
    assert_eq!(fs::read(&target).expect("read target"), b"first");
    write_atomic(&target, b"second", "settings").expect("replace write");
    assert_eq!(fs::read(&target).expect("read target"), b"second");

    let mut entries = fs::read_dir(target.parent().expect("parent"))
        .expect("read parent")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    entries.sort();
    assert_eq!(entries, vec!["settings.json".to_owned()]);
}
