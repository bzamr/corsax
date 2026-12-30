use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "corsax-plugin-files-test-{}-{index}",
            std::process::id()
        ));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale plugin files test dir");
        }
        fs::create_dir_all(&path).expect("create plugin files test dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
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

fn write_source(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    fs::create_dir_all(dir).expect("create source directory");
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write source file");
    path
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names = fs::read_dir(dir)
        .expect("read plugin files dir")
        .map(|entry| {
            entry
                .expect("read plugin file entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn import_copies_content_and_returns_only_the_relative_name() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.files";
    let bytes = b"\x00\x01plugin certificate\n";
    let source = write_source(&temp.path().join("source"), "cert.pem", bytes);

    let relative =
        import_plugin_file(&paths, plugin_id, &source, None).expect("import plugin file");
    assert_eq!(relative, "cert.pem");

    let resolved =
        resolve_plugin_file(&paths, plugin_id, &relative).expect("resolve imported file");
    assert_eq!(resolved, paths.plugin_files_dir(plugin_id).join("cert.pem"));
    assert_eq!(fs::read(&resolved).expect("read imported file"), bytes);
    assert!(source.is_file(), "source file must remain in place");
    assert_eq!(
        entries(&paths.plugin_files_dir(plugin_id)),
        vec!["cert.pem"]
    );
}

#[test]
fn import_avoids_clobbering_an_unrelated_collision() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.collision";
    let files_dir = paths.plugin_files_dir(plugin_id);
    fs::create_dir_all(&files_dir).expect("create plugin files dir");
    fs::write(files_dir.join("cert.pem"), b"unrelated").expect("write unrelated file");
    let source = write_source(&temp.path().join("source"), "cert.pem", b"new");

    let relative =
        import_plugin_file(&paths, plugin_id, &source, None).expect("import colliding file");
    assert_eq!(relative, "cert-1.pem");
    assert_eq!(
        fs::read(files_dir.join("cert.pem")).expect("read unrelated"),
        b"unrelated"
    );
    assert_eq!(
        fs::read(files_dir.join("cert-1.pem")).expect("read imported"),
        b"new"
    );
}

#[test]
fn import_replaces_the_previous_file_and_cleans_up_stale_entries() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.stale";
    let files_dir = paths.plugin_files_dir(plugin_id);
    fs::create_dir_all(&files_dir).expect("create plugin files dir");
    fs::write(files_dir.join("old.pem"), b"old").expect("write stale file");
    fs::write(files_dir.join("keep.txt"), b"keep").expect("write unrelated file");
    let source = write_source(&temp.path().join("source"), "new.pem", b"fresh");

    let relative = import_plugin_file(&paths, plugin_id, &source, Some("old.pem"))
        .expect("replace previous file");
    assert_eq!(relative, "new.pem");
    assert_eq!(
        fs::read(files_dir.join("new.pem")).expect("read new file"),
        b"fresh"
    );
    assert!(!files_dir.join("old.pem").exists(), "stale file survived");
    assert_eq!(
        fs::read(files_dir.join("keep.txt")).expect("read unrelated file"),
        b"keep"
    );

    let replacement = write_source(&temp.path().join("source"), "new.pem", b"replacement");
    let same_name = import_plugin_file(&paths, plugin_id, &replacement, Some("new.pem"))
        .expect("replace with the same relative name");
    assert_eq!(same_name, "new.pem");
    assert_eq!(
        fs::read(files_dir.join("new.pem")).expect("read replacement"),
        b"replacement"
    );
    assert_eq!(entries(&files_dir), vec!["keep.txt", "new.pem"]);
}

#[test]
fn import_rejects_non_file_and_non_regular_sources() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.invalid-source";
    let directory = temp.path().join("source-dir");
    fs::create_dir_all(&directory).expect("create source directory");
    let error =
        import_plugin_file(&paths, plugin_id, &directory, None).expect_err("directory source");
    assert!(error.contains("regular file"), "{error}");
    assert!(!paths.plugin_files_dir(plugin_id).exists());

    let missing = temp.path().join("missing.pem");
    assert!(import_plugin_file(&paths, plugin_id, &missing, None).is_err());
    assert!(!paths.plugin_files_dir(plugin_id).exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real = write_source(&temp.path().join("source"), "real.pem", b"real");
        let link = temp.path().join("link.pem");
        symlink(&real, &link).expect("create source symlink");
        let error = import_plugin_file(&paths, plugin_id, &link, None).expect_err("symlink source");
        assert!(error.contains("symlink"), "{error}");
    }
}

#[test]
fn resolve_and_delete_reject_path_traversal_and_absolute_paths() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.traversal";
    let files_dir = paths.plugin_files_dir(plugin_id);
    fs::create_dir_all(&files_dir).expect("create plugin files dir");
    let outside = paths.plugin_data_dir(plugin_id).join("outside.txt");
    fs::write(&outside, b"outside").expect("write outside file");
    let unrelated = temp.path().join("unrelated.txt");
    fs::write(&unrelated, b"unrelated").expect("write unrelated file");

    let unsafe_names = [
        "../outside.txt",
        "../../unrelated.txt",
        "/tmp/unrelated.txt",
        "nested/file.txt",
        "..",
        ".",
        "",
    ];
    for name in unsafe_names {
        assert!(
            resolve_plugin_file(&paths, plugin_id, name).is_err(),
            "resolve accepted unsafe name {name:?}"
        );
        assert!(
            delete_plugin_file(&paths, plugin_id, name).is_err(),
            "delete accepted unsafe name {name:?}"
        );
    }
    assert_eq!(fs::read(&outside).expect("outside survived"), b"outside");
    assert_eq!(
        fs::read(&unrelated).expect("unrelated survived"),
        b"unrelated"
    );
}

#[test]
fn import_rejects_traversal_in_previous_filename_without_side_effects() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.previous-traversal";
    let files_dir = paths.plugin_files_dir(plugin_id);
    fs::create_dir_all(&files_dir).expect("create plugin files dir");
    let outside = paths.plugin_data_dir(plugin_id).join("outside.txt");
    fs::write(&outside, b"outside").expect("write outside file");
    let source = write_source(&temp.path().join("source"), "fresh.txt", b"fresh");

    for previous in [
        Some("../outside.txt"),
        Some("../../unrelated.txt"),
        Some("/tmp/unrelated.txt"),
        Some("nested/old.txt"),
        Some(".."),
        Some("."),
        Some(""),
    ] {
        assert!(
            import_plugin_file(&paths, plugin_id, &source, previous).is_err(),
            "previous filename was accepted: {previous:?}"
        );
    }
    assert_eq!(fs::read(&outside).expect("outside survived"), b"outside");
    assert!(entries(&files_dir).is_empty());
}

#[test]
fn delete_removes_a_contained_file_and_ignores_missing_files() {
    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.delete";
    let source = write_source(&temp.path().join("source"), "file.txt", b"content");
    let relative =
        import_plugin_file(&paths, plugin_id, &source, None).expect("import plugin file");
    let resolved = resolve_plugin_file(&paths, plugin_id, &relative).expect("resolve");

    delete_plugin_file(&paths, plugin_id, &relative).expect("delete imported file");
    assert!(!resolved.exists());
    delete_plugin_file(&paths, plugin_id, &relative).expect("delete missing file");
}

#[cfg(unix)]
#[test]
fn symlinked_files_directory_rejects_import_resolve_and_delete() {
    use std::os::unix::fs::symlink;

    let temp = TestDir::new();
    let paths = temp.paths();
    let plugin_id = "io.example.symlink";
    let outside_dir = temp.path().join("outside");
    fs::create_dir_all(&outside_dir).expect("create outside dir");
    fs::write(outside_dir.join("victim.txt"), b"victim").expect("write victim");
    let plugin_data_dir = paths.plugin_data_dir(plugin_id);
    fs::create_dir_all(&plugin_data_dir).expect("create plugin data dir");
    symlink(&outside_dir, paths.plugin_files_dir(plugin_id)).expect("link files dir outside");

    let source = write_source(&temp.path().join("source"), "new.txt", b"new");
    assert!(import_plugin_file(&paths, plugin_id, &source, None).is_err());
    assert!(resolve_plugin_file(&paths, plugin_id, "victim.txt").is_err());
    assert!(delete_plugin_file(&paths, plugin_id, "victim.txt").is_err());
    assert_eq!(
        fs::read(outside_dir.join("victim.txt")).expect("victim survives"),
        b"victim"
    );
}
