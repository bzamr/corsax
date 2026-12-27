//! Imported plugin files stored below `data/<plugin_id>/files/`.
//!
//! File values in `config.json` are names relative to the plugin's `files/`
//! directory. These helpers sanitize filenames, keep every operation inside
//! that directory, preserve unrelated collisions, and remove replaced files.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use corsax_core::is_safe_plugin_id;

use crate::paths::CorsaxPaths;

/// Maximum number of numeric suffixes tried when a filename is taken.
const MAX_COLLISION_ATTEMPTS: usize = 10_000;

/// Copies a user-selected file into `data/<plugin_id>/files/`.
///
/// `source_path` must be an existing regular, non-symlink file. Directory
/// components are stripped from its filename, and the sanitized filename must
/// be one safe portable component. If that name is already used by an unrelated
/// file, a numeric suffix such as `name-1.ext` is chosen instead of clobbering
/// it; reusing the `previous_relative_name` slot is allowed.
///
/// When `previous_relative_name` names a different file, that previous file is
/// removed from the plugin's `files/` directory after the new copy succeeds.
/// Missing previous files are ignored. Returns the new relative filename to
/// store in `data/<plugin_id>/config.json`.
///
/// # Errors
///
/// Returns a path-based message when the plugin id, source file, or previous
/// filename is invalid, the copy fails, or a stale path is not a removable file.
pub fn import_plugin_file(
    paths: &CorsaxPaths,
    plugin_id: &str,
    source_path: &Path,
    previous_relative_name: Option<&str>,
) -> Result<String, String> {
    ensure_safe_plugin_id(plugin_id)?;
    if let Some(previous) = previous_relative_name {
        validate_relative_name(previous)?;
    }

    let source_metadata = fs::symlink_metadata(source_path).map_err(|error| {
        format!(
            "failed to inspect source file {}: {error}",
            source_path.display()
        )
    })?;
    if source_metadata.file_type().is_symlink() {
        return Err(format!(
            "source file {} must not be a symlink",
            source_path.display()
        ));
    }
    if !source_metadata.is_file() {
        return Err(format!(
            "source file {} must be a regular file",
            source_path.display()
        ));
    }

    let original_name = source_file_name(source_path)?;
    let files_dir = checked_plugin_files_dir(paths, plugin_id, true)?;
    let target_name = choose_target_name(&files_dir, &original_name, previous_relative_name)?;
    copy_file_into(&files_dir, source_path, &target_name)?;

    if let Some(previous) = previous_relative_name
        && previous != target_name
    {
        let stale = contained_path(&files_dir, previous)?;
        remove_file_if_present(&stale)?;
    }
    Ok(target_name)
}

/// Resolves a relative plugin filename to its safe absolute path.
///
/// The filename must be one portable relative component and must stay directly
/// inside `data/<plugin_id>/files/`. This works whether or not the file exists.
///
/// # Errors
///
/// Returns a path-based message when the plugin id or filename is unsafe or the
/// managed directory is a symlink or not a directory.
pub fn resolve_plugin_file(
    paths: &CorsaxPaths,
    plugin_id: &str,
    relative_name: &str,
) -> Result<PathBuf, String> {
    ensure_safe_plugin_id(plugin_id)?;
    validate_relative_name(relative_name)?;
    let files_dir = checked_plugin_files_dir(paths, plugin_id, false)?;
    contained_path(&files_dir, relative_name)
}

/// Deletes one plugin file after verifying it stays inside the plugin
/// `files/` directory. Missing files are treated as already deleted.
///
/// # Errors
///
/// Returns a path-based message when the plugin id or filename is unsafe, the
/// managed directory is unsafe, or the file exists but cannot be removed.
pub fn delete_plugin_file(
    paths: &CorsaxPaths,
    plugin_id: &str,
    relative_name: &str,
) -> Result<(), String> {
    ensure_safe_plugin_id(plugin_id)?;
    validate_relative_name(relative_name)?;
    let files_dir = checked_plugin_files_dir(paths, plugin_id, false)?;
    let target = contained_path(&files_dir, relative_name)?;
    remove_file_if_present(&target)
}

fn ensure_safe_plugin_id(plugin_id: &str) -> Result<(), String> {
    if !is_safe_plugin_id(plugin_id) {
        return Err("plugin id is not a safe plugin folder name".to_owned());
    }
    let mut components = Path::new(plugin_id).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err("plugin id is not a safe plugin folder name".to_owned()),
    }
}

fn validate_relative_name(relative_name: &str) -> Result<(), String> {
    if relative_name.is_empty() {
        return Err("plugin file name must not be empty".to_owned());
    }
    if !is_safe_plugin_id(relative_name) {
        return Err(format!(
            "plugin file name {relative_name:?} is not a safe relative file name"
        ));
    }
    let mut components = Path::new(relative_name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(format!(
            "plugin file name {relative_name:?} must be a single relative name"
        )),
    }
}

fn source_file_name(source_path: &Path) -> Result<String, String> {
    let name = source_path
        .file_name()
        .ok_or_else(|| format!("source file {} has no file name", source_path.display()))?;
    let name = name.to_str().ok_or_else(|| {
        format!(
            "source file {} has a file name that is not valid UTF-8",
            source_path.display()
        )
    })?;
    validate_relative_name(name)?;
    Ok(name.to_owned())
}

fn checked_plugin_files_dir(
    paths: &CorsaxPaths,
    plugin_id: &str,
    create: bool,
) -> Result<PathBuf, String> {
    let data_dir = paths.data_dir();
    let plugin_data_dir = paths.plugin_data_dir(plugin_id);
    let files_dir = paths.plugin_files_dir(plugin_id);
    check_directory_component(&data_dir, "data directory")?;
    check_directory_component(&plugin_data_dir, "plugin data directory")?;
    check_directory_component(&files_dir, "plugin files directory")?;

    if create {
        fs::create_dir_all(&files_dir).map_err(|error| {
            format!(
                "failed to create plugin files directory {}: {error}",
                files_dir.display()
            )
        })?;
        check_directory_component(&plugin_data_dir, "plugin data directory")?;
        check_directory_component(&files_dir, "plugin files directory")?;
    }
    Ok(files_dir)
}

fn check_directory_component(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(format!("{label} {} must not be a symlink", path.display()))
        }
        Ok(metadata) if !metadata.is_dir() => {
            Err(format!("{label} {} is not a directory", path.display()))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "failed to inspect {label} {}: {error}",
            path.display()
        )),
    }
}

fn contained_path(files_dir: &Path, relative_name: &str) -> Result<PathBuf, String> {
    validate_relative_name(relative_name)?;
    let candidate = files_dir.join(relative_name);
    if candidate.parent() != Some(files_dir) || !candidate.starts_with(files_dir) {
        return Err(format!(
            "plugin file {relative_name:?} resolves outside {}",
            files_dir.display()
        ));
    }
    Ok(candidate)
}

fn choose_target_name(
    files_dir: &Path,
    original: &str,
    previous: Option<&str>,
) -> Result<String, String> {
    if candidate_available(files_dir, original, previous)? {
        return Ok(original.to_owned());
    }
    for index in 1..=MAX_COLLISION_ATTEMPTS {
        let candidate = suffixed_name(original, index);
        validate_relative_name(&candidate)?;
        if candidate_available(files_dir, &candidate, previous)? {
            return Ok(candidate);
        }
    }
    Err(format!(
        "failed to find an unused plugin file name for {original}"
    ))
}

fn candidate_available(
    files_dir: &Path,
    candidate: &str,
    previous: Option<&str>,
) -> Result<bool, String> {
    let target = contained_path(files_dir, candidate)?;
    match fs::symlink_metadata(&target) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(format!(
            "failed to inspect plugin file {}: {error}",
            target.display()
        )),
        Ok(metadata) if metadata.is_dir() => {
            if previous == Some(candidate) {
                Err(format!("plugin file {} is a directory", target.display()))
            } else {
                Ok(false)
            }
        }
        Ok(_) => Ok(previous == Some(candidate)),
    }
}

fn suffixed_name(original: &str, index: usize) -> String {
    let path = Path::new(original);
    let stem = path.file_stem().and_then(OsStr::to_str).unwrap_or(original);
    match path.extension().and_then(OsStr::to_str) {
        Some(extension) => format!("{stem}-{index}.{extension}"),
        None => format!("{stem}-{index}"),
    }
}

fn copy_file_into(files_dir: &Path, source_path: &Path, target_name: &str) -> Result<(), String> {
    let target = contained_path(files_dir, target_name)?;
    let (temp_path, mut temp_file) = create_temp_file(files_dir)?;
    let _cleanup = TempFileGuard(&temp_path);

    let mut source = File::open(source_path).map_err(|error| {
        format!(
            "failed to open source file {}: {error}",
            source_path.display()
        )
    })?;
    io::copy(&mut source, &mut temp_file).map_err(|error| {
        format!(
            "failed to copy source file {}: {error}",
            source_path.display()
        )
    })?;
    temp_file.sync_all().map_err(|error| {
        format!(
            "failed to sync imported plugin file {}: {error}",
            temp_path.display()
        )
    })?;
    drop(temp_file);

    fs::rename(&temp_path, &target).map_err(|error| {
        format!(
            "failed to move imported plugin file into {}: {error}",
            target.display()
        )
    })?;
    Ok(())
}

fn create_temp_file(files_dir: &Path) -> Result<(PathBuf, File), String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate =
            files_dir.join(format!(".corsax-import-{}-{index}.tmp", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(crate::atomic_file::PRIVATE_FILE_MODE);
        }
        match options.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "failed to create temporary imported file {}: {error}",
                    candidate.display()
                ));
            }
        }
    }
}

struct TempFileGuard<'a>(&'a Path);

impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

fn remove_file_if_present(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.is_dir() {
                return Err(format!(
                    "refusing to delete plugin directory {}",
                    path.display()
                ));
            }
            fs::remove_file(path).map_err(|error| {
                format!("failed to delete plugin file {}: {error}", path.display())
            })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "failed to inspect plugin file {}: {error}",
            path.display()
        )),
    }
}

#[cfg(test)]
mod tests {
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
            let error =
                import_plugin_file(&paths, plugin_id, &link, None).expect_err("symlink source");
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
}
