//! Linux helper installation: stages the bundled setup script and daemon binary
//! in a private temporary directory and runs the script as root through
//! `pkexec`'s native OS authentication dialog.

use std::env;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const INSTALL_HELPER_SCRIPT: &str = include_str!("../crates/corsax-netd/install-helper.sh");
const SYSTEMD_UNIT: &str = include_str!("../crates/corsax-netd/systemd/corsax-netd.service");
const SCRIPT_FILE_NAME: &str = "install-helper.sh";
const UNIT_FILE_NAME: &str = "corsax-netd.service";
const BINARY_FILE_NAME: &str = "corsax-netd";
const RELOGIN_MARKER: &str = "CORSAX_RELOGIN_REQUIRED=1";
const MAX_DIAGNOSTIC_CHARS: usize = 1024;
const MAX_STAGING_ATTEMPTS: u64 = 128;

/// Result of a successful helper installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HelperInstallResult {
    pub(crate) relogin_required: bool,
}

enum NetdBinary {
    File(PathBuf),
    #[cfg(corsax_bundled_netd)]
    Embedded(&'static [u8]),
}

/// Installs or updates the Linux corsax-netd helper through pkexec.
///
/// Production callers pass `None` for all overrides. Tests can inject a fake
/// pkexec executable, a dummy netd binary, and an explicit user name.
pub(crate) fn install_helper(
    pkexec_program: Option<&Path>,
    netd_binary_override: Option<&Path>,
    user: Option<&str>,
) -> Result<HelperInstallResult, String> {
    let user = resolve_user(user)?;
    let netd_binary = resolve_netd_binary(netd_binary_override)?;

    let staging = StagingDir::create()?;
    let script_path = staging.path().join(SCRIPT_FILE_NAME);
    write_new_file(&script_path, 0o700, INSTALL_HELPER_SCRIPT.as_bytes())?;

    let unit_path = staging.path().join(UNIT_FILE_NAME);
    write_new_file(&unit_path, 0o644, SYSTEMD_UNIT.as_bytes())?;

    let binary_path = staging.path().join(BINARY_FILE_NAME);
    write_netd_binary(&binary_path, &netd_binary)?;

    let pkexec = pkexec_program.unwrap_or(Path::new("pkexec"));
    let output = Command::new(pkexec)
        .arg("/bin/sh")
        .arg(&script_path)
        .arg(&user)
        .arg(&binary_path)
        .arg(&unit_path)
        .output()
        .map_err(|error| {
            format!(
                "failed to launch {}: {error}; ensure polkit's pkexec is installed",
                pkexec.display()
            )
        })?;

    match output.status.code() {
        Some(0) => Ok(HelperInstallResult {
            relogin_required: parse_relogin_required(&output.stdout),
        }),
        Some(126) => Err(
            "helper installation was cancelled or authorization was denied in the OS dialog"
                .to_owned(),
        ),
        Some(127) => Err(
            "helper installation could not be started (exit status 127); \
             pkexec or /bin/sh may be unavailable"
                .to_owned(),
        ),
        Some(code) => Err(format!(
            "helper installation failed with exit status {code}: {}",
            trimmed_stderr(&output.stderr)
        )),
        None => Err("helper installation was terminated by a signal before completing".to_owned()),
    }
}

fn resolve_user(user: Option<&str>) -> Result<String, String> {
    if let Some(user) = user {
        validate_user(user)?;
        return Ok(user.to_owned());
    }
    for key in ["USER", "LOGNAME"] {
        if let Ok(value) = env::var(key)
            && !value.is_empty()
        {
            validate_user(&value)?;
            return Ok(value);
        }
    }
    Err(
        "could not determine the current desktop user; set USER or LOGNAME and try again"
            .to_owned(),
    )
}

fn validate_user(user: &str) -> Result<(), String> {
    if user.is_empty()
        || user.starts_with('-')
        || user.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(format!("invalid desktop user name {user:?}"));
    }
    Ok(())
}

fn resolve_netd_binary(override_path: Option<&Path>) -> Result<NetdBinary, String> {
    if let Some(path) = override_path {
        require_regular_readable_file(path, "corsax-netd binary override")?;
        return Ok(NetdBinary::File(path.to_path_buf()));
    }
    resolve_default_netd_binary()
}

#[cfg(corsax_bundled_netd)]
fn resolve_default_netd_binary() -> Result<NetdBinary, String> {
    Ok(NetdBinary::Embedded(include_bytes!(concat!(
        env!("OUT_DIR"),
        "/corsax-netd"
    ))))
}

#[cfg(not(corsax_bundled_netd))]
fn resolve_default_netd_binary() -> Result<NetdBinary, String> {
    let mut searched = Vec::new();
    for path in fallback_netd_paths() {
        if is_regular_readable_file(&path) {
            return Ok(NetdBinary::File(path));
        }
        searched.push(path);
    }
    let locations = searched
        .iter()
        .map(|path| format!("  - {}", path.display()))
        .collect::<Vec<_>>()
        .join("\n");
    Err(format!(
        "corsax-netd binary was not found; build it with `cargo build --release -p corsax-netd` \
         or install Corsax from a package that bundles the helper. Searched:\n{locations}"
    ))
}

#[cfg(not(corsax_bundled_netd))]
fn fallback_netd_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        paths.push(dir.join(BINARY_FILE_NAME));
    }
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    paths.push(
        manifest_dir
            .join("target")
            .join("release")
            .join(BINARY_FILE_NAME),
    );
    paths.push(
        manifest_dir
            .join("target")
            .join("debug")
            .join(BINARY_FILE_NAME),
    );
    paths.push(Path::new("/usr/bin").join(BINARY_FILE_NAME));
    paths
}

fn is_regular_readable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    metadata.is_file() && File::open(path).is_ok()
}

fn require_regular_readable_file(path: &Path, label: &str) -> Result<(), String> {
    let metadata = fs::metadata(path)
        .map_err(|error| format!("{label} {} is not accessible: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{label} {} is not a regular file", path.display()));
    }
    let file = File::open(path)
        .map_err(|error| format!("{label} {} is not readable: {error}", path.display()))?;
    drop(file);
    Ok(())
}

fn parse_relogin_required(stdout: &[u8]) -> bool {
    String::from_utf8_lossy(stdout)
        .lines()
        .any(|line| line.trim() == RELOGIN_MARKER)
}

fn trimmed_stderr(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return "no error output".to_owned();
    }
    let mut chars = trimmed.chars();
    let message: String = chars.by_ref().take(MAX_DIAGNOSTIC_CHARS).collect();
    if chars.next().is_some() {
        format!("{message}...")
    } else {
        message
    }
}

fn create_new_file(path: &Path, mode: u32) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|error| format!("failed to create {}: {error}", path.display()))
}

fn finalize_file(path: &Path, mode: u32) -> Result<(), String> {
    fs::set_permissions(path, Permissions::from_mode(mode))
        .map_err(|error| format!("failed to set permissions on {}: {error}", path.display()))
}

fn write_new_file(path: &Path, mode: u32, contents: &[u8]) -> Result<(), String> {
    let mut file = create_new_file(path, mode)?;
    file.write_all(contents)
        .map_err(|error| format!("failed to write {}: {error}", path.display()))?;
    drop(file);
    finalize_file(path, mode)
}

fn write_netd_binary(path: &Path, binary: &NetdBinary) -> Result<(), String> {
    let mut output = create_new_file(path, 0o755)?;
    match binary {
        #[cfg(corsax_bundled_netd)]
        NetdBinary::Embedded(bytes) => output
            .write_all(bytes)
            .map_err(|error| format!("failed to write {}: {error}", path.display()))?,
        NetdBinary::File(source) => {
            let mut input = File::open(source).map_err(|error| {
                format!(
                    "failed to open corsax-netd binary {}: {error}",
                    source.display()
                )
            })?;
            io::copy(&mut input, &mut output)
                .map_err(|error| format!("failed to stage {}: {error}", source.display()))?;
        }
    }
    drop(output);
    finalize_file(path, 0o755)
}

struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    fn create() -> Result<Self, String> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let base = env::temp_dir();
        for _ in 0..MAX_STAGING_ATTEMPTS {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("corsax-helper-{}-{id}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let staging = Self { path };
                    fs::set_permissions(&staging.path, Permissions::from_mode(0o700)).map_err(
                        |error| {
                            format!(
                                "failed to set private permissions on staging directory {}: {error}",
                                staging.path.display()
                            )
                        },
                    )?;
                    return Ok(staging);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(format!(
                        "failed to create staging directory in {}: {error}",
                        base.display()
                    ));
                }
            }
        }
        Err(format!(
            "could not allocate a staging directory in {}",
            base.display()
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            eprintln!(
                "corsax-helper: failed to remove staging directory {}: {error}",
                self.path.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(name: &str) -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "corsax-helper-test-{}-{id}-{name}",
                std::process::id()
            ));
            if path.exists() {
                fs::remove_dir_all(&path).expect("remove stale helper test dir");
            }
            fs::create_dir_all(&path).expect("create helper test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_executable(path: &Path, contents: &str) {
        // Copy in a child process so concurrent test threads cannot inherit an
        // open write fd and trigger ETXTBSY when the executable is launched.
        let source = path.with_extension("tmp-src");
        fs::write(&source, contents).expect("write executable source");
        let status = Command::new("cp")
            .arg(&source)
            .arg(path)
            .status()
            .expect("run cp for test executable");
        assert!(status.success(), "copying test executable failed: {status}");
        let _ = fs::remove_file(&source);
        fs::set_permissions(path, Permissions::from_mode(0o755)).expect("chmod executable");
    }

    fn write_dummy_netd(dir: &Path) -> PathBuf {
        let path = dir.join("dummy-corsax-netd");
        write_executable(&path, "#!/bin/sh\nexit 0\n");
        path
    }

    fn write_fake_pkexec(dir: &Path, name: &str, behavior: &str) -> PathBuf {
        let path = dir.join(name);
        let body = format!(
            "#!/bin/sh\n\
             set -eu\n\
             record_dir=\"${{0%/*}}\"\n\
             printf '%s\\n' \"$1\" \"$2\" \"$3\" \"$4\" \"$5\" > \"$record_dir/args.txt\"\n\
             {{\n\
             stat -c '%a' \"${{2%/*}}\"\n\
             stat -c '%a' \"$2\"\n\
             stat -c '%a' \"$4\"\n\
             stat -c '%a' \"$5\"\n\
             }} > \"$record_dir/modes.txt\"\n\
             {behavior}\n"
        );
        write_executable(&path, &body);
        path
    }

    fn recorded_lines(dir: &Path, file: &str) -> Vec<String> {
        fs::read_to_string(dir.join(file))
            .unwrap_or_else(|error| panic!("read {file}: {error}"))
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn install_helper_stages_files_reports_relogin_and_cleans_up() {
        let dir = TestDir::new("success");
        let fake_pkexec = write_fake_pkexec(
            dir.path(),
            "pkexec-ok",
            "echo 'CORSAX_RELOGIN_REQUIRED=1'\nexit 0",
        );
        let dummy_netd = write_dummy_netd(dir.path());

        let result = install_helper(Some(&fake_pkexec), Some(&dummy_netd), Some("alice"))
            .expect("helper install succeeds");
        assert!(result.relogin_required);

        let args = recorded_lines(dir.path(), "args.txt");
        assert_eq!(args.len(), 5);
        assert_eq!(args[0], "/bin/sh");
        assert_eq!(args[2], "alice");

        let script_path = Path::new(&args[1]);
        let binary_path = Path::new(&args[3]);
        let unit_path = Path::new(&args[4]);
        assert_eq!(
            script_path.file_name().and_then(|name| name.to_str()),
            Some(SCRIPT_FILE_NAME)
        );
        assert_eq!(
            binary_path.file_name().and_then(|name| name.to_str()),
            Some(BINARY_FILE_NAME)
        );
        assert_eq!(
            unit_path.file_name().and_then(|name| name.to_str()),
            Some(UNIT_FILE_NAME)
        );
        let staging = script_path.parent().expect("script has staging parent");
        assert_eq!(binary_path.parent(), Some(staging));
        assert_eq!(unit_path.parent(), Some(staging));
        assert!(
            staging
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(
                    |name| name.starts_with(&format!("corsax-helper-{}-", std::process::id()))
                ),
            "unexpected staging directory: {}",
            staging.display()
        );
        assert!(
            !staging.exists(),
            "staging directory must be removed after install"
        );

        let modes = recorded_lines(dir.path(), "modes.txt");
        assert_eq!(modes, ["700", "700", "755", "644"]);
    }

    #[test]
    fn install_helper_reports_when_relogin_is_not_needed() {
        let dir = TestDir::new("no-relogin");
        let fake_pkexec = write_fake_pkexec(
            dir.path(),
            "pkexec-no-relogin",
            "echo 'CORSAX_RELOGIN_REQUIRED=0'\nexit 0",
        );
        let dummy_netd = write_dummy_netd(dir.path());

        let result = install_helper(Some(&fake_pkexec), Some(&dummy_netd), Some("alice"))
            .expect("helper install succeeds");
        assert!(!result.relogin_required);
    }

    #[test]
    fn install_helper_failure_reports_status_and_cleans_up_staging() {
        let dir = TestDir::new("failure");
        let fake_pkexec = write_fake_pkexec(
            dir.path(),
            "pkexec-fail",
            "echo 'simulated failure' >&2\nexit 3",
        );
        let dummy_netd = write_dummy_netd(dir.path());

        let error = install_helper(Some(&fake_pkexec), Some(&dummy_netd), Some("alice"))
            .expect_err("non-zero exit must fail");
        assert!(error.contains("exit status 3"), "{error}");
        assert!(error.contains("simulated failure"), "{error}");

        let args = recorded_lines(dir.path(), "args.txt");
        let script_path = Path::new(&args[1]);
        let staging = script_path.parent().expect("script has staging parent");
        assert!(
            !staging.exists(),
            "staging directory must be cleaned up after failure"
        );
    }

    #[test]
    fn pkexec_cancelled_and_launch_failures_have_friendly_errors() {
        let dir = TestDir::new("codes");
        let dummy_netd = write_dummy_netd(dir.path());

        let cancel = write_fake_pkexec(dir.path(), "pkexec-cancel", "exit 126");
        let error = install_helper(Some(&cancel), Some(&dummy_netd), Some("alice"))
            .expect_err("exit 126 must fail");
        assert!(
            error.contains("cancelled") || error.contains("denied"),
            "{error}"
        );

        let launch = write_fake_pkexec(dir.path(), "pkexec-launch", "exit 127");
        let error = install_helper(Some(&launch), Some(&dummy_netd), Some("alice"))
            .expect_err("exit 127 must fail");
        assert!(error.contains("127"), "{error}");

        let missing_pkexec = dir.path().join("missing-pkexec");
        let error = install_helper(Some(&missing_pkexec), Some(&dummy_netd), Some("alice"))
            .expect_err("missing pkexec must fail");
        assert!(error.contains("failed to launch"), "{error}");
    }

    #[test]
    fn missing_or_directory_netd_override_is_rejected() {
        let dir = TestDir::new("override");
        let missing = dir.path().join("missing-corsax-netd");
        let error = install_helper(None, Some(&missing), Some("alice"))
            .expect_err("missing override must fail");
        assert!(error.contains("missing-corsax-netd"), "{error}");
        assert!(error.contains("not accessible"), "{error}");

        let error = install_helper(None, Some(dir.path()), Some("alice"))
            .expect_err("directory override must fail");
        assert!(error.contains("not a regular file"), "{error}");
    }

    #[test]
    fn invalid_user_names_are_rejected() {
        let error = install_helper(None, None, Some("")).expect_err("empty user must fail");
        assert!(error.contains("invalid desktop user"), "{error}");

        let error = install_helper(None, None, Some("-oops")).expect_err("dash user must fail");
        assert!(error.contains("invalid desktop user"), "{error}");
    }

    #[test]
    fn relogin_marker_parsing_uses_exact_lines() {
        assert!(parse_relogin_required(
            b"systemctl output\nCORSAX_RELOGIN_REQUIRED=1\n"
        ));
        assert!(!parse_relogin_required(b"CORSAX_RELOGIN_REQUIRED=0\n"));
        assert!(!parse_relogin_required(b""));
        assert!(!parse_relogin_required(
            b"note: CORSAX_RELOGIN_REQUIRED=1 is not alone"
        ));
    }

    #[test]
    fn bundled_script_contains_required_privileged_operations() {
        assert!(INSTALL_HELPER_SCRIPT.starts_with("#!/bin/sh\n"));
        assert!(INSTALL_HELPER_SCRIPT.contains("set -eu"));
        for needle in [
            "getent group",
            "groupadd --system",
            "id -nG",
            "usermod --append --groups",
            "install -m 0755",
            "install -m 0644",
            "/usr/bin/corsax-netd",
            "/etc/systemd/system/corsax-netd.service",
            "systemctl daemon-reload",
            "systemctl enable corsax-netd.service",
            "systemctl restart corsax-netd.service",
            "CORSAX_RELOGIN_REQUIRED=",
        ] {
            assert!(
                INSTALL_HELPER_SCRIPT.contains(needle),
                "bundled script is missing {needle:?}"
            );
        }
        assert!(!INSTALL_HELPER_SCRIPT.contains("pipefail"));
        assert!(!INSTALL_HELPER_SCRIPT.contains("[["));
        assert!(SYSTEMD_UNIT.contains("ExecStart=/usr/bin/corsax-netd"));
        assert!(SYSTEMD_UNIT.contains("--client-gid corsax"));
    }

    #[test]
    fn bundled_script_has_valid_posix_shell_syntax() {
        let dir = TestDir::new("syntax");
        let path = dir.path().join("install-helper.sh");
        fs::write(&path, INSTALL_HELPER_SCRIPT).expect("write script copy");
        let status = Command::new("/bin/sh")
            .arg("-n")
            .arg(&path)
            .status()
            .expect("run /bin/sh -n");
        assert!(status.success(), "bundled script must pass sh -n");
    }
}
