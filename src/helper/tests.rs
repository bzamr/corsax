use std::env;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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
