//! Linux helper installation: stages the bundled setup script and daemon binary
//! in a private temporary directory and runs the script as root through
//! `pkexec`'s native OS authentication dialog.

use std::env;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;

const INSTALL_HELPER_SCRIPT: &str = include_str!("../crates/corsax-netd/install-helper.sh");
const SYSTEMD_UNIT: &str = include_str!("../crates/corsax-netd/systemd/corsax-netd.service");
const SCRIPT_FILE_NAME: &str = "install-helper.sh";
const UNIT_FILE_NAME: &str = "corsax-netd.service";
const BINARY_FILE_NAME: &str = "corsax-netd";
const RELOGIN_MARKER: &str = "CORSAX_RELOGIN_REQUIRED=1";
const MAX_DIAGNOSTIC_CHARS: usize = 1024;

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

#[path = "helper/files.rs"]
mod files;

use files::{StagingDir, write_netd_binary, write_new_file};

#[cfg(test)]
mod tests;
