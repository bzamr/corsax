//! Path encoding for NSH props and desktop filesystem path resolution.
//!
//! `RootProps` uses UTF-8 strings. Ordinary UTF-8 paths pass through unchanged;
//! non-UTF-8 paths are reversibly hex-encoded with a NUL-prefixed prefix that
//! cannot collide with a native path.

use std::path::{Path, PathBuf};

use nsh_core::prelude::*;

// RootProps uses UTF-8 strings. Keep ordinary UTF-8 paths unchanged for
// compatibility, and reversibly encode other OS strings instead of replacing
// bytes. The prefix contains NUL, which cannot occur in a native path, so it
// cannot collide with an unencoded path.
const PATH_PROP_PREFIX: &str = "\0corsax-path-v1:";
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn shared_path(path: &Path) -> SharedString {
    if let Some(text) = path.to_str()
        && !text.contains('\0')
    {
        return SharedString::from(text.to_owned());
    }
    let mut encoded = String::from(PATH_PROP_PREFIX);
    encoded.push_str(&encode_path(path));
    SharedString::from(encoded)
}

pub(crate) fn path_from_shared(path: &SharedString) -> PathBuf {
    let text = path.as_str();
    let Some(encoded) = text.strip_prefix(PATH_PROP_PREFIX) else {
        // Hand-built RootProps values may still use the original UTF-8 form.
        return PathBuf::from(text);
    };
    decode_hex(encoded)
        .and_then(|bytes| path_from_bytes(&bytes))
        .unwrap_or_else(|| {
            // A malformed hand-built value is kept as exact UTF-8 text. It can
            // fail at the filesystem boundary, but is never lossy converted.
            PathBuf::from(text)
        })
}

#[cfg(unix)]
fn encode_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;

    encode_hex(path.as_os_str().as_bytes())
}

#[cfg(windows)]
fn encode_path(path: &Path) -> String {
    use std::os::windows::ffi::OsStrExt;

    let wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
    let mut bytes = Vec::with_capacity(wide.len() * 2);
    for unit in wide {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    encode_hex(&bytes)
}

#[cfg(not(any(unix, windows)))]
fn encode_path(path: &Path) -> String {
    let text = path
        .to_str()
        .expect("non-UTF-8 paths require Unix or Windows OS strings");
    encode_hex(text.as_bytes())
}

#[cfg(unix)]
fn path_from_bytes(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;

    Some(PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec())))
}

#[cfg(windows)]
fn path_from_bytes(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;

    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let wide = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    Some(PathBuf::from(std::ffi::OsString::from_wide(&wide)))
}

#[cfg(not(any(unix, windows)))]
fn path_from_bytes(bytes: &[u8]) -> Option<PathBuf> {
    let text = std::str::from_utf8(bytes).ok()?;
    Some(PathBuf::from(text))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        encoded.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn decode_hex(encoded: &str) -> Option<Vec<u8>> {
    if !encoded.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.as_bytes().as_chunks::<2>().0 {
        bytes.push((hex_value(pair[0])? << 4) | hex_value(pair[1])?);
    }
    Some(bytes)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Filesystem locations used by the desktop app for plugins, settings, and data.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DesktopPaths {
    /// Data root directory (`~/.corsax/`).
    pub root: Option<PathBuf>,
    /// Disposable plugin runtime bundle directory (`<root>/plugins/`).
    pub plugins_dir: Option<PathBuf>,
    /// Persistent per-plugin data directory (`<root>/data/`).
    pub data_dir: Option<PathBuf>,
    /// Opt-in log directory (`<root>/logs/`).
    pub logs_dir: Option<PathBuf>,
    /// Disposable cache directory (`<root>/cache/`).
    pub cache_dir: Option<PathBuf>,
    /// Host preferences file (`<root>/settings.json`).
    pub settings_file: Option<PathBuf>,
    /// Directory containing installed plugin subfolders.
    pub discovery_root: Option<PathBuf>,
    /// Legacy state file that stores last-used selection and mode.
    pub state_path: Option<PathBuf>,
}

/// Resolves the desktop paths from the environment.
///
/// The home directory must be absolute so the managed layout cannot depend on
/// the process working directory.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[must_use]
pub fn desktop_paths() -> DesktopPaths {
    paths_from(home_dir().as_deref())
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn paths_from(home: Option<&Path>) -> DesktopPaths {
    let Some(home) = home.and_then(corsax_storage::paths::CorsaxPaths::from_home) else {
        return DesktopPaths::default();
    };
    DesktopPaths {
        root: Some(home.root.clone()),
        plugins_dir: Some(home.plugins_dir.clone()),
        data_dir: Some(home.data_dir.clone()),
        logs_dir: Some(home.logs_dir.clone()),
        cache_dir: Some(home.cache_dir.clone()),
        settings_file: Some(home.settings_file.clone()),
        discovery_root: Some(home.plugins_dir.clone()),
        state_path: Some(home.legacy_state_file()),
    }
}

#[cfg(target_os = "windows")]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .or_else(|| {
            let drive = std::env::var_os("HOMEDRIVE")?;
            let path = std::env::var_os("HOMEPATH")?;
            let mut home = std::ffi::OsString::from(drive);
            home.push(path);
            Some(PathBuf::from(home))
        })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn home_dir() -> Option<PathBuf> {
    for variable in ["HOME", "USERPROFILE"] {
        if let Some(path) = std::env::var_os(variable)
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty())
        {
            return Some(path);
        }
    }
    None
}
