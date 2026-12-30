//! Structured corsax-netd endpoint errors shared by the worker and UI.

use std::fmt;
use std::io;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

/// Stable, user-visible prefix for an unavailable netd socket.
#[cfg(target_os = "linux")]
pub(crate) const NETD_UNAVAILABLE_ERROR: &str = "corsax-netd is not running";

/// The structured result of a failed netd socket connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetdConnectionError {
    pub(crate) kind: io::ErrorKind,
    #[cfg(target_os = "linux")]
    pub(crate) path: PathBuf,
    #[cfg(target_os = "linux")]
    source: String,
}

impl NetdConnectionError {
    #[cfg(target_os = "linux")]
    pub(crate) fn new(path: &Path, error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            path: path.to_path_buf(),
            source: error.to_string(),
        }
    }

    /// Only these connect failures mean that the daemon is unavailable.
    pub(crate) fn is_unavailable(&self) -> bool {
        matches!(
            self.kind,
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
        )
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn detail(&self) -> String {
        if self.is_unavailable() {
            format!(
                "{NETD_UNAVAILABLE_ERROR} or is unreachable at {}: {}",
                self.path.display(),
                self.source
            )
        } else {
            format!(
                "could not connect to corsax-netd at {}: {}",
                self.path.display(),
                self.source
            )
        }
    }
}

/// An internal connection failure with optional structured netd metadata.
///
/// This deliberately does not redesign every plugin/worker error into a public
/// typed error API; it preserves only the information the UI needs to offer the
/// explicit Proxy recovery action safely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConnectionError {
    pub(crate) detail: String,
    pub(crate) netd_connection: Option<NetdConnectionError>,
}

impl ConnectionError {
    pub(crate) fn message(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            netd_connection: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn netd_connect(path: &Path, error: io::Error) -> Self {
        let netd_connection = NetdConnectionError::new(path, &error);
        let detail = netd_connection.detail();
        Self {
            detail,
            netd_connection: Some(netd_connection),
        }
    }
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl std::error::Error for ConnectionError {}

impl From<String> for ConnectionError {
    fn from(detail: String) -> Self {
        Self::message(detail)
    }
}

impl From<&str> for ConnectionError {
    fn from(detail: &str) -> Self {
        Self::message(detail)
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "netd/tests.rs"]
mod tests;
