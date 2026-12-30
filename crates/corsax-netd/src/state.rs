//! State file schema and atomic read/write helpers for crash recovery.
//!
//! The state file records daemon-owned resources so a restarted `corsax-netd`
//! can remove leftovers without touching unrelated system rules. Corrupt state
//! is reported as [`StateError::Corrupt`] and never causes blind deletion.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::protocol::{BypassMark, BypassSelector, IfName, Priorities, TableId};

/// Default runtime state file path.
pub const DEFAULT_STATE_PATH: &str = "/run/corsax-netd/state.json";

/// Policy governing what cleanup does when the owning session ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeardownPolicy {
    /// MVP behavior: remove all daemon-owned TUN link, rules, and custom routes.
    CleanAll,
    /// Seam for a future strict kill switch: preserve block rules on teardown.
    /// Not enabled in MVP.
    PreserveBlockRules,
}

/// Persistent record of one active `corsax-netd` session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateRecord {
    /// TUN interface name.
    pub ifname: IfName,
    /// Custom routing table id.
    pub table_id: TableId,
    /// Consecutive priorities of the three policy tiers.
    pub priorities: Priorities,
    /// Nonzero bypass fwmark.
    pub fwmark: BypassMark,
    /// Bypass selector used to install the high-priority rule.
    ///
    /// `None` denotes a legacy state file without a selector; cleanup then
    /// falls back to [`BypassSelector::Fwmark`] using `fwmark`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass: Option<BypassSelector>,
    /// Daemon process id.
    pub pid: u32,
    /// Clean-state policy in effect for this session.
    pub teardown_policy: TeardownPolicy,
}

impl StateRecord {
    /// Checks cross-field invariants after deserialization.
    ///
    /// # Errors
    /// Returns [`StateError::Corrupt`] if the priorities are not consecutive,
    /// the recorded pid is zero, or the bypass selector is invalid or disagrees
    /// with the recorded fwmark.
    pub fn validate(&self) -> Result<(), StateError> {
        if !self.priorities.is_consecutive() {
            return Err(StateError::Corrupt("non-consecutive priorities".to_owned()));
        }
        if self.pid == 0 {
            return Err(StateError::Corrupt("zero daemon pid".to_owned()));
        }
        if let Some(bypass) = self.bypass {
            bypass
                .validate()
                .map_err(|err| StateError::Corrupt(format!("invalid bypass selector: {err}")))?;
            if let BypassSelector::Fwmark(mark) = bypass
                && mark != self.fwmark
            {
                return Err(StateError::Corrupt(format!(
                    "bypass selector fwmark {mark} does not match recorded fwmark {}",
                    self.fwmark
                )));
            }
        }
        Ok(())
    }

    /// Returns the recorded bypass selector, falling back to the legacy fwmark.
    #[must_use]
    pub const fn bypass_selector(&self) -> BypassSelector {
        match self.bypass {
            Some(bypass) => bypass,
            None => BypassSelector::Fwmark(self.fwmark),
        }
    }
}

/// Failure while reading, writing, or removing the state file.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// Filesystem I/O failed.
    #[error("state file i/o failed: {0}")]
    Io(#[from] io::Error),
    /// The state file exists but is invalid JSON or violates invariants.
    #[error("corrupt state file: {0}")]
    Corrupt(String),
}

/// Reads and validates the state file, returning `Ok(None)` when absent.
///
/// # Errors
/// Returns [`StateError::Corrupt`] for invalid JSON/schema/invariants and
/// [`StateError::Io`] for unexpected filesystem errors.
pub fn read_state(path: impl AsRef<Path>) -> Result<Option<StateRecord>, StateError> {
    let bytes = match fs::read(path.as_ref()) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(StateError::Io(err)),
    };
    let record: StateRecord =
        serde_json::from_slice(&bytes).map_err(|err| StateError::Corrupt(err.to_string()))?;
    record.validate()?;
    Ok(Some(record))
}

/// Atomically writes `record` by creating a temp file in the same directory,
/// syncing it, and renaming it over `path`.
///
/// # Errors
/// Returns [`StateError`] if the record is invalid or any filesystem step fails.
pub fn write_atomic(path: impl AsRef<Path>, record: &StateRecord) -> Result<(), StateError> {
    record.validate()?;
    let path = path.as_ref();
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let temp = temp_path(path);
    let result = (|| -> Result<(), StateError> {
        let mut file = File::create(&temp)?;
        serde_json::to_writer_pretty(&mut file, record)
            .map_err(|err| StateError::Corrupt(err.to_string()))?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Removes the state file if present.
///
/// # Errors
/// Returns [`StateError::Io`] for errors other than `NotFound`.
pub fn remove_state(path: impl AsRef<Path>) -> Result<(), StateError> {
    match fs::remove_file(path.as_ref()) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StateError::Io(err)),
    }
}

fn temp_path(path: &Path) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(format!(".tmp.{}", std::process::id()));
    PathBuf::from(name)
}

#[cfg(test)]
mod tests;
