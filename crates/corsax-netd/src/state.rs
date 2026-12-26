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
mod tests {
    use super::*;
    use crate::protocol::{Ipv4Prefix, Priority};
    use std::net::Ipv4Addr;

    fn sample_state() -> StateRecord {
        let mark = BypassMark::new(0x00c0_ffee).expect("valid mark");
        StateRecord {
            ifname: IfName::new("corsax0").expect("valid ifname"),
            table_id: TableId::new(520).expect("valid table"),
            priorities: Priorities::from_base(Priority::new(1000).expect("valid priority"))
                .expect("valid tiers"),
            fwmark: mark,
            bypass: Some(BypassSelector::Fwmark(mark)),
            pid: 4242,
            teardown_policy: TeardownPolicy::CleanAll,
        }
    }

    fn test_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "corsax-netd-state-test-{}-{name}",
            std::process::id()
        ))
    }

    #[test]
    fn atomic_write_read_remove_roundtrip() {
        let dir = test_path("roundtrip");
        let path = dir.join("nested").join("state.json");
        let _ = fs::remove_dir_all(&dir);
        let record = sample_state();

        assert_eq!(read_state(&path).expect("read missing"), None);
        write_atomic(&path, &record).expect("write");
        assert_eq!(read_state(&path).expect("read"), Some(record.clone()));

        let mut entries: Vec<_> = fs::read_dir(path.parent().expect("parent"))
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        entries.sort();
        assert_eq!(entries, vec![OsString::from("state.json")]);

        let mut replacement = record;
        replacement.table_id = TableId::new(521).expect("valid table");
        replacement.teardown_policy = TeardownPolicy::PreserveBlockRules;
        write_atomic(&path, &replacement).expect("overwrite");
        assert_eq!(read_state(&path).expect("read replaced"), Some(replacement));

        remove_state(&path).expect("remove");
        remove_state(&path).expect("idempotent remove");
        assert_eq!(read_state(&path).expect("read after remove"), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_files_are_rejected_without_deletion() {
        let dir = test_path("corrupt");
        let path = dir.join("state.json");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let valid = serde_json::to_string(&sample_state()).expect("serialize");
        let corrupt_cases = [
            "{not json".to_owned(),
            "[]".to_owned(),
            "null".to_owned(),
            valid.replace("\"table_id\":520", "\"table_id\":254"),
            valid.replace("\"ifname\":\"corsax0\"", "\"ifname\":\"bad/name\""),
            valid.replace("\"pid\":4242", "\"pid\":0"),
            valid.replace("\"high\":1000", "\"high\":999"),
            valid.replace("\"low\":1002", "\"low\":1003"),
            valid.replace(
                "\"bypass\":{\"fwmark\":12648430}",
                "\"bypass\":{\"uid_range\":{\"start\":0,\"end\":10}}",
            ),
            valid.replace(
                "\"bypass\":{\"fwmark\":12648430}",
                "\"bypass\":{\"uid_range\":{\"start\":20,\"end\":10}}",
            ),
            valid.replace(
                "\"bypass\":{\"fwmark\":12648430}",
                "\"bypass\":{\"cgroup_v2\":{\"plugin_pid\":0}}",
            ),
            valid.replace(
                "\"bypass\":{\"fwmark\":12648430}",
                "\"bypass\":{\"fwmark\":7}",
            ),
            r#"{"ifname":"corsax0","table_id":520,"priorities":{"high":1000,"mid":1001,"low":1002},"fwmark":1,"pid":1,"teardown_policy":"clean_all","extra":1}"#.to_owned(),
        ];
        for (i, content) in corrupt_cases.iter().enumerate() {
            fs::write(&path, content).expect("write corrupt");
            assert!(
                matches!(read_state(&path), Err(StateError::Corrupt(_))),
                "corrupt case {i} was accepted: {content}"
            );
            assert_eq!(
                fs::read_to_string(&path).expect("file still present"),
                *content,
                "corrupt case {i} was modified"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_record_serializes_all_fields() {
        let record = sample_state();
        let json = serde_json::to_value(&record).expect("serialize");
        assert_eq!(json["ifname"], "corsax0");
        assert_eq!(json["table_id"], 520);
        assert_eq!(json["fwmark"], 0x00c0_ffee);
        assert_eq!(json["bypass"], serde_json::json!({"fwmark": 0x00c0_ffee}));
        assert_eq!(json["priorities"]["high"], 1000);
        assert_eq!(json["priorities"]["mid"], 1001);
        assert_eq!(json["priorities"]["low"], 1002);
        assert_eq!(json["pid"], 4242);
        assert_eq!(json["teardown_policy"], "clean_all");
        let parsed: StateRecord = serde_json::from_value(json).expect("deserialize");
        assert_eq!(parsed, record);
        assert_eq!(
            serde_json::to_string(&Ipv4Prefix::new(Ipv4Addr::LOCALHOST, 8).expect("prefix"))
                .expect("serialize prefix"),
            r#"{"addr":"127.0.0.1","prefix_len":8}"#
        );
    }

    #[test]
    fn legacy_state_without_bypass_falls_back_to_fwmark() {
        let mut record = sample_state();
        record.bypass = None;
        let json = serde_json::to_value(&record).expect("serialize legacy state");
        assert!(json.get("bypass").is_none(), "legacy bypass omitted");
        let parsed: StateRecord = serde_json::from_value(json).expect("parse legacy state");
        assert_eq!(parsed.bypass, None);
        assert_eq!(
            parsed.bypass_selector(),
            BypassSelector::Fwmark(record.fwmark)
        );

        let mut uid_range = record.clone();
        uid_range.bypass = Some(BypassSelector::uid_range(1000, 1999).expect("valid range"));
        let json = serde_json::to_value(&uid_range).expect("serialize uid state");
        assert_eq!(
            json["bypass"],
            serde_json::json!({"uid_range": {"start": 1000, "end": 1999}})
        );
        let parsed: StateRecord = serde_json::from_value(json).expect("parse uid state");
        assert_eq!(parsed, uid_range);

        let mut cgroup = record;
        cgroup.bypass = Some(BypassSelector::cgroup_v2(777).expect("valid pid"));
        let json = serde_json::to_value(&cgroup).expect("serialize cgroup state");
        assert_eq!(
            json["bypass"],
            serde_json::json!({"cgroup_v2": {"plugin_pid": 777}})
        );
        let parsed: StateRecord = serde_json::from_value(json).expect("parse cgroup state");
        assert_eq!(parsed, cgroup);
    }

    #[test]
    fn corrupt_bypass_selector_is_rejected() {
        for bypass in [
            r#"{"uid_range":{"start":0,"end":1}}"#,
            r#"{"uid_range":{"start":9,"end":1}}"#,
            r#"{"cgroup_v2":{"plugin_pid":0}}"#,
        ] {
            let mut record = sample_state();
            record.bypass = None;
            let mut json = serde_json::to_value(&record).expect("serialize");
            json["bypass"] = serde_json::from_str(bypass).expect("parse bypass json");
            assert!(
                serde_json::from_value::<StateRecord>(json).is_err(),
                "invalid bypass accepted: {bypass}"
            );
        }

        let mut mismatch = sample_state();
        mismatch.bypass = Some(BypassSelector::Fwmark(
            BypassMark::new(7).expect("valid mark"),
        ));
        assert!(matches!(mismatch.validate(), Err(StateError::Corrupt(_))));
    }
}
