//! Validated bypass selectors and their wire representation.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::mark::BypassMark;
use super::{ProtocolError, ValidationError};

pub(super) const SELECTOR_FWMARK: u8 = 1;
pub(super) const SELECTOR_UID_RANGE: u8 = 2;
pub(super) const SELECTOR_CGROUP_V2: u8 = 3;

/// Validated selector for the high-priority bypass rule.
///
/// The selector decides how bypassed plugin traffic is matched before falling
/// through to the mid/low policy tiers. `CgroupV2` still uses the request's
/// nonzero fwmark; the cgroup v2 eBPF program applies it to plugin sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "BypassSelectorRepr", into = "BypassSelectorRepr")]
pub enum BypassSelector {
    /// Match packets marked with this nonzero fwmark.
    Fwmark(BypassMark),
    /// Match packets owned by a UID in the inclusive range `start..=end`.
    UidRange {
        /// First UID in the range (`>= 1`).
        start: u32,
        /// Last UID in the range (`>= start`).
        end: u32,
    },
    /// Match plugin traffic marked inside a cgroup v2 socket program.
    CgroupV2 {
        /// Plugin process id to place in the marked cgroup (`>= 1`).
        plugin_pid: u32,
    },
}

impl BypassSelector {
    /// Creates a fwmark selector.
    #[must_use]
    pub const fn fwmark(mark: BypassMark) -> Self {
        Self::Fwmark(mark)
    }

    /// Creates a validated inclusive UID range selector.
    ///
    /// # Errors
    /// Returns [`ValidationError::InvalidUidRange`] unless `1 <= start <= end`.
    pub fn uid_range(start: u32, end: u32) -> Result<Self, ValidationError> {
        Self::check_uid_range(start, end)?;
        Ok(Self::UidRange { start, end })
    }

    /// Creates a validated cgroup v2 selector.
    ///
    /// # Errors
    /// Returns [`ValidationError::ZeroPluginPid`] when `plugin_pid == 0`.
    pub fn cgroup_v2(plugin_pid: u32) -> Result<Self, ValidationError> {
        Self::check_plugin_pid(plugin_pid)?;
        Ok(Self::CgroupV2 { plugin_pid })
    }

    /// Re-checks the selector's variant invariants.
    ///
    /// # Errors
    /// Returns the same validation errors as [`Self::uid_range`] and
    /// [`Self::cgroup_v2`].
    pub fn validate(&self) -> Result<(), ValidationError> {
        match *self {
            Self::Fwmark(_) => Ok(()),
            Self::UidRange { start, end } => Self::check_uid_range(start, end),
            Self::CgroupV2 { plugin_pid } => Self::check_plugin_pid(plugin_pid),
        }
    }

    pub(super) const fn kind_tag(self) -> u8 {
        match self {
            Self::Fwmark(_) => SELECTOR_FWMARK,
            Self::UidRange { .. } => SELECTOR_UID_RANGE,
            Self::CgroupV2 { .. } => SELECTOR_CGROUP_V2,
        }
    }

    fn check_uid_range(start: u32, end: u32) -> Result<(), ValidationError> {
        if start == 0 || start > end {
            return Err(ValidationError::InvalidUidRange { start, end });
        }
        Ok(())
    }

    fn check_plugin_pid(plugin_pid: u32) -> Result<(), ValidationError> {
        if plugin_pid == 0 {
            return Err(ValidationError::ZeroPluginPid);
        }
        Ok(())
    }
}

impl fmt::Display for BypassSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fwmark(mark) => write!(f, "fwmark {mark}"),
            Self::UidRange { start, end } => write!(f, "uidrange {start}-{end}"),
            Self::CgroupV2 { plugin_pid } => write!(f, "cgroup_v2 pid {plugin_pid}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum BypassSelectorRepr {
    Fwmark(BypassMark),
    UidRange {
        start: u32,
        end: u32,
    },
    #[serde(rename = "cgroup_v2")]
    CgroupV2 {
        plugin_pid: u32,
    },
}

impl TryFrom<BypassSelectorRepr> for BypassSelector {
    type Error = ValidationError;

    fn try_from(repr: BypassSelectorRepr) -> Result<Self, Self::Error> {
        match repr {
            BypassSelectorRepr::Fwmark(mark) => Ok(Self::Fwmark(mark)),
            BypassSelectorRepr::UidRange { start, end } => Self::uid_range(start, end),
            BypassSelectorRepr::CgroupV2 { plugin_pid } => Self::cgroup_v2(plugin_pid),
        }
    }
}

impl From<BypassSelector> for BypassSelectorRepr {
    fn from(selector: BypassSelector) -> Self {
        match selector {
            BypassSelector::Fwmark(mark) => Self::Fwmark(mark),
            BypassSelector::UidRange { start, end } => Self::UidRange { start, end },
            BypassSelector::CgroupV2 { plugin_pid } => Self::CgroupV2 { plugin_pid },
        }
    }
}

pub(super) fn decode_selector(
    kind: u8,
    bypass_mark: BypassMark,
    data: &[u8],
) -> Result<BypassSelector, ProtocolError> {
    match kind {
        SELECTOR_FWMARK => {
            if data.iter().any(|&byte| byte != 0) {
                return Err(ProtocolError::NonZeroReserved);
            }
            Ok(BypassSelector::Fwmark(bypass_mark))
        }
        SELECTOR_UID_RANGE => {
            if data[8..].iter().any(|&byte| byte != 0) {
                return Err(ProtocolError::NonZeroReserved);
            }
            let start = u32::from_le_bytes(data[0..4].try_into().expect("4 bytes"));
            let end = u32::from_le_bytes(data[4..8].try_into().expect("4 bytes"));
            Ok(BypassSelector::uid_range(start, end)?)
        }
        SELECTOR_CGROUP_V2 => {
            if data[4..].iter().any(|&byte| byte != 0) {
                return Err(ProtocolError::NonZeroReserved);
            }
            let plugin_pid = u32::from_le_bytes(data[0..4].try_into().expect("4 bytes"));
            Ok(BypassSelector::cgroup_v2(plugin_pid)?)
        }
        other => Err(ProtocolError::UnknownSelector(other)),
    }
}
