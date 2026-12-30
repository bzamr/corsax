//! Validated routing table and bypass-mark values.

use std::fmt;
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

use super::ValidationError;

/// Custom Linux routing table id, excluding reserved kernel tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct TableId(u32);

impl TableId {
    /// Validates that `value` is nonzero and not a reserved kernel table.
    ///
    /// # Errors
    /// Returns [`ValidationError::ReservedTableId`] for `0`, `253`, `254`, or `255`.
    pub fn new(value: u32) -> Result<Self, ValidationError> {
        if matches!(value, 0 | 253 | 254 | 255) {
            return Err(ValidationError::ReservedTableId(value));
        }
        Ok(Self(value))
    }

    /// Returns the raw table id.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for TableId {
    type Error = ValidationError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<TableId> for u32 {
    fn from(value: TableId) -> Self {
        value.0
    }
}

impl fmt::Display for TableId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Nonzero fwmark used to select the bypass policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct BypassMark(NonZeroU32);

impl BypassMark {
    /// Validates that `value` is nonzero.
    ///
    /// # Errors
    /// Returns [`ValidationError::ZeroBypassMark`] when `value == 0`.
    pub fn new(value: u32) -> Result<Self, ValidationError> {
        NonZeroU32::new(value)
            .map(Self)
            .ok_or(ValidationError::ZeroBypassMark)
    }

    /// Returns the raw fwmark.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl TryFrom<u32> for BypassMark {
    type Error = ValidationError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<BypassMark> for u32 {
    fn from(value: BypassMark) -> Self {
        value.0.get()
    }
}

impl fmt::Display for BypassMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
