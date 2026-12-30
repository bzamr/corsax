//! Consecutive policy-routing priority values.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::{MIN_PRIORITY, ValidationError};

/// A single policy routing rule priority (>= [`MIN_PRIORITY`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct Priority(u32);

impl Priority {
    /// Validates that `value >= MIN_PRIORITY`.
    ///
    /// # Errors
    /// Returns [`ValidationError::InvalidPriorityBase`] when `value < 1000`.
    pub fn new(value: u32) -> Result<Self, ValidationError> {
        if value < MIN_PRIORITY {
            return Err(ValidationError::InvalidPriorityBase(value));
        }
        Ok(Self(value))
    }

    /// Returns the raw priority.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for Priority {
    type Error = ValidationError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Priority> for u32 {
    fn from(value: Priority) -> Self {
        value.0
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Three consecutive rule priorities derived from one validated base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Priorities {
    /// High priority: bypass selector looks up `main`.
    pub high: Priority,
    /// Mid priority: `lookup main suppress_prefixlength 0`.
    pub mid: Priority,
    /// Low priority: `lookup <corsax_table>`.
    pub low: Priority,
}

impl Priorities {
    /// Derives the three tiers from `base`, rejecting overflow.
    ///
    /// # Errors
    /// Returns [`ValidationError::InvalidPriorityBase`] if `base < 1000` or
    /// `base + 2` overflows `u32`.
    pub fn from_base(base: Priority) -> Result<Self, ValidationError> {
        let high = base.get();
        let mid = high
            .checked_add(1)
            .ok_or(ValidationError::InvalidPriorityBase(high))?;
        let low = mid
            .checked_add(1)
            .ok_or(ValidationError::InvalidPriorityBase(high))?;
        Ok(Self {
            high: Priority(high),
            mid: Priority(mid),
            low: Priority(low),
        })
    }

    /// Returns the base (high) priority.
    #[must_use]
    pub const fn base(&self) -> Priority {
        self.high
    }

    /// Checks that the tiers are exactly `base`, `base + 1`, `base + 2`.
    #[must_use]
    pub fn is_consecutive(&self) -> bool {
        self.mid
            .get()
            .checked_sub(self.high.get())
            .is_some_and(|d| d == 1)
            && self
                .low
                .get()
                .checked_sub(self.mid.get())
                .is_some_and(|d| d == 1)
    }
}
