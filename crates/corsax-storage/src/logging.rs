//! Privacy-safe in-memory log ring buffer and opt-in rotating disk logger.
//!
//! The in-memory ring buffer keeps the newest [`RING_CAPACITY`] structured
//! entries and is always available. Disk logging is opt-in through
//! `settings.json` (`disk_logging`, default `false`); while disabled, logging
//! never creates the log directory or touches a log file.
//!
//! Messages are passed through secret redaction before they enter either the
//! ring buffer or the disk log. Callers must never log `SecretStore` values or
//! raw `start`/`invoke_action` payloads; registering loaded secret values with
//! [`LogService::register_secret`] provides a second line of defence.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

mod disk;
mod service;

pub use disk::DiskLogger;
pub use service::LogService;

/// Name of the active log file inside the logs directory.
pub const LOG_FILE_NAME: &str = "corsax.log";
/// Name of the single rotated backup inside the logs directory.
pub const LOG_BACKUP_FILE_NAME: &str = "corsax.log.1";
/// Maximum number of entries retained in the in-memory ring buffer.
pub const RING_CAPACITY: usize = 1_000;
/// Default maximum active log file size before rotation (5 MiB).
pub const DEFAULT_MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

/// Severity of one structured log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    /// Returns the canonical uppercase label used in copied and disk logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

impl From<corsax_core::LogLevel> for LogLevel {
    fn from(level: corsax_core::LogLevel) -> Self {
        match level {
            corsax_core::LogLevel::Debug => Self::Debug,
            corsax_core::LogLevel::Info => Self::Info,
            corsax_core::LogLevel::Warn => Self::Warn,
            corsax_core::LogLevel::Error => Self::Error,
            _ => Self::Info,
        }
    }
}

/// Origin of a log entry: the Host itself or one plugin id.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LogSource {
    Host,
    Plugin(String),
}

impl LogSource {
    /// Returns the source label shown in copied and disk logs.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Host => "Host",
            Self::Plugin(id) => id,
        }
    }
}

/// Source filter used by [`LogRingBuffer::filter`] and [`LogService::filter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogFilter {
    All,
    Host,
    Plugin(String),
}

impl LogFilter {
    fn matches(&self, source: &LogSource) -> bool {
        match (self, source) {
            (Self::All, _) => true,
            (Self::Host, LogSource::Host) => true,
            (Self::Host, LogSource::Plugin(_)) => false,
            (Self::Plugin(expected), LogSource::Plugin(actual)) => expected == actual,
            (Self::Plugin(_), LogSource::Host) => false,
        }
    }
}

/// One structured log entry stored in the ring buffer or written to disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub timestamp: String,
    pub source: LogSource,
    pub level: LogLevel,
    pub message: String,
}

impl LogEntry {
    /// Creates an entry stamped with the current UTC time.
    #[must_use]
    pub fn new(source: LogSource, level: LogLevel, message: impl Into<String>) -> Self {
        Self {
            timestamp: timestamp_now(),
            source,
            level,
            message: message.into(),
        }
    }

    /// Formats the entry as one plain-text line without a trailing newline.
    #[must_use]
    pub fn format_line(&self) -> String {
        format!(
            "{} [{}] [{}] {}",
            self.timestamp,
            self.level.as_str(),
            self.source.label(),
            self.message
        )
    }
}

/// Fixed-capacity in-memory log ring buffer.
#[derive(Debug, Clone)]
pub struct LogRingBuffer {
    entries: VecDeque<LogEntry>,
    capacity: usize,
}

impl Default for LogRingBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl LogRingBuffer {
    /// Creates an empty ring buffer capped at [`RING_CAPACITY`] entries.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(RING_CAPACITY)
    }

    /// Creates an empty ring buffer with a custom capacity.
    ///
    /// A zero capacity is treated as one entry so pushes never panic.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(capacity.max(1)),
            capacity: capacity.max(1),
        }
    }

    /// Appends one entry, evicting the oldest entry when the buffer is full.
    pub fn push(&mut self, entry: LogEntry) {
        while self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    /// Returns the number of retained entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the buffer has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns a snapshot of all entries from oldest to newest.
    #[must_use]
    pub fn entries(&self) -> Vec<LogEntry> {
        self.entries.iter().cloned().collect()
    }

    /// Returns entries matching `filter`, preserving their original order.
    #[must_use]
    pub fn filter(&self, filter: LogFilter) -> Vec<LogEntry> {
        self.entries
            .iter()
            .filter(|entry| filter.matches(&entry.source))
            .cloned()
            .collect()
    }

    /// Removes every retained entry.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Formats all retained entries as plain text separated by newlines.
    #[must_use]
    pub fn format_for_copy(&self) -> String {
        format_entries(self.entries.iter())
    }

    /// Formats retained entries matching `filter` as plain text.
    #[must_use]
    pub fn format_filtered_for_copy(&self, filter: LogFilter) -> String {
        format_entries(
            self.entries
                .iter()
                .filter(|entry| filter.matches(&entry.source)),
        )
    }
}

fn format_entries<'a>(entries: impl Iterator<Item = &'a LogEntry>) -> String {
    entries
        .map(LogEntry::format_line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Replaces every occurrence of a registered secret value in `message`.
#[must_use]
pub fn redact_secrets(message: &str, secrets: &[String]) -> String {
    let mut redacted = message.to_owned();
    let mut ordered = secrets
        .iter()
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    ordered.sort_by_key(|value| std::cmp::Reverse(value.len()));
    for secret in ordered {
        if redacted.contains(secret.as_str()) {
            redacted = redacted.replace(secret.as_str(), "<redacted>");
        }
    }
    redacted
}

/// Returns a copy of a JSON payload with secret fields redacted.
///
/// Host code must not log raw `start` or `invoke_action` payloads. If a payload
/// summary is ever needed, this helper removes values under `secrets` and under
/// keys that look credential-bearing before the value is formatted.
#[must_use]
pub fn redact_payload(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut redacted = serde_json::Map::with_capacity(map.len());
            for (key, field) in map {
                if is_secret_field(key) {
                    redacted.insert(key.clone(), Value::String("<redacted>".to_owned()));
                } else {
                    redacted.insert(key.clone(), redact_payload(field));
                }
            }
            Value::Object(redacted)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_payload).collect()),
        other => other.clone(),
    }
}

fn is_secret_field(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "secrets"
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("passphrase")
        || lower.contains("credential")
        || lower.contains("private_key")
        || lower.contains("api_key")
        || lower.contains("authorization")
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn timestamp_now() -> String {
    timestamp_from_system_time(SystemTime::now())
}

fn timestamp_from_system_time(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let total_seconds = duration.as_secs();
    let millis = duration.subsec_millis();
    let days = i64::try_from(total_seconds / 86_400).unwrap_or(0);
    let seconds_of_day = total_seconds % 86_400;
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Converts days since 1970-01-01 to a Gregorian calendar date.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (
        year + i64::from(month <= 2),
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

#[cfg(test)]
mod tests;
