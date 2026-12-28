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
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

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

/// Opt-in rotating disk logger for `<logs_dir>/corsax.log`.
#[derive(Debug)]
pub struct DiskLogger {
    logs_dir: Option<PathBuf>,
    max_bytes: AtomicU64,
    enabled: AtomicBool,
    io_lock: Mutex<()>,
}

impl DiskLogger {
    /// Creates an enabled disk logger rooted at `logs_dir`.
    #[must_use]
    pub fn new(logs_dir: impl Into<PathBuf>) -> Self {
        Self::with_options(Some(logs_dir.into()), true, DEFAULT_MAX_LOG_BYTES)
    }

    /// Creates a disk logger that never writes until explicitly enabled.
    #[must_use]
    pub fn disabled() -> Self {
        Self::with_options(None, false, DEFAULT_MAX_LOG_BYTES)
    }

    /// Creates a disk logger with an explicit rotation threshold.
    #[must_use]
    pub fn with_max_bytes(logs_dir: impl Into<PathBuf>, max_bytes: u64) -> Self {
        Self::with_options(Some(logs_dir.into()), true, max_bytes)
    }

    fn with_options(logs_dir: Option<PathBuf>, enabled: bool, max_bytes: u64) -> Self {
        Self {
            logs_dir,
            max_bytes: AtomicU64::new(max_bytes.max(1)),
            enabled: AtomicBool::new(enabled),
            io_lock: Mutex::new(()),
        }
    }

    /// Enables or disables disk writes. Does not create or remove files.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
    }

    /// Returns whether disk writes are enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// Returns the active `corsax.log` path when a logs directory is known.
    #[must_use]
    pub fn log_path(&self) -> Option<PathBuf> {
        self.logs_dir.as_ref().map(|dir| dir.join(LOG_FILE_NAME))
    }

    /// Returns the `corsax.log.1` backup path when a logs directory is known.
    #[must_use]
    pub fn backup_path(&self) -> Option<PathBuf> {
        self.logs_dir
            .as_ref()
            .map(|dir| dir.join(LOG_BACKUP_FILE_NAME))
    }

    /// Appends one formatted line when disk logging is enabled.
    ///
    /// Rotation keeps at most `corsax.log` and `corsax.log.1`. When disabled or
    /// without a logs directory this is a no-op that touches no files.
    pub fn append_line(&self, line: &str) {
        if !self.is_enabled() {
            return;
        }
        let Some(log_path) = self.log_path() else {
            return;
        };
        let _guard = lock(&self.io_lock);
        if let Err(error) = self.append_line_locked(&log_path, line) {
            tracing::warn!(target: "corsax", "could not write disk log: {error}");
        }
    }

    fn append_line_locked(&self, log_path: &Path, line: &str) -> io::Result<()> {
        let Some(logs_dir) = self.logs_dir.as_ref() else {
            return Ok(());
        };
        fs::create_dir_all(logs_dir)?;
        let max_bytes = self.max_bytes.load(Ordering::SeqCst);
        let existing_len = fs::metadata(log_path).map_or(0, |metadata| metadata.len());
        let incoming = u64::try_from(line.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        if existing_len > 0 && existing_len.saturating_add(incoming) > max_bytes {
            self.rotate_locked(logs_dir)?;
        }

        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;

            options.mode(0o600);
        }
        let mut file = options.open(log_path)?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        file.flush()?;

        let size_after = fs::metadata(log_path).map_or(0, |metadata| metadata.len());
        if size_after > max_bytes {
            self.rotate_locked(logs_dir)?;
        }
        Ok(())
    }

    fn rotate_locked(&self, logs_dir: &Path) -> io::Result<()> {
        let log_path = logs_dir.join(LOG_FILE_NAME);
        let backup_path = logs_dir.join(LOG_BACKUP_FILE_NAME);
        if !log_path.exists() {
            return Ok(());
        }
        match fs::remove_file(&backup_path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        fs::rename(log_path, backup_path)
    }

    /// Removes `corsax.log` and `corsax.log.1`, succeeding when absent.
    ///
    /// # Errors
    ///
    /// Returns any filesystem error other than "not found".
    pub fn clear_log_file(&self) -> io::Result<()> {
        let _guard = lock(&self.io_lock);
        let Some(logs_dir) = self.logs_dir.as_ref() else {
            return Ok(());
        };
        for name in [LOG_FILE_NAME, LOG_BACKUP_FILE_NAME] {
            match fs::remove_file(logs_dir.join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

impl Default for DiskLogger {
    fn default() -> Self {
        Self::disabled()
    }
}

/// Shared, thread-safe log service used by the Host UI and connection worker.
#[derive(Debug, Clone, Default)]
pub struct LogService {
    inner: std::sync::Arc<LogServiceInner>,
}

#[derive(Debug, Default)]
struct LogServiceInner {
    ring: Mutex<LogRingBuffer>,
    secrets: Mutex<Vec<String>>,
    disk: DiskLogger,
}

impl LogService {
    /// Creates a log service with disk logging configured as requested.
    ///
    /// When `disk_logging` is `false`, nothing is written or created on disk.
    #[must_use]
    pub fn new(logs_dir: impl Into<PathBuf>, disk_logging: bool) -> Self {
        Self::with_max_bytes(logs_dir.into(), disk_logging, DEFAULT_MAX_LOG_BYTES)
    }

    /// Creates a log service with an explicit rotation threshold.
    #[must_use]
    pub fn with_max_bytes(
        logs_dir: impl Into<PathBuf>,
        disk_logging: bool,
        max_bytes: u64,
    ) -> Self {
        Self {
            inner: std::sync::Arc::new(LogServiceInner {
                ring: Mutex::new(LogRingBuffer::new()),
                secrets: Mutex::new(Vec::new()),
                disk: DiskLogger::with_options(Some(logs_dir.into()), disk_logging, max_bytes),
            }),
        }
    }

    /// Creates a service with no logs directory and disk logging disabled.
    #[must_use]
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Enables or disables disk logging without touching existing files.
    pub fn set_disk_logging(&self, enabled: bool) {
        self.inner.disk.set_enabled(enabled);
    }

    /// Returns whether disk logging is enabled.
    #[must_use]
    pub fn is_disk_logging(&self) -> bool {
        self.inner.disk.is_enabled()
    }

    /// Returns the active log file path when a logs directory is configured.
    #[must_use]
    pub fn log_file_path(&self) -> Option<PathBuf> {
        self.inner.disk.log_path()
    }

    /// Registers a secret value that must never appear in logs.
    ///
    /// Empty values are ignored. Longer values are matched first so a shorter
    /// secret cannot prevent a longer one from being fully redacted.
    pub fn register_secret(&self, secret: impl Into<String>) {
        let secret = secret.into();
        if secret.is_empty() {
            return;
        }
        let mut secrets = lock(&self.inner.secrets);
        if secrets.iter().any(|value| value == &secret) {
            return;
        }
        secrets.push(secret);
        secrets.sort_by_key(|value| std::cmp::Reverse(value.len()));
    }

    /// Registers every value in a secret map loaded from `SecretStore`.
    pub fn register_secrets<S: AsRef<str>>(&self, secrets: &std::collections::BTreeMap<String, S>) {
        for value in secrets.values() {
            self.register_secret(value.as_ref().to_owned());
        }
    }

    fn redact(&self, message: &str) -> String {
        let secrets = lock(&self.inner.secrets);
        redact_secrets(message, secrets.as_slice())
    }

    /// Appends one structured entry to the ring buffer and, when opted in, disk.
    pub fn log(&self, source: LogSource, level: LogLevel, message: impl AsRef<str>) {
        let redacted = self.redact(message.as_ref());
        let entry = LogEntry::new(source, level, redacted);
        lock(&self.inner.ring).push(entry.clone());
        self.inner.disk.append_line(&entry.format_line());
    }

    /// Convenience helper logging a Host-sourced entry.
    pub fn log_host(&self, level: LogLevel, message: impl AsRef<str>) {
        self.log(LogSource::Host, level, message);
    }

    /// Convenience helper logging a plugin-sourced entry.
    pub fn log_plugin(&self, plugin_id: &str, level: LogLevel, message: impl AsRef<str>) {
        self.log(LogSource::Plugin(plugin_id.to_owned()), level, message);
    }

    /// Returns a snapshot of all retained entries from oldest to newest.
    #[must_use]
    pub fn entries(&self) -> Vec<LogEntry> {
        lock(&self.inner.ring).entries()
    }

    /// Returns retained entries matching `filter`.
    #[must_use]
    pub fn filter(&self, filter: LogFilter) -> Vec<LogEntry> {
        lock(&self.inner.ring).filter(filter)
    }

    /// Clears the in-memory ring buffer. Disk files are unaffected.
    pub fn clear(&self) {
        lock(&self.inner.ring).clear();
    }

    /// Formats all retained entries as plain text.
    #[must_use]
    pub fn format_for_copy(&self) -> String {
        lock(&self.inner.ring).format_for_copy()
    }

    /// Formats retained entries matching `filter` as plain text.
    #[must_use]
    pub fn format_filtered_for_copy(&self, filter: LogFilter) -> String {
        lock(&self.inner.ring).format_filtered_for_copy(filter)
    }

    /// Removes `corsax.log` and `corsax.log.1` cleanly.
    ///
    /// # Errors
    ///
    /// Returns any filesystem error other than "not found".
    pub fn clear_log_file(&self) -> io::Result<()> {
        self.inner.disk.clear_log_file()
    }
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
mod tests {
    use std::env;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;

    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let index = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "corsax-logging-test-{}-{index}",
                std::process::id()
            ));
            if path.exists() {
                fs::remove_dir_all(&path).expect("remove stale logging test dir");
            }
            fs::create_dir_all(&path).expect("create logging test dir");
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn entry(index: usize) -> LogEntry {
        LogEntry::new(LogSource::Host, LogLevel::Info, format!("message-{index}"))
    }

    #[test]
    fn ring_buffer_caps_at_one_thousand_and_evicts_oldest() {
        let mut ring = LogRingBuffer::new();
        for index in 0..1_005 {
            ring.push(entry(index));
        }
        assert_eq!(ring.len(), RING_CAPACITY);
        let entries = ring.entries();
        assert_eq!(entries.len(), RING_CAPACITY);
        assert_eq!(entries.first().expect("oldest").message, "message-5");
        assert_eq!(entries.last().expect("newest").message, "message-1004");
    }

    #[test]
    fn ring_buffer_filters_by_source_and_clears_cleanly() {
        let mut ring = LogRingBuffer::new();
        ring.push(LogEntry::new(LogSource::Host, LogLevel::Info, "host one"));
        ring.push(LogEntry::new(
            LogSource::Plugin("io.example.one".to_owned()),
            LogLevel::Warn,
            "plugin one",
        ));
        ring.push(LogEntry::new(LogSource::Host, LogLevel::Error, "host two"));
        ring.push(LogEntry::new(
            LogSource::Plugin("io.example.two".to_owned()),
            LogLevel::Debug,
            "plugin two",
        ));

        assert_eq!(ring.filter(LogFilter::All).len(), 4);
        let host = ring.filter(LogFilter::Host);
        assert_eq!(host.len(), 2);
        assert!(host.iter().all(|entry| entry.source == LogSource::Host));
        let one = ring.filter(LogFilter::Plugin("io.example.one".to_owned()));
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].message, "plugin one");
        assert!(
            ring.filter(LogFilter::Plugin("io.example.absent".to_owned()))
                .is_empty()
        );

        let copied = ring.format_for_copy();
        assert!(copied.contains("[INFO] [Host] host one"));
        assert!(copied.contains("[WARN] [io.example.one] plugin one"));
        assert!(
            ring.format_filtered_for_copy(LogFilter::Host)
                .lines()
                .count()
                == 2
        );

        ring.clear();
        assert!(ring.is_empty());
        assert_eq!(ring.format_for_copy(), "");
    }

    #[test]
    fn disk_logger_writes_nothing_when_disabled() {
        let temp = TestDir::new();
        let logs_dir = temp.0.join("logs");
        let service = LogService::new(&logs_dir, false);
        assert!(!service.is_disk_logging());
        service.log_host(LogLevel::Info, "should not touch disk");
        service.log_plugin("io.example.one", LogLevel::Error, "also memory only");

        assert!(
            !logs_dir.exists(),
            "disabled logging must not create logs dir"
        );
        assert!(!logs_dir.join(LOG_FILE_NAME).exists());
        assert_eq!(service.entries().len(), 2);
    }

    #[test]
    fn disk_logger_appends_and_rotates_with_one_backup() {
        let temp = TestDir::new();
        let logs_dir = temp.0.join("logs");
        let service = LogService::with_max_bytes(&logs_dir, true, 120);
        for index in 0..40 {
            service.log_host(
                LogLevel::Info,
                format!("line {index:02} padding padding padding"),
            );
        }

        let log_path = logs_dir.join(LOG_FILE_NAME);
        let backup_path = logs_dir.join(LOG_BACKUP_FILE_NAME);
        assert!(log_path.is_file(), "active log must exist");
        assert!(backup_path.is_file(), "rotation must create one backup");
        assert!(
            !logs_dir.join("corsax.log.2").exists(),
            "rotation must keep at most one backup"
        );
        assert!(
            fs::metadata(&log_path).expect("log metadata").len() <= 120,
            "active log must stay at or below threshold"
        );
        assert!(
            fs::metadata(&backup_path).expect("backup metadata").len() <= 120,
            "backup log must stay at or below threshold"
        );
        let active = fs::read_to_string(&log_path).expect("read active log");
        let backup = fs::read_to_string(&backup_path).expect("read backup log");
        assert!(
            active.contains("line 39"),
            "active must hold latest line: {active}"
        );
        assert!(
            !active.contains("line 00"),
            "old line must have rotated out"
        );
        assert!(
            backup.contains("line 38"),
            "backup must hold previous line: {backup}"
        );
    }

    #[test]
    fn clear_log_file_removes_active_and_backup() {
        let temp = TestDir::new();
        let logs_dir = temp.0.join("logs");
        let service = LogService::with_max_bytes(&logs_dir, true, 100);
        for index in 0..10 {
            service.log_host(LogLevel::Info, format!("entry {index} padding padding"));
        }
        let log_path = logs_dir.join(LOG_FILE_NAME);
        let backup_path = logs_dir.join(LOG_BACKUP_FILE_NAME);
        assert!(log_path.exists() && backup_path.exists());

        service.clear_log_file().expect("clear log files");
        assert!(!log_path.exists());
        assert!(!backup_path.exists());
        service
            .clear_log_file()
            .expect("clearing missing files is ok");
    }

    #[test]
    fn secrets_are_redacted_from_memory_copy_and_disk() {
        let temp = TestDir::new();
        let logs_dir = temp.0.join("logs");
        let service = LogService::new(&logs_dir, true);
        service.register_secret("hunter2");
        service.register_secret("super-secret-token");

        service.log_plugin(
            "io.example.vpn",
            LogLevel::Error,
            "auth failed for hunter2 with super-secret-token",
        );

        let copied = service.format_for_copy();
        assert!(!copied.contains("hunter2"), "{copied}");
        assert!(!copied.contains("super-secret-token"), "{copied}");
        assert!(copied.contains("<redacted>"), "{copied}");
        let disk = fs::read_to_string(logs_dir.join(LOG_FILE_NAME)).expect("read log");
        assert!(!disk.contains("hunter2"), "{disk}");
        assert!(!disk.contains("super-secret-token"), "{disk}");
    }

    #[test]
    fn secret_payload_redaction_masks_secret_fields_recursively() {
        let payload = json!({
            "username": "alice",
            "password": "hunter2",
            "nested": {"secrets": {"token": "abc"}, "region": "eu"},
            "items": [{"api_key": "k-123"}],
        });
        let redacted = redact_payload(&payload);
        assert_eq!(redacted["username"], "alice");
        assert_eq!(redacted["password"], "<redacted>");
        assert_eq!(redacted["nested"]["secrets"], "<redacted>");
        assert_eq!(redacted["nested"]["region"], "eu");
        assert_eq!(redacted["items"][0]["api_key"], "<redacted>");
        let text = redacted.to_string();
        for secret in ["hunter2", "abc", "k-123"] {
            assert!(!text.contains(secret), "payload leaked {secret}: {text}");
        }
    }

    #[test]
    fn timestamp_formats_unix_epoch_and_known_date() {
        assert_eq!(
            timestamp_from_system_time(UNIX_EPOCH),
            "1970-01-01T00:00:00.000Z"
        );
        let time = UNIX_EPOCH + Duration::from_millis(1_704_067_199_123);
        assert_eq!(timestamp_from_system_time(time), "2023-12-31T23:59:59.123Z");
        let new_year = UNIX_EPOCH + Duration::from_millis(1_704_067_200_123);
        assert_eq!(
            timestamp_from_system_time(new_year),
            "2024-01-01T00:00:00.123Z"
        );
    }
}
