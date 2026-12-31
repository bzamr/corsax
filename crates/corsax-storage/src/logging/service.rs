use std::io;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use super::{
    DEFAULT_MAX_LOG_BYTES, DiskLogger, LogEntry, LogFilter, LogLevel, LogRingBuffer, LogSource,
    lock, redact_secrets,
};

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
    revision: AtomicU64,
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
                revision: AtomicU64::new(0),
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
        self.inner.revision.fetch_add(1, Ordering::Release);
        self.inner.disk.append_line(&entry.format_line());
    }

    /// Monotonic counter incremented whenever the in-memory ring changes.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.inner.revision.load(Ordering::Acquire)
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
        self.inner.revision.fetch_add(1, Ordering::Release);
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
