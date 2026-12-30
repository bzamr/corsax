use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::{DEFAULT_MAX_LOG_BYTES, LOG_BACKUP_FILE_NAME, LOG_FILE_NAME, lock};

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

    pub(crate) fn with_options(logs_dir: Option<PathBuf>, enabled: bool, max_bytes: u64) -> Self {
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
