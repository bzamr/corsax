use std::env;
use std::fs;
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

#[test]
fn revision_tracks_ring_changes_only() {
    let temp = TestDir::new();
    let service = LogService::new(temp.0.join("logs"), false);
    assert_eq!(service.revision(), 0);
    service.log_host(LogLevel::Info, "first");
    assert_eq!(service.revision(), 1);
    assert_eq!(service.entries().len(), 1);
    service.clear();
    assert_eq!(service.revision(), 2);
    assert!(service.entries().is_empty());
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
