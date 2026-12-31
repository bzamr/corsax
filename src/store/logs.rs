use corsax_storage::logging::{LogEntry, LogFilter};
use nsh_core::prelude::*;

use super::AppStore;

impl AppStore {
    pub(crate) fn log_entries_signal(self) -> Signal<Vec<LogEntry>> {
        self.log_entries
    }

    pub(crate) fn refresh_logs(self) {
        let (revision, entries) = self
            .telemetry_runtime
            .with(|rt| (rt.logs.revision(), rt.logs.entries()));
        if self.log_revision.get_untracked() != revision {
            self.log_revision.set(revision);
            self.log_entries.set(entries);
        }
    }

    pub(crate) fn copy_logs(self, filter: LogFilter) -> bool {
        let text = self.logs().format_filtered_for_copy(filter);
        if text.is_empty() {
            self.show_notice("No logs to copy", false);
            return false;
        }
        drop(set_clipboard_text(text));
        self.show_notice("Logs copied", false);
        true
    }

    pub(crate) fn clear_logs(self) {
        self.logs().clear();
        let entries = self.logs().entries();
        let revision = self.logs().revision();
        self.log_revision.set(revision);
        self.log_entries.set(entries);
    }

    pub(crate) fn log_file_path(self) -> Option<std::path::PathBuf> {
        self.logs().log_file_path()
    }
}
