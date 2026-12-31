use std::path::PathBuf;

use corsax_storage::logging::{LogFilter, LogLevel, LogSource};
use nsh_base::theme;
use nsh_core::prelude::*;

pub(super) fn log_filter(source: &str, plugin_id: Option<&str>) -> LogFilter {
    match source {
        "host" => LogFilter::Host,
        "plugin" => plugin_id.map_or(LogFilter::All, |id| LogFilter::Plugin(id.to_owned())),
        _ => LogFilter::All,
    }
}

pub(super) fn matches_filter(filter: &LogFilter, source: &LogSource) -> bool {
    match (filter, source) {
        (LogFilter::All, _) => true,
        (LogFilter::Host, LogSource::Host) => true,
        (LogFilter::Plugin(expected), LogSource::Plugin(actual)) => expected == actual,
        _ => false,
    }
}

pub(super) fn level_color(level: LogLevel) -> AdaptiveColor {
    match level {
        LogLevel::Debug => theme().muted_foreground,
        LogLevel::Info => theme().secondary,
        LogLevel::Warn => corsax_ui::theme::warning(),
        LogLevel::Error => theme().destructive,
    }
}

pub(super) fn display_time(timestamp: &str) -> &str {
    timestamp.split_once('T').map_or(timestamp, |(_, time)| {
        time.split('.').next().unwrap_or(time)
    })
}

pub(super) fn log_file_label(path: Option<PathBuf>) -> SharedString {
    let Some(path) = path else {
        return SharedString::from("Log file unavailable");
    };
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let display = home
        .and_then(|home| {
            path.strip_prefix(&home)
                .ok()
                .map(|rest| PathBuf::from("~").join(rest))
        })
        .unwrap_or(path);
    SharedString::from(display.to_string_lossy().into_owned())
}
