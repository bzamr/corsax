//! Child-process monitoring, exit descriptions, and bounded reaping.

use std::io;
use std::path::PathBuf;
use std::process::{Child, ExitStatus};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use super::shared::Shared;
use super::socket::remove_socket_file;
use super::{LOG_TARGET, MONITOR_POLL_INTERVAL};

pub(super) fn monitor_child(
    shared: Arc<Shared>,
    child: Arc<Mutex<Child>>,
    socket_path: PathBuf,
    plugin_id: String,
) {
    loop {
        if shared.has_exited() || shared.monitor_stop.load(Ordering::SeqCst) {
            break;
        }
        let result = {
            let mut child = child.lock().expect("child process lock poisoned");
            child.try_wait()
        };
        match result {
            Ok(Some(status)) => {
                remove_socket_file(&socket_path);
                let description = describe_exit(status);
                if shared.record_exit(description.clone()) {
                    tracing::error!(
                        target: LOG_TARGET,
                        "plugin {plugin_id} exited unexpectedly: {description}"
                    );
                } else {
                    tracing::debug!(
                        target: LOG_TARGET,
                        "plugin {plugin_id} stopped: {description}"
                    );
                }
                break;
            }
            Ok(None) => thread::sleep(MONITOR_POLL_INTERVAL),
            Err(error) => {
                remove_socket_file(&socket_path);
                let description = format!("failed to observe exit: {error}");
                if shared.record_exit(description.clone()) {
                    tracing::error!(
                        target: LOG_TARGET,
                        "plugin {plugin_id} exited unexpectedly: {description}"
                    );
                }
                break;
            }
        }
    }
}

pub(super) fn describe_exit(status: ExitStatus) -> String {
    if let Some(code) = status.code() {
        return format!("exited with code {code}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;

        if let Some(signal) = status.signal() {
            return format!("terminated by signal {signal}");
        }
    }
    format!("exited with status {status}")
}

pub(super) fn kill_child_if_running(child: &Arc<Mutex<Child>>) -> io::Result<bool> {
    let mut child = child.lock().expect("child process lock poisoned");
    match child.try_wait()? {
        Some(_) => Ok(false),
        None => {
            child.kill()?;
            Ok(true)
        }
    }
}

pub(super) fn reap_child_until(child: &Arc<Mutex<Child>>, deadline: Instant) -> Option<ExitStatus> {
    loop {
        let result = {
            let mut child = child.lock().expect("child process lock poisoned");
            child.try_wait()
        };
        match result {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(MONITOR_POLL_INTERVAL);
            }
            Err(_) => return None,
        }
    }
}
