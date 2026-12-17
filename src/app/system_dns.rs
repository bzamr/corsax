//! System DNS (always-on `corsax-netd.service`) state and controller.
//!
//! The Settings toggle manages the privileged helper's systemd unit:
//! enabling it runs `systemctl enable --now corsax-netd.service` (after
//! disabling `blocky.service` when that unit file exists, so the two
//! never fight over local DNS), disabling reverses both. The state
//! machine and every command construction here are pure and tested
//! without touching a process; only the `#[cfg(target_os = "linux")]`
//! execution functions spawn `systemctl`/`pkexec`.
//!
//! This controller is deliberately *not* part of the
//! `BackendController` trait: `MockBackend` never gains it, so headless
//! and unit tests cannot reach `systemctl` or `pkexec`. The store
//! routes here only for the live backend on Linux.

#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

/// The privileged helper unit the toggle manages.
pub const CORSAX_UNIT: &str = "corsax-netd.service";
/// The competing local-DNS unit switched cleanly with Corsax.
pub const BLOCKY_UNIT: &str = "blocky.service";

/// Enable script (with `blocky.service` present): stop the competitor
/// first (failure tolerated), clear any latched start-limit failure,
/// then enable Corsax and poll `is-active` for up to five seconds
/// (a crash-looping daemon reads active between restarts, and a slow
/// start can take a moment). If Corsax does not stay up, restore the
/// competitor in the same privileged run (one authentication) so the
/// host is never left without a DNS listener on :53, and fail with
/// the journal hint on stderr. The script's exit status is the
/// enable's own, or 1 when the post-enable poll failed.
const ENABLE_WITH_BLOCKY: &str = "/usr/bin/systemctl disable --now blocky.service || true; /usr/bin/systemctl reset-failed corsax-netd.service || true; /usr/bin/systemctl enable --now corsax-netd.service; rc=$?; if [ \"$rc\" -eq 0 ]; then for i in 1 2 3 4 5; do /usr/bin/sleep 1; /usr/bin/systemctl is-active --quiet corsax-netd.service || { rc=1; echo \"corsax-netd.service did not stay active — see journalctl -u corsax-netd.service -n 20 --no-pager\" >&2; break; }; done; fi; if [ \"$rc\" -ne 0 ]; then /usr/bin/systemctl enable --now blocky.service || true; fi; exit \"$rc\"";
/// Enable script (no `blocky.service` unit file): clear any latched
/// start-limit failure, then enable.
const ENABLE_PLAIN: &str = "/usr/bin/systemctl reset-failed corsax-netd.service || true; /usr/bin/systemctl enable --now corsax-netd.service";
/// Disable script (with `blocky.service` present): only restore the
/// competitor once Corsax actually stopped; a restore failure is
/// tolerated, but the Corsax disable's own exit code is preserved and
/// reported (a trailing `|| true` on the whole chain would mask it).
const DISABLE_WITH_BLOCKY: &str = "/usr/bin/systemctl disable --now corsax-netd.service; rc=$?;     if [ \"$rc\" -eq 0 ]; then /usr/bin/systemctl enable --now blocky.service || true; fi; exit \"$rc\"";
/// Disable script (no `blocky.service` unit file).
const DISABLE_PLAIN: &str = "/usr/bin/systemctl disable --now corsax-netd.service";

/// Live state of the always-on helper as the Settings row shows it.
///
/// `active` is the last *confirmed* state (from `systemctl is-active`),
/// never the requested one, so a cancelled authentication leaves the
/// toggle exactly where it was.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SystemDnsState {
    /// Last confirmed active state of `corsax-netd.service`.
    pub active: bool,
    /// A status query or `pkexec` change is in flight.
    pub updating: bool,
    /// Management is available (Linux + live backend); `false` renders
    /// the unsupported note with a disabled toggle.
    pub supported: bool,
    /// User-facing failure from the last attempt, shown inline.
    pub error: Option<String>,
}

impl SystemDnsState {
    /// The badge word for this state.
    #[must_use]
    pub const fn badge_label(&self) -> &'static str {
        if !self.supported {
            "Unsupported"
        } else if self.updating {
            "Updating..."
        } else if self.active {
            "Active"
        } else {
            "Inactive"
        }
    }

    /// Starts one query/update: marks the row supported and busy and
    /// clears the previous error. Returns `false` (changing nothing)
    /// when an update is already in flight, so presses and refreshes
    /// cannot stack.
    pub fn begin_update(&mut self) -> bool {
        if self.updating {
            return false;
        }
        self.updating = true;
        self.supported = true;
        self.error = None;
        true
    }

    /// Applies a re-queried outcome: busy clears, `active` becomes the
    /// queried truth, and `error` (if any) is the inline message.
    pub fn finish_update(&mut self, active: bool, error: Option<String>) {
        self.active = active;
        self.updating = false;
        self.error = error;
    }

    /// Resets to the unsupported row (non-Linux target or mock backend).
    pub fn mark_unsupported(&mut self) {
        *self = Self::default();
    }
}

/// What one blocking controller run learned, ready to fold into the
/// store state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SystemDnsOutcome {
    /// The service state re-queried after the attempt.
    pub active: bool,
    /// User-facing failure, if the attempt or its verification failed.
    pub error: Option<String>,
}

/// Parses `systemctl is-active --quiet`'s exit code: only `0` is active
/// (inactive is 3, an unknown unit is 4, both simply "not active").
#[must_use]
pub const fn parse_is_active_exit(code: Option<i32>) -> bool {
    matches!(code, Some(0))
}

/// Whether `systemctl list-unit-files <unit>` output lists `unit`.
///
/// The listing prints a header row, one row per listed unit file
/// (first column the unit name), and a footer ("N unit files
/// listed."); a missing unit lists zero rows and exits 1.
#[must_use]
pub fn parse_unit_file_listed(output: &str, unit: &str) -> bool {
    output
        .lines()
        .any(|line| line.split_whitespace().next() == Some(unit))
}

/// The user-facing message for a `pkexec` authentication that was
/// dismissed or refused (exit codes 126/127), if `code` is one.
#[must_use]
pub const fn pkexec_cancel_message(code: Option<i32>) -> Option<&'static str> {
    match code {
        Some(126 | 127) => Some("Authentication was cancelled — System DNS was not changed."),
        _ => None,
    }
}

/// The static shell script `pkexec` runs to enable the helper.
#[must_use]
pub const fn enable_script(blocky_exists: bool) -> &'static str {
    if blocky_exists {
        ENABLE_WITH_BLOCKY
    } else {
        ENABLE_PLAIN
    }
}

/// The static shell script `pkexec` runs to disable the helper.
#[must_use]
pub const fn disable_script(blocky_exists: bool) -> &'static str {
    if blocky_exists {
        DISABLE_WITH_BLOCKY
    } else {
        DISABLE_PLAIN
    }
}

/// The full argv for one privileged change: a single `pkexec` running
/// `sh -c` with the compile-time-constant script for this switch. The
/// script is selected here (never supplied by a caller), so no user
/// input can be interpolated, and one authentication covers the whole
/// switch.
#[must_use]
pub const fn pkexec_command(desired: bool, blocky_exists: bool) -> [&'static str; 4] {
    let script = if desired {
        enable_script(blocky_exists)
    } else {
        disable_script(blocky_exists)
    };
    ["pkexec", "/bin/sh", "-c", script]
}

/// Reconciles a desired state with the re-queried truth after an
/// attempt: an action error wins (with the queried state kept), a
/// mismatch with no action error reports that the service did not
/// reach the requested state, and a match is a clean success.
#[must_use]
pub fn reconcile(
    desired: bool,
    queried_active: bool,
    action_error: Option<String>,
) -> (bool, Option<String>) {
    if let Some(error) = action_error {
        return (queried_active, Some(error));
    }
    if queried_active != desired {
        return (
            queried_active,
            Some(if desired {
                "corsax-netd.service did not stay active — see `journalctl -u corsax-netd.service -n 20 --no-pager`."
                    .to_owned()
            } else {
                "corsax-netd.service is still active — check `systemctl status corsax-netd.service`."
                    .to_owned()
            }),
        );
    }
    (queried_active, None)
}

/// Folds a post-attempt `is-active` query into the outcome.
///
/// A failed query keeps `previous_active` (never an invented `false`)
/// and surfaces its own error alongside any action error, so a
/// successful change whose re-query failed is reported as unverified
/// rather than as a clean success.
#[must_use]
pub fn fold_query(
    desired: bool,
    previous_active: bool,
    queried: Result<bool, String>,
    action_error: Option<String>,
) -> SystemDnsOutcome {
    let (queried_active, query_error) = match queried {
        Ok(active) => (active, None),
        Err(message) => (previous_active, Some(message)),
    };
    let (active, error) = reconcile(desired, queried_active, action_error.or(query_error));
    SystemDnsOutcome { active, error }
}

/// Collapses command output to one bounded line for the inline error
/// (whitespace runs become single spaces; `max` chars of content, plus
/// a trailing ellipsis when truncated).
#[must_use]
pub fn one_line_summary(text: &str, max: usize) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max {
        return collapsed;
    }
    let mut shortened: String = collapsed.chars().take(max).collect();
    shortened.push('…');
    shortened
}

/// The `systemctl` binary (absolute, so the privileged shell never
/// resolves it through a caller-controlled `PATH`).
#[cfg(target_os = "linux")]
const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// Deadline for a read-only `systemctl` query.
#[cfg(target_os = "linux")]
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
/// Deadline for the interactive `pkexec` change (the user may take a
/// while in the authentication prompt).
#[cfg(target_os = "linux")]
const PKEXEC_TIMEOUT: Duration = Duration::from_secs(120);
/// How much of a command's output is kept for error reporting.
#[cfg(target_os = "linux")]
const MAX_OUTPUT_BYTES: u64 = 64 * 1024;

/// Runs one command with a deadline, following the netd backend's
/// pattern: null stdin, both pipes drained on reader threads from the
/// start, `try_wait` polling, and a kill on expiry (reader threads are
/// then detached, since grandchildren may hold the pipes). Spawn
/// failures and timeouts map to user-facing messages.
#[cfg(target_os = "linux")]
fn run_capture(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output, String> {
    use std::io::Read;
    use std::process::{Command, Stdio};

    fn spawn_error(program: &str, error: &std::io::Error) -> String {
        match error.kind() {
            std::io::ErrorKind::NotFound => {
                format!("{program} was not found on this system.")
            }
            _ => format!("could not run {program}: {error}"),
        }
    }
    fn read_capped(pipe: impl Read) -> Vec<u8> {
        let mut buffer = Vec::new();
        if let Err(error) = pipe.take(MAX_OUTPUT_BYTES).read_to_end(&mut buffer) {
            log::debug!("corsax system-dns: reading command output failed: {error}");
        }
        buffer
    }

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| spawn_error(program, &error))?;
    let stdout_thread = child
        .stdout
        .take()
        .map(|pipe| std::thread::spawn(move || read_capped(pipe)));
    let stderr_thread = child
        .stderr
        .take()
        .map(|pipe| std::thread::spawn(move || read_capped(pipe)));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _killed = child.kill();
                    let _waited = child.wait();
                    drop(stdout_thread);
                    drop(stderr_thread);
                    return Err(format!(
                        "{program} timed out after {}s — nothing was changed here; try again.",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => {
                let _killed = child.kill();
                let _waited = child.wait();
                drop(stdout_thread);
                drop(stderr_thread);
                return Err(spawn_error(program, &error));
            }
        }
    };
    let stdout = stdout_thread.map_or_else(Vec::new, |thread| {
        thread.join().unwrap_or_else(|_| {
            log::debug!("corsax system-dns: stdout reader thread panicked");
            Vec::new()
        })
    });
    let stderr = stderr_thread.map_or_else(Vec::new, |thread| {
        thread.join().unwrap_or_else(|_| {
            log::debug!("corsax system-dns: stderr reader thread panicked");
            Vec::new()
        })
    });
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// Whether `corsax-netd.service` is active right now (no root needed).
///
/// # Errors
///
/// Returns a user-facing message when `systemctl` cannot be run or was
/// terminated by a signal (an unknown exit is never read as "inactive").
#[cfg(target_os = "linux")]
pub fn query_active() -> Result<bool, String> {
    let output = run_capture(
        SYSTEMCTL,
        &["is-active", "--quiet", CORSAX_UNIT],
        QUERY_TIMEOUT,
    )?;
    match output.status.code() {
        Some(_) => Ok(parse_is_active_exit(output.status.code())),
        None => Err("systemctl was terminated unexpectedly.".to_owned()),
    }
}

/// Whether a unit file exists on this system (no root needed).
///
/// # Errors
///
/// Returns a user-facing message when `systemctl` cannot be run; only a
/// successful listing without the unit counts as absent.
#[cfg(target_os = "linux")]
fn unit_file_exists(unit: &str) -> Result<bool, String> {
    let output = run_capture(SYSTEMCTL, &["list-unit-files", unit], QUERY_TIMEOUT)?;
    Ok(parse_unit_file_listed(
        &String::from_utf8_lossy(&output.stdout),
        unit,
    ))
}

/// Enables or disables the helper through one `pkexec` prompt, then
/// re-queries `is-active` so the UI shows the confirmed state (a
/// cancelled prompt keeps the previous state and reports why; a failed
/// re-query also keeps it, via [`fold_query`]).
#[cfg(target_os = "linux")]
#[must_use]
pub fn apply_set(desired: bool, previous_active: bool) -> SystemDnsOutcome {
    let blocky_exists = match unit_file_exists(BLOCKY_UNIT) {
        Ok(exists) => exists,
        Err(message) => {
            return SystemDnsOutcome {
                active: previous_active,
                error: Some(message),
            };
        }
    };
    let argv = pkexec_command(desired, blocky_exists);
    let action_error = match run_capture(argv[0], &argv[1..], PKEXEC_TIMEOUT) {
        Ok(output) if output.status.success() => None,
        Ok(output) => {
            let code = output.status.code();
            let detail = one_line_summary(&String::from_utf8_lossy(&output.stderr), 240);
            Some(match pkexec_cancel_message(code) {
                // 127 can also mean the shell could not find systemctl;
                // keep the command's own words next to the cancel note.
                Some(cancelled) if detail.is_empty() => cancelled.to_owned(),
                Some(cancelled) => format!("{cancelled} ({detail})"),
                None if detail.is_empty() => match code {
                    Some(code) => format!("the system change failed (exit {code})."),
                    None => "the system change was terminated unexpectedly.".to_owned(),
                },
                None => detail,
            })
        }
        Err(message) => Some(message),
    };
    fold_query(desired, previous_active, query_active(), action_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn badge_labels_follow_the_state() {
        let unsupported = SystemDnsState::default();
        assert_eq!(unsupported.badge_label(), "Unsupported");
        assert!(!unsupported.supported && !unsupported.active && !unsupported.updating);

        let mut state = SystemDnsState::default();
        assert!(state.begin_update(), "first update begins");
        assert_eq!(state.badge_label(), "Updating...");
        state.finish_update(false, None);
        assert_eq!(state.badge_label(), "Inactive");
        assert!(state.begin_update());
        state.finish_update(true, None);
        assert_eq!(state.badge_label(), "Active");
    }

    #[test]
    fn begin_update_rejects_stacking_and_clears_the_error() {
        let mut state = SystemDnsState {
            active: true,
            updating: false,
            supported: true,
            error: Some("previous failure".to_owned()),
        };
        assert!(state.begin_update());
        assert_eq!(state.error, None, "a new attempt clears the old error");
        assert!(!state.begin_update(), "second begin is rejected");
        assert!(state.active, "confirmed state is untouched while busy");
        assert!(state.updating);
    }

    #[test]
    fn finish_update_keeps_the_confirmed_state_on_cancel() {
        // Cancelled enable: queried still inactive, error shown, no flip.
        let mut state = SystemDnsState::default();
        assert!(state.begin_update());
        state.finish_update(false, pkexec_cancel_message(Some(126)).map(str::to_owned));
        assert!(!state.active, "cancelled enable must not flip the toggle");
        assert!(!state.updating);
        assert!(
            state
                .error
                .as_deref()
                .is_some_and(|e| e.contains("cancelled")),
            "{:?}",
            state.error
        );

        // Successful disable of an active service flips only via finish.
        let mut state = SystemDnsState {
            active: true,
            updating: true,
            supported: true,
            error: None,
        };
        state.finish_update(false, None);
        assert!(!state.active && !state.updating && state.error.is_none());
    }

    #[test]
    fn mark_unsupported_resets_everything() {
        let mut state = SystemDnsState {
            active: true,
            updating: true,
            supported: true,
            error: Some("x".to_owned()),
        };
        state.mark_unsupported();
        assert_eq!(state, SystemDnsState::default());
    }

    #[test]
    fn is_active_exit_codes_parse() {
        assert!(parse_is_active_exit(Some(0)));
        assert!(!parse_is_active_exit(Some(3)), "inactive");
        assert!(!parse_is_active_exit(Some(4)), "unknown unit");
        assert!(!parse_is_active_exit(Some(1)));
        assert!(!parse_is_active_exit(None), "signalled process");
    }

    #[test]
    fn unit_file_listing_parses_present_and_absent() {
        let present = "UNIT FILE      STATE   PRESET\nblocky.service enabled disabled\n\n1 unit files listed.\n";
        assert!(parse_unit_file_listed(present, BLOCKY_UNIT));
        let absent = "UNIT FILE STATE PRESET\n\n0 unit files listed.\n";
        assert!(!parse_unit_file_listed(absent, BLOCKY_UNIT));
        assert!(!parse_unit_file_listed("", BLOCKY_UNIT));
        assert!(
            !parse_unit_file_listed(present, CORSAX_UNIT),
            "a different row does not count"
        );
    }

    #[test]
    fn pkexec_cancellation_codes_are_recognized() {
        assert!(pkexec_cancel_message(Some(126)).is_some());
        assert!(pkexec_cancel_message(Some(127)).is_some());
        assert_eq!(pkexec_cancel_message(Some(0)), None);
        assert_eq!(pkexec_cancel_message(Some(1)), None);
        assert_eq!(pkexec_cancel_message(None), None);
    }

    #[test]
    fn scripts_switch_blocky_cleanly_and_stay_static() {
        let enable = enable_script(true);
        let disable_at = enable.find("disable --now blocky.service || true");
        let enable_at = enable.find("enable --now corsax-netd.service");
        assert!(disable_at.is_some() && enable_at.is_some());
        assert!(
            disable_at.expect("blocky step") < enable_at.expect("enable step"),
            "blocky stops before Corsax starts: {enable}"
        );
        // If Corsax does not stay up, blocky is restored in the same
        // privileged run so :53 is never left without a listener.
        let verify_at = enable.find("is-active --quiet corsax-netd.service");
        let restore_at = enable.find("enable --now blocky.service || true");
        assert!(verify_at.is_some() && restore_at.is_some());
        assert!(
            enable_at.expect("enable step") < verify_at.expect("verify step")
                && verify_at.expect("verify step") < restore_at.expect("restore step"),
            "failed enable restores blocky: {enable}"
        );
        assert!(
            enable.contains("for i in 1 2 3 4 5"),
            "enable polls is-active instead of trusting one look: {enable}"
        );
        assert!(
            enable.ends_with("exit \"$rc\""),
            "the Corsax enable exit code is preserved (synthesized to 1 when the poll fails): {enable}"
        );
        assert_eq!(
            enable_script(false),
            "/usr/bin/systemctl reset-failed corsax-netd.service || true; /usr/bin/systemctl enable --now corsax-netd.service"
        );

        let disable = disable_script(true);
        let corsax_at = disable.find("disable --now corsax-netd.service");
        let blocky_at = disable.find("enable --now blocky.service || true");
        assert!(corsax_at.is_some() && blocky_at.is_some());
        assert!(
            corsax_at.expect("corsax step") < blocky_at.expect("restore step"),
            "Corsax stops before blocky returns: {disable}"
        );
        assert!(
            disable.contains("exit \"$rc\""),
            "the Corsax disable's own exit code is preserved: {disable}"
        );
        assert!(
            !disable.ends_with("|| true"),
            "the restore tolerance must not mask the whole chain: {disable}"
        );
        assert_eq!(
            disable_script(false),
            "/usr/bin/systemctl disable --now corsax-netd.service"
        );

        // One pkexec, fixed argv, constant script selected internally.
        assert_eq!(
            pkexec_command(true, true),
            ["pkexec", "/bin/sh", "-c", ENABLE_WITH_BLOCKY]
        );
        assert_eq!(
            pkexec_command(false, false),
            ["pkexec", "/bin/sh", "-c", DISABLE_PLAIN]
        );
    }

    #[test]
    fn fold_query_keeps_the_previous_state_when_the_requery_fails() {
        // Cancelled disable of an active service + failed re-query:
        // stays active (never an invented false) with an error shown.
        let outcome = fold_query(
            false,
            true,
            Err("systemctl was not found".to_owned()),
            Some("Authentication was cancelled".to_owned()),
        );
        assert!(outcome.active, "previous confirmed state is kept");
        assert!(outcome.error.is_some());

        // Successful disable + failed re-query is unverified, not a
        // clean success: previous state kept, query error surfaced.
        let outcome = fold_query(false, true, Err("systemctl timed out".to_owned()), None);
        assert!(outcome.active);
        assert_eq!(outcome.error.as_deref(), Some("systemctl timed out"));

        // A working re-query always wins.
        let outcome = fold_query(false, true, Ok(false), None);
        assert_eq!(
            outcome,
            SystemDnsOutcome {
                active: false,
                error: None
            }
        );
    }
    #[test]
    fn reconcile_reports_mismatch_and_preserves_action_errors() {
        assert_eq!(reconcile(true, true, None), (true, None));
        assert_eq!(reconcile(false, false, None), (false, None));

        let (active, error) = reconcile(true, false, None);
        assert!(!active);
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.contains("did not stay active")),
            "{error:?}"
        );
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.contains("journalctl -u corsax-netd.service")),
            "{error:?}"
        );

        let (active, error) = reconcile(false, true, None);
        assert!(active);
        assert!(
            error.as_deref().is_some_and(|e| e.contains("still active")),
            "{error:?}"
        );

        // A failed/cancelled attempt keeps the queried (old) state.
        let (active, error) =
            reconcile(true, false, Some("Authentication was cancelled".to_owned()));
        assert!(!active);
        assert_eq!(error.as_deref(), Some("Authentication was cancelled"));
    }

    #[test]
    fn one_line_summary_collapses_and_bounds() {
        assert_eq!(one_line_summary("  a\n b\t c  ", 240), "a b c");
        let long = "x".repeat(300);
        let summary = one_line_summary(&long, 10);
        assert_eq!(summary.chars().count(), 11, "10 chars plus the ellipsis");
        assert!(summary.ends_with('…'));
        assert_eq!(one_line_summary("", 10), "");
    }
}
