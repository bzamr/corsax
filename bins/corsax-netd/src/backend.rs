//! TUN and routing backends for `corsax-netd`.
//!
//! The daemon logic in [`crate::daemon`] never touches the kernel
//! network stack directly. It asks a [`TunBackend`] to open a TUN
//! device (returning a [`TunSession`] that owns the device and every
//! route installed for it) and to stamp `SO_MARK` on sockets the
//! client passes over. Two backends implement the trait:
//!
//! * [`LinuxBackend`] is the production path: it creates the device
//!   with `tun-rs` and installs policy routing with the `ip` binary
//!   (invoked as an argv array, never through a shell, and only
//!   after [`corsax_net::TunSetupConfig`] validation). Closing the session —
//!   explicitly, after a client disconnect, or on daemon shutdown —
//!   restores the pre-existing default route, removes the `fwmark`
//!   rule and bypass routes, and destroys the device.
//! * [`MockBackend`] is an in-memory fake for unprivileged tests: it
//!   hands out one end of a Unix socketpair as a harmless, pollable
//!   stand-in descriptor (so `TunForwarder::from_owned_fd` accepts
//!   it), records every open/close/mark, and touches no host
//!   networking.

use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use corsax_net::{NetdError, TunSetupConfig};
use thiserror::Error;
use tracing::warn;

/// Why a backend operation failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BackendError {
    /// The setup config failed validation.
    #[error("invalid TUN setup: {reason}")]
    InvalidConfig {
        /// Which rule the configuration broke.
        reason: String,
    },
    /// The TUN device could not be created.
    #[error("failed to create TUN device {interface_name}: {source}")]
    CreateTun {
        /// Interface that was asked for.
        interface_name: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// An external routing command (`ip ...`) failed.
    #[error("routing command failed ({command}): {detail}")]
    Command {
        /// Command line that was run, for diagnostics.
        command: String,
        /// Trimmed stderr or exit status from the command.
        detail: String,
    },
    /// Applying `SO_MARK` to a socket failed.
    #[error("failed to apply SO_MARK to socket: {detail}")]
    ProtectSocket {
        /// Kernel error detail.
        detail: String,
    },
    /// Backend I/O failed for another reason.
    #[error("backend I/O failed: {source}")]
    Io {
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// No usable absolute `ip` executable could be found; a
    /// privileged daemon must not fall back to a `PATH` lookup it
    /// does not control.
    #[error("iproute2 `ip` binary not found: {detail}")]
    IpNotFound {
        /// Where it was looked for.
        detail: String,
    },
}

impl From<NetdError> for BackendError {
    fn from(error: NetdError) -> Self {
        match error {
            NetdError::InvalidConfig { reason } => Self::InvalidConfig { reason },
            other => Self::InvalidConfig {
                reason: format!("{other}"),
            },
        }
    }
}

/// A live TUN session: the device plus every route installed for it.
///
/// `teardown` is idempotent, and dropping a session without an
/// explicit teardown rolls back best-effort, so client disconnects
/// and daemon shutdown cannot leak routes. Implementations must
/// never panic in `Drop`.
pub trait TunSession: Send {
    /// Returns the config this session was created from.
    fn config(&self) -> &TunSetupConfig;

    /// Returns the TUN descriptor to hand to the client via
    /// `SCM_RIGHTS`. The session stays alive (and the interface with
    /// it) until teardown, regardless of the client's copy.
    ///
    /// # Panics
    ///
    /// Implementations may panic when called after `teardown` has
    /// destroyed the device; callers must only pass live sessions.
    fn tun_fd(&self) -> BorrowedFd<'_>;

    /// Removes installed routes and destroys the device.
    ///
    /// Calling it again after success is a no-op. After a failure
    /// only the steps that could not be removed remain, so a retry
    /// re-attempts exactly those.
    ///
    /// # Errors
    ///
    /// Returns the first rollback failure encountered; remaining
    /// rollback steps are still attempted.
    fn teardown(&mut self) -> Result<(), BackendError>;
}

/// Creates TUN devices and stamps socket marks.
///
/// The production implementation is [`LinuxBackend`]; tests use
/// [`MockBackend`]. The trait is object-safe: the daemon holds one
/// `Arc<dyn TunBackend>` for its whole lifetime.
pub trait TunBackend: Send + Sync {
    /// Creates the TUN device and routes for `config`.
    ///
    /// On failure nothing is left installed: partial setup is
    /// rolled back before the error is returned.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::InvalidConfig`] for an unusable
    /// config, [`BackendError::CreateTun`] when the device cannot
    /// be created, and [`BackendError::Command`] when a routing
    /// command fails.
    fn open_tun(&self, config: &TunSetupConfig) -> Result<Box<dyn TunSession>, BackendError>;

    /// Applies `SO_MARK` with `fwmark` to the socket behind `fd`.
    ///
    /// The default implementation is the production behavior (a
    /// real `setsockopt`); the mock backend overrides it to record
    /// the mark without needing privilege.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::ProtectSocket`] when the kernel
    /// refuses the mark (for example a non-socket descriptor or
    /// missing `CAP_NET_ADMIN` in production).
    fn protect_socket(&self, fd: BorrowedFd<'_>, fwmark: u32) -> Result<(), BackendError> {
        apply_socket_mark(fd, fwmark)
    }
}

/// Applies `SO_MARK` with `fwmark` to the socket behind `fd`.
///
/// # Errors
///
/// Returns [`BackendError::InvalidConfig`] for a zero `fwmark`
/// and [`BackendError::ProtectSocket`] when `setsockopt` fails.
pub fn apply_socket_mark(fd: BorrowedFd<'_>, fwmark: u32) -> Result<(), BackendError> {
    if fwmark == 0 {
        return Err(BackendError::InvalidConfig {
            reason: "fwmark must not be zero".to_owned(),
        });
    }
    nix::sys::socket::setsockopt(&fd, nix::sys::socket::sockopt::Mark, &fwmark).map_err(|error| {
        BackendError::ProtectSocket {
            detail: format!("{error}"),
        }
    })
}

/// One recorded mock-backend event, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MockEvent {
    /// A TUN was opened with this config.
    Opened(TunSetupConfig),
    /// A TUN session was torn down (explicit close or rollback).
    Closed(String),
    /// A socket was protected with this `fwmark`.
    SocketProtected(u32),
}

/// Shared recording state behind every [`MockBackend`] clone.
#[derive(Debug, Default)]
struct MockState {
    /// Ordered event log.
    events: Mutex<Vec<MockEvent>>,
    /// Config of the currently open mock session, if any.
    active: Mutex<Option<TunSetupConfig>>,
}

impl MockState {
    fn record(&self, event: MockEvent) {
        // Recovering paths (session teardown, including from
        // `Drop`) must never panic on a poisoned lock, so recording
        // recovers the inner data instead of propagating poison.
        // Public snapshots (`events`, `active_config`) stay strict
        // and document their panic instead.
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
    }

    fn clear_active_if_matches(&self, config: &TunSetupConfig) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if active.as_ref() == Some(config) {
            *active = None;
        }
    }
}

/// In-memory backend for unprivileged tests; see the module docs.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct MockBackend {
    state: Arc<MockState>,
}

impl MockBackend {
    /// Creates an empty mock backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns every recorded event, in order.
    ///
    /// # Panics
    ///
    /// Panics if the mock state lock has been poisoned.
    #[must_use]
    pub fn events(&self) -> Vec<MockEvent> {
        self.state
            .events
            .lock()
            .expect("mock backend lock poisoned")
            .clone()
    }

    /// Returns how many TUNs were opened.
    #[must_use]
    pub fn open_count(&self) -> usize {
        self.events()
            .iter()
            .filter(|event| matches!(event, MockEvent::Opened(_)))
            .count()
    }

    /// Returns how many TUN sessions were torn down.
    #[must_use]
    pub fn close_count(&self) -> usize {
        self.events()
            .iter()
            .filter(|event| matches!(event, MockEvent::Closed(_)))
            .count()
    }

    /// Returns every `fwmark` passed to `protect_socket`, in order.
    #[must_use]
    pub fn protected_marks(&self) -> Vec<u32> {
        self.events()
            .into_iter()
            .filter_map(|event| match event {
                MockEvent::SocketProtected(mark) => Some(mark),
                _ => None,
            })
            .collect()
    }

    /// Returns the config of the currently open session, if any.
    ///
    /// # Panics
    ///
    /// Panics if the mock state lock has been poisoned.
    #[must_use]
    pub fn active_config(&self) -> Option<TunSetupConfig> {
        self.state
            .active
            .lock()
            .expect("mock backend lock poisoned")
            .clone()
    }
}

impl TunBackend for MockBackend {
    fn open_tun(&self, config: &TunSetupConfig) -> Result<Box<dyn TunSession>, BackendError> {
        config.validate()?;
        let (stream, _peer) = UnixStream::pair().map_err(|source| BackendError::Io { source })?;
        self.state.record(MockEvent::Opened(config.clone()));
        *self
            .state
            .active
            .lock()
            .expect("mock backend lock poisoned") = Some(config.clone());
        Ok(Box::new(MockSession {
            state: Arc::clone(&self.state),
            config: config.clone(),
            stream,
            closed: false,
        }))
    }

    fn protect_socket(&self, fd: BorrowedFd<'_>, fwmark: u32) -> Result<(), BackendError> {
        if fwmark == 0 {
            return Err(BackendError::InvalidConfig {
                reason: "fwmark must not be zero".to_owned(),
            });
        }
        // The descriptor only has to be valid; recording the mark
        // is the mock's whole job (applying it needs privilege).
        nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFD).map_err(|error| {
            BackendError::ProtectSocket {
                detail: format!("passed descriptor is not valid: {error}"),
            }
        })?;
        self.state.record(MockEvent::SocketProtected(fwmark));
        Ok(())
    }
}

/// Mock session handing out one end of a Unix socketpair.
#[derive(Debug)]
struct MockSession {
    /// Shared recording state.
    state: Arc<MockState>,
    /// Config this session was opened with.
    config: TunSetupConfig,
    /// Harmless pollable stand-in descriptor handed to the client.
    stream: UnixStream,
    /// Whether teardown already ran.
    closed: bool,
}

impl TunSession for MockSession {
    fn config(&self) -> &TunSetupConfig {
        &self.config
    }

    fn tun_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }

    fn teardown(&mut self) -> Result<(), BackendError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        self.state
            .record(MockEvent::Closed(self.config.interface_name.clone()));
        self.state.clear_active_if_matches(&self.config);
        Ok(())
    }
}

impl Drop for MockSession {
    fn drop(&mut self) {
        // Rollback on drop (disconnect without CloseTun): the mock
        // teardown cannot fail, but stay explicit about the outcome.
        if !self.closed
            && let Err(error) = self.teardown()
        {
            warn!(%error, "mock TUN rollback failed during drop");
        }
    }
}

/// Default route captured before TUN capture replaces it, so
/// teardown can put it back with the same gateway, device, source
/// address, and metric. Multipath defaults are rejected at capture
/// time instead of being approximated.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OriginalDefaultRoute {
    /// Default gateway, when the route has one.
    gateway: Option<Ipv4Addr>,
    /// Interface the default route pointed at.
    device: String,
    /// Preferred source address, when the route has one.
    src: Option<Ipv4Addr>,
    /// Route metric, when present.
    metric: Option<u32>,
}

impl OriginalDefaultRoute {
    /// Builds the `ip route add|replace default ...` arguments for
    /// this route, adding `table <table>` when given.
    fn default_route_args(&self, verb: &str, table: Option<u32>) -> Vec<String> {
        let mut args = vec!["route".to_owned(), verb.to_owned(), "default".to_owned()];
        if let Some(gateway) = self.gateway {
            args.push("via".to_owned());
            args.push(gateway.to_string());
        }
        args.push("dev".to_owned());
        args.push(self.device.clone());
        if let Some(src) = self.src {
            args.push("src".to_owned());
            args.push(src.to_string());
        }
        if let Some(metric) = self.metric {
            args.push("metric".to_owned());
            args.push(metric.to_string());
        }
        if let Some(table) = table {
            args.push("table".to_owned());
            args.push(table.to_string());
        }
        args
    }

    /// Builds the `ip route <verb> <cidr> ... table <table>`
    /// arguments sending one bypass network through this route's
    /// device.
    fn bypass_route_args(&self, verb: &str, cidr: &str, table: u32) -> Vec<String> {
        let mut args = vec!["route".to_owned(), verb.to_owned(), cidr.to_owned()];
        if let Some(gateway) = self.gateway {
            args.push("via".to_owned());
            args.push(gateway.to_string());
        }
        args.push("dev".to_owned());
        args.push(self.device.clone());
        args.push("table".to_owned());
        args.push(table.to_string());
        args
    }
}

/// Production Linux backend: `tun-rs` device plus `iproute2`
/// policy routing. See the module documentation for the route
/// layout.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LinuxBackend {
    ip_path: PathBuf,
}

/// Deadline for one `ip` invocation: routing commands are local
/// netlink round-trips and finish in milliseconds, so this is
/// generous headroom before the daemon declares the command wedged.
const IP_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum captured output per `ip` invocation. The daemon only
/// reads `route show default`-shaped output, which is small even on
/// multihomed hosts; anything larger is truncated and will fail
/// parsing rather than buffering without bound.
const MAX_IP_OUTPUT_BYTES: u64 = 1024 * 1024;
/// Absolute locations searched for the `ip` executable, in order.
const IP_CANDIDATE_PATHS: [&str; 4] = ["/usr/sbin/ip", "/bin/ip", "/sbin/ip", "/usr/bin/ip"];

/// Returns whether `path` is a regular file with any execute bit.
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
        && path
            .metadata()
            .is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0)
}

impl LinuxBackend {
    /// Resolves the `ip` binary from the usual absolute locations,
    /// falling back to a bare `ip` looked up on `PATH`.
    ///
    /// Prefer [`LinuxBackend::try_new`] in the privileged daemon,
    /// which fails closed when no absolute candidate exists; this
    /// constructor stays total for tests and development hosts.
    #[must_use]
    pub fn new() -> Self {
        for candidate in IP_CANDIDATE_PATHS {
            let path = PathBuf::from(candidate);
            if is_executable_file(&path) {
                return Self { ip_path: path };
            }
        }
        Self {
            ip_path: PathBuf::from("ip"),
        }
    }

    /// Resolves an absolute `ip` executable, refusing to trust a
    /// `PATH` lookup from the daemon's environment.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::IpNotFound`] when none of the usual
    /// absolute locations holds an executable file.
    pub fn try_new() -> Result<Self, BackendError> {
        for candidate in IP_CANDIDATE_PATHS {
            let path = PathBuf::from(candidate);
            if is_executable_file(&path) {
                return Ok(Self { ip_path: path });
            }
        }
        Err(BackendError::IpNotFound {
            detail: format!("no executable `ip` in {}", IP_CANDIDATE_PATHS.join(", ")),
        })
    }

    /// Creates a backend using `ip_path` as the `ip` executable.
    #[must_use]
    pub fn with_ip_path(ip_path: impl AsRef<Path>) -> Self {
        Self {
            ip_path: ip_path.as_ref().to_path_buf(),
        }
    }

    /// Returns the resolved `ip` executable path.
    #[must_use]
    pub fn ip_path(&self) -> &Path {
        &self.ip_path
    }

    /// Runs one `ip` invocation and returns its stdout on success.
    ///
    /// Arguments are separate argv elements (no shell), and every
    /// value in them was produced from validated config fields or
    /// parsed kernel output, so there is no injection surface. The
    /// invocation is bounded by [`IP_COMMAND_TIMEOUT`] and its
    /// output by [`MAX_IP_OUTPUT_BYTES`], so a wedged `ip` cannot
    /// wedge the daemon or buffer without bound.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::Io`] when the command cannot be
    /// started and [`BackendError::Command`] when it exits non-zero
    /// or exceeds its deadline.
    fn run_ip(&self, args: &[String]) -> Result<String, BackendError> {
        self.run_ip_with_timeout(args, IP_COMMAND_TIMEOUT)
    }

    /// Runs one `ip` invocation with an explicit deadline; see
    /// [`LinuxBackend::run_ip`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`LinuxBackend::run_ip`].
    fn run_ip_with_timeout(
        &self,
        args: &[String],
        timeout: Duration,
    ) -> Result<String, BackendError> {
        let command_display = format!("{} {}", self.ip_path.display(), args.join(" "));
        // A just-replaced executable can transiently refuse spawn
        // with ETXTBSY; retry briefly instead of failing the
        // routing operation on that race.
        let mut spawn_attempts = 0_u32;
        let mut child = loop {
            match Command::new(&self.ip_path)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(child) => break child,
                Err(source) if source.kind() == io::ErrorKind::ExecutableFileBusy => {
                    spawn_attempts += 1;
                    if spawn_attempts >= 5 {
                        return Err(BackendError::Io { source });
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(source) => return Err(BackendError::Io { source }),
            }
        };
        // Drain both pipes on reader threads from the start: a
        // child producing more than the 64 KiB pipe buffer (for
        // example `ip rule show` on a host with thousands of
        // rules) would otherwise block on write while we poll
        // `try_wait`, never exit, and always hit the deadline.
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
                        let _ = child.kill();
                        let _ = child.wait();
                        // Reader threads are detached, not joined: a
                        // killed child that left grandchildren holding
                        // the pipes would otherwise keep them blocked
                        // until those grandchildren exit.
                        drop(stdout_thread);
                        drop(stderr_thread);
                        return Err(BackendError::Command {
                            command: command_display,
                            detail: format!("timed out after {timeout:?}"),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(source) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(stdout_thread);
                    drop(stderr_thread);
                    return Err(BackendError::Io { source });
                }
            }
        };
        let stdout: Vec<u8> =
            stdout_thread.map_or_else(Vec::new, |thread| thread.join().unwrap_or_default());
        let stderr: Vec<u8> =
            stderr_thread.map_or_else(Vec::new, |thread| thread.join().unwrap_or_default());
        if status.success() {
            Ok(String::from_utf8_lossy(&stdout).into_owned())
        } else {
            Err(BackendError::Command {
                command: command_display,
                detail: short_command_detail(status, &stderr),
            })
        }
    }

    /// Reads the current IPv4 default route, if any.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::Command`] when `ip` fails or its
    /// output does not match the expected shape.
    fn capture_default_route(&self) -> Result<Option<OriginalDefaultRoute>, BackendError> {
        let output = self.run_ip(&[
            "-4".to_owned(),
            "route".to_owned(),
            "show".to_owned(),
            "default".to_owned(),
        ])?;
        parse_default_route(&output).map_err(|()| BackendError::Command {
            command: format!("{} -4 route show default", self.ip_path.display()),
            detail: format!(
                "unparseable default route output: {:?}",
                short_text(&output)
            ),
        })
    }

    /// Returns whether a policy rule for `fwmark` already exists.
    ///
    /// A pre-existing rule means stale state (most likely from a
    /// crashed earlier daemon); installing ours on top would stack
    /// duplicate rules that teardown could delete against the
    /// wrong owner, so installation fails before touching anything.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::Command`] or [`BackendError::Io`]
    /// from the `ip rule show` invocation.
    fn has_fwmark_rule(&self, fwmark: u32) -> Result<bool, BackendError> {
        let output = self.run_ip(&["rule".to_owned(), "show".to_owned()])?;
        Ok(rule_output_has_fwmark(&output, fwmark))
    }

    /// Returns whether routing table `table` already holds any
    /// route (stale state, as in [`LinuxBackend::has_fwmark_rule`]).
    ///
    /// The whole table must be empty, not just its default absent:
    /// a teardown that failed partway could leave bypass routes
    /// behind with the backup default already deleted, and those
    /// must also refuse the next install.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::Command`] or [`BackendError::Io`]
    /// from the `ip route show` invocation.
    fn fwmark_table_not_empty(&self, table: u32) -> Result<bool, BackendError> {
        let output = self.run_ip(&[
            "-4".to_owned(),
            "route".to_owned(),
            "show".to_owned(),
            "table".to_owned(),
            table.to_string(),
        ])?;
        Ok(output.lines().any(|line| !line.trim().is_empty()))
    }

    /// Refuses installation when stale fwmark state already exists.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError::Command`] describing the stale
    /// state, or the underlying preflight query failure.
    fn refuse_stale_fwmark_state(&self, fwmark: u32, table: u32) -> Result<(), BackendError> {
        if self.has_fwmark_rule(fwmark)? {
            return Err(BackendError::Command {
                command: "ip rule show".to_owned(),
                detail: format!(
                    "stale state: a rule for fwmark {fwmark} (0x{fwmark:x}) already exists; remove it before starting corsax-netd"
                ),
            });
        }
        if self.fwmark_table_not_empty(table)? {
            return Err(BackendError::Command {
                command: format!("ip -4 route show table {table}"),
                detail: format!(
                    "stale state: routing table {table} already has routes; remove them before starting corsax-netd"
                ),
            });
        }
        Ok(())
    }
}

/// Returns whether `ip rule show` output contains a rule whose
/// `fwmark` value equals `fwmark` (printed hex or decimal).
fn rule_output_has_fwmark(output: &str, fwmark: u32) -> bool {
    output.lines().any(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        words
            .windows(2)
            .any(|pair| pair[0] == "fwmark" && parse_fwmark_value(pair[1]) == Some(fwmark))
    })
}

/// Parses an `ip rule show` fwmark value (`0xca05` or decimal).
fn parse_fwmark_value(text: &str) -> Option<u32> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

impl Default for LinuxBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl TunBackend for LinuxBackend {
    fn open_tun(&self, config: &TunSetupConfig) -> Result<Box<dyn TunSession>, BackendError> {
        config.validate()?;
        let device = tun_rs::DeviceBuilder::new()
            .name(config.interface_name.clone())
            .ipv4(config.ipv4_addr, config.prefix_len, None)
            .mtu(config.mtu)
            .build_sync()
            .map_err(|source| BackendError::CreateTun {
                interface_name: config.interface_name.clone(),
                source,
            })?;
        let mut session = LinuxTunSession {
            backend: self.clone(),
            config: config.clone(),
            device: Some(device),
            original_default: None,
            installed_steps: Vec::new(),
            bypass_routes_installed: Vec::new(),
            closed: false,
        };
        if let Err(error) = session.install_routes() {
            // Roll back the partial setup instead of leaking a
            // half-configured device and routes.
            if let Err(rollback) = session.teardown() {
                warn!(%error, %rollback, "Linux TUN setup failed and rollback was incomplete");
            }
            return Err(error);
        }
        Ok(Box::new(session))
    }
}

/// One routing step installed for a [`LinuxTunSession`], recorded
/// so teardown removes exactly what installation added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteStep {
    /// Backup-table default route pointing at the physical device.
    BackupDefault,
    /// `fwmark` rule into the backup table.
    FwmarkRule,
    /// Main-table default route replaced by the TUN device.
    MainDefaultCaptured,
}

/// Production session owning the `tun-rs` device and routing state.
///
/// Teardown order is the reverse of installation: restore the main
/// default route first (traffic flows physically again), then drop
/// the `fwmark` rule, then the backup-table routes, then the
/// device itself.
struct LinuxTunSession {
    /// Backend used to run `ip` during teardown.
    backend: LinuxBackend,
    /// Config this session was created from.
    config: TunSetupConfig,
    /// `tun-rs` device; dropping it closes the descriptor and
    /// removes the interface.
    device: Option<tun_rs::SyncDevice>,
    /// Default route captured before capture, for restoration.
    original_default: Option<OriginalDefaultRoute>,
    /// Routing steps installed so far, in installation order.
    installed_steps: Vec<RouteStep>,
    /// Bypass CIDRs installed in the backup table, in order.
    bypass_routes_installed: Vec<String>,
    /// Whether teardown already ran.
    closed: bool,
}

impl std::fmt::Debug for LinuxTunSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxTunSession")
            .field("backend", &self.backend)
            .field("config", &self.config)
            .field("device_present", &self.device.is_some())
            .field("original_default", &self.original_default)
            .field("installed_steps", &self.installed_steps)
            .field("bypass_routes_installed", &self.bypass_routes_installed)
            .field("closed", &self.closed)
            .finish()
    }
}

impl LinuxTunSession {
    /// Returns whether `step` was installed.
    fn has_step(&self, step: RouteStep) -> bool {
        self.installed_steps.contains(&step)
    }

    /// Records `step` as installed.
    fn record_step(&mut self, step: RouteStep) {
        self.installed_steps.push(step);
    }

    /// Installs backup routes, the `fwmark` rule, and the captured
    /// default route, in that order, so marked traffic has a
    /// physical path before unmarked traffic enters the TUN.
    ///
    /// # Errors
    ///
    /// Returns the first [`BackendError`] encountered; the caller
    /// rolls the session back.
    fn install_routes(&mut self) -> Result<(), BackendError> {
        if !self.config.install_default_route {
            return Ok(());
        }
        self.backend
            .refuse_stale_fwmark_state(self.config.fwmark, self.config.fwmark_table)?;
        let original = self.backend.capture_default_route()?;
        let Some(original) = original else {
            if self.config.bypass_ipv4_cidrs.is_empty() {
                // No default to capture and nothing bypassing: the
                // device alone is still useful (host-local routes).
                self.original_default = None;
            } else {
                return Err(BackendError::Command {
                    command: "ip -4 route show default".to_owned(),
                    detail:
                        "bypass routes were requested but no default route exists to bypass through"
                            .to_owned(),
                });
            }
            self.backend.run_ip(&[
                "route".to_owned(),
                "replace".to_owned(),
                "default".to_owned(),
                "dev".to_owned(),
                self.config.interface_name.clone(),
            ])?;
            self.record_step(RouteStep::MainDefaultCaptured);
            return Ok(());
        };

        // Record rollback state before the first side effect: if a
        // later bypass `add` fails, teardown must already know the
        // routes to delete and which original route they used.
        self.original_default = Some(original.clone());
        for (addr, prefix_len) in self.config.bypass_routes()? {
            let cidr = format!("{addr}/{prefix_len}");
            let args = original.bypass_route_args("add", &cidr, self.config.fwmark_table);
            self.backend.run_ip(&args)?;
            self.bypass_routes_installed.push(cidr);
        }
        self.backend
            .run_ip(&original.default_route_args("add", Some(self.config.fwmark_table)))?;
        self.record_step(RouteStep::BackupDefault);
        self.backend.run_ip(&[
            "rule".to_owned(),
            "add".to_owned(),
            "fwmark".to_owned(),
            self.config.fwmark.to_string(),
            "table".to_owned(),
            self.config.fwmark_table.to_string(),
        ])?;
        self.record_step(RouteStep::FwmarkRule);
        self.backend.run_ip(&[
            "route".to_owned(),
            "replace".to_owned(),
            "default".to_owned(),
            "dev".to_owned(),
            self.config.interface_name.clone(),
        ])?;
        self.record_step(RouteStep::MainDefaultCaptured);
        Ok(())
    }
}

impl TunSession for LinuxTunSession {
    fn config(&self) -> &TunSetupConfig {
        &self.config
    }

    fn tun_fd(&self) -> BorrowedFd<'_> {
        self.device
            .as_ref()
            .expect("TUN device is present until teardown")
            .as_fd()
    }

    fn teardown(&mut self) -> Result<(), BackendError> {
        if self.closed {
            return Ok(());
        }
        let mut first_error: Option<BackendError> = None;
        // Each attempt reports success so the caller retains exactly
        // the steps (and bypass routes) whose removal failed: a
        // failed teardown can be retried and only re-runs what is
        // still installed, instead of reporting success with routes
        // leaked. `closed` is set only once nothing remains.
        macro_rules! attempt {
            ($result:expr) => {{
                match $result {
                    Ok(_) => true,
                    Err(error) => {
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                        false
                    }
                }
            }};
        }

        if self.has_step(RouteStep::MainDefaultCaptured) {
            let restored = match &self.original_default {
                Some(original) => attempt!(
                    self.backend
                        .run_ip(&original.default_route_args("replace", None))
                ),
                None => attempt!(self.backend.run_ip(&[
                    "route".to_owned(),
                    "del".to_owned(),
                    "default".to_owned(),
                    "dev".to_owned(),
                    self.config.interface_name.clone(),
                ])),
            };
            if restored {
                self.installed_steps
                    .retain(|step| *step != RouteStep::MainDefaultCaptured);
            }
        }
        if self.has_step(RouteStep::FwmarkRule) {
            let removed = attempt!(self.backend.run_ip(&[
                "rule".to_owned(),
                "del".to_owned(),
                "fwmark".to_owned(),
                self.config.fwmark.to_string(),
                "table".to_owned(),
                self.config.fwmark_table.to_string(),
            ]));
            if removed {
                self.installed_steps
                    .retain(|step| *step != RouteStep::FwmarkRule);
            }
        }
        if self.has_step(RouteStep::BackupDefault) {
            let removed = attempt!(self.backend.run_ip(&[
                "route".to_owned(),
                "del".to_owned(),
                "default".to_owned(),
                "table".to_owned(),
                self.config.fwmark_table.to_string(),
            ]));
            if removed {
                self.installed_steps
                    .retain(|step| *step != RouteStep::BackupDefault);
            }
        }
        if let Some(original) = &self.original_default {
            for cidr in self.bypass_routes_installed.clone() {
                let args = original.bypass_route_args("del", &cidr, self.config.fwmark_table);
                if attempt!(self.backend.run_ip(&args)) {
                    self.bypass_routes_installed.retain(|done| done != &cidr);
                }
            }
        }
        // The captured original route is only forgotten once the
        // steps that need it (restore, backup, bypasses) are gone;
        // a retry after a failure still needs it.
        if self.installed_steps.is_empty() && self.bypass_routes_installed.is_empty() {
            self.original_default = None;
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        self.closed = true;
        // Dropping the device closes its descriptor last, so the
        // interface stays configured until its routes are gone.
        self.device = None;
        Ok(())
    }
}

impl Drop for LinuxTunSession {
    fn drop(&mut self) {
        if !self.closed
            && let Err(error) = self.teardown()
        {
            warn!(%error, interface = %self.config.interface_name, "Linux TUN rollback failed during drop");
        }
    }
}

/// Parses the `default ...` line of `ip -4 route show default`
/// output into an [`OriginalDefaultRoute`].
///
/// Returns `Ok(None)` when the kernel reported no default route at
/// all, and `Err(())` when the output does not have the expected
/// single-route shape — multiple default lines or multipath
/// `nexthop` lines are rejected rather than approximated, and the
/// caller treats that as an error instead of guessing.
fn parse_default_route(output: &str) -> Result<Option<OriginalDefaultRoute>, ()> {
    let is_default_line = |line: &str| {
        let mut words = line.split_whitespace();
        words.next() == Some("default")
    };
    let mut default_lines = output.lines().filter(|line| is_default_line(line));
    let Some(line) = default_lines.next() else {
        return Ok(None);
    };
    if default_lines.next().is_some()
        || output
            .lines()
            .any(|line| line.trim_start().starts_with("nexthop"))
    {
        return Err(());
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    let value_after = |key: &str| {
        words
            .windows(2)
            .find(|pair| pair[0] == key)
            .map(|pair| pair[1])
    };
    let device = value_after("dev").ok_or(())?;
    if device.is_empty() || device.len() > 15 || !device.is_ascii() {
        return Err(());
    }
    let gateway = match value_after("via") {
        Some(text) => Some(text.parse().map_err(|_| ())?),
        None => None,
    };
    let metric = match value_after("metric") {
        Some(text) => Some(text.parse().map_err(|_| ())?),
        None => None,
    };
    let src = match value_after("src") {
        Some(text) => Some(text.parse().map_err(|_| ())?),
        None => None,
    };
    Ok(Some(OriginalDefaultRoute {
        gateway,
        device: device.to_owned(),
        src,
        metric,
    }))
}

/// Reads a command pipe to EOF, keeping at most
/// [`MAX_IP_OUTPUT_BYTES`] bytes.
fn read_capped(pipe: impl Read) -> Vec<u8> {
    let mut buffer = Vec::new();
    match pipe.take(MAX_IP_OUTPUT_BYTES).read_to_end(&mut buffer) {
        Ok(_) => {}
        Err(error) => {
            warn!(%error, "failed to read `ip` command output");
        }
    }
    buffer
}

/// Truncates diagnostic text to a bounded length for error reports.
fn short_text(text: &str) -> String {
    const MAX_DETAIL_CHARS: usize = 512;
    let trimmed = text.trim();
    if trimmed.chars().count() <= MAX_DETAIL_CHARS {
        trimmed.to_owned()
    } else {
        let mut shortened: String = trimmed.chars().take(MAX_DETAIL_CHARS).collect();
        shortened.push('…');
        shortened
    }
}

/// Formats the failure detail of a finished `ip` invocation.
fn short_command_detail(status: std::process::ExitStatus, stderr: &[u8]) -> String {
    let detail = short_text(&String::from_utf8_lossy(stderr));
    if detail.is_empty() {
        format!("exited with {status}")
    } else {
        detail
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_default_route_reads_gateway_device_and_metric() {
        let parsed =
            parse_default_route("default via 192.168.1.1 dev eth0 proto dhcp metric 100\n");
        assert_eq!(
            parsed,
            Ok(Some(OriginalDefaultRoute {
                gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
                device: "eth0".to_owned(),
                src: None,
                metric: Some(100),
            }))
        );
    }

    #[test]
    fn parse_default_route_reads_device_only_routes() {
        let parsed = parse_default_route("default dev tun0 scope link\n");
        assert_eq!(
            parsed,
            Ok(Some(OriginalDefaultRoute {
                gateway: None,
                device: "tun0".to_owned(),
                src: None,
                metric: None,
            }))
        );
    }

    #[test]
    fn parse_default_route_returns_none_without_a_default() {
        assert_eq!(parse_default_route(""), Ok(None));
        assert_eq!(
            parse_default_route("192.168.1.0/24 dev eth0 scope link\n"),
            Ok(None)
        );
        // A `default` line without a device is a parse failure, not
        // an absent route.
        assert_eq!(parse_default_route("default via 192.168.1.1\n"), Err(()));
    }

    #[test]
    fn route_args_include_gateway_metric_and_table() {
        let route = OriginalDefaultRoute {
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            device: "eth0".to_owned(),
            src: Some(Ipv4Addr::new(192, 168, 1, 50)),
            metric: Some(100),
        };
        assert_eq!(
            route.default_route_args("replace", None),
            [
                "route",
                "replace",
                "default",
                "via",
                "192.168.1.1",
                "dev",
                "eth0",
                "src",
                "192.168.1.50",
                "metric",
                "100"
            ]
        );
        assert_eq!(
            route.bypass_route_args("add", "203.0.113.0/24", 100),
            [
                "route",
                "add",
                "203.0.113.0/24",
                "via",
                "192.168.1.1",
                "dev",
                "eth0",
                "table",
                "100"
            ]
        );
    }

    #[test]
    fn parse_default_route_reads_src_and_rejects_multipath() {
        let parsed =
            parse_default_route("default via 192.168.1.1 dev eth0 src 192.168.1.50 metric 100\n");
        assert_eq!(
            parsed
                .expect("route should parse")
                .expect("route should exist")
                .src,
            Some(Ipv4Addr::new(192, 168, 1, 50))
        );

        // Multipath and multiple defaults are rejected rather than
        // approximated (restoring them lossily would change routing).
        let multipath = "default\n\tnexthop via 192.168.1.1 dev eth0 weight 1\n\tnexthop via 192.168.1.2 dev eth1 weight 1\n";
        assert_eq!(parse_default_route(multipath), Err(()));
        let two_defaults = "default via 192.168.1.1 dev eth0 metric 100\ndefault via 192.168.1.2 dev eth1 metric 200\n";
        assert_eq!(parse_default_route(two_defaults), Err(()));
    }

    #[test]
    fn rule_output_fwmark_matching_handles_hex_and_decimal() {
        let output = "0:\tfrom all lookup local\n32765:\tfrom all fwmark 0xca05 lookup 100\n";
        assert!(rule_output_has_fwmark(output, 0xCA05));
        assert!(!rule_output_has_fwmark(output, 0xCA06));
        // 0xCA05 == 51717 decimal.
        assert!(rule_output_has_fwmark(
            "32765: from all fwmark 51717 lookup 100\n",
            0xCA05
        ));
        assert_eq!(parse_fwmark_value("0X10"), Some(16));
        assert_eq!(parse_fwmark_value("bogus"), None);
    }

    #[test]
    fn apply_socket_mark_rejects_zero_and_non_sockets() {
        let file = std::fs::File::open("/dev/null").expect("/dev/null should open");
        assert!(matches!(
            apply_socket_mark(file.as_fd(), 0),
            Err(BackendError::InvalidConfig { .. })
        ));
        assert!(matches!(
            apply_socket_mark(file.as_fd(), 0xCA05),
            Err(BackendError::ProtectSocket { .. })
        ));
    }

    /// Counter keeping fake-`ip` test directories unique.
    static FAKE_IP_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// A scripted fake `ip` executable logging every invocation.
    ///
    /// The script answers the default-route query with a fixed
    /// route and then runs `fail_snippet` (shell code that may exit
    /// non-zero for chosen invocations), so install/teardown paths
    /// can be exercised unprivileged — no TUN device is created.
    struct FakeIp {
        /// Test directory holding the script and log.
        dir: PathBuf,
        /// Script path used as the `ip` executable.
        script: PathBuf,
        /// Log file receiving one line per invocation.
        log: PathBuf,
    }

    impl FakeIp {
        fn new(test_name: &str, fail_snippet: &str) -> Self {
            let ordinal = FAKE_IP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "corsax-netd-fakeip-{test_name}-{}-{ordinal}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).expect("fake ip dir should be creatable");
            let log = dir.join("ip.log");
            let script = dir.join("ip");
            let body = format!(
                "#!/bin/sh\necho \"$@\" >> {log}\n\
                 if [ \"$1 $2 $3 $4\" = \"-4 route show default\" ] && [ \"$5\" != \"table\" ]; then\n\
                 echo \"default via 192.0.2.1 dev eth0 proto dhcp metric 100\"\n\
                 exit 0\n\
                 fi\n\
                 {fail_snippet}\n\
                 exit 0\n",
                log = log.display(),
            );
            std::fs::write(&script, body).expect("fake ip script should be writable");
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
                .expect("fake ip script should be executable");
            Self { dir, script, log }
        }

        fn backend(&self) -> LinuxBackend {
            LinuxBackend::with_ip_path(&self.script)
        }

        fn log_contents(&self) -> String {
            std::fs::read_to_string(&self.log).unwrap_or_default()
        }
    }

    impl Drop for FakeIp {
        fn drop(&mut self) {
            match std::fs::remove_dir_all(&self.dir) {
                Ok(()) | Err(_) => {}
            }
        }
    }

    /// Builds a device-less session for route-install tests.
    fn test_session(backend: LinuxBackend, config: TunSetupConfig) -> LinuxTunSession {
        LinuxTunSession {
            backend,
            config,
            device: None,
            original_default: None,
            installed_steps: Vec::new(),
            bypass_routes_installed: Vec::new(),
            closed: false,
        }
    }

    /// Builds a route-capturing test config with `bypasses`.
    fn test_config(bypasses: &[&str]) -> TunSetupConfig {
        let mut config = TunSetupConfig::default();
        config.interface_name = "testtun0".to_owned();
        config.bypass_ipv4_cidrs = bypasses.iter().map(|cidr| (*cidr).to_owned()).collect();
        config
    }

    /// Asserts `earlier` appears before `later` in the fake-ip log.
    fn assert_logged_before(log: &str, earlier: &str, later: &str) {
        let earlier_at = log
            .find(earlier)
            .unwrap_or_else(|| panic!("log should contain {earlier:?}\nlog:\n{log}"));
        let later_at = log
            .find(later)
            .unwrap_or_else(|| panic!("log should contain {later:?}\nlog:\n{log}"));
        assert!(
            earlier_at < later_at,
            "{earlier:?} should be logged before {later:?}\nlog:\n{log}"
        );
    }

    #[test]
    fn install_and_teardown_use_the_documented_order() {
        let fake = FakeIp::new("order", "");
        let mut session = test_session(
            fake.backend(),
            test_config(&["203.0.113.0/24", "198.51.100.0/24"]),
        );
        session.install_routes().expect("install should succeed");
        let log = fake.log_contents();
        assert_logged_before(
            &log,
            "route add 203.0.113.0/24",
            "route add 198.51.100.0/24",
        );
        assert_logged_before(
            &log,
            "route add 198.51.100.0/24",
            "route add default via 192.0.2.1",
        );
        assert_logged_before(
            &log,
            "route add default via 192.0.2.1",
            "rule add fwmark 51717",
        );
        assert_logged_before(
            &log,
            "rule add fwmark 51717",
            "route replace default dev testtun0",
        );

        session.teardown().expect("teardown should succeed");
        assert!(session.closed, "session should be closed after teardown");
        let log = fake.log_contents();
        assert_logged_before(
            &log,
            "route replace default via 192.0.2.1 dev eth0",
            "rule del fwmark 51717",
        );
        assert_logged_before(&log, "rule del fwmark 51717", "route del default table 100");
        assert_logged_before(
            &log,
            "route del default table 100",
            "route del 203.0.113.0/24",
        );
    }

    #[test]
    fn second_bypass_failure_rolls_back_the_first_bypass() {
        let fake = FakeIp::new(
            "bypass-fail",
            "case \"$*\" in *198.51.100.0/24*) echo boom >&2; exit 1;; esac",
        );
        let mut session = test_session(
            fake.backend(),
            test_config(&["203.0.113.0/24", "198.51.100.0/24"]),
        );
        let error = session
            .install_routes()
            .expect_err("second bypass add should fail the install");
        assert!(
            matches!(error, BackendError::Command { .. }),
            "expected Command error, got {error:?}"
        );

        session
            .teardown()
            .expect("rollback of the first bypass should succeed");
        let log = fake.log_contents();
        assert!(
            log.contains("route del 203.0.113.0/24"),
            "installed bypass must be deleted on rollback\nlog:\n{log}"
        );
        assert!(
            !log.contains("rule add fwmark") && !log.contains("route replace default dev testtun0"),
            "install must stop before rule/main capture\nlog:\n{log}"
        );
        assert!(
            session.bypass_routes_installed.is_empty() && session.original_default.is_none(),
            "rollback should forget the bypass and original route after success"
        );
    }

    #[test]
    fn rule_add_failure_rolls_back_backup_default_and_bypasses() {
        let fake = FakeIp::new(
            "rule-fail",
            "case \"$*\" in *\"rule add fwmark\"*) echo boom >&2; exit 1;; esac",
        );
        let mut session = test_session(fake.backend(), test_config(&["203.0.113.0/24"]));
        session
            .install_routes()
            .expect_err("rule add failure should fail the install");
        session.teardown().expect("rollback should succeed");
        let log = fake.log_contents();
        assert!(
            log.contains("route del default table 100"),
            "backup default must be deleted on rollback\nlog:\n{log}"
        );
        assert!(
            log.contains("route del 203.0.113.0/24"),
            "bypass must be deleted on rollback\nlog:\n{log}"
        );
        assert!(
            !log.contains("route replace default dev testtun0"),
            "main default must not be captured after rule failure\nlog:\n{log}"
        );
    }

    /// Directory removed on drop, for the retry test's marker file
    /// (unique per test invocation, cleaned up even on panic).
    struct MarkerDir(PathBuf);

    impl Drop for MarkerDir {
        fn drop(&mut self) {
            match std::fs::remove_dir_all(&self.0) {
                Ok(()) | Err(_) => {}
            }
        }
    }

    #[test]
    fn failed_teardown_retains_steps_for_a_successful_retry() {
        // Script fails the first `rule del`, then lets it through.
        let marker_ordinal = FAKE_IP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let marker_dir = MarkerDir(std::env::temp_dir().join(format!(
            "corsax-netd-fakeip-retry-marker-{}-{marker_ordinal}",
            std::process::id()
        )));
        let snippet = format!(
            "case \"$*\" in *\"rule del fwmark\"*) if [ ! -f {}/marker ]; then mkdir -p {}; touch {}/marker; echo transient >&2; exit 1; fi;; esac",
            marker_dir.0.display(),
            marker_dir.0.display(),
            marker_dir.0.display(),
        );
        let fake = FakeIp::new("teardown-retry", &snippet);
        let mut session = test_session(fake.backend(), test_config(&["203.0.113.0/24"]));
        session.install_routes().expect("install should succeed");

        assert!(
            session.teardown().is_err(),
            "first teardown should report the transient failure"
        );
        assert!(
            session.has_step(RouteStep::FwmarkRule),
            "failed step must be retained for retry"
        );
        assert!(
            !session.closed,
            "session must not report closed after a failed teardown"
        );

        session.teardown().expect("retry should succeed");
        assert!(
            session.closed,
            "session should close after successful retry"
        );
        assert!(
            !session.has_step(RouteStep::FwmarkRule),
            "completed step must be forgotten after retry"
        );
        // `marker_dir` cleans itself up on drop, panic included.
    }

    #[test]
    fn stale_fwmark_rule_is_refused_before_any_install() {
        let fake = FakeIp::new(
            "stale",
            "if [ \"$1 $2\" = \"rule show\" ]; then echo \"32765: from all fwmark 0xca05 lookup 100\"; exit 0; fi",
        );
        let mut session = test_session(fake.backend(), test_config(&["203.0.113.0/24"]));
        let error = session
            .install_routes()
            .expect_err("stale fwmark rule should refuse the install");
        match &error {
            BackendError::Command { detail, .. } => {
                assert!(
                    detail.contains("stale"),
                    "detail should name stale state: {detail}"
                );
            }
            other => panic!("expected stale-state Command error, got {other:?}"),
        }
        let log = fake.log_contents();
        assert!(
            !log.contains("route add") && !log.contains("rule add"),
            "nothing may be installed against stale state\nlog:\n{log}"
        );
    }

    #[test]
    fn run_ip_drains_large_output_without_deadlocking() {
        // 200 KiB is far beyond the 64 KiB pipe buffer: without
        // concurrent reader threads the child would block on write
        // and always hit the deadline instead of exiting.
        let fake = FakeIp::new("large-output", "head -c 200000 /dev/zero | tr '\\000' 'x'");
        let backend = fake.backend();
        let output = backend
            .run_ip_with_timeout(
                &["route".to_owned(), "show".to_owned()],
                Duration::from_secs(5),
            )
            .expect("large output should be drained, not deadlocked");
        assert_eq!(output.len(), 200_000);
    }

    #[test]
    fn run_ip_enforces_its_deadline() {
        let fake = FakeIp::new("timeout", "sleep 30");
        let backend = fake.backend();
        let error = backend
            .run_ip_with_timeout(
                &["route".to_owned(), "show".to_owned()],
                Duration::from_millis(150),
            )
            .expect_err("sleeping ip should hit the deadline");
        match &error {
            BackendError::Command { detail, .. } => {
                assert!(
                    detail.contains("timed out"),
                    "detail should report timeout: {detail}"
                );
            }
            other => panic!("expected timeout Command error, got {other:?}"),
        }
    }
}
