//! The shell's single store: a `Copy` bundle of signals created once in
//! the root component. Views read signals in bindings; every write goes
//! through a store method so persistence, logging, and theme application
//! stay consistent.

use std::sync::Arc;

use corsax_domain::{ConnectionState, DnsMode, LogLevel, TelemetrySnapshot, TunnelMode};
use nsh_core::prelude::{Signal, Stored, signal, stored};
use nsh_core::storage::Storage;
use serde_json::Value as JsonValue;

use super::backend::{BackendController, BackendKind, ConnectRequest, DiagRequest, HopSnapshot};
use super::settings::{AppSettings, HopDraft, config_with_field};
use super::system_dns::SystemDnsState;

/// Storage key of the persisted settings JSON.
const SETTINGS_KEY: &str = "corsax.settings.v1";
/// Storage key of the persisted hop drafts JSON.
const HOPS_KEY: &str = "corsax.hops.v1";
/// Log lines retained in the viewer (oldest dropped).
const MAX_LOG_LINES: usize = 200;
/// One retained log line, with the stable id `each` keys rows by.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LogLine {
    /// Stable identity, assigned on append.
    pub id: u64,
    /// Severity.
    pub level: LogLevel,
    /// Originating subsystem.
    pub target: String,
    /// Message text.
    pub message: String,
}

impl LogLine {
    /// The one-line form the logs sheet shows.
    #[must_use]
    pub fn text(&self) -> String {
        format!("{:?} {} — {}", self.level, self.target, self.message)
    }
}

/// Which sheet is open over the shell, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SheetKind {
    /// Live event and log viewer.
    Logs,
    /// Theme, network, TUN, and DNS settings.
    Settings,
    /// Hop chain and plugin configuration.
    Plugins,
    /// Exit-IP and DNS diagnostics.
    Diag,
}

/// Diagnostics run state shown in the diag sheet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiagState {
    /// A run is in flight.
    pub running: bool,
    /// Clean result lines (`label: value` per line).
    pub lines: Vec<String>,
}

/// The shell store. Signal and stored handles are `Copy`, so views and
/// backend tasks capture the whole store by value.
#[derive(Clone, Copy)]
pub struct AppStore {
    /// Live connection lifecycle.
    pub connection: Signal<ConnectionState>,
    /// Latest throughput snapshot.
    pub telemetry: Signal<TelemetrySnapshot>,
    /// Bound local/LAN proxy address while connected, for the hero line.
    pub proxy_addr: Signal<Option<std::net::SocketAddr>>,
    /// Retained log lines, oldest first.
    pub logs: Signal<Vec<LogLine>>,
    /// Logs sheet filter text (substring, case-insensitive).
    pub logs_filter: Signal<String>,
    /// Persisted settings.
    pub settings: Signal<AppSettings>,
    /// Persisted hop drafts in chain order.
    pub hops: Signal<Vec<HopDraft>>,
    /// Selected tunnel mode.
    pub mode: Signal<TunnelMode>,
    /// The open sheet, if any.
    pub open_sheet: Signal<Option<SheetKind>>,
    /// Diagnostics state.
    pub diag: Signal<DiagState>,
    /// Always-on System DNS (`corsax-netd.service`) state. Unsupported
    /// unless the live backend runs on Linux; never persisted — the
    /// service's real state is re-queried each time Settings opens.
    pub system_dns: Signal<SystemDnsState>,
    /// Next log line id.
    next_log_id: Stored<u64>,
    /// Next hop draft id.
    next_hop_id: Stored<u64>,
    /// The backend this shell drives (never written after creation).
    backend: Stored<Arc<dyn BackendController>>,
}

impl AppStore {
    /// Creates the store, loading persisted settings and hops from nsh
    /// storage. Absent keys seed defaults; a present-but-empty hop list
    /// stays empty; corrupt JSON is logged and falls back to defaults
    /// (and will be overwritten by the next persist).
    #[must_use]
    pub fn new(backend: Arc<dyn BackendController>) -> Self {
        Self::with_parts(backend, load_persisted_settings(), load_persisted_hops())
    }

    /// Creates the store from already-loaded parts (unit tests, which run
    /// outside an engine and therefore outside its storage).
    #[must_use]
    pub fn with_parts(
        backend: Arc<dyn BackendController>,
        settings: AppSettings,
        hops: Vec<HopDraft>,
    ) -> Self {
        let next_hop = hops.iter().map(|hop| hop.id).max().unwrap_or(0) + 1;
        Self {
            connection: signal(ConnectionState::Disconnected),
            telemetry: signal(TelemetrySnapshot::default()),
            proxy_addr: signal(None),
            logs: signal(Vec::new()),
            logs_filter: signal(String::new()),
            settings: signal(settings),
            hops: signal(hops),
            mode: signal(TunnelMode::LocalProxy),
            open_sheet: signal(None),
            diag: signal(DiagState::default()),
            system_dns: signal(SystemDnsState::default()),
            next_log_id: stored(1),
            next_hop_id: stored(next_hop),
            backend: stored(backend),
        }
    }

    /// The backend this shell drives.
    #[must_use]
    pub fn backend(&self) -> Arc<dyn BackendController> {
        self.backend.with(|backend| Arc::clone(backend))
    }

    /// Replaces the backend. Used once at startup: the live backend's
    /// event pump captures the store, so the store must exist before
    /// the backend that fills events into it can be built. No handler
    /// can fire between creation and replacement in the root body.
    pub fn set_backend(&self, backend: Arc<dyn BackendController>) {
        self.backend.with(|slot| *slot = backend);
    }

    /// Writes the current settings and hops to nsh storage. Failures are
    /// logged, never raised into the UI turn.
    pub fn persist(&self) {
        if let Ok(json) = serde_json::to_string(&self.settings.get_untracked())
            && let Err(error) = Storage::set_item(SETTINGS_KEY, json)
        {
            log::warn!("corsax: saving settings failed: {error}");
        }
        if let Ok(json) = serde_json::to_string(&self.hops.get_untracked())
            && let Err(error) = Storage::set_item(HOPS_KEY, json)
        {
            log::warn!("corsax: saving hops failed: {error}");
        }
    }

    /// Applies the settings' theme: builds the registry selection,
    /// pushes nsh tokens, and forces the light/dark appearance.
    pub fn apply_theme(settings: &AppSettings) {
        let mut registry = corsax_theme::ThemeRegistry::new();
        if registry.set_active(&settings.theme_id).is_err() {
            log::warn!(
                "corsax: unknown theme {:?}; keeping Twilight",
                settings.theme_id
            );
        }
        let radius = settings
            .radius
            .clamp(corsax_theme::MIN_RADIUS, corsax_theme::MAX_RADIUS);
        if let Err(error) = registry.set_radius(radius) {
            log::warn!("corsax: radius rejected: {error}");
        }
        nsh_core::prelude::set_tokens(crate::ui::theme::tokens_for(registry.active(), radius));
        let appearance = if settings.appearance == "light" {
            nsh_core::platform::Appearance::Light
        } else {
            nsh_core::platform::Appearance::Dark
        };
        nsh_core::prelude::set_color_scheme(appearance);
    }

    /// Appends a log line, dropping the oldest beyond `MAX_LOG_LINES`.
    pub fn append_log(&self, level: LogLevel, target: &str, message: impl Into<String>) {
        let id = self.next_log_id.with(|next| {
            let id = *next;
            *next += 1;
            id
        });
        self.logs.update(|logs| {
            logs.push(LogLine {
                id,
                level,
                target: target.to_owned(),
                message: message.into(),
            });
            trim_logs(logs, MAX_LOG_LINES);
        });
    }

    /// Records a connection-state change.
    pub fn set_connection(&self, state: ConnectionState) {
        self.connection.set(state);
    }

    /// Edits the settings in place (one writer, many fields).
    pub fn edit_settings(&self, edit: impl FnOnce(&mut AppSettings)) {
        self.settings.update(edit);
    }

    /// Restores the DNS fields to their defaults, preserving every
    /// other setting. The root's persistence effect writes the change.
    pub fn reset_dns(&self) {
        self.edit_settings(AppSettings::reset_dns);
        self.append_log(LogLevel::Info, "ui", "DNS settings reset to defaults");
    }

    /// Sets the active theme preset by id.
    pub fn set_theme(&self, theme_id: &str) {
        self.edit_settings(|settings| theme_id.clone_into(&mut settings.theme_id));
        self.append_log(LogLevel::Info, "ui", format!("theme: {theme_id}"));
    }

    /// Advances the quick-cycle preset to the next in `THEME_CYCLE`.
    pub fn cycle_theme(&self) {
        let current = self.settings.get_untracked().theme_id;
        let next = next_theme_id(&current);
        self.set_theme(&next);
    }

    /// Sets the appearance (`"light"` or `"dark"`).
    pub fn set_appearance(&self, appearance: &str) {
        self.edit_settings(|settings| {
            if appearance == "light" {
                "light".clone_into(&mut settings.appearance);
            } else {
                "dark".clone_into(&mut settings.appearance);
            }
        });
    }

    /// Flips light/dark.
    pub fn toggle_appearance(&self) {
        let dark = self.settings.get_untracked().appearance != "light";
        self.set_appearance(if dark { "light" } else { "dark" });
    }

    /// Sets the corner radius, clamped to the theme range.
    pub fn set_radius(&self, radius: f32) {
        self.edit_settings(|settings| {
            settings.radius = radius;
            settings.clamp_radius();
        });
    }

    /// Moves the corner radius by `delta` points, clamped.
    pub fn adjust_radius(&self, delta: f32) {
        let next = self.settings.get_untracked().radius + delta;
        self.set_radius(next);
    }

    /// Selects the tunnel mode for the next connect.
    pub fn set_mode(&self, mode: TunnelMode) {
        self.mode.set(mode);
        self.append_log(LogLevel::Info, "ui", format!("mode: {mode:?}"));
    }

    /// Opens a sheet (closing any other).
    pub fn open_sheet(&self, kind: SheetKind) {
        self.open_sheet.set(Some(kind));
    }

    /// Closes the open sheet.
    pub fn close_sheet(&self) {
        self.open_sheet.set(None);
    }

    /// The draft with `id`, if present.
    #[must_use]
    pub fn hop(&self, id: u64) -> Option<HopDraft> {
        self.hops
            .with(|hops| hops.iter().find(|hop| hop.id == id).cloned())
    }

    /// Adds an empty hop at the end of the chain.
    pub fn add_hop(&self) {
        let id = self.next_hop_id.with(|next| {
            let id = *next;
            *next += 1;
            id
        });
        self.hops.update(|hops| hops.push(HopDraft::new(id)));
        self.append_log(LogLevel::Info, "ui", format!("hop {id} added"));
    }

    /// Accessible name for the hop with `id`'s Remove button: its
    /// [`HopDraft::remove_label`] plus 1-based chain position, so
    /// same-label hops stay distinguishable (`Remove hop geph5 (1)`,
    /// `Remove hop (2)`). Read inside view bindings, where the hops
    /// signal is tracked, so names recompute on add/remove/reorder.
    #[must_use]
    pub fn hop_remove_name(&self, id: u64) -> String {
        self.hops.with(|hops| hop_remove_name_in(hops, id))
    }

    /// Removes the hop with `id`, if present. The root's persistence
    /// effect observes the hops signal, so the shortened chain is
    /// written to storage in the same commit.
    pub fn remove_hop(&self, id: u64) {
        let mut removed = false;
        self.hops
            .update(|hops| removed = remove_hop_by_id(hops, id));
        if removed {
            self.append_log(LogLevel::Info, "ui", format!("hop {id} removed"));
        }
    }

    /// Moves the hop with `id` one step toward the front (`-1`) or back.
    pub fn move_hop(&self, id: u64, step: i32) {
        self.hops.update(|hops| reorder_hops(hops, id, step));
    }

    /// Rewrites one hop draft field set via `edit`.
    pub fn edit_hop(&self, id: u64, edit: impl FnOnce(&mut HopDraft)) {
        self.hops.update(|hops| {
            if let Some(hop) = hops.iter_mut().find(|hop| hop.id == id) {
                edit(hop);
            }
        });
    }

    /// Sets a hop's status line.
    pub fn set_hop_status(&self, id: u64, status: impl Into<String>) {
        let status = status.into();
        self.edit_hop(id, |hop| hop.status.clone_from(&status));
    }

    /// Records a successful verification on a hop draft.
    pub fn finish_hop_verify(&self, id: u64, plugin_id: &str, schema_json: &str, note: &str) {
        self.edit_hop(id, |hop| {
            plugin_id.clone_into(&mut hop.plugin_id);
            schema_json.clone_into(&mut hop.schema_json);
            hop.status = format!("{plugin_id}: {note}");
        });
    }

    /// Sets one `config_schema` field in a hop's JSON params.
    pub fn set_hop_schema_field(&self, id: u64, name: &str, value: JsonValue) {
        self.edit_hop(id, |hop| {
            hop.config_json = config_with_field(&hop.config_json.clone(), name, value);
        });
    }

    /// Asks the backend to verify the hop with `id`.
    pub fn verify_hop(&self, id: u64) {
        self.backend().verify_hop(self, id);
    }

    /// The Power button: connect from Disconnected/Error, disconnect
    /// from Connected, ignore presses mid-transition.
    pub fn toggle_power(&self) {
        match self.connection.get_untracked() {
            ConnectionState::Disconnected | ConnectionState::Error(_) => {
                self.connect_pressed();
            }
            ConnectionState::Connected { .. } => {
                self.backend().disconnect(self);
            }
            _ => {}
        }
    }

    /// Validates the drafts and asks the backend to connect.
    pub fn connect_pressed(&self) {
        match self.connect_request() {
            Ok(request) => self.backend().connect(self, request),
            Err(message) => {
                self.append_log(LogLevel::Error, "ui", message.clone());
                self.set_connection(ConnectionState::Error(message));
            }
        }
    }

    /// Snapshots and validates everything a connect needs.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for an empty chain, a hop without a
    /// bundle path, unparsable config JSON, or bad settings fields.
    pub fn connect_request(&self) -> Result<ConnectRequest, String> {
        build_connect_request(
            &self.settings.get_untracked(),
            self.mode.get_untracked(),
            &self.hops.get_untracked(),
        )
    }

    /// Starts a diagnostics run unless one is already running.
    pub fn run_diag_pressed(&self) {
        if self.diag.get_untracked().running {
            return;
        }
        let dns = match self.settings.get_untracked().dns_config() {
            Ok(dns) => dns,
            Err(error) => {
                let line = format!("DNS: invalid config — {error}");
                self.append_log(LogLevel::Error, "diag", line.clone());
                self.finish_diag(vec![line]);
                return;
            }
        };
        self.diag.set(DiagState {
            running: true,
            lines: vec!["Running diagnostics…".to_owned()],
        });
        self.backend().run_diag(self, DiagRequest { dns });
    }

    /// Publishes finished diagnostics lines.
    pub fn finish_diag(&self, lines: Vec<String>) {
        self.diag.set(DiagState {
            running: false,
            lines,
        });
    }

    /// Whether the System DNS toggle may run here: Linux with the live
    /// backend. The mock backend (headless tests, non-desktop surfaces)
    /// and every non-Linux target stay unsupported, so no test or TSX
    /// surface can ever reach `systemctl`/`pkexec`.
    #[must_use]
    pub fn system_dns_supported(&self) -> bool {
        cfg!(target_os = "linux") && matches!(self.backend().kind(), BackendKind::Live)
    }

    /// Re-queries `corsax-netd.service` (`systemctl is-active`) off the
    /// UI thread. Called when the Settings sheet opens; a no-op (other
    /// than marking the row unsupported) where management is unavailable,
    /// and ignored while an update is already in flight.
    pub fn refresh_system_dns(&self) {
        if !self.system_dns_supported() {
            self.system_dns.update(SystemDnsState::mark_unsupported);
            return;
        }
        let previous_active = self.system_dns.get_untracked().active;
        let mut began = false;
        self.system_dns.update(|state| {
            began = state.begin_update();
        });
        if !began {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            let store = *self;
            nsh_core::prelude::spawn(async move {
                let (active, error) =
                    match nsh_core::prelude::blocking(super::system_dns::query_active).await {
                        Ok(Ok(active)) => (active, None),
                        Ok(Err(message)) => (previous_active, Some(message)),
                        Err(join_error) => (
                            previous_active,
                            Some(format!("status check failed: {join_error}")),
                        ),
                    };
                store.finish_system_dns_update(active, error);
            });
        }
        #[cfg(not(target_os = "linux"))]
        let _ = previous_active;
    }

    /// Asks to enable (`true`) or disable (`false`) the always-on
    /// helper. The toggle stays on the last confirmed state while the
    /// `pkexec` prompt runs; the controller re-queries `is-active`
    /// before the row settles, so a cancelled authentication never
    /// flips it falsely.
    pub fn set_system_dns(&self, enabled: bool) {
        if !self.system_dns_supported() {
            self.system_dns.update(SystemDnsState::mark_unsupported);
            return;
        }
        let previous_active = self.system_dns.get_untracked().active;
        let mut began = false;
        self.system_dns.update(|state| {
            began = state.begin_update();
        });
        if !began {
            return;
        }
        self.append_log(
            LogLevel::Info,
            "system-dns",
            format!(
                "{} requested",
                if enabled {
                    "corsax-netd.service enable"
                } else {
                    "corsax-netd.service disable"
                }
            ),
        );
        #[cfg(target_os = "linux")]
        {
            let store = *self;
            nsh_core::prelude::spawn(async move {
                let outcome = match nsh_core::prelude::blocking(move || {
                    super::system_dns::apply_set(enabled, previous_active)
                })
                .await
                {
                    Ok(outcome) => outcome,
                    Err(join_error) => super::system_dns::SystemDnsOutcome {
                        active: store.system_dns.get_untracked().active,
                        error: Some(format!("system DNS update failed: {join_error}")),
                    },
                };
                let failed = outcome.error.is_some();
                let active = outcome.active;
                store.finish_system_dns_update(outcome.active, outcome.error);
                if !failed {
                    store.append_log(
                        LogLevel::Info,
                        "system-dns",
                        if active {
                            "corsax-netd.service is active"
                        } else {
                            "corsax-netd.service is inactive"
                        },
                    );
                }
            });
        }
    }

    /// Applies one re-queried System DNS outcome to the row; failures
    /// also land in the log sheet (the inline error is the feedback).
    pub fn finish_system_dns_update(&self, active: bool, error: Option<String>) {
        let failed = error.clone();
        self.system_dns.update(|state| {
            state.finish_update(active, error);
        });
        if let Some(message) = failed {
            self.append_log(LogLevel::Warn, "system-dns", message);
        }
    }

    /// Clears the retained logs.
    pub fn clear_logs(&self) {
        self.logs.set(Vec::new());
    }

    /// Sets the logs filter text.
    pub fn set_logs_filter(&self, text: &str) {
        self.logs_filter.set(text.to_owned());
    }
}

/// The first-run chain: one hop pointing at a `geph5.cxp` bundle path the
/// user replaces (or picks) in the plugins sheet.
#[must_use]
pub fn default_hops() -> Vec<HopDraft> {
    let mut hop = HopDraft::new(1);
    "geph5.cxp".clone_into(&mut hop.bundle_path);
    vec![hop]
}

/// The short state word shown in badges and under the power button.
#[must_use]
pub const fn state_word(state: &ConnectionState) -> &'static str {
    match state {
        ConnectionState::Connecting => "Connecting",
        ConnectionState::Connected { .. } => "Connected",
        ConnectionState::Disconnecting => "Disconnecting",
        ConnectionState::Error(_) => "Error",
        _ => "Disconnected",
    }
}

/// The exit IP for the top bar: the connected exit, else a dash.
#[must_use]
pub fn exit_ip_text(state: &ConnectionState) -> String {
    match state {
        ConnectionState::Connected { exit_ip, .. } if !exit_ip.is_empty() => exit_ip.clone(),
        _ => "—".to_owned(),
    }
}

/// The next preset in the quick cycle after `current`, in registry
/// order (unknown ids start from the first preset).
#[must_use]
pub fn next_theme_id(current: &str) -> String {
    let themes = corsax_theme::ThemeRegistry::new();
    let themes = themes.themes();
    let index = themes
        .iter()
        .position(|theme| theme.id == current)
        .unwrap_or(usize::MAX);
    themes[(index.wrapping_add(1)) % themes.len()].id.clone()
}

/// Loads persisted settings: defaults when absent, logged defaults when
/// the stored JSON is corrupt.
fn load_persisted_settings() -> AppSettings {
    match Storage::get_item(SETTINGS_KEY) {
        None => AppSettings::default(),
        Some(json) => match serde_json::from_str(&json) {
            Ok(settings) => settings,
            Err(error) => {
                log::warn!("corsax: ignoring corrupt settings ({error})");
                AppSettings::default()
            }
        },
    }
}

/// Loads persisted hops: the seeded default hop only when the key is
/// absent (a deliberately emptied chain stays empty), logged defaults
/// when the stored JSON is corrupt.
fn load_persisted_hops() -> Vec<HopDraft> {
    match Storage::get_item(HOPS_KEY) {
        None => default_hops(),
        Some(json) => match serde_json::from_str(&json) {
            Ok(hops) => hops,
            Err(error) => {
                log::warn!("corsax: ignoring corrupt hops ({error})");
                default_hops()
            }
        },
    }
}

/// Accessible Remove-button name for the hop with `id` in `hops`:
/// the draft's remove label with its 1-based chain position appended
/// (`Remove hop geph5 (1)`). An unknown id yields the plain
/// `Remove hop`.
#[must_use]
pub fn hop_remove_name_in(hops: &[HopDraft], id: u64) -> String {
    let Some(position) = hops.iter().position(|hop| hop.id == id) else {
        return "Remove hop".to_owned();
    };
    format!("{} ({})", hops[position].remove_label(), position + 1)
}

/// Removes the hop with `id` from `hops`; returns whether one was
/// present. Works for the first, middle, and last hop, including when
/// `id` is the only hop; an unknown id leaves the chain untouched.
pub fn remove_hop_by_id(hops: &mut Vec<HopDraft>, id: u64) -> bool {
    let Some(index) = hops.iter().position(|hop| hop.id == id) else {
        return false;
    };
    hops.remove(index);
    true
}

/// Moves the hop with `id` one step toward the front (`-1`) or back,
/// clamped at both ends.
pub fn reorder_hops(hops: &mut Vec<HopDraft>, id: u64, step: i32) {
    let Some(index) = hops.iter().position(|hop| hop.id == id) else {
        return;
    };
    let target = (i64::try_from(index).unwrap_or(0) + i64::from(step))
        .clamp(0, i64::try_from(hops.len().saturating_sub(1)).unwrap_or(0));
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "target is clamped into 0..hops.len()"
    )]
    let target = target as usize;
    if target != index {
        let hop = hops.remove(index);
        hops.insert(target, hop);
    }
}

/// Drops the oldest log lines beyond `max`, keeping the newest.
pub fn trim_logs(logs: &mut Vec<LogLine>, max: usize) {
    if logs.len() > max {
        let excess = logs.len() - max;
        logs.drain(0..excess);
    }
}

/// Snapshots and validates a connect request from plain parts.
///
/// # Errors
///
/// Returns a user-facing message for an empty chain, a hop without a
/// bundle path, unparsable config JSON, or bad settings fields.
pub fn build_connect_request(
    settings: &AppSettings,
    mode: TunnelMode,
    drafts: &[HopDraft],
) -> Result<ConnectRequest, String> {
    if drafts.is_empty() {
        return Err("add at least one hop in Plugins".to_owned());
    }
    let mut hops = Vec::with_capacity(drafts.len());
    for draft in drafts {
        if draft.bundle_path.trim().is_empty() {
            return Err(format!(
                "hop {} has no bundle path — set one in Plugins",
                draft.label()
            ));
        }
        let params: JsonValue = serde_json::from_str(&draft.config_json)
            .map_err(|error| format!("hop {} config is not valid JSON: {error}", draft.label()))?;
        hops.push(HopSnapshot {
            draft_id: draft.id,
            label: draft.label(),
            bundle_path: draft.bundle_path.trim().to_owned(),
            pubkey_path: draft.pubkey_path.trim().to_owned(),
            params,
        });
    }
    // Resolve the one effective listener port here, as the CLI does,
    // so the live backend never re-parses (and cannot fail mid-connect
    // on a port validation already passed). TUN without LAN sharing
    // binds no listener, so its port fields are not validated.
    let listen_port = if matches!(mode, TunnelMode::Tun) && !settings.lan_share {
        0
    } else {
        settings.proxy_port()?
    };
    let dns = settings.dns_config()?;
    #[cfg(not(unix))]
    if matches!(mode, TunnelMode::Tun) {
        return Err("TUN mode needs corsax-netd, which is Unix-only".to_owned());
    }
    #[cfg(unix)]
    if matches!(mode, TunnelMode::Tun) {
        settings.tun_setup()?;
        // A user-picked DNS config must be applicable over the
        // tunnelled SOCKS5 path before any plugin starts (the CLI
        // rejects the same cases at flag resolution). System mode
        // keeps the daemon's own config and is validated there.
        if !matches!(dns.mode, DnsMode::System) {
            if matches!(dns.mode, DnsMode::DoQ) {
                return Err(
                    "DNS mode doq cannot be tunnelled through SOCKS5 in TUN mode; choose plain, doh, or dot"
                        .to_owned(),
                );
            }
            corsax_dns::DnsRoutingState::new(
                dns.clone(),
                corsax_dns::DnsUpstreamPath::Socks5(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    1080,
                ))),
            )
            .validate()
            .map_err(|error| error.to_string())?;
        }
    }
    #[cfg(not(unix))]
    let _ = &dns;
    Ok(ConnectRequest {
        mode,
        hops,
        settings: settings.clone(),
        listen_port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use corsax_domain::DnsMode;

    #[test]
    fn theme_cycle_walks_all_presets_and_wraps() {
        let mut current = corsax_theme::TWILIGHT_ID.to_owned();
        for expected in [
            "catppuccin-mocha",
            "tokyo-night",
            "dracula",
            "nord",
            "twilight",
        ] {
            current = next_theme_id(&current);
            assert_eq!(current, expected);
        }
        assert_eq!(next_theme_id("unknown"), "twilight");
    }

    #[test]
    fn build_connect_request_validates_hops_and_json() {
        let settings = AppSettings::default();
        let request = build_connect_request(&settings, TunnelMode::LocalProxy, &default_hops())
            .expect("default hop is valid");
        assert_eq!(request.hops.len(), 1);
        assert_eq!(request.hops[0].label, "geph5");
        assert_eq!(request.mode, TunnelMode::LocalProxy);

        let mut bad_json = default_hops();
        bad_json[0].config_json = "{not json".to_owned();
        let error = build_connect_request(&settings, TunnelMode::LocalProxy, &bad_json)
            .expect_err("bad JSON rejected");
        assert!(error.contains("not valid JSON"), "{error}");

        let mut no_bundle = default_hops();
        no_bundle[0].bundle_path.clear();
        let error = build_connect_request(&settings, TunnelMode::LocalProxy, &no_bundle)
            .expect_err("empty bundle rejected");
        assert!(error.contains("no bundle path"), "{error}");

        let error = build_connect_request(&settings, TunnelMode::LocalProxy, &[])
            .expect_err("empty chain rejected");
        assert!(error.contains("add at least one hop"), "{error}");
    }

    #[test]
    fn hop_remove_name_appends_chain_position() {
        let mut named = HopDraft::new(1);
        named.bundle_path = "/tmp/geph5.cxp".to_owned();
        assert_eq!(named.plugin_id, "", "name comes from the bundle stem");
        let hops = vec![named, HopDraft::new(2), HopDraft::new(3)];
        assert_eq!(hop_remove_name_in(&hops, 1), "Remove hop geph5 (1)");
        assert_eq!(
            hop_remove_name_in(&hops, 2),
            "Remove hop (2)",
            "same-label hops differ by position"
        );
        assert_eq!(hop_remove_name_in(&hops, 3), "Remove hop (3)");
        assert_eq!(
            hop_remove_name_in(&hops, 99),
            "Remove hop",
            "unknown id keeps the plain name"
        );
    }

    #[test]
    fn remove_hop_by_id_takes_first_middle_last_and_only() {
        let mut hops = vec![HopDraft::new(1), HopDraft::new(2), HopDraft::new(3)];
        assert!(remove_hop_by_id(&mut hops, 2), "middle hop removed");
        assert_eq!(
            hops.iter().map(|hop| hop.id).collect::<Vec<_>>(),
            vec![1, 3],
            "middle removal keeps the ends"
        );
        assert!(remove_hop_by_id(&mut hops, 1), "first hop removed");
        assert!(remove_hop_by_id(&mut hops, 3), "last hop removed");
        assert_eq!(hops.len(), 0, "chain empties when the last hop goes");

        let mut single = vec![HopDraft::new(9)];
        assert!(remove_hop_by_id(&mut single, 9), "only hop removed");
        assert_eq!(single.len(), 0);
        assert!(!remove_hop_by_id(&mut single, 9), "unknown id is a no-op");
    }

    #[test]
    fn reorder_moves_by_stable_id_and_clamps() {
        let mut hops = vec![HopDraft::new(1), HopDraft::new(2), HopDraft::new(3)];
        reorder_hops(&mut hops, 3, -1);
        let ids: Vec<u64> = hops.iter().map(|hop| hop.id).collect();
        assert_eq!(ids, vec![1, 3, 2]);
        reorder_hops(&mut hops, 1, -1);
        let ids: Vec<u64> = hops.iter().map(|hop| hop.id).collect();
        assert_eq!(ids, vec![1, 3, 2], "front hop stays put");
        reorder_hops(&mut hops, 99, 1);
        let ids: Vec<u64> = hops.iter().map(|hop| hop.id).collect();
        assert_eq!(ids, vec![1, 3, 2], "unknown id is a no-op");
    }

    #[test]
    fn trim_logs_keeps_the_newest() {
        let mut logs: Vec<LogLine> = (0..5)
            .map(|id| LogLine {
                id,
                level: LogLevel::Info,
                target: "test".to_owned(),
                message: format!("line {id}"),
            })
            .collect();
        trim_logs(&mut logs, 3);
        assert_eq!(logs.len(), 3);
        assert_eq!(logs[0].message, "line 2");
    }

    #[test]
    fn dns_default_is_system() {
        let dns = AppSettings::default().dns_config().expect("dns");
        assert_eq!(dns.mode, DnsMode::System);
    }
}
