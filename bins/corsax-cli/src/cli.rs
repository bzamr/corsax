//! Clap command definitions and the CLI's error type.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use thiserror::Error;
use zip::result::ZipError;

use crate::config::parse_fwmark;
use crate::diag::{DEFAULT_EXIT_IP_URL, DEFAULT_PROBE_DOMAIN};

/// Why a CLI operation failed.
#[derive(Debug, Error)]
pub(crate) enum CliError {
    /// Creating a directory failed.
    #[error("failed to create directory {path}: {source}")]
    CreateDir {
        /// Directory that could not be created.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Reading a file failed.
    #[error("failed to read {path}: {source}")]
    ReadFile {
        /// File that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Creating a file failed.
    #[error("failed to create {path}: {source}")]
    CreateFile {
        /// File that could not be created.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Writing a file failed.
    #[error("failed to write {path}: {source}")]
    WriteFile {
        /// File that could not be written.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// A key file does not hold exactly one raw 32-byte key.
    #[error("{path} must contain exactly {expected} raw key bytes, found {found}")]
    InvalidKeyFile {
        /// Offending key file.
        path: PathBuf,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        found: usize,
    },
    /// The operating-system CSPRNG failed.
    #[error("failed to obtain randomness from the system CSPRNG: {source}")]
    Random {
        /// Underlying `getrandom` error.
        #[source]
        source: getrandom::Error,
    },
    /// A generated key file already exists.
    #[error(
        "key file already exists: {path}; refusing to overwrite it (choose a new --out-dir or remove the existing key files)"
    )]
    KeyExists {
        /// Existing key file that blocked generation.
        path: PathBuf,
    },
    /// `manifest.json` could not be parsed.
    #[error("invalid manifest {path}: {source}")]
    InvalidManifest {
        /// Manifest file that failed to parse.
        path: PathBuf,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },
    /// The manifest format version is not supported by this Host.
    #[error("unsupported manifest_version {found} in {path} (expected {supported})")]
    UnsupportedManifestVersion {
        /// Manifest file carrying the unsupported version.
        path: PathBuf,
        /// Manifest version found in the file.
        found: u32,
        /// Manifest version understood by this CLI and the Host.
        supported: u32,
    },
    /// A required manifest field is empty.
    #[error("manifest field '{field}' in {path} must not be empty")]
    EmptyManifestField {
        /// Manifest file with the empty field.
        path: PathBuf,
        /// Name of the empty field.
        field: &'static str,
    },
    /// The manifest entrypoint is not a safe relative path.
    #[error(
        "invalid entrypoint {entrypoint:?} in manifest {path}: entrypoint must be a non-empty relative path made only of normal components"
    )]
    InvalidEntrypoint {
        /// Manifest file carrying the unsafe entrypoint.
        path: PathBuf,
        /// Offending entrypoint value.
        entrypoint: String,
    },
    /// Writing the `.cxp` zip archive failed.
    #[error("zip archive error: {source}")]
    Zip {
        /// Underlying zip error.
        #[source]
        source: ZipError,
    },
    /// Writing one zip entry failed.
    #[error("failed to write zip entry {entry}: {source}")]
    WriteZipEntry {
        /// Entry that could not be written.
        entry: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// `up` was given no plugin bundles.
    #[error("no plugin bundles given; pass at least one --plugin <PATH.cxp>")]
    EmptyPluginList,
    /// A `.cxp` bundle failed verification or extraction.
    #[error("plugin verification failed: {0}")]
    Verify(#[from] corsax_core::PluginVerifyError),
    /// Starting or stopping the connection chain failed.
    #[error("chain orchestration failed: {0}")]
    Orchestrate(#[from] corsax_core::OrchestratorError),
    /// Listening for Ctrl+C failed.
    #[error("failed to listen for Ctrl+C: {source}")]
    CtrlC {
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// A hop config file does not contain valid JSON.
    #[error("invalid JSON in hop config {path}: {source}")]
    InvalidHopConfigJson {
        /// Hop config file that failed to parse.
        path: PathBuf,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },
    /// A hop config file exceeds the maximum accepted size.
    #[error(
        "hop config {path} is too large: at least {actual_bytes} bytes (limit {max_bytes} bytes)"
    )]
    HopConfigTooLarge {
        /// Hop config file exceeding the limit.
        path: PathBuf,
        /// Maximum accepted hop config size in bytes.
        max_bytes: usize,
        /// Bytes read before rejecting: one past the limit, so the
        /// file's true size is at least this many bytes.
        actual_bytes: usize,
    },
    /// A `--hop-config` argument is not of the form `INDEX=PATH`.
    #[error("invalid --hop-config {spec:?}: {reason} (expected INDEX=PATH, e.g. 0=hop0.json)")]
    InvalidHopConfigSpec {
        /// Offending `--hop-config` argument.
        spec: String,
        /// Why the argument could not be read as `INDEX=PATH`.
        reason: String,
    },
    /// A hop config targets a hop index that does not exist.
    #[error("hop index {index} out of range: the chain has {hop_count} hop(s)")]
    HopIndexOutOfRange {
        /// Zero-based hop index that was requested.
        index: usize,
        /// Number of hops in the chain.
        hop_count: usize,
    },
    /// Two hop config arguments both target the same hop.
    #[error("duplicate config for hop index {index}: {first} and {second}")]
    DuplicateHopConfig {
        /// Zero-based hop index targeted more than once.
        index: usize,
        /// Description of the first config for the hop.
        first: String,
        /// Description of the duplicate config for the hop.
        second: String,
    },
    /// `--listen` and `--lan-port` were combined into one ambiguous endpoint.
    #[error("--listen and --lan-port cannot be combined; choose a single listen endpoint")]
    ConflictingListenOptions,
    /// `--listen` names an address the local proxy cannot bind.
    #[error(
        "unsupported --listen address {addr}: use 127.0.0.1:<port> for a loopback listener, \
         0.0.0.0:<port> (or --lan-port <PORT>) for LAN sharing"
    )]
    UnsupportedListenAddr {
        /// Address the local proxy cannot bind as given.
        addr: SocketAddr,
    },
    /// The chain connected without reporting an exit listen address.
    #[error("chain connected but the orchestrator reports no exit listen address to forward to")]
    MissingExitListenAddr,
    /// Binding or running the local proxy failed.
    #[error("local proxy failed: {0}")]
    Proxy(#[from] corsax_net::ProxyError),
    /// The local proxy stopped on its own before shutdown was requested.
    #[error("local proxy exited unexpectedly")]
    ProxyExited,
    /// The local proxy task itself failed to join.
    #[error("local proxy task failed: {source}")]
    ProxyTask {
        /// Underlying task join error.
        #[source]
        source: tokio::task::JoinError,
    },
    /// Talking to `corsax-netd` failed (connect, open, validate, ...).
    #[cfg(unix)]
    #[error("corsax-netd failed: {0}")]
    Netd(#[from] corsax_net::NetdError),
    /// Building or running the TUN forwarder failed.
    #[cfg(unix)]
    #[error("TUN forwarding failed: {0}")]
    Tun(#[from] corsax_net::TunError),
    /// A blocking `corsax-netd` task failed to join.
    #[cfg(unix)]
    #[error("netd task failed: {source}")]
    NetdTask {
        /// Underlying task join error.
        #[source]
        source: tokio::task::JoinError,
    },
    /// The TUN forwarder task itself failed to join.
    #[cfg(unix)]
    #[error("TUN forwarder task failed: {source}")]
    TunTask {
        /// Underlying task join error.
        #[source]
        source: tokio::task::JoinError,
    },
    /// The TUN forwarder stopped on its own before shutdown was requested.
    #[cfg(unix)]
    #[error("TUN forwarder exited unexpectedly")]
    TunExited,
    /// `--listen` was combined with `--mode tun`, which has no local
    /// proxy listener of its own.
    #[error(
        "--listen cannot be combined with --mode tun; use --lan-port <PORT> for LAN sharing \
         in TUN mode, or --mode local-proxy for a loopback proxy listener"
    )]
    ListenWithTunMode,
    /// A TUN-only flag was used with a non-TUN mode.
    #[error("{flag} is only valid with --mode tun (got --mode {mode})")]
    TunFlagWithNonTunMode {
        /// The offending flag, with its `--` prefix.
        flag: &'static str,
        /// Mode the flag was combined with.
        mode: UpMode,
    },
    /// A `--tun-cidr` argument is not an IPv4 `ADDR/PREFIX` value.
    #[error("invalid --tun-cidr {spec:?}: {reason} (expected ADDR/PREFIX, e.g. 10.200.0.1/24)")]
    InvalidTunCidr {
        /// Offending `--tun-cidr` argument.
        spec: String,
        /// Why the argument could not be read as an IPv4 CIDR.
        reason: String,
    },
    /// `--fwmark 0` was given; a zero mark cannot exempt upstream
    /// sockets from TUN routing.
    #[error("invalid --fwmark 0: fwmark must not be zero")]
    ZeroFwmark,
    /// A `--dns-config` file does not contain valid JSON.
    #[error("invalid JSON in DNS config {path}: {source}")]
    InvalidDnsConfigJson {
        /// DNS config file that failed to parse.
        path: PathBuf,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },
    /// A `--dns-config` file exceeds the maximum accepted size.
    #[error(
        "DNS config {path} is too large: at least {actual_bytes} bytes (limit {max_bytes} bytes)"
    )]
    DnsConfigTooLarge {
        /// DNS config file exceeding the limit.
        path: PathBuf,
        /// Maximum accepted DNS config size in bytes.
        max_bytes: usize,
        /// Bytes read before rejecting: one past the limit, so the
        /// file's true size is at least this many bytes.
        actual_bytes: usize,
    },
    /// A `--dns-config` file parses but the daemon cannot apply it.
    #[error("invalid DNS config {path}: {reason}")]
    InvalidDnsConfig {
        /// DNS config file that was rejected.
        path: PathBuf,
        /// Why the config was rejected.
        reason: String,
    },
    /// `--dns-config` was given but `corsax-netd` was started without
    /// DNS hosting (`--dns-listen`), so there is no hosted server to
    /// apply it to.
    #[cfg(unix)]
    #[error(
        "corsax-netd does not have DNS hosting enabled (it was started without --dns-listen), \
         so --dns-config cannot be applied; restart corsax-netd with --dns-listen <addr> \
         or remove --dns-config"
    )]
    DnsHostingDisabled,
    /// The daemon's active DNS config cannot be tunnelled (it uses
    /// DNS-over-QUIC, which `SOCKS5` `CONNECT` cannot carry) and no
    /// `--dns-config` override was given.
    #[cfg(unix)]
    #[error(
        "corsax-netd's active DNS config uses DNS-over-QUIC (doq), which cannot be tunnelled \
         through SOCKS5; restart corsax-netd with a plain, doh, or dot DNS config, or pass \
         --dns-config <PATH> to up to override it for this session"
    )]
    IncompatibleDaemonDnsConfig,
    /// `up --mode tun` connected to a daemon that already owns an
    /// active TUN (another `up` session), so the hosted-DNS switch
    /// was not attempted.
    #[cfg(unix)]
    #[error(
        "corsax-netd already has an active TUN (another `corsax-cli up --mode tun` session?); \
         close that session before starting a new one"
    )]
    TunAlreadyActive,
    /// One or more `diag` probes failed (their results were already
    /// printed before this error was returned).
    #[error("diagnostics failed: {summary}")]
    DiagnosticsFailed {
        /// Which probes failed, joined for one line.
        summary: String,
    },
    /// `--mode tun` was requested on a platform without Unix-socket
    /// descriptor handoff to `corsax-netd`.
    #[cfg(not(unix))]
    #[error(
        "--mode tun is only supported on Unix platforms (corsax-netd and TUN descriptor \
         handoff are Unix-only)"
    )]
    UnsupportedTunPlatform,
    /// Scaffolding a plugin project failed.
    #[error("plugin scaffolding failed: {0}")]
    PluginNew(#[from] crate::plugin_new::ScaffoldError),
}

/// How `up` exposes the connected chain to local traffic.
///
/// `LocalProxy` is the default so existing invocations keep their
/// behavior: only the explicitly requested `Tun` mode changes how the
/// chain is reached (and requires a Unix platform plus `corsax-netd`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub(crate) enum UpMode {
    /// Local proxy listener forwarding to the exit hop.
    #[default]
    LocalProxy,
    /// System-proxy listener forwarding to the exit hop.
    ///
    /// `corsax-net` binds the same loopback listener shape as
    /// `LocalProxy` for this mode; configuring operating-system proxy
    /// settings is not implemented anywhere in the workspace yet.
    SystemProxy,
    /// TUN device (via `corsax-netd`) forwarding to the exit hop.
    Tun,
}

impl fmt::Display for UpMode {
    /// Formats the mode as its `--mode` value (`local-proxy`,
    /// `system-proxy`, or `tun`).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LocalProxy => "local-proxy",
            Self::SystemProxy => "system-proxy",
            Self::Tun => "tun",
        })
    }
}

/// Corsax command-line tool for managing signed `.cxp` plugins.
#[derive(Debug, Parser)]
#[command(name = "corsax", version, about, long_about = None)]
pub(crate) struct Cli {
    /// Subcommand to run.
    #[command(subcommand)]
    pub(crate) command: Command,
}

/// Subcommands of the `corsax` CLI.
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Generate a local Ed25519 signing keypair for `.cxp` testing.
    ///
    /// Writes `signing.key` (raw 32-byte secret seed, mode 0600 on Unix)
    /// and `verifying.pub` (raw 32-byte verifying key) into the output
    /// directory, which is created if needed. Existing key files are
    /// never overwritten.
    Keygen {
        /// Directory that receives `signing.key` and `verifying.pub`.
        #[arg(long, value_name = "DIR")]
        out_dir: PathBuf,
    },
    /// Validate a manifest, sign it, and pack a `.cxp` bundle.
    ///
    /// The manifest is parsed and checked (including `manifest_version`)
    /// and its exact bytes are signed with Ed25519. The bundle contains
    /// `manifest.json`, `manifest.sig` (verifying key prefixed to the
    /// signature), and the `--bin` file stored under the manifest's
    /// `entrypoint` name.
    Pack {
        /// Path to the `manifest.json` to sign and bundle.
        #[arg(long, value_name = "PATH")]
        manifest: PathBuf,
        /// Path to the plugin executable to bundle as the entrypoint.
        #[arg(long, value_name = "PATH")]
        bin: PathBuf,
        /// Path to the raw 32-byte signing key (`signing.key`).
        #[arg(long, value_name = "SIGNING_KEY")]
        key: PathBuf,
        /// Destination bundle path, e.g. `wireguard.cxp`.
        #[arg(long, value_name = "OUT.cxp")]
        out: PathBuf,
    },
    /// Verify a `.cxp` bundle against a trusted verifying key.
    ///
    /// Verification checks the archive, the manifest format version, the
    /// publisher trust decision, and the Ed25519 signature via
    /// `corsax_core::TrustStore`, then prints the manifest metadata.
    Verify {
        /// Path to the `.cxp` bundle to verify.
        #[arg(value_name = "PATH.cxp")]
        bundle: PathBuf,
        /// Path to the raw 32-byte verifying key (`verifying.pub`).
        #[arg(long, value_name = "VERIFYING_KEY")]
        pubkey: PathBuf,
    },
    /// Scaffold and manage `.cxp` plugin projects.
    Plugin {
        /// Plugin subcommand to run.
        #[command(subcommand)]
        command: PluginCommand,
    },
    /// Start verified `.cxp` bundle(s) as a connection chain.
    ///
    /// Each bundle is verified, its entrypoint is extracted to a
    /// temporary directory, and all bundles are started in order through
    /// the chain orchestrator. Per-hop JSON configs given with `--config`
    /// or `--hop-config` become each hop's `params` in its `start`
    /// request. Once connected, the chosen `--mode` exposes the chain:
    /// `local-proxy` (default) and `system-proxy` forward connections
    /// from a local listener to the exit hop, while `tun` (Unix only)
    /// opens a TUN device through the privileged `corsax-netd` helper
    /// and forwards TUN-terminated TCP flows to the exit hop. Speedometer
    /// telemetry is printed every second in every mode. Live event-bus
    /// logs, telemetry, and state changes are printed until Ctrl+C
    /// tears everything down.
    ///
    /// Plugin socket protection is not wired to `corsax-netd` yet: the
    /// SDK defines `ProtectSocket` only as a Host-to-plugin request
    /// (no plugin-to-Host notification exists), and the orchestrator
    /// forwards that request with `ChainOrchestrator::protect_socket`
    /// using a descriptor in the plugin process's own table — not a
    /// socket this CLI could hand to `NetdClient::protect_socket`,
    /// which stamps a host-owned descriptor passed via `SCM_RIGHTS`.
    /// The TUN forwarder also creates its own upstream sockets
    /// internally. The CLI's own loopback upstreams need no marking
    /// (the local routing table wins), but a real exit plugin's egress
    /// (e.g. its server endpoint) is rerouted into the TUN once it
    /// opens: bypass it with `--bypass-cidr <server>/32`. See
    /// `run_tun_mode`.
    Up {
        /// One or more `.cxp` bundles to start, in chain order.
        #[arg(long = "plugin", required = true, num_args = 1.., value_name = "PATH.cxp")]
        plugin: Vec<PathBuf>,
        /// Path to the raw 32-byte verifying key (`verifying.pub`).
        #[arg(long, value_name = "VERIFYING_KEY")]
        pubkey: PathBuf,
        /// JSON config file per hop, in chain order: the first
        /// `--config` applies to hop 0, the second to hop 1, and so on.
        /// Repeat per hop; a single `--config` is the single-hop form.
        #[arg(long = "config", value_name = "PATH.json")]
        config: Vec<PathBuf>,
        /// JSON config file for one hop by zero-based index, e.g.
        /// `--hop-config 0=hop0.json`. Repeatable; combining it with
        /// `--config` for the same hop is an error.
        #[arg(long = "hop-config", value_name = "INDEX=PATH.json")]
        hop_config: Vec<String>,
        /// How traffic reaches the connected chain: `local-proxy`
        /// (default) binds a local proxy listener, `system-proxy`
        /// currently binds the same local listener (operating-system
        /// proxy settings are not changed yet), and `tun` captures
        /// traffic at a TUN device opened via `corsax-netd` (Unix only).
        #[arg(long = "mode", value_name = "MODE", default_value = "local-proxy")]
        mode: UpMode,
        /// Socket address for the local proxy listener, e.g.
        /// `127.0.0.1:1080`. `0.0.0.0:<port>` enables LAN sharing.
        /// Defaults to an ephemeral loopback port. Cannot be combined
        /// with `--mode tun`; use `--lan-port` for LAN sharing there.
        #[arg(long = "listen", value_name = "SOCKET_ADDR")]
        listen: Option<SocketAddr>,
        /// Port for LAN sharing: binds `0.0.0.0` on this port (`0` for
        /// an ephemeral port) and forwards LAN clients through the
        /// chain. In `--mode tun` this is the supported way to also
        /// serve LAN clients alongside the TUN device. Cannot be
        /// combined with `--listen`.
        #[arg(long = "lan-port", value_name = "PORT")]
        lan_port: Option<u16>,
        /// Unix socket of the privileged `corsax-netd` helper
        /// (`--mode tun` only). Defaults to `/run/corsax/netd.sock`.
        #[arg(long = "netd-socket", value_name = "PATH")]
        netd_socket: Option<PathBuf>,
        /// Name of the TUN interface to create (`--mode tun` only).
        /// Defaults to `corsax-tun`.
        #[arg(long = "tun-name", value_name = "IFACE")]
        tun_name: Option<String>,
        /// IPv4 CIDR (`ADDR/PREFIX`) assigned to the TUN interface
        /// (`--mode tun` only). Defaults to `10.200.0.1/24`.
        #[arg(long = "tun-cidr", value_name = "CIDR")]
        tun_cidr: Option<String>,
        /// Routing mark (`fwmark`) for protected upstream sockets
        /// (`--mode tun` only), decimal or `0x` hex. Must not be zero.
        /// Defaults to `0xCA05`. Nothing is stamped with it today:
        /// socket protection is not wired yet, so prefer
        /// `--bypass-cidr` for exit servers that must stay reachable.
        #[arg(long = "fwmark", value_name = "U32", value_parser = parse_fwmark)]
        fwmark: Option<u32>,
        /// IPv4 CIDR whose traffic bypasses the TUN (`--mode tun`
        /// only), e.g. `203.0.113.0/24`. Repeatable.
        #[arg(long = "bypass-cidr", value_name = "CIDR")]
        bypass_cidr: Vec<String>,
        /// JSON `DnsConfig` file to apply to the hosted DNS server in
        /// `corsax-netd` (`--mode tun` only): before the TUN opens, the
        /// CLI asks netd to resolve through this config over the exit
        /// hop's `SOCKS5` proxy (netd itself reverts to `Direct` when
        /// the TUN closes). Validated before any plugin starts.
        /// Requires netd started with `--dns-listen`; without
        /// `--dns-config` the daemon's active config is kept and only
        /// the path switches.
        #[arg(long = "dns-config", value_name = "PATH")]
        dns_config: Option<PathBuf>,
    },
    /// Run exit-IP and DNS-leak diagnostics.
    ///
    /// The exit-IP probe fetches an IP-echo endpoint (default
    /// `https://api.ipify.org`) directly, or through `--socks` when
    /// given, and prints the public IP it observes. When
    /// `--dns-server` is given, one `A` query for `--probe-domain` is
    /// sent to it — over UDP directly, or length-prefixed over TCP
    /// through `--socks` — and the resolved addresses are printed.
    /// A lone probe reports `ok` when it merely succeeded; only with
    /// `--baseline-server` does the DNS check become a leak verdict
    /// (`pass` when the target's addresses equal the baseline
    /// resolver's, queried directly). With `--json` the results are
    /// emitted as one JSON object. Exits non-zero when any probe that
    /// ran failed or a leak verdict did not pass.
    Diag {
        /// `SOCKS5` proxy to tunnel both probes through, e.g.
        /// `127.0.0.1:1080`. Without it the probes connect directly.
        #[arg(long = "socks", value_name = "SOCKET_ADDR")]
        socks: Option<SocketAddr>,
        /// IP-echo endpoint `URL` (`http` or `https`).
        #[arg(long = "exit-ip-url", value_name = "URL", default_value = DEFAULT_EXIT_IP_URL)]
        exit_ip_url: String,
        /// DNS server to probe, e.g. `127.0.0.1:53`. The DNS check
        /// runs only when this is given.
        #[arg(long = "dns-server", value_name = "SOCKET_ADDR")]
        dns_server: Option<SocketAddr>,
        /// Baseline DNS server queried directly (never through
        /// `--socks`) for the same domain, e.g. `1.1.1.1:53`. With
        /// it, the DNS check compares the target's answers against
        /// the baseline's and reports a leak verdict (`pass`,
        /// `mismatch`, or `error`) instead of a bare probe result.
        /// Requires `--dns-server`.
        #[arg(
            long = "baseline-server",
            value_name = "SOCKET_ADDR",
            requires = "dns_server"
        )]
        baseline_server: Option<SocketAddr>,
        /// Domain the DNS probe asks for.
        #[arg(long = "probe-domain", value_name = "DOMAIN", default_value = DEFAULT_PROBE_DOMAIN)]
        probe_domain: String,
        /// Print results as one JSON object instead of text lines.
        #[arg(long = "json")]
        json: bool,
    },
}

/// Subcommands of `corsax plugin`.
#[derive(Debug, Subcommand)]
pub(crate) enum PluginCommand {
    /// Scaffold a new `.cxp` plugin project from the embedded template.
    ///
    /// Writes `Cargo.toml`, `src/main.rs`, `manifest.json`, `.gitignore`,
    /// and `README.md` into the output directory. Missing values are
    /// prompted for on a terminal; with `--no-prompt` (or a non-terminal
    /// stdin) defaults are used and required values must be passed as
    /// flags.
    New(PluginNewArgs),
}

/// Arguments of `corsax plugin new`.
#[derive(Debug, Args)]
pub(crate) struct PluginNewArgs {
    /// Plugin name and ID: a lowercase slug such as `my-plugin`.
    ///
    /// It becomes the crate name, the manifest `id`, and the bundle
    /// entrypoint. Letters `a-z`, digits, `-`, and `_` only.
    #[arg(long, value_name = "NAME")]
    pub(crate) name: Option<String>,
    /// Output directory.
    ///
    /// Defaults to a sibling of the Corsax repository (so a plugin is
    /// never scaffolded inside the Host repo), or `./<name>` when the
    /// current directory is not inside that repository. Pass
    /// `--dir ./<name>` to create it next to the current directory.
    #[arg(long, value_name = "DIR")]
    pub(crate) dir: Option<PathBuf>,
    /// One-line description of the plugin.
    #[arg(long, value_name = "TEXT")]
    pub(crate) description: Option<String>,
    /// SPDX license expression for the generated plugin.
    #[arg(long, value_name = "SPDX")]
    pub(crate) license: Option<String>,
    /// Where the generated `Cargo.toml` takes `corsax-plugin-sdk` from.
    ///
    /// Inferred from `--sdk-path` / `--sdk-git-url` / `--sdk-git-ref`
    /// when omitted.
    #[arg(long, value_enum, value_name = "git|path")]
    pub(crate) sdk_source: Option<SdkSourceArg>,
    /// Git URL of the Corsax repository.
    #[arg(long, value_name = "URL")]
    pub(crate) sdk_git_url: Option<String>,
    /// Git ref of the SDK.
    ///
    /// Version-like refs (`v0.16.0`, `1.2`) render as a Cargo `tag`,
    /// hexadecimal commit hashes as `rev`, and everything else as a
    /// `branch`.
    #[arg(long, value_name = "REF")]
    pub(crate) sdk_git_ref: Option<String>,
    /// Path to a local `crates/corsax-plugin-sdk` checkout.
    ///
    /// Implies `--sdk-source path`. Relative paths are resolved against
    /// the current directory.
    #[arg(long, value_name = "PATH")]
    pub(crate) sdk_path: Option<PathBuf>,
    /// Never prompt, even on a terminal.
    #[arg(long)]
    pub(crate) no_prompt: bool,
}

/// Where the generated plugin's `Cargo.toml` takes `corsax-plugin-sdk` from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum SdkSourceArg {
    /// Git dependency on the Corsax GitHub repository.
    Git,
    /// Local path dependency on a `corsax-plugin-sdk` checkout.
    Path,
}

/// Arguments of the `up` subcommand, grouped so `up` takes one value
/// instead of a long parameter list.
#[derive(Debug)]
pub(crate) struct UpRequest {
    /// Bundles to start, in chain order.
    pub(crate) plugin: Vec<PathBuf>,
    /// Raw verifying key (`verifying.pub`).
    pub(crate) pubkey: PathBuf,
    /// Positional per-hop JSON configs.
    pub(crate) config: Vec<PathBuf>,
    /// Indexed per-hop JSON config specs (`INDEX=PATH`).
    pub(crate) hop_config: Vec<String>,
    /// Local proxy listener address, if given.
    pub(crate) listen: Option<SocketAddr>,
    /// LAN sharing port, if given.
    pub(crate) lan_port: Option<u16>,
    /// Requested tunnel mode.
    pub(crate) mode: UpMode,
    /// Explicit `corsax-netd` socket path, if given.
    pub(crate) netd_socket: Option<PathBuf>,
    /// Explicit TUN interface name, if given.
    pub(crate) tun_name: Option<String>,
    /// Explicit TUN IPv4 CIDR text, if given.
    pub(crate) tun_cidr: Option<String>,
    /// Explicit routing mark, if given.
    pub(crate) fwmark: Option<u32>,
    /// Bypass CIDRs, in argument order.
    pub(crate) bypass_cidr: Vec<String>,
    /// Explicit DNS config file (`--dns-config`), if given.
    pub(crate) dns_config: Option<PathBuf>,
}

/// Arguments of the `diag` subcommand, grouped so `diag` takes one
/// value instead of a long parameter list.
#[derive(Debug)]
pub(crate) struct DiagRequest {
    /// `SOCKS5` proxy to tunnel the probes through, if given.
    pub(crate) socks: Option<SocketAddr>,
    /// IP-echo endpoint `URL`.
    pub(crate) exit_ip_url: String,
    /// DNS server to probe, if given.
    pub(crate) dns_server: Option<SocketAddr>,
    /// Baseline DNS server for the leak verdict, if given.
    pub(crate) baseline_server: Option<SocketAddr>,
    /// Domain the DNS probe asks for.
    pub(crate) probe_domain: String,
    /// Print results as JSON.
    pub(crate) json: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diag_flags_default_to_safe_endpoints_and_parse_overrides() {
        let parsed = Cli::try_parse_from(["corsax", "diag"])
            .expect("bare diag invocation should parse")
            .command;
        match parsed {
            Command::Diag {
                socks,
                exit_ip_url,
                dns_server,
                baseline_server,
                probe_domain,
                json,
            } => {
                assert_eq!(socks, None);
                assert_eq!(exit_ip_url, DEFAULT_EXIT_IP_URL);
                assert_eq!(probe_domain, DEFAULT_PROBE_DOMAIN);
                assert_eq!(dns_server, None);
                assert_eq!(baseline_server, None);
                assert!(!json);
            }
            other => panic!("expected the diag subcommand, got {other:?}"),
        }

        let parsed = Cli::try_parse_from([
            "corsax",
            "diag",
            "--socks",
            "127.0.0.1:1080",
            "--exit-ip-url",
            "http://127.0.0.1:9000/ip",
            "--dns-server",
            "127.0.0.1:5353",
            "--probe-domain",
            "probe.example.test",
            "--json",
        ])
        .expect("fully specified diag invocation should parse")
        .command;
        match parsed {
            Command::Diag {
                socks,
                exit_ip_url,
                dns_server,
                baseline_server,
                probe_domain,
                json,
            } => {
                assert_eq!(
                    socks,
                    Some("127.0.0.1:1080".parse().expect("socks fixture parses"))
                );
                assert_eq!(exit_ip_url, "http://127.0.0.1:9000/ip");
                assert_eq!(
                    dns_server,
                    Some("127.0.0.1:5353".parse().expect("dns fixture parses"))
                );
                assert_eq!(baseline_server, None);
                assert_eq!(probe_domain, "probe.example.test");
                assert!(json);
            }
            other => panic!("expected the diag subcommand, got {other:?}"),
        }

        let rejected = Cli::try_parse_from(["corsax", "diag", "--baseline-server", "1.1.1.1:53"]);
        assert!(
            rejected.is_err(),
            "--baseline-server without --dns-server should be rejected"
        );
    }
}
