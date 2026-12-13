//! Corsax command-line tool for signing, verifying, and running `.cxp` plugins.
//!
//! The binary manages the local development side of the signed plugin
//! workflow: it generates Ed25519 keypairs, packs and signs `.cxp` bundles,
//! verifies bundles against a publisher key, and starts verified bundles
//! through the Host's chain orchestrator. Key files hold raw key bytes
//! (32 bytes each) so they can be inspected and copied with ordinary tools:
//! `signing.key` is the secret seed, `verifying.pub` is the public key.
//!
//! The `up` subcommand runs the verified chain in one of three modes:
//! `local-proxy` (the default) and `system-proxy` bind a local proxy
//! listener forwarding to the exit hop, while `tun` (Unix only) asks the
//! privileged `corsax-netd` helper over `--netd-socket` for a TUN device
//! and runs a [`Speedometer`]-metered TUN forwarder pointed at the exit
//! hop instead. See the `up` documentation for the TUN lifecycle.

use std::env;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};
use std::process::{ExitCode, id};
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use corsax_core::{
    ChainOrchestrator, CorsaxEvent, EventBus, HopCommand, TrustStore, VerifiedPlugin,
};
use corsax_dns::{
    DiagnosticsError, DnsLeakReport, DnsLeakStatus, DnsProbeOptions, DnsProbeResult, ExitIpOptions,
    ExitIpProbe, ProbePath, check_dns_leak, probe_dns, probe_exit_ip,
};
use corsax_domain::{
    ConnectionChain, ConnectionState, DnsConfig, DnsMode, HopConfig, LanShareConfig, LogEvent,
    TelemetrySnapshot, TunnelMode,
};
#[cfg(unix)]
use corsax_net::DnsUpstreamPath as NetdDnsPath;
#[cfg(unix)]
use corsax_net::NetdClient;
use corsax_net::{LocalProxyConfig, LocalProxyServer, Speedometer};
#[cfg(unix)]
use corsax_net::{TunForwarder, TunSetupConfig};
use corsax_plugin_sdk::{CURRENT_MANIFEST_VERSION, PluginManifest};
use ed25519_dalek::{Signer, SigningKey};
use thiserror::Error;
use tokio::sync::{broadcast, watch};
use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// File name of the generated secret signing key inside `--out-dir`.
const SIGNING_KEY_FILE: &str = "signing.key";
/// File name of the generated verifying key inside `--out-dir`.
const VERIFYING_KEY_FILE: &str = "verifying.pub";
/// Length of a raw Ed25519 signing seed and verifying key, in bytes.
const KEY_LENGTH: usize = 32;
/// Archive entry holding the plugin manifest.
const MANIFEST_ENTRY: &str = "manifest.json";
/// Archive entry holding the signer key and Ed25519 signature.
const SIGNATURE_ENTRY: &str = "manifest.sig";
/// Length of an Ed25519 signature in bytes.
const SIGNATURE_LENGTH: usize = 64;
/// Unix mode for the generated signing key: owner read/write only.
const SIGNING_KEY_MODE: u32 = 0o600;
/// Unix mode recorded for the bundled entrypoint in the `.cxp` archive.
const ENTRYPOINT_MODE: u32 = 0o755;
/// Maximum accepted hop config size, matching the 1 MiB manifest-entry
/// limit enforced by `corsax-core`.
const MAX_HOP_CONFIG_BYTES: usize = 1024 * 1024;
/// Maximum accepted `--dns-config` size. A `DnsConfig` is a handful of
/// fields; the cap only bounds a mistaken or hostile file the same way
/// hop configs are bounded.
const MAX_DNS_CONFIG_BYTES: usize = 64 * 1024;
/// Default IP-echo endpoint for `diag`, from `corsax-dns`.
const DEFAULT_EXIT_IP_URL: &str = corsax_dns::DEFAULT_EXIT_IP_URL;
/// Default DNS probe domain for `diag`, from `corsax-dns`.
const DEFAULT_PROBE_DOMAIN: &str = corsax_dns::DEFAULT_PROBE_DOMAIN;
/// Interval between printed [`Speedometer`] telemetry snapshots.
///
/// One second matches the sampling cadence the speedometer documents for
/// stable throughput rates.
const SPEEDOMETER_INTERVAL: Duration = Duration::from_secs(1);
/// Default Unix socket path of the privileged `corsax-netd` helper on
/// non-Unix platforms, where `corsax_net::DEFAULT_SOCKET_PATH` does
/// not exist. On Unix the resolver uses the crate constant directly
/// (see `default_netd_socket_path`); the literal stays in sync with
/// it so `--mode tun` validation behaves the same everywhere before
/// the unsupported-platform error.
#[cfg(not(unix))]
const DEFAULT_NETD_SOCKET_PATH: &str = "/run/corsax/netd.sock";

/// Returns the default `corsax-netd` socket path for `--mode tun`
/// when `--netd-socket` is not given.
#[must_use]
fn default_netd_socket_path() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from(corsax_net::DEFAULT_SOCKET_PATH)
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(DEFAULT_NETD_SOCKET_PATH)
    }
}

/// Why a CLI operation failed.
#[derive(Debug, Error)]
enum CliError {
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
}

/// How `up` exposes the connected chain to local traffic.
///
/// `LocalProxy` is the default so existing invocations keep their
/// behavior: only the explicitly requested `Tun` mode changes how the
/// chain is reached (and requires a Unix platform plus `corsax-netd`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
enum UpMode {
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
struct Cli {
    /// Subcommand to run.
    #[command(subcommand)]
    command: Command,
}

/// Subcommands of the `corsax` CLI.
#[derive(Debug, Subcommand)]
enum Command {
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

/// Arguments of the `up` subcommand, grouped so `up` takes one value
/// instead of a long parameter list.
#[derive(Debug)]
struct UpRequest {
    /// Bundles to start, in chain order.
    plugin: Vec<PathBuf>,
    /// Raw verifying key (`verifying.pub`).
    pubkey: PathBuf,
    /// Positional per-hop JSON configs.
    config: Vec<PathBuf>,
    /// Indexed per-hop JSON config specs (`INDEX=PATH`).
    hop_config: Vec<String>,
    /// Local proxy listener address, if given.
    listen: Option<SocketAddr>,
    /// LAN sharing port, if given.
    lan_port: Option<u16>,
    /// Requested tunnel mode.
    mode: UpMode,
    /// Explicit `corsax-netd` socket path, if given.
    netd_socket: Option<PathBuf>,
    /// Explicit TUN interface name, if given.
    tun_name: Option<String>,
    /// Explicit TUN IPv4 CIDR text, if given.
    tun_cidr: Option<String>,
    /// Explicit routing mark, if given.
    fwmark: Option<u32>,
    /// Bypass CIDRs, in argument order.
    bypass_cidr: Vec<String>,
    /// Explicit DNS config file (`--dns-config`), if given.
    dns_config: Option<PathBuf>,
}

/// Arguments of the `diag` subcommand, grouped so `diag` takes one
/// value instead of a long parameter list.
#[derive(Debug)]
struct DiagRequest {
    /// `SOCKS5` proxy to tunnel the probes through, if given.
    socks: Option<SocketAddr>,
    /// IP-echo endpoint `URL`.
    exit_ip_url: String,
    /// DNS server to probe, if given.
    dns_server: Option<SocketAddr>,
    /// Baseline DNS server for the leak verdict, if given.
    baseline_server: Option<SocketAddr>,
    /// Domain the DNS probe asks for.
    probe_domain: String,
    /// Print results as JSON.
    json: bool,
}

/// Outcome of the `diag` DNS check: a bare probe, or a leak verdict
/// against a baseline.
#[derive(Debug)]
enum DnsDiagOutcome {
    /// One probe against the target server.
    Probe(Result<DnsProbeResult, DiagnosticsError>),
    /// Target-versus-baseline leak check.
    Leak(DnsLeakReport),
}

/// Parses arguments and runs the selected subcommand.
///
/// # Errors
///
/// Returns the [`CliError`] describing the failed operation.
async fn run() -> Result<(), CliError> {
    match Cli::parse().command {
        Command::Keygen { out_dir } => keygen(&out_dir),
        Command::Pack {
            manifest,
            bin,
            key,
            out,
        } => pack(&manifest, &bin, &key, &out),
        Command::Verify { bundle, pubkey } => verify(&bundle, &pubkey),
        Command::Up {
            plugin,
            pubkey,
            config,
            hop_config,
            mode,
            listen,
            lan_port,
            netd_socket,
            tun_name,
            tun_cidr,
            fwmark,
            bypass_cidr,
            dns_config,
        } => {
            up(UpRequest {
                plugin,
                pubkey,
                config,
                hop_config,
                listen,
                lan_port,
                mode,
                netd_socket,
                tun_name,
                tun_cidr,
                fwmark,
                bypass_cidr,
                dns_config,
            })
            .await
        }
        Command::Diag {
            socks,
            exit_ip_url,
            dns_server,
            baseline_server,
            probe_domain,
            json,
        } => {
            diag(DiagRequest {
                socks,
                exit_ip_url,
                dns_server,
                baseline_server,
                probe_domain,
                json,
            })
            .await
        }
    }
}

/// Entry point: reports errors on stderr and exits non-zero on failure.
#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Implements `keygen`: writes a fresh Ed25519 keypair into `out_dir`.
///
/// # Errors
///
/// Returns [`CliError::KeyExists`] when either output file already exists,
/// or the I/O / randomness error that prevented generation.
fn keygen(out_dir: &Path) -> Result<(), CliError> {
    fs::create_dir_all(out_dir).map_err(|source| CliError::CreateDir {
        path: out_dir.to_path_buf(),
        source,
    })?;

    let signing_path = out_dir.join(SIGNING_KEY_FILE);
    let verifying_path = out_dir.join(VERIFYING_KEY_FILE);
    if signing_path.exists() {
        return Err(CliError::KeyExists { path: signing_path });
    }
    if verifying_path.exists() {
        return Err(CliError::KeyExists {
            path: verifying_path,
        });
    }

    let mut secret = [0u8; KEY_LENGTH];
    getrandom::fill(&mut secret).map_err(|source| CliError::Random { source })?;
    let signing_key = SigningKey::from_bytes(&secret);
    secret.fill(0);
    let verifying_key = signing_key.verifying_key();

    write_new_file(
        &signing_path,
        &signing_key.to_bytes(),
        Some(SIGNING_KEY_MODE),
    )?;
    write_new_file(&verifying_path, &verifying_key.to_bytes(), None)?;

    println!("signing key: {}", signing_path.display());
    println!("verifying key: {}", verifying_path.display());
    Ok(())
}

/// Implements `pack`: validates, signs, and archives one `.cxp` bundle.
///
/// # Errors
///
/// Returns the validation error for an unsupported or unsafe manifest, or
/// the I/O / zip error that prevented the bundle from being written.
fn pack(
    manifest_path: &Path,
    bin_path: &Path,
    key_path: &Path,
    out_path: &Path,
) -> Result<(), CliError> {
    let manifest_bytes = fs::read(manifest_path).map_err(|source| CliError::ReadFile {
        path: manifest_path.to_path_buf(),
        source,
    })?;
    let manifest: PluginManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|source| CliError::InvalidManifest {
            path: manifest_path.to_path_buf(),
            source,
        })?;
    validate_manifest(manifest_path, &manifest)?;

    let signing_key = SigningKey::from_bytes(&read_key(key_path)?);
    let signature_blob = signature_blob(&signing_key, &manifest_bytes);

    let bin_bytes = fs::read(bin_path).map_err(|source| CliError::ReadFile {
        path: bin_path.to_path_buf(),
        source,
    })?;

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| CliError::CreateDir {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let out_file = File::create(out_path).map_err(|source| CliError::CreateFile {
        path: out_path.to_path_buf(),
        source,
    })?;
    let mut archive = ZipWriter::new(out_file);
    write_entry(&mut archive, MANIFEST_ENTRY, &manifest_bytes, None)?;
    write_entry(&mut archive, SIGNATURE_ENTRY, &signature_blob, None)?;
    write_entry(
        &mut archive,
        &manifest.entrypoint,
        &bin_bytes,
        Some(ENTRYPOINT_MODE),
    )?;
    archive
        .finish()
        .map_err(|source| CliError::Zip { source })?;

    println!(
        "packed {} (id {}, version {}, entrypoint {})",
        out_path.display(),
        manifest.id,
        manifest.version,
        manifest.entrypoint
    );
    Ok(())
}

/// Implements `verify`: checks a bundle against `pubkey` and prints metadata.
///
/// # Errors
///
/// Returns [`CliError::Verify`] when the bundle or key is rejected.
fn verify(bundle_path: &Path, pubkey_path: &Path) -> Result<(), CliError> {
    let verified = load_trust_store(pubkey_path)?.verify_path(bundle_path)?;
    let manifest = &verified.manifest;
    println!("verified: {}", bundle_path.display());
    println!("id: {}", manifest.id);
    println!("name: {}", manifest.name);
    println!("version: {}", manifest.version);
    println!("manifest_version: {}", manifest.manifest_version);
    println!("license: {}", manifest.license);
    println!("entrypoint: {}", manifest.entrypoint);
    Ok(())
}

/// Implements `up`: verifies, extracts, and starts the plugin chain.
///
/// Hop configs, listen/mode options, and (in TUN mode) the TUN setup
/// are validated before any bundle is verified, so a bad config fails
/// loudly without starting anything. Live [`CorsaxEvent`]s are printed
/// from a spawned task subscribed before connecting. After the chain
/// connects, the resolved mode exposes it: `local-proxy` and
/// `system-proxy` forward from a [`LocalProxyServer`] listener, while
/// `tun` opens a TUN device through `corsax-netd` and runs a TUN
/// forwarder (see `run_tun_mode`). Both meter into a shared
/// [`Speedometer`] whose snapshots are printed every second. Ctrl+C
/// shuts the data plane down first and only then disconnects the
/// chain.
///
/// # Errors
///
/// Returns the config, listen-option, mode, or TUN-setup error when
/// one is invalid, the verification error when a bundle is rejected,
/// the orchestrator error when the chain fails to start or stop, or
/// the data-plane error (local proxy, `corsax-netd`, or TUN forwarder)
/// when it cannot start or fails while running.
async fn up(request: UpRequest) -> Result<(), CliError> {
    let UpRequest {
        plugin: plugin_paths,
        pubkey: pubkey_path,
        config: config_paths,
        hop_config: hop_config_specs,
        listen,
        lan_port,
        mode,
        netd_socket,
        tun_name,
        tun_cidr,
        fwmark,
        bypass_cidr,
        dns_config,
    } = request;
    if plugin_paths.is_empty() {
        return Err(CliError::EmptyPluginList);
    }
    // Fail fast on user-supplied config and listen/mode/TUN options:
    // neither a rejected bundle nor a started plugin should be needed
    // to surface a typo in a config path, JSON document, hop index,
    // or address. Resolving TUN mode also builds and validates the
    // full TUN setup config here (Unix), before verification.
    let hop_params = load_hop_params(&config_paths, &hop_config_specs, plugin_paths.len())?;
    let resolved_up = resolve_up_options(ModeFlags {
        mode,
        listen,
        lan_port,
        netd_socket,
        tun_name,
        tun_cidr,
        fwmark,
        bypass_cidr,
        dns_config,
    })?;
    // Descriptor handoff from `corsax-netd` is Unix-only; every other
    // TUN validation above is portable and has already run by now.
    #[cfg(not(unix))]
    if matches!(resolved_up, ResolvedUp::Tun { .. }) {
        return Err(CliError::UnsupportedTunPlatform);
    }

    let (chain, commands, extract_root) = prepare_chain(&plugin_paths, &pubkey_path, hop_params)?;

    let event_bus = EventBus::new();
    let mut events = event_bus.subscribe();
    let printer = tokio::spawn(async move { print_events(&mut events).await });

    let mut orchestrator = ChainOrchestrator::new(event_bus, extract_root.join("data"));
    if let Err(error) = orchestrator.connect(&chain, &commands).await {
        printer.abort();
        await_aborted(printer).await;
        cleanup_dir(&extract_root);
        return Err(error.into());
    }
    println!("connected; press Ctrl+C to disconnect");

    match resolved_up {
        ResolvedUp::Proxy {
            tunnel_mode,
            listen: resolved_listen,
        } => {
            run_proxy_mode(
                orchestrator,
                printer,
                extract_root,
                tunnel_mode,
                &resolved_listen,
            )
            .await
        }
        #[cfg(unix)]
        ResolvedUp::Tun {
            options,
            lan_port,
            setup,
        } => {
            run_tun_mode(
                orchestrator,
                printer,
                extract_root,
                setup,
                options.netd_socket,
                lan_port,
                options.dns_config,
            )
            .await
        }
        #[cfg(not(unix))]
        ResolvedUp::Tun { .. } => Err(CliError::UnsupportedTunPlatform),
    }
}

/// Implements `diag`: runs the exit-IP probe always and the DNS
/// check when `--dns-server` is given, printing each result.
///
/// Both probes take the same path: direct, or tunnelled through
/// `--socks` when given (the DNS query then rides `SOCKS5` TCP to the
/// DNS server, the tunnelled shape a leak check cares about); a
/// `--baseline-server` is always queried directly and turns the DNS
/// check into a [`check_dns_leak`] verdict. A bare probe success is
/// reported as `ok` — it proves reachability, not the absence of a
/// leak; only the baseline comparison earns `pass`. Results print
/// before the outcome is decided, so `--json` output stays
/// machine-readable even when a probe fails; the failure itself is
/// then reported as [`CliError::DiagnosticsFailed`] so scripts see a
/// non-zero exit.
///
/// # Errors
///
/// Returns [`CliError::DiagnosticsFailed`] when any probe that ran
/// failed or a leak verdict was not `pass`.
async fn diag(request: DiagRequest) -> Result<(), CliError> {
    let path = request.socks.map_or_default(ProbePath::Socks5);
    let exit_result = probe_exit_ip(&request.exit_ip_url, path, &ExitIpOptions::default()).await;
    let dns_outcome = match (request.dns_server, request.baseline_server) {
        (Some(server), Some(baseline)) => Some(DnsDiagOutcome::Leak(
            check_dns_leak(
                server,
                &request.probe_domain,
                path,
                Some(baseline),
                &DnsProbeOptions::default(),
            )
            .await,
        )),
        (Some(server), None) => Some(DnsDiagOutcome::Probe(
            probe_dns(
                server,
                &request.probe_domain,
                path,
                &DnsProbeOptions::default(),
            )
            .await,
        )),
        // Clap requires `--dns-server` for `--baseline-server`, so a
        // baseline without a target cannot reach here.
        (None, _) => None,
    };

    if request.json {
        print_diag_json(&exit_result, dns_outcome.as_ref());
    } else {
        print_exit_ip_human(&exit_result, path);
        match &dns_outcome {
            Some(DnsDiagOutcome::Probe(result)) => print_dns_human(result),
            Some(DnsDiagOutcome::Leak(report)) => print_dns_leak_human(report),
            None => {}
        }
    }

    let mut failures: Vec<String> = Vec::new();
    if let Err(error) = &exit_result {
        failures.push(format!("exit IP probe failed: {error}"));
    }
    match &dns_outcome {
        Some(DnsDiagOutcome::Probe(Err(error))) => {
            failures.push(format!("DNS probe failed: {error}"));
        }
        Some(DnsDiagOutcome::Leak(report)) if !report.is_pass() => {
            failures.push(diag_leak_failure(report));
        }
        _ => {}
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(CliError::DiagnosticsFailed {
            summary: failures.join("; "),
        })
    }
}

/// Prints one exit-IP result as a human-readable line.
fn print_exit_ip_human(result: &Result<ExitIpProbe, DiagnosticsError>, path: ProbePath) {
    match result {
        Ok(probe) => {
            println!(
                "exit-ip: ip={} latency_ms={} path={path} status=ok",
                probe.ip, probe.latency_ms
            );
        }
        Err(error) => println!("exit-ip: status=error error={error}"),
    }
}

/// Prints one DNS probe result as a human-readable line. A bare
/// probe that answered is `ok`: it proves the resolver replied, not
/// that nothing leaked (only a baseline comparison can say that).
fn print_dns_human(result: &Result<DnsProbeResult, DiagnosticsError>) {
    match result {
        Ok(probe) => println!(
            "dns: server={} domain={} type={} ips=[{}] latency_ms={} status=ok",
            probe.server,
            probe.domain,
            probe.record_type,
            format_ips(&probe.ips),
            probe.latency_ms
        ),
        Err(error) => println!("dns: status=error error={error}"),
    }
}

/// Prints one DNS leak-check verdict as a human-readable line.
fn print_dns_leak_human(report: &DnsLeakReport) {
    if report.status == DnsLeakStatus::Error {
        println!(
            "dns: server={} domain={} status=error error={}",
            report.server,
            report.domain,
            report.error.as_deref().unwrap_or("DNS leak check failed")
        );
        return;
    }
    println!(
        "dns: server={} domain={} type={} target_ips=[{}] baseline_ips=[{}] status={}",
        report.server,
        report.domain,
        report.record_type,
        format_ips(&report_ips(report.target.as_ref())),
        format_ips(&report_ips(report.baseline.as_ref())),
        report.status
    );
}

/// Summarizes a non-pass leak verdict for the failure message.
fn diag_leak_failure(report: &DnsLeakReport) -> String {
    if report.status == DnsLeakStatus::Error {
        format!(
            "DNS leak check failed: {}",
            report.error.as_deref().unwrap_or("probe failed")
        )
    } else {
        format!(
            "DNS leak check mismatch for {}: target {:?} != baseline {:?}",
            report.domain,
            report_ips(report.target.as_ref()),
            report_ips(report.baseline.as_ref())
        )
    }
}

/// Returns the addresses of one leak-report side, empty when absent.
fn report_ips(side: Option<&DnsProbeResult>) -> Vec<IpAddr> {
    side.map_or_else(Vec::new, |probe| probe.ips.clone())
}

/// Formats addresses comma-separated for one-line output.
fn format_ips(ips: &[IpAddr]) -> String {
    ips.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Prints the diag results as one JSON object.
///
/// `exit_ip` is always present; `dns` is `null` when no DNS server
/// was given. Bare probes carry `status: "ok"` on success (they
/// proved reachability only); a baseline comparison instead carries
/// the leak verdict (`pass`/`mismatch`/`error`) with `target` and
/// `baseline` measurements side by side.
fn print_diag_json(
    exit_result: &Result<ExitIpProbe, DiagnosticsError>,
    dns_outcome: Option<&DnsDiagOutcome>,
) {
    let exit_ip = match exit_result {
        Ok(probe) => serde_json::json!({
            "ip": probe.ip.to_string(),
            "latency_ms": probe.latency_ms,
            "status": "ok",
        }),
        Err(error) => serde_json::json!({
            "status": "error",
            "error": error.to_string(),
        }),
    };
    let dns = match dns_outcome {
        None => serde_json::Value::Null,
        Some(DnsDiagOutcome::Probe(Ok(probe))) => serde_json::json!({
            "server": probe.server.to_string(),
            "domain": probe.domain,
            "record_type": probe.record_type.as_str(),
            "ips": probe.ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "latency_ms": probe.latency_ms,
            "status": "ok",
        }),
        Some(DnsDiagOutcome::Probe(Err(error))) => serde_json::json!({
            "status": "error",
            "error": error.to_string(),
        }),
        Some(DnsDiagOutcome::Leak(report)) => dns_leak_json(report),
    };
    println!(
        "{}",
        serde_json::json!({
            "exit_ip": exit_ip,
            "dns": dns,
        })
    );
}

/// Renders one leak-check report as the `dns` member of the JSON
/// output: the verdict, whichever side answered, and the error
/// text on failure.
fn dns_leak_json(report: &DnsLeakReport) -> serde_json::Value {
    let side = |result: &Option<DnsProbeResult>| match result {
        Some(probe) => serde_json::json!({
            "server": probe.server.to_string(),
            "ips": probe.ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "latency_ms": probe.latency_ms,
        }),
        None => serde_json::Value::Null,
    };
    serde_json::json!({
        "server": report.server.to_string(),
        "domain": report.domain,
        "record_type": report.record_type.as_str(),
        "status": report.status.as_str(),
        "target": side(&report.target),
        "baseline": side(&report.baseline),
        "error": report.error,
    })
}

/// Verifies every bundle, extracts its entrypoint, and builds the
/// chain plus launch commands `up` then connects.
///
/// Every bundle is verified before anything is extracted, so a
/// rejected bundle leaves no extracted files behind; a failed
/// extraction cleans the partial tree up before returning.
///
/// # Errors
///
/// Returns [`CliError::Verify`] for a rejected bundle or unreadable
/// key, or the extraction error for a bundle whose entrypoint cannot
/// be unpacked.
fn prepare_chain(
    plugin_paths: &[PathBuf],
    pubkey_path: &Path,
    hop_params: Vec<serde_json::Value>,
) -> Result<(ConnectionChain, Vec<HopCommand>, PathBuf), CliError> {
    let trust_store = load_trust_store(pubkey_path)?;
    let verified_plugins = verify_plugins(&trust_store, plugin_paths)?;

    let extract_root = env::temp_dir().join(format!("corsax-cli-up-{}", id()));
    let mut hops = Vec::with_capacity(verified_plugins.len());
    let mut commands = Vec::with_capacity(verified_plugins.len());
    for (index, (verified, params)) in verified_plugins.iter().zip(hop_params).enumerate() {
        let dest_dir = extract_root.join(format!("hop-{}", index + 1));
        let program = match verified.extract_entrypoint(&dest_dir) {
            Ok(program) => program,
            Err(error) => {
                cleanup_dir(&extract_root);
                return Err(error.into());
            }
        };
        println!(
            "extracted {} -> {}",
            verified.manifest.id,
            program.display()
        );

        let mut hop = HopConfig::default();
        hop.hop_id = format!("{}-{}", verified.manifest.id, index + 1);
        hop.plugin_id.clone_from(&verified.manifest.id);
        hop.params = params;
        hops.push(hop);
        commands.push(HopCommand::new(program));
    }

    let mut chain = ConnectionChain::default();
    chain.hops = hops;
    Ok((chain, commands, extract_root))
}

/// Runs the connected chain behind a local proxy listener until Ctrl+C
/// or listener failure.
///
/// The chain is up but unusable without its proxy endpoint, so a bind
/// failure disconnects it again rather than leaving plugins running
/// without a way to reach them. During the run, the proxy ending on
/// its own is treated as an error: user traffic would otherwise
/// blackhole silently until Ctrl+C.
///
/// # Errors
///
/// Returns the proxy bind/run error, the Ctrl+C listener error, or the
/// orchestrator disconnect error, whichever teardown fails first.
async fn run_proxy_mode(
    mut orchestrator: ChainOrchestrator,
    printer: tokio::task::JoinHandle<()>,
    extract_root: PathBuf,
    tunnel_mode: TunnelMode,
    resolved_listen: &ResolvedListen,
) -> Result<(), CliError> {
    let speedometer = Speedometer::new();
    let (server, exit_addr) = match bind_local_proxy(
        &orchestrator,
        tunnel_mode,
        resolved_listen,
        speedometer.clone(),
    )
    .await
    {
        Ok(bound) => bound,
        Err(error) => {
            disconnect_and_cleanup(
                orchestrator,
                printer,
                &extract_root,
                "after proxy startup failure",
            )
            .await;
            return Err(error);
        }
    };
    let local_addr = server.local_addr();
    let lan_note = if matches!(resolved_listen, ResolvedListen::Lan(_)) {
        " (LAN sharing enabled: any LAN host can use this proxy without authentication)"
    } else {
        ""
    };
    println!("local proxy listening on {local_addr} forwarding to {exit_addr}{lan_note}");

    let (proxy_shutdown_tx, proxy_shutdown_rx) = watch::channel(false);
    let mut proxy_task = tokio::spawn(server.run(proxy_shutdown_rx));
    let telemetry_task = tokio::spawn(print_speedometer(speedometer));

    let (signal_result, early_proxy_result) = wait_for_shutdown(&mut proxy_task).await;

    // Stop accepting and relaying user traffic before tearing the
    // chain down: plugins must not be stopped under a live proxy. If
    // the proxy already ended on its own, its outcome is the result.
    let proxy_result = match early_proxy_result {
        Some(result) => result,
        None => shutdown_proxy(proxy_shutdown_tx, proxy_task).await,
    };
    telemetry_task.abort();
    await_aborted(telemetry_task).await;

    let disconnect_result = orchestrator.disconnect().await;
    printer.abort();
    await_aborted(printer).await;
    cleanup_dir(&extract_root);

    first_teardown_error([
        signal_result.map_err(|source| CliError::CtrlC { source }),
        proxy_result,
        disconnect_result.map_err(CliError::from),
    ])?;
    println!("disconnected");
    Ok(())
}

/// Verifies every bundle before anything is extracted, so a rejected
/// bundle leaves no extracted files behind.
///
/// # Errors
///
/// Returns [`CliError::Verify`] for the first bundle the trust store
/// rejects.
fn verify_plugins(
    trust_store: &TrustStore,
    plugin_paths: &[PathBuf],
) -> Result<Vec<VerifiedPlugin>, CliError> {
    let mut verified_plugins = Vec::with_capacity(plugin_paths.len());
    for plugin_path in plugin_paths {
        let verified = trust_store.verify_path(plugin_path)?;
        println!(
            "verified {} (id {})",
            plugin_path.display(),
            verified.manifest.id
        );
        verified_plugins.push(verified);
    }
    Ok(verified_plugins)
}

/// Waits for Ctrl+C or for the proxy task to end on its own, whichever
/// comes first.
///
/// Watching the proxy matters: if the listener dies on its own (its
/// only error path is an accept failure), user traffic would otherwise
/// blackhole silently until Ctrl+C. A clean early exit is also abnormal
/// here because nobody has sent the shutdown signal yet.
///
/// Returns the Ctrl+C result (`Ok(())` when the proxy ended first, so
/// teardown follows the same path) alongside the early proxy outcome,
/// if any.
async fn wait_for_shutdown(
    proxy_task: &mut tokio::task::JoinHandle<Result<(), corsax_net::ProxyError>>,
) -> (io::Result<()>, Option<Result<(), CliError>>) {
    let mut early_proxy_result: Option<Result<(), CliError>> = None;
    let signal_result = tokio::select! {
        // Biased so a Ctrl+C racing a simultaneous clean proxy exit
        // wins as a user-requested shutdown instead of surfacing as a
        // spurious unexpected exit; the finished task is still
        // awaited during teardown.
        biased;
        result = tokio::signal::ctrl_c() => result,
        outcome = &mut *proxy_task => {
            early_proxy_result = Some(match outcome {
                Ok(Ok(())) => Err(CliError::ProxyExited),
                Ok(Err(error)) => Err(error.into()),
                Err(source) => Err(CliError::ProxyTask { source }),
            });
            Ok(())
        }
    };
    (signal_result, early_proxy_result)
}

/// Binds the local proxy forwarding to the orchestrator's exit hop.
///
/// The exit hop is the active local endpoint the orchestrator reports
/// after `connect`; user traffic accepted by the proxy is relayed to it
/// and metered into `speedometer`.
///
/// # Errors
///
/// Returns [`CliError::MissingExitListenAddr`] when the orchestrator
/// reports no exit endpoint, or the proxy bind error.
async fn bind_local_proxy(
    orchestrator: &ChainOrchestrator,
    tunnel_mode: TunnelMode,
    resolved_listen: &ResolvedListen,
    speedometer: Speedometer,
) -> Result<(LocalProxyServer, SocketAddr), CliError> {
    let exit_addr = orchestrator
        .exit_listen_addr()
        .ok_or(CliError::MissingExitListenAddr)?;
    let mut config = LocalProxyConfig::new(tunnel_mode, exit_addr);
    match *resolved_listen {
        ResolvedListen::Loopback(port) => {
            config.listen_port = port;
        }
        ResolvedListen::Lan(port) => apply_lan_share(&mut config, port),
    }
    let server = LocalProxyServer::bind_with_speedometer(config, speedometer).await?;
    Ok((server, exit_addr))
}

/// Resolves `--config` and `--hop-config` arguments into one params
/// value per hop.
///
/// `--config` files apply positionally (first to hop 0, second to hop 1,
/// and so on); `--hop-config INDEX=PATH` files apply to the named
/// zero-based hop. A hop targeted by both forms, or twice by either, is
/// an error, as is an index beyond `hop_count`. Hops with no config keep
/// the empty-object default.
///
/// # Errors
///
/// Returns [`CliError::HopIndexOutOfRange`] for an index beyond the
/// chain, [`CliError::DuplicateHopConfig`] when a hop is targeted twice,
/// [`CliError::InvalidHopConfigSpec`] for a malformed `--hop-config`
/// argument, or the read/parse error for an unreadable or invalid file.
fn load_hop_params(
    config_paths: &[PathBuf],
    hop_config_specs: &[String],
    hop_count: usize,
) -> Result<Vec<serde_json::Value>, CliError> {
    let mut slots: Vec<Option<serde_json::Value>> = vec![None; hop_count];
    let mut sources: Vec<Option<String>> = vec![None; hop_count];

    for (index, path) in config_paths.iter().enumerate() {
        check_hop_index(index, hop_count)?;
        let source = format!("--config {}", path.display());
        check_unassigned(&sources, index, &source)?;
        let params = read_hop_config(path)?;
        assign_hop_param(&mut slots, &mut sources, index, params, source);
    }
    for spec in hop_config_specs {
        let (index, path) = parse_hop_config_spec(spec)?;
        check_hop_index(index, hop_count)?;
        let source = format!("--hop-config {spec}");
        check_unassigned(&sources, index, &source)?;
        let params = read_hop_config(&path)?;
        assign_hop_param(&mut slots, &mut sources, index, params, source);
    }

    Ok(slots
        .into_iter()
        .map(|slot| slot.unwrap_or_else(|| serde_json::json!({})))
        .collect())
}

/// Returns [`CliError::HopIndexOutOfRange`] when `index` names no hop.
///
/// # Errors
///
/// Returns the error described above.
fn check_hop_index(index: usize, hop_count: usize) -> Result<(), CliError> {
    if index >= hop_count {
        return Err(CliError::HopIndexOutOfRange { index, hop_count });
    }
    Ok(())
}

/// Returns [`CliError::DuplicateHopConfig`] when `sources[index]` is set.
///
/// # Errors
///
/// Returns the error described above.
fn check_unassigned(
    sources: &[Option<String>],
    index: usize,
    source: &str,
) -> Result<(), CliError> {
    if let Some(first) = &sources[index] {
        return Err(CliError::DuplicateHopConfig {
            index,
            first: first.clone(),
            second: source.to_owned(),
        });
    }
    Ok(())
}

/// Stores `params` for `index`, recording `source` for duplicate reports.
fn assign_hop_param(
    slots: &mut [Option<serde_json::Value>],
    sources: &mut [Option<String>],
    index: usize,
    params: serde_json::Value,
    source: String,
) {
    slots[index] = Some(params);
    sources[index] = Some(source);
}

/// Splits a `--hop-config` argument into its hop index and config path.
///
/// # Errors
///
/// Returns [`CliError::InvalidHopConfigSpec`] when the argument has no
/// `=` separator, a non-numeric index, or an empty path.
fn parse_hop_config_spec(spec: &str) -> Result<(usize, PathBuf), CliError> {
    let invalid = |reason: String| CliError::InvalidHopConfigSpec {
        spec: spec.to_owned(),
        reason,
    };
    let Some((index_text, path_text)) = spec.split_once('=') else {
        return Err(invalid("missing '=' separator".to_owned()));
    };
    let index: usize = index_text
        .trim()
        .parse()
        .map_err(|_| invalid(format!("invalid hop index {index_text:?}")))?;
    let path_text = path_text.trim();
    if path_text.is_empty() {
        return Err(invalid("empty config path".to_owned()));
    }
    Ok((index, PathBuf::from(path_text)))
}

/// Reads and parses one hop config file.
///
/// Any JSON value is accepted: `HopConfig::params` is an unconstrained
/// [`serde_json::Value`] and each plugin validates it against the
/// `config_schema` declared in its own manifest, so the CLI must not
/// invent a narrower contract (such as object-only) that a bundle with
/// a different schema could not satisfy. The read is bounded like the
/// key-file reads elsewhere in this crate, so an oversized config is
/// rejected instead of being loaded whole.
///
/// # Errors
///
/// Returns [`CliError::ReadFile`] when the file cannot be read,
/// [`CliError::HopConfigTooLarge`] when it exceeds
/// [`MAX_HOP_CONFIG_BYTES`], or [`CliError::InvalidHopConfigJson`] when
/// it is not valid JSON.
fn read_hop_config(path: &Path) -> Result<serde_json::Value, CliError> {
    let file = File::open(path).map_err(|source| CliError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let limit = u64::try_from(MAX_HOP_CONFIG_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > MAX_HOP_CONFIG_BYTES {
        return Err(CliError::HopConfigTooLarge {
            path: path.to_path_buf(),
            max_bytes: MAX_HOP_CONFIG_BYTES,
            actual_bytes: bytes.len(),
        });
    }
    serde_json::from_slice(&bytes).map_err(|source| CliError::InvalidHopConfigJson {
        path: path.to_path_buf(),
        source,
    })
}

/// Listen endpoint resolved from `--listen` / `--lan-port`.
///
/// The variant carries the single authoritative port (`0` asks the OS
/// for an ephemeral port), so loopback and LAN settings can never
/// disagree about which port the one listener binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedListen {
    /// Loopback-only listener on this port.
    Loopback(u16),
    /// LAN-shared listener on the wildcard address and this port.
    Lan(u16),
}

/// Resolves `--listen` and `--lan-port` into listener settings.
///
/// Neither flag means an ephemeral loopback listener. A loopback
/// `--listen` pins the loopback port; a wildcard `--listen` or any
/// `--lan-port` enables LAN sharing on that port. The two flag forms
/// cannot be combined because the proxy has a single listener, and a
/// specific non-loopback `--listen` address is rejected rather than
/// silently rebound to loopback or wildcard (the only addresses
/// `corsax_net` binds).
///
/// # Errors
///
/// Returns [`CliError::ConflictingListenOptions`] when both flags are
/// given, or [`CliError::UnsupportedListenAddr`] for an address that is
/// neither `127.0.0.1` nor `0.0.0.0`.
fn resolve_listen(
    listen: Option<SocketAddr>,
    lan_port: Option<u16>,
) -> Result<ResolvedListen, CliError> {
    match (listen, lan_port) {
        (Some(_), Some(_)) => Err(CliError::ConflictingListenOptions),
        (Some(addr), None) if addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) => {
            Ok(ResolvedListen::Loopback(addr.port()))
        }
        (Some(addr), None) if addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) => {
            Ok(ResolvedListen::Lan(addr.port()))
        }
        (Some(addr), None) => Err(CliError::UnsupportedListenAddr { addr }),
        (None, Some(port)) => Ok(ResolvedListen::Lan(port)),
        (None, None) => Ok(ResolvedListen::Loopback(0)),
    }
}

/// Applies LAN sharing on `port` to a proxy config.
///
/// Setting both ports to the same value keeps the bind address
/// unambiguous even when `port` is 0 (ephemeral): `corsax-net` falls
/// back to `listen_port` when the LAN port is 0, and both are 0 here.
fn apply_lan_share(config: &mut LocalProxyConfig, port: u16) {
    config.listen_port = port;
    config.lan_share = lan_share_config(port);
}

/// Builds an enabled [`LanShareConfig`] for `port`.
#[must_use]
fn lan_share_config(port: u16) -> LanShareConfig {
    let mut config = LanShareConfig::default();
    config.enabled = true;
    config.listen_port = port;
    config
}

/// TUN-mode settings resolved from the `--mode tun` flags.
///
/// Fields the user did not give stay `None` here and fall back to the
/// defaults of the daemon setup config when it is built (Unix), so the
/// CLI never keeps a second copy of those defaults in sync. Only the
/// socket path is defaulted during resolution, because it selects
/// where to connect rather than what to ask the daemon for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TunOptions {
    /// `corsax-netd` socket path (`--netd-socket` or its default).
    netd_socket: PathBuf,
    /// Explicit TUN interface name, if given.
    interface_name: Option<String>,
    /// Explicit TUN IPv4 address and prefix length, if given.
    tun_cidr: Option<(Ipv4Addr, u8)>,
    /// Explicit routing mark, if given.
    fwmark: Option<u32>,
    /// Bypass CIDRs, in argument order.
    bypass_cidrs: Vec<String>,
    /// Explicit resolver config from `--dns-config`, already loaded
    /// and validated during resolution, when given.
    dns_config: Option<DnsConfig>,
}

/// How `up` exposes the connected chain, after mode/listener/TUN
/// validation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedUp {
    /// A local proxy listener in the given tunnel mode.
    Proxy {
        /// Listener tunnel mode matching the `--mode` selection.
        tunnel_mode: TunnelMode,
        /// Resolved listen endpoint.
        listen: ResolvedListen,
    },
    /// A TUN device opened through `corsax-netd`.
    Tun {
        /// Resolved TUN settings. Boxed because the settings (a full
        /// `DnsConfig` among them) dwarf the proxy variant.
        options: Box<TunOptions>,
        /// LAN sharing port, when `--lan-port` was explicitly given:
        /// in TUN mode that port also gets a LAN proxy listener, which
        /// is the only listener shape `corsax-net` supports alongside
        /// a TUN (`TunnelMode::Tun` without LAN sharing has none, and
        /// `--listen` is therefore rejected in this mode).
        lan_port: Option<u16>,
        /// Fully built and validated daemon setup config. Built during
        /// resolution (Unix) so an invalid TUN configuration fails
        /// before any bundle is verified or plugin started.
        #[cfg(unix)]
        setup: TunSetupConfig,
    },
}

/// The mode/listener/TUN flags of `up`, grouped by name so every
/// resolution call site spells out which flag each value belongs to
/// instead of passing eight positional `Option`s.
#[derive(Debug, Default)]
struct ModeFlags {
    /// Requested mode (`--mode`).
    mode: UpMode,
    /// Local proxy listener address (`--listen`), if given.
    listen: Option<SocketAddr>,
    /// LAN sharing port (`--lan-port`), if given.
    lan_port: Option<u16>,
    /// Explicit `corsax-netd` socket path (`--netd-socket`), if given.
    netd_socket: Option<PathBuf>,
    /// Explicit TUN interface name (`--tun-name`), if given.
    tun_name: Option<String>,
    /// Explicit TUN IPv4 CIDR text (`--tun-cidr`), if given.
    tun_cidr: Option<String>,
    /// Explicit routing mark (`--fwmark`), if given.
    fwmark: Option<u32>,
    /// Bypass CIDRs (`--bypass-cidr`), in argument order.
    bypass_cidr: Vec<String>,
    /// DNS config file (`--dns-config`), if given.
    dns_config: Option<PathBuf>,
}

/// Resolves `--mode`, `--listen`/`--lan-port`, and the TUN-only flags
/// into the settings `up` runs with.
///
/// Every check here is portable and runs before bundle verification:
///
/// - `--mode tun` rejects `--listen` loudly (TUN mode has no local
///   listener of its own; `--lan-port` is its supported LAN-sharing
///   listener), and validates the TUN CIDR text and a non-zero
///   `--fwmark`. On Unix the remaining TUN rules (interface name,
///   bypass CIDRs, address usability, ...) are checked by building
///   and validating the daemon setup config (`build_tun_setup_config`).
/// - The proxy modes reject every explicitly given TUN-only flag
///   (`--netd-socket`, `--tun-name`, `--tun-cidr`, `--fwmark`,
///   `--bypass-cidr`) instead of silently ignoring it, then resolve
///   the listen endpoint exactly as before this mode existed.
///
/// # Errors
///
/// Returns [`CliError::ListenWithTunMode`] for `--listen` with
/// `--mode tun`, [`CliError::TunFlagWithNonTunMode`] for a TUN-only
/// flag outside TUN mode, [`CliError::InvalidTunCidr`] or
/// [`CliError::ZeroFwmark`] for malformed TUN values, the
/// listen-option errors from [`resolve_listen`], or (Unix) the
/// TUN setup validation error.
fn resolve_up_options(flags: ModeFlags) -> Result<ResolvedUp, CliError> {
    let ModeFlags {
        mode,
        listen,
        lan_port,
        netd_socket,
        tun_name,
        tun_cidr,
        fwmark,
        bypass_cidr: bypass_cidrs,
        dns_config,
    } = flags;
    match mode {
        UpMode::Tun => {
            if listen.is_some() {
                return Err(CliError::ListenWithTunMode);
            }
            if fwmark == Some(0) {
                return Err(CliError::ZeroFwmark);
            }
            let tun_cidr = tun_cidr.as_deref().map(parse_tun_cidr).transpose()?;
            // Fail fast: a `--dns-config` that cannot be read, parsed,
            // or applied over the tunnelled path is rejected here,
            // before any bundle is verified or plugin started.
            let dns_config = dns_config.as_deref().map(load_dns_config).transpose()?;
            let options = TunOptions {
                netd_socket: netd_socket.unwrap_or_else(default_netd_socket_path),
                interface_name: tun_name,
                tun_cidr,
                fwmark,
                bypass_cidrs,
                dns_config,
            };
            #[cfg(unix)]
            let setup = build_tun_setup_config(&options)?;
            #[cfg(unix)]
            return Ok(ResolvedUp::Tun {
                options: Box::new(options),
                lan_port,
                setup,
            });
            #[cfg(not(unix))]
            return Ok(ResolvedUp::Tun {
                options: Box::new(options),
                lan_port,
            });
        }
        UpMode::LocalProxy | UpMode::SystemProxy => {
            let misuse = |flag: &'static str| CliError::TunFlagWithNonTunMode { flag, mode };
            if netd_socket.is_some() {
                return Err(misuse("--netd-socket"));
            }
            if tun_name.is_some() {
                return Err(misuse("--tun-name"));
            }
            if tun_cidr.is_some() {
                return Err(misuse("--tun-cidr"));
            }
            if fwmark.is_some() {
                return Err(misuse("--fwmark"));
            }
            if !bypass_cidrs.is_empty() {
                return Err(misuse("--bypass-cidr"));
            }
            if dns_config.is_some() {
                return Err(misuse("--dns-config"));
            }
            let tunnel_mode = match mode {
                UpMode::LocalProxy => TunnelMode::LocalProxy,
                UpMode::SystemProxy => TunnelMode::SystemProxy,
                // Handled by the TUN arm above; this match only exists
                // to keep `mode` exhaustive without a panic path.
                UpMode::Tun => TunnelMode::Tun,
            };
            Ok(ResolvedUp::Proxy {
                tunnel_mode,
                listen: resolve_listen(listen, lan_port)?,
            })
        }
    }
}

/// Parses one `--tun-cidr` argument as an IPv4 `ADDR/PREFIX` value.
///
/// # Errors
///
/// Returns [`CliError::InvalidTunCidr`] when the `/` separator is
/// missing or repeated, the address is not an IPv4 address, or the
/// prefix length is not a number in `0..=32`. Whether the address is
/// usable on a TUN interface is left to the setup validation, which
/// also runs before verification.
fn parse_tun_cidr(spec: &str) -> Result<(Ipv4Addr, u8), CliError> {
    let invalid = |reason: String| CliError::InvalidTunCidr {
        spec: spec.to_owned(),
        reason,
    };
    let Some((addr_text, prefix_text)) = spec.split_once('/') else {
        return Err(invalid("missing '/' separator".to_owned()));
    };
    if prefix_text.contains('/') {
        return Err(invalid("more than one '/' separator".to_owned()));
    }
    let addr: Ipv4Addr = addr_text
        .trim()
        .parse()
        .map_err(|_| invalid(format!("invalid IPv4 address {addr_text:?}")))?;
    let prefix_len: u8 = prefix_text
        .trim()
        .parse()
        .map_err(|_| invalid(format!("invalid prefix length {prefix_text:?}")))?;
    if prefix_len > 32 {
        return Err(invalid(format!("prefix length {prefix_len} exceeds 32")));
    }
    Ok((addr, prefix_len))
}

/// Parses a `--fwmark` value: decimal, or hex with a `0x`/`0X` prefix
/// (the notation marks are usually written in, e.g. `0xCA05`).
///
/// This is the clap `value_parser` for `--fwmark`; returning the error
/// as a `String` is clap's required shape for value parsers.
///
/// # Errors
///
/// Returns a description of why the value is not a `u32`.
fn parse_fwmark(text: &str) -> Result<u32, String> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex fwmark {text:?} (expected e.g. 0xCA05)"))
    } else {
        text.parse()
            .map_err(|_| format!("invalid fwmark {text:?} (expected e.g. 51717 or 0xCA05)"))
    }
}

/// Loads and validates one `--dns-config` file.
///
/// The read is bounded like the hop-config reads, the JSON must be a
/// [`DnsConfig`], and the result must be applicable over the
/// `SOCKS5`-tunnelled path TUN mode always selects (see
/// [`validate_dns_config`]). All of this runs during option
/// resolution, before any bundle is verified.
///
/// # Errors
///
/// Returns [`CliError::ReadFile`] when the file cannot be read,
/// [`CliError::DnsConfigTooLarge`] when it exceeds
/// [`MAX_DNS_CONFIG_BYTES`], [`CliError::InvalidDnsConfigJson`] when
/// it is not a valid `DnsConfig`, or [`CliError::InvalidDnsConfig`]
/// when the daemon could not apply it.
fn load_dns_config(path: &Path) -> Result<DnsConfig, CliError> {
    let file = File::open(path).map_err(|source| CliError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let limit = u64::try_from(MAX_DNS_CONFIG_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > MAX_DNS_CONFIG_BYTES {
        return Err(CliError::DnsConfigTooLarge {
            path: path.to_path_buf(),
            max_bytes: MAX_DNS_CONFIG_BYTES,
            actual_bytes: bytes.len(),
        });
    }
    let config: DnsConfig =
        serde_json::from_slice(&bytes).map_err(|source| CliError::InvalidDnsConfigJson {
            path: path.to_path_buf(),
            source,
        })?;
    validate_dns_config(path, &config)?;
    Ok(config)
}

/// Checks one loaded DNS config against the rules the daemon applies
/// on `SetDns`, using the same validator the DNS server binds with.
///
/// TUN mode always applies the config over `Socks5(exit)`, so `DoQ`
/// is rejected up front with a TUN-specific reason (the shared
/// validator would name only the placeholder proxy address used for
/// the check). The remaining rules — no `System` mode, at least one
/// usable server after IPv6 filtering, a parseable endpoint — come
/// from [`corsax_dns::DnsRoutingState::validate`] so the CLI cannot
/// drift from what `corsax-netd` would accept.
///
/// # Errors
///
/// Returns [`CliError::InvalidDnsConfig`] describing the rejection.
fn validate_dns_config(path: &Path, config: &DnsConfig) -> Result<(), CliError> {
    let invalid = |reason: String| CliError::InvalidDnsConfig {
        path: path.to_path_buf(),
        reason,
    };
    if matches!(config.mode, DnsMode::DoQ) {
        return Err(invalid(
            "DNS mode doq cannot be tunnelled through SOCKS5 in --mode tun; choose plain, doh, or dot"
                .to_owned(),
        ));
    }
    let state = corsax_dns::DnsRoutingState::new(
        config.clone(),
        corsax_dns::DnsUpstreamPath::Socks5(SocketAddr::from(([127, 0, 0, 1], 1080))),
    );
    state.validate().map_err(|error| invalid(error.to_string()))
}

/// Builds the `corsax-netd` setup config from the resolved TUN options
/// and validates it.
///
/// Unset fields keep the defaults of [`TunSetupConfig::default`];
/// validation then applies every daemon rule (interface-name safety,
/// usable unicast address, MTU/range checks on the defaults, non-zero
/// `fwmark`, bypass CIDR syntax/duplicates/limits) in one place, so
/// the CLI cannot drift from what the daemon would accept.
///
/// # Errors
///
/// Returns [`CliError::Netd`] wrapping the validation failure.
#[cfg(unix)]
fn build_tun_setup_config(options: &TunOptions) -> Result<TunSetupConfig, CliError> {
    let mut config = TunSetupConfig::default();
    if let Some(interface_name) = &options.interface_name {
        config.interface_name.clone_from(interface_name);
    }
    if let Some((ipv4_addr, prefix_len)) = options.tun_cidr {
        config.ipv4_addr = ipv4_addr;
        config.prefix_len = prefix_len;
    }
    if let Some(fwmark) = options.fwmark {
        config.fwmark = fwmark;
    }
    config.bypass_ipv4_cidrs.clone_from(&options.bypass_cidrs);
    config.validate()?;
    Ok(config)
}

/// Disconnects the chain and stops the event printer and extraction
/// cleanup, warning (never failing) when the disconnect itself fails:
/// callers use this while already handling a startup failure whose
/// error is the one being returned.
async fn disconnect_and_cleanup(
    mut orchestrator: ChainOrchestrator,
    printer: tokio::task::JoinHandle<()>,
    extract_root: &Path,
    context: &str,
) {
    if let Err(disconnect_error) = orchestrator.disconnect().await {
        eprintln!("warning: failed to disconnect chain {context}: {disconnect_error}");
    }
    printer.abort();
    await_aborted(printer).await;
    cleanup_dir(extract_root);
}

/// Prints one speedometer snapshot per [`SPEEDOMETER_INTERVAL`] until aborted.
async fn print_speedometer(speedometer: Speedometer) {
    loop {
        tokio::time::sleep(SPEEDOMETER_INTERVAL).await;
        println!("{}", format_telemetry(&speedometer.snapshot()));
    }
}

/// Picks the first teardown failure, reporting any others on stderr.
///
/// Teardown steps always all run (data-plane shutdown, telemetry stop,
/// chain disconnect); this keeps their error reporting lossless
/// instead of dropping every failure after the first `?`.
///
/// # Errors
///
/// Returns the first of the given results that failed, if any.
fn first_teardown_error(
    results: impl IntoIterator<Item = Result<(), CliError>>,
) -> Result<(), CliError> {
    let mut errors = results.into_iter().filter_map(Result::err);
    match errors.next() {
        None => Ok(()),
        Some(first) => {
            for additional in errors {
                eprintln!("additional teardown error: {additional}");
            }
            Err(first)
        }
    }
}

/// Requests proxy shutdown and awaits its run task.
///
/// # Errors
///
/// Returns the proxy error when accepting failed, or
/// [`CliError::ProxyTask`] when the proxy task itself failed to join.
async fn shutdown_proxy(
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), corsax_net::ProxyError>>,
) -> Result<(), CliError> {
    // A send failure means the receiver is gone because the proxy
    // already stopped; the task outcome awaited below is authoritative.
    if let Err(error) = shutdown_tx.send(true) {
        eprintln!("warning: local proxy already stopped: {error}");
    }
    match task.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.into()),
        Err(source) => Err(CliError::ProxyTask { source }),
    }
}

/// Binds the LAN-sharing listener TUN mode supports, when requested.
///
/// An explicit `--lan-port` is the one listener TUN mode allows:
/// `TunnelMode::Tun` with LAN sharing enabled, forwarding LAN clients
/// straight to the exit hop alongside the TUN data plane. Without
/// `--lan-port` there is no listener at all.
///
/// # Errors
///
/// Returns the proxy bind error when the LAN listener cannot bind.
#[cfg(unix)]
async fn bind_tun_lan_server(
    lan_port: Option<u16>,
    exit_addr: SocketAddr,
    speedometer: &Speedometer,
) -> Result<Option<LocalProxyServer>, CliError> {
    let Some(port) = lan_port else {
        return Ok(None);
    };
    let mut config = LocalProxyConfig::new(TunnelMode::Tun, exit_addr);
    apply_lan_share(&mut config, port);
    let server = LocalProxyServer::bind_with_speedometer(config, speedometer.clone()).await?;
    Ok(Some(server))
}

/// Run task of a [`LocalProxyServer`] LAN listener in TUN mode.
#[cfg(unix)]
type LanProxyTask = tokio::task::JoinHandle<Result<(), corsax_net::ProxyError>>;

/// Spawns a bound LAN proxy listener's run task, returning its
/// shutdown sender and task handle together (both `None` when TUN
/// mode bound no listener, so the pair can never disagree).
#[cfg(unix)]
fn spawn_lan_proxy(
    server: Option<LocalProxyServer>,
) -> (Option<watch::Sender<bool>>, Option<LanProxyTask>) {
    match server {
        Some(server) => {
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            (
                Some(shutdown_tx),
                Some(tokio::spawn(server.run(shutdown_rx))),
            )
        }
        None => (None, None),
    }
}

/// Builds the TUN forwarder on `tun_fd` and binds the optional LAN
/// listener, as one startup step.
///
/// A LAN bind failure drops the forwarder before returning, keeping
/// the stop-the-data-plane-before-close ordering the caller's
/// rollback relies on (the descriptor is released before the TUN is
/// closed daemon-side).
///
/// # Errors
///
/// Returns the TUN construction error, or the LAN bind error.
#[cfg(unix)]
async fn start_tun_data_plane(
    tun_fd: OwnedFd,
    tun_config: corsax_net::TunConfig,
    speedometer: &Speedometer,
    lan_port: Option<u16>,
    exit_addr: SocketAddr,
) -> Result<(TunForwarder, Option<LocalProxyServer>), CliError> {
    let forwarder =
        TunForwarder::from_owned_fd_with_speedometer(tun_fd, tun_config, speedometer.clone())?;
    let lan_server = match bind_tun_lan_server(lan_port, exit_addr, speedometer).await {
        Ok(server) => server,
        Err(error) => {
            drop(forwarder);
            return Err(error);
        }
    };
    Ok((forwarder, lan_server))
}

/// Runs the connected chain behind a TUN device until Ctrl+C or a
/// data-plane task failure.
///
/// Lifecycle, after [`ChainOrchestrator::connect`]: read the exit
/// hop's listen address, connect to `corsax-netd` and open the TUN
/// (the blocking client runs via `spawn_blocking`), then start the
/// [`TunForwarder`] on the passed descriptor pointing at the exit
/// hop. An explicit `--lan-port` additionally binds the LAN-sharing
/// listener `corsax-net` supports in TUN mode. When `corsax-netd`
/// hosts DNS, a `Status` query and a `SetDns` switching the hosted
/// server to the exit hop's `SOCKS5` path (the `--dns-config` config
/// when given, otherwise the daemon's active one) precede the TUN
/// open — `Direct` sockets are fwmark-stamped to bypass the tunnel
/// once it is live, so switching afterwards would leak — and the
/// daemon reverts the path itself when the TUN closes. A
/// `--dns-config` against a daemon without hosting fails startup
/// cleanly before any TUN exists. Any failure after the
/// chain connected rolls back in reverse order (close the TUN if it
/// was opened, then disconnect the chain) via [`rollback_tun_start`].
/// Shutdown stops the TUN forwarder first, then the LAN listener,
/// closes the TUN (best-effort), and disconnects the chain last, so
/// plugins are never stopped under live traffic.
///
/// # Socket protection (deferred)
///
/// `corsax_plugin_sdk::PluginRequest::ProtectSocket` is a
/// Host-to-plugin request (the Android `VpnService` shape, carrying a
/// raw descriptor in the plugin process's own table), and
/// `ChainOrchestrator::protect_socket` now forwards it to a running
/// hop. That still cannot drive `NetdClient::protect_socket` from
/// here: the daemon stamps the descriptor the *Host* passes via
/// `SCM_RIGHTS`, this CLI never owns a plugin's egress socket (and
/// has no `SCM_RIGHTS` channel from the plugin's stdio transport to
/// receive one), and the TUN forwarder creates its upstream SOCKS5
/// connections internally. Wiring daemon-side protection therefore
/// waits on a transport seam (`SCM_RIGHTS` from plugin to Host, or
/// host-owned upstream sockets) plus an SDK notification a plugin
/// could emit to request it — neither exists today.
///
/// Until then this is safe for the CLI's *own* upstreams: the exit hop
/// is the loopback endpoint the orchestrator reports (the allocated
/// address, or the plugin's validated loopback `Ready` address), and loopback
/// traffic follows the local routing table rather than the TUN, so it
/// cannot loop back into the device. It does *not* cover the exit
/// plugin's own egress sockets (e.g. a `WireGuard` server endpoint),
/// which are neither loopback nor CLI-owned: once `open_tun` installs
/// the default route via the TUN, that traffic enters the TUN (and
/// UDP is dropped by the forwarder) unless the user bypasses the exit
/// server's address with `--bypass-cidr <server>/32`. Real plugins
/// therefore need that bypass — or the future protection seam — to
/// keep working in TUN mode; the startup banner warns about this.
///
/// # Errors
///
/// Returns the `corsax-netd`/TUN startup error after rollback, the
/// Ctrl+C listener error, the early data-plane task error, or the
/// orchestrator disconnect error, whichever teardown fails first.
#[cfg(unix)]
async fn run_tun_mode(
    mut orchestrator: ChainOrchestrator,
    printer: tokio::task::JoinHandle<()>,
    extract_root: PathBuf,
    setup: TunSetupConfig,
    netd_socket: PathBuf,
    lan_port: Option<u16>,
    dns_config: Option<DnsConfig>,
) -> Result<(), CliError> {
    let Some(exit_addr) = orchestrator.exit_listen_addr() else {
        return Err(rollback_tun_start(
            orchestrator,
            printer,
            &extract_root,
            None,
            CliError::MissingExitListenAddr,
        )
        .await);
    };
    let tun_config = setup.tun_config(exit_addr);
    let interface_line = format!("{} ({})", setup.interface_name, setup.ipv4_cidr());

    // The blocking task owns the client until hosted DNS is switched
    // (when netd reports hosting) and the TUN is open; on a failure
    // it has already rolled its own half back (explicit DNS revert
    // when the open fails, nothing to close before the open), so
    // `None` here is correct — there is no client left to hand to
    // the rollback.
    let opened = match connect_netd_and_open_tun(&netd_socket, setup, exit_addr, dns_config).await {
        Ok(opened) => opened,
        Err(error) => {
            return Err(
                rollback_tun_start(orchestrator, printer, &extract_root, None, error).await,
            );
        }
    };
    let NetdTunOpened {
        client: netd_client,
        fd: tun_fd,
        dns_listen,
    } = opened;

    let speedometer = Speedometer::new();
    let (forwarder, lan_server) =
        match start_tun_data_plane(tun_fd, tun_config, &speedometer, lan_port, exit_addr).await {
            Ok(started) => started,
            Err(error) => {
                return Err(rollback_tun_start(
                    orchestrator,
                    printer,
                    &extract_root,
                    Some(netd_client),
                    error,
                )
                .await);
            }
        };
    let lan_addr = lan_server.as_ref().map(LocalProxyServer::local_addr);

    let (tun_shutdown_tx, tun_shutdown_rx) = watch::channel(false);
    let mut tun_task = tokio::spawn(forwarder.run(tun_shutdown_rx));
    let (lan_shutdown_tx, mut lan_task) = spawn_lan_proxy(lan_server);

    print_tun_banner(
        &interface_line,
        &netd_socket,
        exit_addr,
        dns_listen,
        lan_addr,
    );

    let telemetry_task = tokio::spawn(print_speedometer(speedometer));
    let outcome = wait_for_tun_shutdown(&mut tun_task, &mut lan_task).await;

    let (signal_result, tun_result, lan_result) = shutdown_tun_tasks(
        outcome,
        tun_shutdown_tx,
        tun_task,
        lan_task,
        lan_shutdown_tx,
        telemetry_task,
    )
    .await;

    close_netd_best_effort(netd_client).await;
    let disconnect_result = orchestrator.disconnect().await;
    printer.abort();
    await_aborted(printer).await;
    cleanup_dir(&extract_root);

    first_teardown_error([
        signal_result.map_err(|source| CliError::CtrlC { source }),
        tun_result,
        lan_result,
        disconnect_result.map_err(CliError::from),
    ])?;
    println!("disconnected");
    Ok(())
}

/// Prints the TUN-mode startup banner: the forwarding line, the
/// hosted-DNS line when netd switched DNS, the socket-protection
/// warning, and the LAN listener line when one was bound.
#[cfg(unix)]
fn print_tun_banner(
    interface_line: &str,
    netd_socket: &Path,
    exit_addr: SocketAddr,
    dns_listen: Option<SocketAddr>,
    lan_addr: Option<SocketAddr>,
) {
    println!(
        "TUN forwarding on {interface_line} via netd {} to exit hop {exit_addr}",
        netd_socket.display()
    );
    if let Some(listen_addr) = dns_listen {
        println!(
            "hosted DNS on {listen_addr} via corsax-netd tunnelled through SOCKS5 {exit_addr}"
        );
    }
    println!(
        "warning: plugin socket protection is not wired yet; if the exit plugin \
         reaches its server over a non-loopback address, bypass it with \
         --bypass-cidr <server>/32 or its traffic will enter the TUN"
    );
    if let Some(lan_addr) = lan_addr {
        println!(
            "local proxy listening on {lan_addr} forwarding to {exit_addr} \
             (LAN sharing enabled: any LAN host can use this proxy without authentication)"
        );
    }
}

/// Stops the TUN-mode data-plane tasks and reports their outcomes.
///
/// The TUN forwarder stops (and is awaited) before the caller closes
/// the device or tears the chain down: no packets may be read from a
/// device that is being destroyed, and plugins must not stop under
/// live traffic. A data plane that already ended on its own
/// contributes its stored outcome instead of a fresh shutdown. The
/// telemetry printer is aborted last, once traffic has stopped.
///
/// Returns the Ctrl+C result plus the TUN and LAN outcomes, in the
/// order `first_teardown_error` should consider them.
#[cfg(unix)]
async fn shutdown_tun_tasks(
    outcome: TunWaitOutcome,
    tun_shutdown_tx: watch::Sender<bool>,
    tun_task: tokio::task::JoinHandle<Result<(), corsax_net::TunError>>,
    lan_task: Option<tokio::task::JoinHandle<Result<(), corsax_net::ProxyError>>>,
    lan_shutdown_tx: Option<watch::Sender<bool>>,
    telemetry_task: tokio::task::JoinHandle<()>,
) -> (io::Result<()>, Result<(), CliError>, Result<(), CliError>) {
    let signal = outcome.signal;
    let tun_result = match outcome.tun {
        Some(result) => result,
        None => shutdown_tun(tun_shutdown_tx, tun_task).await,
    };
    let lan_result = match outcome.lan {
        Some(result) => result,
        None => match (lan_task, lan_shutdown_tx) {
            (Some(task), Some(shutdown_tx)) => shutdown_proxy(shutdown_tx, task).await,
            // No LAN listener was bound, so there is nothing to stop.
            // (A task without its sender cannot occur: they are built
            // together in `spawn_lan_proxy`.)
            _ => Ok(()),
        },
    };
    telemetry_task.abort();
    await_aborted(telemetry_task).await;
    (signal, tun_result, lan_result)
}

/// Hosted-DNS switch applied before `open_tun`, kept inside the
/// startup task so a failed open can put the daemon back exactly as
/// it was found (`SetDns` always carries a full config and path, so
/// the revert needs the snapshot taken before the switch). After a
/// successful open the daemon owns the lifecycle: it reverts the
/// path itself when the TUN is torn down.
#[cfg(unix)]
#[derive(Debug)]
struct NetdDnsApplied {
    /// Address the hosted DNS server listens on, from `Status`.
    listen_addr: SocketAddr,
    /// Hosted-DNS state from before the switch, restored verbatim
    /// when the TUN open fails.
    snapshot: corsax_net::NetdDnsStatus,
}

/// Everything TUN startup needs from `corsax-netd`, returned together
/// so the forwarder, rollback, and teardown paths cannot disagree
/// about which client owns the TUN.
#[cfg(unix)]
#[derive(Debug)]
struct NetdTunOpened {
    /// Client kept for the later `close_tun`.
    client: NetdClient,
    /// TUN descriptor handed over by `open_tun`.
    fd: OwnedFd,
    /// Hosted-DNS listen address, when the daemon reported hosting
    /// (for the startup banner; the daemon reverts the path itself
    /// on `close_tun`).
    dns_listen: Option<SocketAddr>,
}

/// Why the blocking netd startup task failed.
///
/// Kept separate from [`CliError`] so the task's return type stays
/// small; the async wrapper maps it onto the user-facing errors.
#[cfg(unix)]
#[derive(Debug)]
enum NetdOpenError {
    /// The daemon answered (or refused) with a netd error.
    Netd(corsax_net::NetdError),
    /// `--dns-config` was given but the daemon has no hosted DNS.
    DnsHostingDisabled,
    /// The daemon's active config cannot be tunnelled and no
    /// `--dns-config` override was given.
    IncompatibleDaemonDnsConfig,
    /// The daemon already owns an active TUN (another `up` session),
    /// so no hosted-DNS switch may be attempted.
    TunAlreadyActive,
}

#[cfg(unix)]
impl From<corsax_net::NetdError> for NetdOpenError {
    fn from(error: corsax_net::NetdError) -> Self {
        Self::Netd(error)
    }
}

/// Connects to `corsax-netd`, switches hosted DNS to the tunnelled
/// path (when the daemon reports hosting), and only then opens the
/// TUN.
///
/// The ordering is load-bearing and fail-closed at both ends.
/// `open_tun` publishes the TUN and arms the daemon's fwmark hook in
/// the same step; from that moment `Direct` DNS sockets are stamped
/// to bypass the tunnel, so switching to `Socks5` *after* the open
/// would leave a window where hosted queries egress directly past
/// the exit hop. Switching first is safe because the chain (and its
/// exit proxy) is already connected. Symmetrically, teardown does
/// *not* revert explicitly before `close_tun` — that would reopen
/// the same window while routes are still live; the daemon reverts
/// to `Direct` inside its close dispatch, after teardown, with the
/// mark already cleared. A failed `open_tun` after a successful
/// switch is the one case needing an explicit revert, done
/// best-effort in the task before returning: it restores the exact
/// pre-switch snapshot (`config` and upstream path), because the
/// switch is global and may have replaced state another component
/// set.
///
/// `NetdClient` is synchronous, so connect, `status`, `set_dns`,
/// and `open_tun` run as one blocking task instead of stalling an
/// async worker while the daemon answers.
///
/// # Errors
///
/// Returns [`CliError::Netd`] for connect/status/`set_dns`/open
/// failures, [`CliError::DnsHostingDisabled`] when `--dns-config`
/// was given but the daemon hosts no DNS,
/// [`CliError::IncompatibleDaemonDnsConfig`] when the daemon's own
/// active config cannot be tunnelled and no override was given,
/// [`CliError::TunAlreadyActive`] when another session already owns
/// the daemon's TUN, or [`CliError::NetdTask`] when the blocking
/// task itself fails to join.
#[cfg(unix)]
async fn connect_netd_and_open_tun(
    socket_path: &Path,
    setup: TunSetupConfig,
    exit_addr: SocketAddr,
    dns_config: Option<DnsConfig>,
) -> Result<NetdTunOpened, CliError> {
    let socket_path = socket_path.to_path_buf();
    let joined = tokio::task::spawn_blocking(move || {
        let mut client = NetdClient::connect(&socket_path)?;
        let dns_applied = wire_hosted_dns(&mut client, exit_addr, dns_config.as_ref())?;
        let fd = match client.open_tun(&setup) {
            Ok(fd) => fd,
            Err(error) => {
                if let Some(applied) = &dns_applied
                    && let Err(revert_error) = client.set_dns(
                        &applied.snapshot.config,
                        applied.snapshot.upstream_path,
                    )
                {
                    eprintln!(
                        "warning: failed to restore the pre-switch hosted DNS config after failed open_tun: {revert_error}"
                    );
                }
                return Err(NetdOpenError::Netd(error));
            }
        };
        Ok::<NetdTunOpened, NetdOpenError>(NetdTunOpened {
            client,
            fd,
            dns_listen: dns_applied.map(|applied| applied.listen_addr),
        })
    })
    .await;
    match joined {
        Ok(Ok(opened)) => Ok(opened),
        Ok(Err(NetdOpenError::DnsHostingDisabled)) => Err(CliError::DnsHostingDisabled),
        Ok(Err(NetdOpenError::IncompatibleDaemonDnsConfig)) => {
            Err(CliError::IncompatibleDaemonDnsConfig)
        }
        Ok(Err(NetdOpenError::TunAlreadyActive)) => Err(CliError::TunAlreadyActive),
        Ok(Err(NetdOpenError::Netd(error))) => Err(error.into()),
        Err(source) => Err(CliError::NetdTask { source }),
    }
}

/// Switches the hosted DNS server to `Socks5(exit_addr)`, when the
/// daemon reports hosting in `Status`.
///
/// `NetdClient::set_dns` always carries a full config, so the applied
/// config is the caller's `--dns-config` when given and otherwise
/// the daemon's active config from the same `Status` snapshot — the
/// switch then changes only the path, exactly like the daemon's own
/// revert keeps the applied config. Without hosting, a given
/// `user_config` is an error ([`NetdOpenError::DnsHostingDisabled`])
/// and no config is a plain `None`. A daemon config that cannot be
/// tunnelled (only `DoQ` qualifies: it was valid over `Direct` at
/// daemon startup) is rejected explicitly rather than failing
/// opaquely inside `set_dns`; a `--dns-config` override makes the
/// daemon's mode irrelevant because the user's config is validated
/// at load time. A daemon that already reports an active TUN is
/// refused before any `set_dns`: the switch is global, and moving it
/// under a live session would leak that session's DNS.
///
/// # Errors
///
/// Returns [`NetdOpenError`] for a failed status/`set_dns` exchange,
/// for `--dns-config` against a daemon without hosting, for an
/// untunnelable daemon config without an override, or for an
/// already-active TUN.
#[cfg(unix)]
fn wire_hosted_dns(
    client: &mut NetdClient,
    exit_addr: SocketAddr,
    user_config: Option<&DnsConfig>,
) -> Result<Option<NetdDnsApplied>, NetdOpenError> {
    let status = client.status()?;
    let Some(dns_status) = status.dns else {
        return if user_config.is_some() {
            Err(NetdOpenError::DnsHostingDisabled)
        } else {
            Ok(None)
        };
    };
    // A hosted-DNS switch is global (all clients share one server),
    // so it is only safe to move it while no other session owns a
    // TUN: `open_tun` would be refused right after, and the
    // incumbent's queries would then egress past its still-armed
    // fwmark bypass. The daemon additionally refuses a cross-client
    // switch atomically (`dns_in_use`), covering the race where a
    // TUN becomes active between this `Status` and the `SetDns`.
    if status.active {
        return Err(NetdOpenError::TunAlreadyActive);
    }
    if user_config.is_none() && matches!(dns_status.config.mode, DnsMode::DoQ) {
        return Err(NetdOpenError::IncompatibleDaemonDnsConfig);
    }
    let config = user_config
        .cloned()
        .unwrap_or_else(|| dns_status.config.clone());
    client.set_dns(&config, NetdDnsPath::Socks5(exit_addr))?;
    Ok(Some(NetdDnsApplied {
        listen_addr: dns_status.listen_addr,
        snapshot: dns_status,
    }))
}

/// Closes the TUN through `corsax-netd`, logging any failure instead
/// of returning it.
///
/// Deliberately *no* explicit hosted-DNS revert before the close:
/// while the TUN is still live, `Direct` DNS sockets are
/// fwmark-stamped to bypass it, so reverting first would reopen a
/// direct-egress window. The daemon reverts to `Direct` itself
/// inside its close dispatch — after TUN teardown, with the mark
/// cleared, still in the `Closing` state — which is the
/// fail-closed ordering. Teardown stays best-effort: the chain
/// disconnect that follows (and the daemon's own rollback when this
/// connection drops) still applies, and a close failure must not
/// mask the result the caller is already tearing down for.
#[cfg(unix)]
async fn close_netd_best_effort(mut client: NetdClient) {
    let joined = tokio::task::spawn_blocking(move || client.close_tun()).await;
    match joined {
        Ok(Ok(())) => {}
        Ok(Err(error)) => eprintln!("warning: failed to close TUN via corsax-netd: {error}"),
        Err(error) => eprintln!("warning: netd close task failed: {error}"),
    }
}

/// Rolls a failed TUN startup back and returns the original error:
/// closes the TUN when one was opened (the daemon reverts hosted
/// DNS as part of that close), then disconnects the chain and
/// cleans up the event printer and extraction directory.
#[cfg(unix)]
async fn rollback_tun_start(
    orchestrator: ChainOrchestrator,
    printer: tokio::task::JoinHandle<()>,
    extract_root: &Path,
    client: Option<NetdClient>,
    error: CliError,
) -> CliError {
    if let Some(client) = client {
        close_netd_best_effort(client).await;
    }
    disconnect_and_cleanup(
        orchestrator,
        printer,
        extract_root,
        "while rolling back TUN startup",
    )
    .await;
    error
}

/// Outcome of waiting for TUN-mode shutdown: the Ctrl+C result plus
/// the early outcome of whichever data-plane task ended first, so a
/// forwarder/listener failure surfaces immediately instead of waiting
/// for Ctrl+C.
#[cfg(unix)]
struct TunWaitOutcome {
    /// Ctrl+C listener result (`Ok(())` when a task ended first).
    signal: io::Result<()>,
    /// Early TUN forwarder outcome, when it ended first.
    tun: Option<Result<(), CliError>>,
    /// Early LAN listener outcome, when it ended first.
    lan: Option<Result<(), CliError>>,
}

/// Waits for Ctrl+C, the TUN forwarder task, or the LAN listener task,
/// whichever comes first.
///
/// A clean early exit from either task is abnormal (nobody sent a
/// shutdown signal yet) and is reported as an unexpected exit, mirroring
/// the local-proxy supervision.
#[cfg(unix)]
async fn wait_for_tun_shutdown(
    tun_task: &mut tokio::task::JoinHandle<Result<(), corsax_net::TunError>>,
    lan_task: &mut Option<tokio::task::JoinHandle<Result<(), corsax_net::ProxyError>>>,
) -> TunWaitOutcome {
    let mut outcome = TunWaitOutcome {
        signal: Ok(()),
        tun: None,
        lan: None,
    };
    outcome.signal = tokio::select! {
        // Biased so a Ctrl+C racing a simultaneous clean task exit
        // wins as a user-requested shutdown instead of surfacing as a
        // spurious unexpected exit; the finished task is still
        // shut down and awaited during teardown.
        biased;
        result = tokio::signal::ctrl_c() => result,
        joined = &mut *tun_task => {
            outcome.tun = Some(match joined {
                Ok(Ok(())) => Err(CliError::TunExited),
                Ok(Err(error)) => Err(error.into()),
                Err(source) => Err(CliError::TunTask { source }),
            });
            Ok(())
        }
        joined = await_optional_proxy_task(lan_task) => {
            outcome.lan = Some(match joined {
                Ok(Ok(())) => Err(CliError::ProxyExited),
                Ok(Err(error)) => Err(error.into()),
                Err(source) => Err(CliError::ProxyTask { source }),
            });
            Ok(())
        }
    };
    outcome
}

/// Awaits an optional proxy task, or waits forever when there is none
/// (so the TUN shutdown `select!` simply never takes that branch).
#[cfg(unix)]
async fn await_optional_proxy_task(
    task: &mut Option<tokio::task::JoinHandle<Result<(), corsax_net::ProxyError>>>,
) -> Result<Result<(), corsax_net::ProxyError>, tokio::task::JoinError> {
    match task {
        Some(task) => task.await,
        None => std::future::pending().await,
    }
}

/// Requests TUN forwarder shutdown and awaits its run task.
///
/// # Errors
///
/// Returns the TUN error when packet I/O failed, or
/// [`CliError::TunTask`] when the forwarder task itself failed to join.
#[cfg(unix)]
async fn shutdown_tun(
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), corsax_net::TunError>>,
) -> Result<(), CliError> {
    // A send failure means the receiver is gone because the forwarder
    // already stopped; the task outcome awaited below is authoritative.
    if let Err(error) = shutdown_tx.send(true) {
        eprintln!("warning: TUN forwarder already stopped: {error}");
    }
    match task.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.into()),
        Err(source) => Err(CliError::TunTask { source }),
    }
}

/// Prints event-bus events until the bus closes.
async fn print_events(events: &mut broadcast::Receiver<CorsaxEvent>) {
    loop {
        match events.recv().await {
            Ok(event) => println!("{}", format_event(&event)),
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                println!("event bus lagged; skipped {skipped} events");
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

/// Awaits a background task that was aborted on purpose, ignoring its
/// expected cancellation error explicitly.
async fn await_aborted(task: tokio::task::JoinHandle<()>) {
    match task.await {
        Ok(()) => {}
        Err(error) if error.is_cancelled() => {}
        Err(error) => eprintln!("warning: background task failed: {error}"),
    }
}

/// Removes a temporary extraction directory, warning on failure rather
/// than masking the operation's real result.
fn cleanup_dir(path: &Path) {
    match fs::remove_dir_all(path) {
        Ok(()) => {}
        Err(error) => eprintln!("warning: failed to remove {}: {error}", path.display()),
    }
}

/// Builds a trust store trusting exactly the key in `pubkey_path`.
///
/// # Errors
///
/// Returns [`CliError::Verify`] when the key is not a valid Ed25519
/// verifying key, or [`CliError::ReadFile`] when it cannot be read.
fn load_trust_store(pubkey_path: &Path) -> Result<TrustStore, CliError> {
    let mut store = TrustStore::new();
    store.add_trusted_key(read_key(pubkey_path)?)?;
    Ok(store)
}

/// Reads one raw 32-byte key from `path`.
///
/// # Errors
///
/// Returns [`CliError::InvalidKeyFile`] unless the file holds exactly
/// [`KEY_LENGTH`] bytes.
fn read_key(path: &Path) -> Result<[u8; KEY_LENGTH], CliError> {
    // Read at most one byte past the expected length, mirroring the
    // bounded-entry reads in `corsax-core`, so an oversized file is
    // rejected without loading it all into memory.
    let file = File::open(path).map_err(|source| CliError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let mut bytes = Vec::with_capacity(KEY_LENGTH);
    file.take(u64::try_from(KEY_LENGTH + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
    let found = bytes.len();
    let key: [u8; KEY_LENGTH] = bytes
        .try_into()
        .map_err(|_bytes| CliError::InvalidKeyFile {
            path: path.to_path_buf(),
            expected: KEY_LENGTH,
            found,
        })?;
    Ok(key)
}

/// Creates `path` exclusively and writes `bytes` to it, applying the Unix
/// permission `mode` when given.
///
/// # Errors
///
/// Returns [`CliError::WriteFile`] when the file cannot be created or
/// written (including when it already exists).
fn write_new_file(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), CliError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    apply_open_options_mode(&mut options, mode);
    let mut file = options.open(path).map_err(|source| CliError::CreateFile {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(bytes).map_err(|source| CliError::WriteFile {
        path: path.to_path_buf(),
        source,
    })
}

/// Applies an optional Unix permission mode to newly created files.
#[cfg(unix)]
fn apply_open_options_mode(options: &mut OpenOptions, mode: Option<u32>) {
    use std::os::unix::fs::OpenOptionsExt as _;

    if let Some(mode) = mode {
        options.mode(mode);
    }
}

/// Unix permission modes are not expressible portably; ignore them elsewhere.
#[cfg(not(unix))]
fn apply_open_options_mode(_options: &mut OpenOptions, _mode: Option<u32>) {}

/// Applies an optional Unix permission mode to a zip file entry.
#[cfg(unix)]
#[must_use]
fn apply_zip_permissions(options: SimpleFileOptions, mode: Option<u32>) -> SimpleFileOptions {
    match mode {
        Some(mode) => options.unix_permissions(mode),
        None => options,
    }
}

/// Unix permission modes are not expressible portably; ignore them elsewhere.
#[cfg(not(unix))]
#[must_use]
fn apply_zip_permissions(options: SimpleFileOptions, _mode: Option<u32>) -> SimpleFileOptions {
    options
}

/// Builds the `manifest.sig` payload: the signer verifying key followed
/// by its Ed25519 signature over the exact manifest bytes.
#[must_use]
fn signature_blob(signing_key: &SigningKey, manifest_bytes: &[u8]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(KEY_LENGTH + SIGNATURE_LENGTH);
    blob.extend_from_slice(&signing_key.verifying_key().to_bytes());
    blob.extend_from_slice(&signing_key.sign(manifest_bytes).to_bytes());
    blob
}

/// Checks the manifest fields the Host depends on before signing.
///
/// # Errors
///
/// Returns [`CliError::UnsupportedManifestVersion`] for a
/// `manifest_version` other than [`CURRENT_MANIFEST_VERSION`], an
/// empty-field error for a blank `id`/`name`/`version`/`license`/
/// `entrypoint`, or [`CliError::InvalidEntrypoint`] for an unsafe path.
fn validate_manifest(path: &Path, manifest: &PluginManifest) -> Result<(), CliError> {
    if manifest.manifest_version != CURRENT_MANIFEST_VERSION {
        return Err(CliError::UnsupportedManifestVersion {
            path: path.to_path_buf(),
            found: manifest.manifest_version,
            supported: CURRENT_MANIFEST_VERSION,
        });
    }
    let required_fields = [
        ("id", manifest.id.as_str()),
        ("name", manifest.name.as_str()),
        ("version", manifest.version.as_str()),
        ("license", manifest.license.as_str()),
        ("entrypoint", manifest.entrypoint.as_str()),
    ];
    for (field, value) in required_fields {
        if value.trim().is_empty() {
            return Err(CliError::EmptyManifestField {
                path: path.to_path_buf(),
                field,
            });
        }
    }
    if !is_safe_entrypoint(&manifest.entrypoint) {
        return Err(CliError::InvalidEntrypoint {
            path: path.to_path_buf(),
            entrypoint: manifest.entrypoint.clone(),
        });
    }
    Ok(())
}

/// Returns `true` when `entrypoint` is a non-empty relative path made only
/// of normal components, matching the Host's extraction safety rule.
#[must_use]
fn is_safe_entrypoint(entrypoint: &str) -> bool {
    let path = Path::new(entrypoint);
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

/// Writes one deflated entry to the archive under construction.
///
/// # Errors
///
/// Returns [`CliError::WriteZipEntry`] or [`CliError::Zip`] on failure.
fn write_entry(
    archive: &mut ZipWriter<File>,
    name: &str,
    bytes: &[u8],
    mode: Option<u32>,
) -> Result<(), CliError> {
    let options = apply_zip_permissions(
        SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        mode,
    );
    archive
        .start_file(name, options)
        .map_err(|source| CliError::Zip { source })?;
    archive
        .write_all(bytes)
        .map_err(|source| CliError::WriteZipEntry {
            entry: name.to_owned(),
            source,
        })
}

/// Formats one event-bus event as a single stdout line.
#[must_use]
fn format_event(event: &CorsaxEvent) -> String {
    match event {
        CorsaxEvent::StateChanged(state) => format_state(state),
        CorsaxEvent::Telemetry(snapshot) => format_telemetry(snapshot),
        CorsaxEvent::Log(log) => format_log(log),
        _ => format!("event: {event:?}"),
    }
}

/// Formats a connection-state change as one line.
#[must_use]
fn format_state(state: &ConnectionState) -> String {
    match state {
        ConnectionState::Disconnected => "state: disconnected".to_owned(),
        ConnectionState::Connecting => "state: connecting".to_owned(),
        ConnectionState::Connected {
            exit_ip,
            country,
            started_at_unix,
        } => format!(
            "state: connected exit_ip={exit_ip} country={country} started_at_unix={started_at_unix}"
        ),
        ConnectionState::Disconnecting => "state: disconnecting".to_owned(),
        ConnectionState::Error(message) => format!("state: error {message}"),
        _ => format!("state: {state:?}"),
    }
}

/// Formats a telemetry snapshot as one line.
#[must_use]
fn format_telemetry(snapshot: &TelemetrySnapshot) -> String {
    format!(
        "telemetry: rx={} B/s tx={} B/s total_rx={} total_tx={} uptime={}s",
        snapshot.rx_bytes_per_sec,
        snapshot.tx_bytes_per_sec,
        snapshot.total_rx_bytes,
        snapshot.total_tx_bytes,
        snapshot.uptime_secs
    )
}

/// Formats a log event as one line.
#[must_use]
fn format_log(log: &LogEvent) -> String {
    format!(
        "log [{level:?}] {target}: {message}",
        level = log.level,
        target = log.target,
        message = log.message
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Counter keeping parallel unit-test directories unique.
    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// A temporary directory removed when the test finishes.
    struct TempDir {
        /// Directory created for this test.
        path: PathBuf,
    }

    impl TempDir {
        /// Creates a fresh directory below the shared test root.
        fn new(test_name: &str) -> Self {
            let ordinal = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
            let path =
                env::temp_dir().join(format!("corsax-cli-unit-{test_name}-{}-{ordinal}", id()));
            fs::create_dir_all(&path).expect("temporary test directory should be creatable");
            Self { path }
        }

        /// Writes `contents` to `name` inside this directory.
        fn write(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.path.join(name);
            fs::write(&path, contents).expect("fixture config should be writable");
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            // Best-effort test cleanup: a leftover temp dir must not panic.
            match fs::remove_dir_all(&self.path) {
                Ok(()) | Err(_) => {}
            }
        }
    }

    #[test]
    fn parse_hop_config_spec_reads_index_and_path() {
        let (index, path) = parse_hop_config_spec("1=hop-one.json").expect("spec should parse");
        assert_eq!(index, 1, "index should be the hop number");
        assert_eq!(path, PathBuf::from("hop-one.json"));
    }

    #[test]
    fn parse_hop_config_spec_rejects_malformed_arguments() {
        for spec in ["hop.json", "x=hop.json", "-1=hop.json", "0="] {
            let error = parse_hop_config_spec(spec).expect_err("malformed spec should be rejected");
            assert!(
                matches!(error, CliError::InvalidHopConfigSpec { .. }),
                "spec {spec:?} should give InvalidHopConfigSpec, got {error:?}"
            );
        }
    }

    #[test]
    fn resolve_listen_defaults_to_ephemeral_loopback() {
        let resolved = resolve_listen(None, None).expect("defaults should resolve");
        assert_eq!(
            resolved,
            ResolvedListen::Loopback(0),
            "the default should be an ephemeral loopback listener"
        );
    }

    #[test]
    fn resolve_listen_maps_loopback_wildcard_and_lan_port() {
        let loopback = "127.0.0.1:1080"
            .parse::<SocketAddr>()
            .expect("loopback fixture should parse");
        let resolved = resolve_listen(Some(loopback), None).expect("loopback should resolve");
        assert_eq!(resolved, ResolvedListen::Loopback(1080));

        let wildcard = "0.0.0.0:1081"
            .parse::<SocketAddr>()
            .expect("wildcard fixture should parse");
        let resolved = resolve_listen(Some(wildcard), None).expect("wildcard should resolve");
        assert_eq!(
            resolved,
            ResolvedListen::Lan(1081),
            "wildcard should enable LAN sharing"
        );

        let resolved = resolve_listen(None, Some(8080)).expect("LAN port should resolve");
        assert_eq!(resolved, ResolvedListen::Lan(8080));

        // Port 0 keeps its ephemeral meaning on the LAN form too.
        let resolved = resolve_listen(None, Some(0)).expect("ephemeral LAN port should resolve");
        assert_eq!(resolved, ResolvedListen::Lan(0));
        let wildcard_zero = "0.0.0.0:0"
            .parse::<SocketAddr>()
            .expect("wildcard fixture should parse");
        let resolved =
            resolve_listen(Some(wildcard_zero), None).expect("ephemeral wildcard should resolve");
        assert_eq!(resolved, ResolvedListen::Lan(0));
    }

    #[test]
    fn resolve_listen_rejects_conflicts_and_unsupported_addresses() {
        let listen = "127.0.0.1:1080"
            .parse::<SocketAddr>()
            .expect("loopback fixture should parse");
        let error = resolve_listen(Some(listen), Some(8080))
            .expect_err("combined listen options should be rejected");
        assert!(
            matches!(error, CliError::ConflictingListenOptions),
            "expected ConflictingListenOptions, got {error:?}"
        );

        for text in ["192.0.2.10:1080", "[::1]:1080"] {
            let addr = text.parse::<SocketAddr>().expect("fixture should parse");
            let error =
                resolve_listen(Some(addr), None).expect_err("unsupported address should fail");
            assert!(
                matches!(error, CliError::UnsupportedListenAddr { .. }),
                "address {text} should give UnsupportedListenAddr, got {error:?}"
            );
        }
    }

    #[test]
    fn load_hop_params_applies_positional_configs_and_defaults() {
        let temp = TempDir::new("positional");
        let first = temp.write("hop0.json", r#"{"endpoint":"one"}"#);
        let second = temp.write("hop1.json", r#"{"endpoint":"two","count":2}"#);

        let params =
            load_hop_params(&[first, second], &[], 2).expect("positional configs should load");
        assert_eq!(params[0]["endpoint"], "one");
        assert_eq!(params[1]["endpoint"], "two");
        assert_eq!(params[1]["count"], 2);

        let unconfigured = load_hop_params(&[], &[], 2).expect("no configs should give defaults");
        assert_eq!(
            unconfigured,
            vec![serde_json::json!({}), serde_json::json!({})],
            "unconfigured hops keep the empty-object default"
        );
    }

    #[test]
    fn load_hop_params_applies_indexed_config_to_named_hop() {
        let temp = TempDir::new("indexed");
        let second = temp.write("hop1.json", r#"{"endpoint":"two"}"#);

        let params = load_hop_params(&[], &[format!("1={}", second.display())], 2)
            .expect("indexed config should load");
        assert_eq!(params[0], serde_json::json!({}), "hop 0 keeps the default");
        assert_eq!(params[1]["endpoint"], "two");
    }

    #[test]
    fn load_hop_params_rejects_duplicates_and_out_of_range_indexes() {
        let temp = TempDir::new("duplicates");
        let first = temp.write("hop0.json", r#"{"endpoint":"one"}"#);
        let second = temp.write("other.json", r#"{"endpoint":"other"}"#);

        let duplicate = load_hop_params(
            std::slice::from_ref(&first),
            &[format!("0={}", second.display())],
            1,
        )
        .expect_err("a hop configured twice should be rejected");
        assert!(
            matches!(duplicate, CliError::DuplicateHopConfig { index: 0, .. }),
            "expected DuplicateHopConfig for hop 0, got {duplicate:?}"
        );

        let out_of_range = load_hop_params(&[], &[format!("5={}", first.display())], 1)
            .expect_err("hop index 5 in a one-hop chain should be rejected");
        assert!(
            matches!(
                out_of_range,
                CliError::HopIndexOutOfRange {
                    index: 5,
                    hop_count: 1
                }
            ),
            "expected HopIndexOutOfRange, got {out_of_range:?}"
        );

        let excess_positional = load_hop_params(&[first, second], &[], 1)
            .expect_err("a second positional config in a one-hop chain should fail");
        assert!(
            matches!(
                excess_positional,
                CliError::HopIndexOutOfRange {
                    index: 1,
                    hop_count: 1
                }
            ),
            "expected positional HopIndexOutOfRange, got {excess_positional:?}"
        );
    }

    #[test]
    fn load_hop_params_rejects_invalid_missing_and_oversized_configs() {
        let temp = TempDir::new("invalid-files");
        let invalid = temp.write("bad.json", "{ not json");
        let error =
            load_hop_params(&[invalid], &[], 1).expect_err("invalid JSON should be rejected");
        assert!(
            matches!(error, CliError::InvalidHopConfigJson { .. }),
            "expected InvalidHopConfigJson, got {error:?}"
        );

        // Any JSON value is accepted here: the plugin validates params
        // against its own manifest schema, so the CLI must not impose
        // an object-only contract the SDK types do not have.
        let array = temp.write("array.json", "[1, 2, 3]");
        let params = load_hop_params(&[array], &[], 1)
            .expect("a JSON array config should be handed to the plugin");
        assert_eq!(params[0], serde_json::json!([1, 2, 3]));

        let oversized = temp.path.join("oversized.json");
        fs::write(&oversized, vec![b'x'; MAX_HOP_CONFIG_BYTES + 1])
            .expect("oversized fixture should be writable");
        let error = load_hop_params(&[oversized], &[], 1)
            .expect_err("an oversized config should be rejected");
        assert!(
            matches!(error, CliError::HopConfigTooLarge { .. }),
            "expected HopConfigTooLarge, got {error:?}"
        );

        let missing = temp.path.join("missing.json");
        let error =
            load_hop_params(&[missing], &[], 1).expect_err("a missing file should be rejected");
        assert!(
            matches!(error, CliError::ReadFile { .. }),
            "expected ReadFile, got {error:?}"
        );
    }

    /// Parses `corsax up` arguments with the two required flags preset.
    fn parse_up(args: &[&str]) -> Command {
        let mut cli_args = vec!["corsax", "up", "--plugin", "a.cxp", "--pubkey", "k.pub"];
        cli_args.extend_from_slice(args);
        Cli::try_parse_from(cli_args)
            .expect("fixture up arguments should parse")
            .command
    }

    /// Extracts the mode from a parsed `up` command.
    fn up_mode(command: Command) -> UpMode {
        match command {
            Command::Up { mode, .. } => mode,
            other => panic!("expected the up subcommand, got {other:?}"),
        }
    }

    /// Resolves up options with every TUN flag unset.
    fn resolve_with_defaults(
        mode: UpMode,
        listen: Option<SocketAddr>,
        lan_port: Option<u16>,
    ) -> Result<ResolvedUp, CliError> {
        resolve_up_options(ModeFlags {
            mode,
            listen,
            lan_port,
            ..ModeFlags::default()
        })
    }

    #[test]
    fn mode_flag_selects_each_mode_and_defaults_to_local_proxy() {
        assert_eq!(
            up_mode(parse_up(&[])),
            UpMode::LocalProxy,
            "omitting --mode keeps the pre-existing local-proxy behavior"
        );
        for (flag, expected) in [
            ("local-proxy", UpMode::LocalProxy),
            ("system-proxy", UpMode::SystemProxy),
            ("tun", UpMode::Tun),
        ] {
            assert_eq!(
                up_mode(parse_up(&["--mode", flag])),
                expected,
                "--mode {flag} should select {expected:?}"
            );
        }
        let rejected = Cli::try_parse_from([
            "corsax", "up", "--plugin", "a.cxp", "--pubkey", "k.pub", "--mode", "banana",
        ]);
        assert!(
            rejected.is_err(),
            "an unknown --mode value should be rejected by clap"
        );
    }

    #[test]
    fn fwmark_flag_accepts_decimal_and_hex_values() {
        assert_eq!(
            parse_fwmark("51717").expect("decimal fwmark should parse"),
            0xCA05,
            "51717 is 0xCA05 in decimal"
        );
        assert_eq!(
            parse_fwmark("0xCA05").expect("hex fwmark should parse"),
            0xCA05,
            "hex marks keep their usual notation"
        );
        assert_eq!(
            parse_fwmark("0X10").expect("uppercase hex fwmark should parse"),
            16
        );
        for bad in ["", "0x", "0xZZ", "-1", "1.5", "99999999999999999999"] {
            assert!(
                parse_fwmark(bad).is_err(),
                "fwmark {bad:?} should be rejected"
            );
        }

        // The clap wiring uses the same parser for --fwmark.
        match parse_up(&["--fwmark", "0xCA05"]) {
            Command::Up { fwmark, .. } => {
                assert_eq!(fwmark, Some(0xCA05), "clap should store the parsed fwmark");
            }
            other => panic!("expected the up subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_tun_cidr_reads_ipv4_cidrs_and_rejects_malformed_values() {
        let (addr, prefix) =
            parse_tun_cidr("10.200.0.1/24").expect("the documented default CIDR should parse");
        assert_eq!(addr, Ipv4Addr::new(10, 200, 0, 1));
        assert_eq!(prefix, 24);
        let (addr, prefix) = parse_tun_cidr("192.0.2.7 / 32").expect("padded parts should parse");
        assert_eq!(addr, Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!(prefix, 32);

        for bad in [
            "10.200.0.1",
            "10.200.0.1/",
            "/24",
            "10.200.0.1/33",
            "10.200.0.1/-1",
            "10.200.0.1/24/extra",
            "999.200.0.1/24",
            "::1/128",
            "",
        ] {
            let error = parse_tun_cidr(bad).expect_err("malformed CIDR should be rejected");
            assert!(
                matches!(error, CliError::InvalidTunCidr { .. }),
                "cidr {bad:?} should give InvalidTunCidr, got {error:?}"
            );
        }
    }

    #[test]
    fn resolve_up_options_tun_mode_defaults_the_socket_and_keeps_overrides() {
        let resolved =
            resolve_with_defaults(UpMode::Tun, None, None).expect("bare tun mode should resolve");
        match resolved {
            ResolvedUp::Tun {
                options, lan_port, ..
            } => {
                assert_eq!(
                    options.netd_socket,
                    PathBuf::from("/run/corsax/netd.sock"),
                    "the netd socket default must stay /run/corsax/netd.sock"
                );
                assert_eq!(options.interface_name, None);
                assert_eq!(options.tun_cidr, None);
                assert_eq!(options.fwmark, None);
                assert_eq!(
                    options.bypass_cidrs,
                    Vec::<String>::new(),
                    "no --bypass-cidr means no bypass routes"
                );
                assert_eq!(lan_port, None, "no --lan-port means no LAN listener");
                assert_eq!(
                    options.dns_config, None,
                    "no --dns-config means the daemon's active config is kept"
                );
            }
            other @ ResolvedUp::Proxy { .. } => {
                panic!("expected a resolved TUN configuration, got {other:?}")
            }
        }

        let resolved = resolve_up_options(ModeFlags {
            mode: UpMode::Tun,
            lan_port: Some(8080),
            netd_socket: Some(PathBuf::from("/tmp/example-netd.sock")),
            tun_name: Some("tun9".to_owned()),
            tun_cidr: Some("10.201.0.1/24".to_owned()),
            fwmark: Some(0xCA05),
            bypass_cidr: vec!["203.0.113.0/24".to_owned(), "198.51.100.7/32".to_owned()],
            ..ModeFlags::default()
        })
        .expect("fully specified tun mode should resolve");
        match resolved {
            ResolvedUp::Tun {
                options, lan_port, ..
            } => {
                assert_eq!(options.netd_socket, PathBuf::from("/tmp/example-netd.sock"));
                assert_eq!(options.interface_name.as_deref(), Some("tun9"));
                assert_eq!(
                    options.tun_cidr,
                    Some((Ipv4Addr::new(10, 201, 0, 1), 24)),
                    "the CIDR flag should be parsed during resolution"
                );
                assert_eq!(options.fwmark, Some(0xCA05));
                assert_eq!(
                    options.bypass_cidrs,
                    vec!["203.0.113.0/24".to_owned(), "198.51.100.7/32".to_owned()],
                    "bypass CIDRs keep argument order"
                );
                assert_eq!(
                    lan_port,
                    Some(8080),
                    "an explicit --lan-port stays available in tun mode"
                );
            }
            other @ ResolvedUp::Proxy { .. } => {
                panic!("expected a resolved TUN configuration, got {other:?}")
            }
        }
    }

    #[test]
    fn resolve_up_options_rejects_listen_in_tun_mode() {
        let listen = "127.0.0.1:1080"
            .parse::<SocketAddr>()
            .expect("loopback fixture should parse");
        for lan_port in [None, Some(8080)] {
            let error = resolve_with_defaults(UpMode::Tun, Some(listen), lan_port)
                .expect_err("--listen with --mode tun should be rejected");
            assert!(
                matches!(error, CliError::ListenWithTunMode),
                "expected ListenWithTunMode, got {error:?}"
            );
            assert!(
                error.to_string().contains("--lan-port"),
                "the rejection should point at the supported alternative: {error}"
            );
        }
    }

    #[test]
    fn resolve_up_options_rejects_tun_flags_in_proxy_modes() {
        let cases: Vec<(&'static str, Result<ResolvedUp, CliError>)> = vec![
            (
                "--netd-socket",
                resolve_up_options(ModeFlags {
                    mode: UpMode::LocalProxy,
                    netd_socket: Some(PathBuf::from("/tmp/x.sock")),
                    ..ModeFlags::default()
                }),
            ),
            (
                "--tun-name",
                resolve_up_options(ModeFlags {
                    mode: UpMode::SystemProxy,
                    tun_name: Some("tun0".to_owned()),
                    ..ModeFlags::default()
                }),
            ),
            (
                "--tun-cidr",
                resolve_up_options(ModeFlags {
                    mode: UpMode::LocalProxy,
                    tun_cidr: Some("10.200.0.1/24".to_owned()),
                    ..ModeFlags::default()
                }),
            ),
            (
                "--fwmark",
                resolve_up_options(ModeFlags {
                    mode: UpMode::LocalProxy,
                    fwmark: Some(7),
                    ..ModeFlags::default()
                }),
            ),
            (
                "--bypass-cidr",
                resolve_up_options(ModeFlags {
                    mode: UpMode::LocalProxy,
                    bypass_cidr: vec!["203.0.113.0/24".to_owned()],
                    ..ModeFlags::default()
                }),
            ),
            (
                "--dns-config",
                resolve_up_options(ModeFlags {
                    mode: UpMode::SystemProxy,
                    dns_config: Some(PathBuf::from("/tmp/dns.json")),
                    ..ModeFlags::default()
                }),
            ),
        ];
        for (flag, result) in cases {
            let error = result.expect_err("a TUN-only flag outside tun mode should be rejected");
            assert!(
                matches!(
                    error,
                    CliError::TunFlagWithNonTunMode {
                        flag: found,
                        mode: UpMode::LocalProxy | UpMode::SystemProxy
                    } if found == flag
                ),
                "flag {flag} should give TunFlagWithNonTunMode, got {error:?}"
            );
            assert!(
                error.to_string().contains(flag) && error.to_string().contains("--mode tun"),
                "the rejection should name the flag and the required mode: {error}"
            );
        }
    }

    #[test]
    fn resolve_up_options_rejects_zero_fwmark_and_bad_cidr_in_tun_mode() {
        let error = resolve_up_options(ModeFlags {
            mode: UpMode::Tun,
            fwmark: Some(0),
            ..ModeFlags::default()
        })
        .expect_err("--fwmark 0 should be rejected during resolution");
        assert!(
            matches!(error, CliError::ZeroFwmark),
            "expected ZeroFwmark, got {error:?}"
        );

        let error = resolve_up_options(ModeFlags {
            mode: UpMode::Tun,
            tun_cidr: Some("10.200.0.1/33".to_owned()),
            ..ModeFlags::default()
        })
        .expect_err("a prefix over 32 should be rejected during resolution");
        assert!(
            matches!(error, CliError::InvalidTunCidr { .. }),
            "expected InvalidTunCidr, got {error:?}"
        );
    }

    #[test]
    fn resolve_up_options_proxy_modes_keep_existing_listen_resolution() {
        let resolved = resolve_with_defaults(UpMode::LocalProxy, None, None)
            .expect("default local-proxy should resolve");
        assert_eq!(
            resolved,
            ResolvedUp::Proxy {
                tunnel_mode: TunnelMode::LocalProxy,
                listen: ResolvedListen::Loopback(0),
            },
            "the default must stay an ephemeral loopback local proxy"
        );

        let listen = "127.0.0.1:1080"
            .parse::<SocketAddr>()
            .expect("loopback fixture should parse");
        let resolved = resolve_with_defaults(UpMode::SystemProxy, Some(listen), None)
            .expect("system-proxy with a loopback listen should resolve");
        assert_eq!(
            resolved,
            ResolvedUp::Proxy {
                tunnel_mode: TunnelMode::SystemProxy,
                listen: ResolvedListen::Loopback(1080),
            }
        );

        let resolved = resolve_with_defaults(UpMode::LocalProxy, None, Some(8080))
            .expect("local-proxy with --lan-port should resolve");
        assert_eq!(
            resolved,
            ResolvedUp::Proxy {
                tunnel_mode: TunnelMode::LocalProxy,
                listen: ResolvedListen::Lan(8080),
            }
        );

        let error = resolve_with_defaults(UpMode::LocalProxy, Some(listen), Some(8080))
            .expect_err("--listen plus --lan-port should stay rejected outside tun mode");
        assert!(
            matches!(error, CliError::ConflictingListenOptions),
            "expected ConflictingListenOptions, got {error:?}"
        );
    }

    /// Builds baseline TUN options a test can mutate one field at a time.
    #[cfg(unix)]
    fn tun_options() -> TunOptions {
        TunOptions {
            netd_socket: default_netd_socket_path(),
            interface_name: None,
            tun_cidr: None,
            fwmark: None,
            bypass_cidrs: Vec::new(),
            dns_config: None,
        }
    }

    #[cfg(unix)]
    #[test]
    fn build_tun_setup_config_applies_overrides_and_keeps_defaults() {
        let defaults = build_tun_setup_config(&tun_options())
            .expect("default TUN options should build a valid setup");
        assert_eq!(
            defaults,
            TunSetupConfig::default(),
            "unset flags keep defaults"
        );

        let mut options = tun_options();
        options.interface_name = Some("tun9".to_owned());
        options.tun_cidr = Some((Ipv4Addr::new(10, 201, 0, 1), 24));
        options.fwmark = Some(42);
        options.bypass_cidrs = vec!["203.0.113.0/24".to_owned()];
        let config = build_tun_setup_config(&options).expect("overridden options should build");
        assert_eq!(config.interface_name, "tun9");
        assert_eq!(config.ipv4_cidr(), "10.201.0.1/24");
        assert_eq!(config.fwmark, 42);
        assert_eq!(config.bypass_ipv4_cidrs, vec!["203.0.113.0/24".to_owned()]);
    }

    #[cfg(unix)]
    #[test]
    fn build_tun_setup_config_rejects_invalid_tun_values() {
        let mut cases = Vec::new();

        let mut options = tun_options();
        options.interface_name = Some("bad;name".to_owned());
        cases.push(("unsafe interface name", options));

        let mut options = tun_options();
        options.interface_name = Some("sixteen_chars_xy".to_owned());
        cases.push(("over-long interface name", options));

        let mut options = tun_options();
        options.tun_cidr = Some((Ipv4Addr::UNSPECIFIED, 24));
        cases.push(("unspecified TUN address", options));

        let mut options = tun_options();
        options.tun_cidr = Some((Ipv4Addr::new(10, 200, 0, 1), 33));
        cases.push(("prefix over 32 built directly", options));

        let mut options = tun_options();
        options.fwmark = Some(0);
        cases.push(("zero fwmark built directly", options));

        for bypass in [
            vec!["203.0.113.0/33".to_owned()],
            vec!["203.0.113.0".to_owned()],
            vec!["203.0.113.0/0".to_owned()],
            vec!["203.0.113.7/24".to_owned(), "203.0.113.0/24".to_owned()],
            vec!["203.0.113.0/24".to_owned(); corsax_net::MAX_BYPASS_ROUTES + 1],
        ] {
            let mut options = tun_options();
            options.bypass_cidrs = bypass;
            cases.push(("invalid bypass CIDRs", options));
        }

        for (context, options) in cases {
            let error = build_tun_setup_config(&options)
                .expect_err("an invalid TUN setup should be rejected before anything starts");
            assert!(
                matches!(error, CliError::Netd(_)),
                "{context} should give a netd validation error, got {error:?}"
            );
        }
    }

    /// A valid plain-DNS `--dns-config` document for the tests below.
    const VALID_DNS_CONFIG_JSON: &str =
        r#"{"mode":"plain","servers":["192.0.2.53"],"endpoint":null,"enable_ipv6":false}"#;

    #[test]
    fn load_dns_config_accepts_valid_and_rejects_invalid_files() {
        let temp = TempDir::new("dns-config-load");
        let valid = temp.write("dns.json", VALID_DNS_CONFIG_JSON);
        let config = load_dns_config(&valid).expect("valid DNS config should load");
        assert_eq!(config.mode, DnsMode::Plain);
        assert_eq!(
            config.servers,
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]
        );
        assert!(!config.enable_ipv6);

        let invalid_json = temp.write("bad.json", "{ not json");
        let error = load_dns_config(&invalid_json).expect_err("invalid JSON should be rejected");
        assert!(
            matches!(error, CliError::InvalidDnsConfigJson { .. }),
            "expected InvalidDnsConfigJson, got {error:?}"
        );

        for (name, contents) in [
            (
                "system.json",
                r#"{"mode":"system","servers":["192.0.2.53"],"endpoint":null,"enable_ipv6":true}"#,
            ),
            (
                "empty.json",
                r#"{"mode":"plain","servers":[],"endpoint":null,"enable_ipv6":true}"#,
            ),
            (
                "doq.json",
                r#"{"mode":"doq","servers":["192.0.2.53"],"endpoint":null,"enable_ipv6":true}"#,
            ),
        ] {
            let path = temp.write(name, contents);
            let error = load_dns_config(&path)
                .expect_err("a config the daemon cannot apply should be rejected");
            assert!(
                matches!(error, CliError::InvalidDnsConfig { .. }),
                "config {name} should give InvalidDnsConfig, got {error:?}"
            );
        }

        let missing = temp.path.join("missing.json");
        let error = load_dns_config(&missing).expect_err("a missing file should be rejected");
        assert!(
            matches!(error, CliError::ReadFile { .. }),
            "expected ReadFile, got {error:?}"
        );
    }

    #[test]
    fn resolve_up_options_loads_dns_config_only_in_tun_mode() {
        let temp = TempDir::new("dns-config-resolve");
        let dns_path = temp.write("dns.json", VALID_DNS_CONFIG_JSON);

        // The clap wiring carries the path into the up command.
        match parse_up(&["--mode", "tun", "--dns-config", "dns.json"]) {
            Command::Up { dns_config, .. } => {
                assert_eq!(dns_config, Some(PathBuf::from("dns.json")));
            }
            other => panic!("expected the up subcommand, got {other:?}"),
        }

        let resolved = resolve_up_options(ModeFlags {
            mode: UpMode::Tun,
            dns_config: Some(dns_path.clone()),
            ..ModeFlags::default()
        })
        .expect("tun mode with a valid --dns-config should resolve");
        match resolved {
            ResolvedUp::Tun { options, .. } => {
                let config = options
                    .dns_config
                    .expect("the loaded DNS config should be carried");
                assert_eq!(config.mode, DnsMode::Plain);
                assert_eq!(
                    config.servers,
                    vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]
                );
            }
            other @ ResolvedUp::Proxy { .. } => {
                panic!("expected a resolved TUN configuration, got {other:?}")
            }
        }

        // An inapplicable config fails resolution itself, i.e. before
        // verification would ever run.
        let system_path = temp.write(
            "system.json",
            r#"{"mode":"system","servers":[],"endpoint":null,"enable_ipv6":true}"#,
        );
        let error = resolve_up_options(ModeFlags {
            mode: UpMode::Tun,
            dns_config: Some(system_path),
            ..ModeFlags::default()
        })
        .expect_err("tun mode with a System --dns-config should be rejected");
        assert!(
            matches!(error, CliError::InvalidDnsConfig { .. }),
            "expected InvalidDnsConfig, got {error:?}"
        );
    }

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
