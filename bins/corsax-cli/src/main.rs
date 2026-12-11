//! Corsax command-line tool for signing, verifying, and running `.cxp` plugins.
//!
//! The binary manages the local development side of the signed plugin
//! workflow: it generates Ed25519 keypairs, packs and signs `.cxp` bundles,
//! verifies bundles against a publisher key, and starts verified bundles
//! through the Host's chain orchestrator. Key files hold raw key bytes
//! (32 bytes each) so they can be inspected and copied with ordinary tools:
//! `signing.key` is the secret seed, `verifying.pub` is the public key.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::process::{ExitCode, id};
use std::time::Duration;

use clap::{Parser, Subcommand};
use corsax_core::{
    ChainOrchestrator, CorsaxEvent, EventBus, HopCommand, TrustStore, VerifiedPlugin,
};
use corsax_domain::{
    ConnectionChain, ConnectionState, HopConfig, LanShareConfig, LogEvent, TelemetrySnapshot,
    TunnelMode,
};
use corsax_net::{LocalProxyConfig, LocalProxyServer, Speedometer};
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
/// Interval between printed [`Speedometer`] telemetry snapshots.
///
/// One second matches the sampling cadence the speedometer documents for
/// stable throughput rates.
const SPEEDOMETER_INTERVAL: Duration = Duration::from_secs(1);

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
    /// request. Once connected, a local proxy forwards connections to
    /// the exit hop and periodically prints speedometer telemetry.
    /// Live event-bus logs, telemetry, and state changes are printed
    /// until Ctrl+C disconnects the chain.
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
        /// Socket address for the local proxy listener, e.g.
        /// `127.0.0.1:1080`. `0.0.0.0:<port>` enables LAN sharing.
        /// Defaults to an ephemeral loopback port.
        #[arg(long = "listen", value_name = "SOCKET_ADDR")]
        listen: Option<SocketAddr>,
        /// Port for LAN sharing: binds `0.0.0.0` on this port (`0` for
        /// an ephemeral port) and forwards LAN clients through the
        /// chain. Cannot be combined with `--listen`.
        #[arg(long = "lan-port", value_name = "PORT")]
        lan_port: Option<u16>,
    },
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
            listen,
            lan_port,
        } => up(&plugin, &pubkey, &config, &hop_config, listen, lan_port).await,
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
/// Hop configs and listen options are validated before any bundle is
/// verified, so a bad config fails loudly without starting anything.
/// Live [`CorsaxEvent`]s are printed from a spawned task subscribed before
/// connecting. After the chain connects, a [`LocalProxyServer`] forwards
/// connections from the resolved listen endpoint to the exit hop's listen
/// address, metering them into a shared [`Speedometer`] whose snapshots
/// are printed periodically. Ctrl+C shuts the local proxy down first and
/// only then disconnects the chain.
///
/// # Errors
///
/// Returns the config or listen-option error when one is invalid, the
/// verification error when a bundle is rejected, the orchestrator error
/// when the chain fails to start or stop, or the local proxy error when
/// its listener cannot be bound or fails while running.
async fn up(
    plugin_paths: &[PathBuf],
    pubkey_path: &Path,
    config_paths: &[PathBuf],
    hop_config_specs: &[String],
    listen: Option<SocketAddr>,
    lan_port: Option<u16>,
) -> Result<(), CliError> {
    if plugin_paths.is_empty() {
        return Err(CliError::EmptyPluginList);
    }
    // Fail fast on user-supplied config and listen options: neither a
    // rejected bundle nor a started plugin should be needed to surface
    // a typo in a config path, JSON document, hop index, or address.
    let hop_params = load_hop_params(config_paths, hop_config_specs, plugin_paths.len())?;
    let resolved_listen = resolve_listen(listen, lan_port)?;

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

    let speedometer = Speedometer::new();
    let (server, exit_addr) = match bind_local_proxy(
        &orchestrator,
        &resolved_listen,
        speedometer.clone(),
    )
    .await
    {
        Ok(bound) => bound,
        Err(error) => {
            // The chain is up but unusable without its proxy
            // endpoint; tear it down rather than leaving plugins
            // running without a way to reach them.
            if let Err(disconnect_error) = orchestrator.disconnect().await {
                eprintln!(
                    "warning: failed to disconnect chain after proxy startup failure: {disconnect_error}"
                );
            }
            printer.abort();
            await_aborted(printer).await;
            cleanup_dir(&extract_root);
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

    first_teardown_error(
        signal_result.map_err(|source| CliError::CtrlC { source }),
        proxy_result,
        disconnect_result.map_err(CliError::from),
    )?;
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
    resolved_listen: &ResolvedListen,
    speedometer: Speedometer,
) -> Result<(LocalProxyServer, SocketAddr), CliError> {
    let exit_addr = orchestrator
        .exit_listen_addr()
        .ok_or(CliError::MissingExitListenAddr)?;
    let mut config = LocalProxyConfig::new(TunnelMode::LocalProxy, exit_addr);
    match *resolved_listen {
        ResolvedListen::Loopback(port) => {
            config.listen_port = port;
        }
        ResolvedListen::Lan(port) => {
            // Setting both ports to the same value keeps the bind
            // address unambiguous even when `port` is 0 (ephemeral):
            // `corsax-net` falls back to `listen_port` when the LAN
            // port is 0, and both are 0 here.
            config.listen_port = port;
            config.lan_share = lan_share_config(port);
        }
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

/// Builds an enabled [`LanShareConfig`] for `port`.
#[must_use]
fn lan_share_config(port: u16) -> LanShareConfig {
    let mut config = LanShareConfig::default();
    config.enabled = true;
    config.listen_port = port;
    config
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
/// Teardown steps always all run (proxy shutdown, telemetry stop,
/// chain disconnect); this keeps their error reporting lossless
/// instead of dropping every failure after the first `?`.
///
/// # Errors
///
/// Returns the first of the three results that failed, if any.
fn first_teardown_error(
    signal_result: Result<(), CliError>,
    proxy_result: Result<(), CliError>,
    disconnect_result: Result<(), CliError>,
) -> Result<(), CliError> {
    let mut errors = [signal_result, proxy_result, disconnect_result]
        .into_iter()
        .filter_map(Result::err);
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
}
