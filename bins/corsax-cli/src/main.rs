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
use std::path::{Component, Path, PathBuf};
use std::process::{ExitCode, id};

use clap::{Parser, Subcommand};
use corsax_core::{ChainOrchestrator, CorsaxEvent, EventBus, HopCommand, TrustStore};
use corsax_domain::{ConnectionChain, ConnectionState, HopConfig, LogEvent, TelemetrySnapshot};
use corsax_plugin_sdk::{CURRENT_MANIFEST_VERSION, PluginManifest};
use ed25519_dalek::{Signer, SigningKey};
use thiserror::Error;
use tokio::sync::broadcast;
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
    /// the chain orchestrator. Live event-bus logs, telemetry, and state
    /// changes are printed until Ctrl+C disconnects the chain.
    Up {
        /// One or more `.cxp` bundles to start, in chain order.
        #[arg(long = "plugin", required = true, num_args = 1.., value_name = "PATH.cxp")]
        plugin: Vec<PathBuf>,
        /// Path to the raw 32-byte verifying key (`verifying.pub`).
        #[arg(long, value_name = "VERIFYING_KEY")]
        pubkey: PathBuf,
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
        Command::Up { plugin, pubkey } => up(&plugin, &pubkey).await,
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
/// Live [`CorsaxEvent`]s are printed from a spawned task subscribed before
/// connecting; Ctrl+C disconnects the chain gracefully.
///
/// # Errors
///
/// Returns the verification error when a bundle is rejected, or the
/// orchestrator error when the chain fails to start or stop.
async fn up(plugin_paths: &[PathBuf], pubkey_path: &Path) -> Result<(), CliError> {
    if plugin_paths.is_empty() {
        return Err(CliError::EmptyPluginList);
    }
    let trust_store = load_trust_store(pubkey_path)?;

    // Verify every bundle before extracting anything, so a rejected
    // bundle leaves no extracted files behind.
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

    let extract_root = env::temp_dir().join(format!("corsax-cli-up-{}", id()));
    let mut hops = Vec::with_capacity(verified_plugins.len());
    let mut commands = Vec::with_capacity(verified_plugins.len());
    for (index, verified) in verified_plugins.iter().enumerate() {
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
        hop.params = serde_json::json!({});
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

    let signal_result = tokio::signal::ctrl_c().await;
    let disconnect_result = orchestrator.disconnect().await;
    printer.abort();
    await_aborted(printer).await;
    cleanup_dir(&extract_root);

    signal_result.map_err(|source| CliError::CtrlC { source })?;
    disconnect_result?;
    println!("disconnected");
    Ok(())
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

/// Awaits a printer task that was aborted on purpose, ignoring its
/// expected cancellation error explicitly.
async fn await_aborted(task: tokio::task::JoinHandle<()>) {
    match task.await {
        Ok(()) => {}
        Err(error) if error.is_cancelled() => {}
        Err(error) => eprintln!("warning: event printer task failed: {error}"),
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
