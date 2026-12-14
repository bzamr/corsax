//! Key generation, bundle packing/verification, and key/bundle file I/O.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path};

use corsax_core::TrustStore;
use corsax_plugin_sdk::{CURRENT_MANIFEST_VERSION, PluginManifest};
use ed25519_dalek::{Signer, SigningKey};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::cli::CliError;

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

/// Implements `keygen`: writes a fresh Ed25519 keypair into `out_dir`.
///
/// # Errors
///
/// Returns [`CliError::KeyExists`] when either output file already exists,
/// or the I/O / randomness error that prevented generation.
pub(crate) fn keygen(out_dir: &Path) -> Result<(), CliError> {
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
pub(crate) fn pack(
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
pub(crate) fn verify(bundle_path: &Path, pubkey_path: &Path) -> Result<(), CliError> {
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

/// Builds a trust store trusting exactly the key in `pubkey_path`.
///
/// # Errors
///
/// Returns [`CliError::Verify`] when the key is not a valid Ed25519
/// verifying key, or [`CliError::ReadFile`] when it cannot be read.
pub(crate) fn load_trust_store(pubkey_path: &Path) -> Result<TrustStore, CliError> {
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
