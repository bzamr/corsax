//! Signed `.cxp` bundle verification and the plugin trust store.
//!
//! A `.cxp` bundle is a zip archive containing at least:
//!
//! - `manifest.json`: a [`corsax_plugin_sdk::PluginManifest`] serialised as JSON.
//! - `manifest.sig`: the publisher's Ed25519 signature over the exact
//!   bytes of `manifest.json`, prefixed with the publisher's 32-byte
//!   verifying key (96 bytes total: `key || signature`). Embedding the key
//!   lets the Host distinguish a bundle signed by an untrusted publisher
//!   from one whose trusted signature no longer matches its manifest.
//! - the executable named by `PluginManifest::entrypoint`.
//!
//! Verification reads the bundle without executing or extracting anything;
//! call [`VerifiedPlugin::extract_entrypoint`] to write the entrypoint to
//! disk once a bundle is trusted. Signatures are checked with strict
//! verification, which rejects weak keys and malleable signatures.
//!
//! Example plugin identifiers in this crate's documentation and tests use
//! `wireguard` as the canonical backend name.

use std::fs;
use std::io::{self, Cursor, Read, Seek};
use std::path::{Component, Path, PathBuf};

use corsax_plugin_sdk::{CURRENT_MANIFEST_VERSION, PluginManifest};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zip::ZipArchive;
use zip::result::ZipError;

/// Archive entry holding the plugin manifest.
const MANIFEST_ENTRY: &str = "manifest.json";
/// Archive entry holding the signer key and Ed25519 signature.
const SIGNATURE_ENTRY: &str = "manifest.sig";
/// Length of an Ed25519 verifying key in bytes.
const SIGNER_KEY_LENGTH: usize = 32;
/// Length of an Ed25519 signature in bytes.
const SIGNATURE_LENGTH: usize = 64;
/// Total length of a well-formed `manifest.sig` payload.
const SIGNATURE_BLOB_LENGTH: usize = SIGNER_KEY_LENGTH + SIGNATURE_LENGTH;
/// Length of a SHA-256 digest in bytes.
const DIGEST_LENGTH: usize = 32;
/// Unix mode for extracted entrypoints: owner read/write/execute, group and
/// world read/execute.
const ENTRYPOINT_MODE: u32 = 0o755;
/// Maximum accepted uncompressed size of `manifest.json`. A manifest is a
/// small JSON document; anything far beyond this cannot be legitimate.
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Maximum accepted uncompressed size of `manifest.sig`. The payload is a
/// fixed 96 bytes; the cap is generous headroom, not an expected size.
const MAX_SIGNATURE_BYTES: u64 = 1024;
/// Maximum accepted uncompressed size of a plugin entrypoint binary.
const MAX_ENTRYPOINT_BYTES: u64 = 128 * 1024 * 1024;

/// Why a `.cxp` bundle was rejected.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PluginVerifyError {
    /// The bundle is not a readable zip archive.
    #[error("invalid .cxp archive: {0}")]
    InvalidArchive(#[from] ZipError),
    /// Reading the bundle (or extracting its entrypoint) failed.
    #[error("i/o error accessing plugin bundle: {0}")]
    Io(#[from] io::Error),
    /// The archive contains no `manifest.json`.
    #[error("plugin bundle is missing manifest.json")]
    MissingManifest,
    /// The archive contains no `manifest.sig`.
    #[error("plugin bundle is missing manifest.sig")]
    MissingSignature,
    /// The archive does not contain the entrypoint named by the manifest.
    #[error("plugin bundle is missing its entrypoint: {0}")]
    MissingEntrypoint(String),
    /// An archive entry exceeds the maximum accepted uncompressed size.
    #[error(
        "plugin bundle entry {entry} is too large: {actual_bytes} bytes exceeds limit {max_bytes} bytes"
    )]
    EntryTooLarge {
        /// Name of the oversized archive entry.
        entry: String,
        /// Maximum accepted uncompressed size in bytes.
        max_bytes: u64,
        /// Uncompressed size reported or observed for the entry, in bytes.
        actual_bytes: u64,
    },
    /// `manifest.json` is not a valid [`corsax_plugin_sdk::PluginManifest`].
    #[error("invalid manifest.json: {0}")]
    InvalidManifest(#[from] serde_json::Error),
    /// The manifest `entrypoint` is not a plain relative path.
    #[error("invalid entrypoint path in manifest: {0}")]
    InvalidEntrypoint(String),
    /// The manifest format version is not supported by this Host.
    #[error("unsupported manifest_version {found} (expected {supported})")]
    UnsupportedManifestVersion {
        /// Manifest version found in the bundle.
        found: u32,
        /// Manifest version understood by this Host.
        supported: u32,
    },
    /// The signer key embedded in `manifest.sig` is not trusted while
    /// official-only mode is enabled; the payload is the signer key.
    #[error("plugin signer is not trusted")]
    UntrustedSigner([u8; SIGNER_KEY_LENGTH]),
    /// The signer key embedded in `manifest.sig` is not a valid Ed25519
    /// public key.
    #[error("signer key in manifest.sig is not a valid Ed25519 public key")]
    InvalidSignerKey,
    /// The signature does not match `manifest.json`, or `manifest.sig` has
    /// an unexpected length.
    #[error("manifest signature verification failed")]
    InvalidSignature,
}

/// The set of publisher keys a bundle may be signed with.
///
/// With `official_only` enabled (the default), a bundle is accepted only
/// when the signer key embedded in its `manifest.sig` appears in
/// `trusted_keys`. With `official_only` disabled, any correctly signed
/// bundle is accepted, which is intended for community publishers during
/// development.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TrustStore {
    /// Trusted Ed25519 verifying keys, encoded as 32-byte arrays.
    pub trusted_keys: Vec<[u8; SIGNER_KEY_LENGTH]>,
    /// Whether only bundles signed by a trusted key may load.
    pub official_only: bool,
}

impl Default for TrustStore {
    /// An empty trust store in official-only mode: nothing is trusted yet,
    /// so every bundle is rejected until keys are added.
    fn default() -> Self {
        Self {
            trusted_keys: Vec::new(),
            official_only: true,
        }
    }
}

impl TrustStore {
    /// Creates an empty official-only trust store; see [`TrustStore::default`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `key` to the trusted set.
    ///
    /// Adding a key that is already trusted is a no-op.
    ///
    /// # Errors
    ///
    /// Returns [`PluginVerifyError::InvalidSignerKey`] when `key` is not a
    /// valid Ed25519 public key or is a weak (small-order) key.
    pub fn add_trusted_key(
        &mut self,
        key: [u8; SIGNER_KEY_LENGTH],
    ) -> Result<(), PluginVerifyError> {
        let verifying_key =
            VerifyingKey::from_bytes(&key).map_err(|_error| PluginVerifyError::InvalidSignerKey)?;
        if verifying_key.is_weak() {
            return Err(PluginVerifyError::InvalidSignerKey);
        }
        if !self.trusted_keys.contains(&key) {
            self.trusted_keys.push(key);
        }
        Ok(())
    }

    /// Returns `true` when `key` is in the trusted set.
    #[must_use]
    pub fn is_trusted(&self, key: &[u8; SIGNER_KEY_LENGTH]) -> bool {
        self.trusted_keys.contains(key)
    }

    /// Verifies a `.cxp` bundle held in memory.
    ///
    /// # Errors
    ///
    /// Returns the [`PluginVerifyError`] describing why the bundle was
    /// rejected; see the module documentation for the bundle format.
    pub fn verify_bytes(&self, archive_bytes: &[u8]) -> Result<VerifiedPlugin, PluginVerifyError> {
        self.verify_reader(Cursor::new(archive_bytes))
    }

    /// Verifies the `.cxp` bundle at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginVerifyError::Io`] when the file cannot be opened,
    /// or the [`PluginVerifyError`] describing why the bundle was rejected.
    pub fn verify_path(&self, path: &Path) -> Result<VerifiedPlugin, PluginVerifyError> {
        let file = fs::File::open(path)?;
        self.verify_reader(file)
    }

    /// Verifies a `.cxp` bundle read from `reader`.
    ///
    /// Checks run in this order: archive structure, manifest parsing,
    /// `manifest_version` against [`CURRENT_MANIFEST_VERSION`], signer trust
    /// (when official-only), signature validity, entrypoint path safety,
    /// and entrypoint presence. Uncompressed entries are capped as they are
    /// read (manifest 1 MiB, signature 1 KiB, entrypoint 128 MiB), so an
    /// oversized entry is rejected with
    /// [`PluginVerifyError::EntryTooLarge`] before it can exhaust memory.
    ///
    /// # Errors
    ///
    /// Returns the [`PluginVerifyError`] describing why the bundle was
    /// rejected.
    pub fn verify_reader<R>(&self, reader: R) -> Result<VerifiedPlugin, PluginVerifyError>
    where
        R: Read + Seek,
    {
        let mut archive = ZipArchive::new(reader)?;

        let manifest_bytes = read_entry(
            &mut archive,
            MANIFEST_ENTRY,
            MAX_MANIFEST_BYTES,
            PluginVerifyError::MissingManifest,
        )?;
        let manifest: PluginManifest = serde_json::from_slice(&manifest_bytes)?;

        if manifest.manifest_version != CURRENT_MANIFEST_VERSION {
            return Err(PluginVerifyError::UnsupportedManifestVersion {
                found: manifest.manifest_version,
                supported: CURRENT_MANIFEST_VERSION,
            });
        }

        let signature_blob = read_entry(
            &mut archive,
            SIGNATURE_ENTRY,
            MAX_SIGNATURE_BYTES,
            PluginVerifyError::MissingSignature,
        )?;
        if signature_blob.len() != SIGNATURE_BLOB_LENGTH {
            return Err(PluginVerifyError::InvalidSignature);
        }
        let signer: [u8; SIGNER_KEY_LENGTH] = signature_blob[..SIGNER_KEY_LENGTH]
            .try_into()
            .map_err(|_error| PluginVerifyError::InvalidSignature)?;
        let signature_bytes: [u8; SIGNATURE_LENGTH] = signature_blob[SIGNER_KEY_LENGTH..]
            .try_into()
            .map_err(|_error| PluginVerifyError::InvalidSignature)?;

        if self.official_only && !self.is_trusted(&signer) {
            return Err(PluginVerifyError::UntrustedSigner(signer));
        }

        let verifying_key = VerifyingKey::from_bytes(&signer)
            .map_err(|_error| PluginVerifyError::InvalidSignerKey)?;
        let signature = Signature::from_bytes(&signature_bytes);
        verifying_key
            .verify_strict(&manifest_bytes, &signature)
            .map_err(|_error| PluginVerifyError::InvalidSignature)?;

        if !is_safe_entrypoint(&manifest.entrypoint) {
            return Err(PluginVerifyError::InvalidEntrypoint(
                manifest.entrypoint.clone(),
            ));
        }
        let entrypoint_bytes = read_entry(
            &mut archive,
            &manifest.entrypoint,
            MAX_ENTRYPOINT_BYTES,
            PluginVerifyError::MissingEntrypoint(manifest.entrypoint.clone()),
        )?;

        let mut manifest_sha256 = [0u8; DIGEST_LENGTH];
        manifest_sha256.copy_from_slice(&Sha256::digest(&manifest_bytes));

        tracing::debug!(
            plugin_id = manifest.id.as_str(),
            "verified signed plugin bundle"
        );

        Ok(VerifiedPlugin {
            manifest,
            signer,
            manifest_sha256,
            entrypoint_bytes,
        })
    }
}

/// A `.cxp` bundle that passed [`TrustStore`] verification.
#[derive(Debug, Clone, PartialEq, Default)]
#[non_exhaustive]
pub struct VerifiedPlugin {
    /// The verified manifest from `manifest.json`.
    pub manifest: PluginManifest,
    /// The publisher verifying key embedded in `manifest.sig`.
    pub signer: [u8; SIGNER_KEY_LENGTH],
    /// SHA-256 digest of the exact signed `manifest.json` bytes.
    pub manifest_sha256: [u8; DIGEST_LENGTH],
    /// Contents of the bundle entrypoint named by the manifest.
    pub entrypoint_bytes: Vec<u8>,
}

impl VerifiedPlugin {
    /// Writes the entrypoint bytes under `dest_dir`, creating parent
    /// directories as needed, and marks the result executable on Unix.
    ///
    /// Returns the path of the written entrypoint.
    ///
    /// # Errors
    ///
    /// Returns [`PluginVerifyError::Io`] when the entrypoint cannot be
    /// written.
    pub fn extract_entrypoint(&self, dest_dir: &Path) -> Result<PathBuf, PluginVerifyError> {
        let destination = dest_dir.join(&self.manifest.entrypoint);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&destination, &self.entrypoint_bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let permissions = fs::Permissions::from_mode(ENTRYPOINT_MODE);
            fs::set_permissions(&destination, permissions)?;
        }
        Ok(destination)
    }
}

/// Reads one entry from the archive, decoding it into memory under a size
/// cap. Returns `missing` when the archive has no such entry.
///
/// The declared uncompressed size is checked first, and the read itself is
/// bounded with `take(max_bytes + 1)`, so an entry whose zip header spoofs
/// a small size still cannot expand past the cap in memory; the extra byte
/// distinguishes "exactly at the cap" from "over the cap".
fn read_entry<R>(
    archive: &mut ZipArchive<R>,
    name: &str,
    max_bytes: u64,
    missing: PluginVerifyError,
) -> Result<Vec<u8>, PluginVerifyError>
where
    R: Read + Seek,
{
    let entry = archive.by_name(name).map_err(|error| match error {
        ZipError::FileNotFound => missing,
        ZipError::Io(source) => PluginVerifyError::Io(source),
        other => other.into(),
    })?;

    let declared_bytes = entry.size();
    if declared_bytes > max_bytes {
        return Err(PluginVerifyError::EntryTooLarge {
            entry: name.to_owned(),
            max_bytes,
            actual_bytes: declared_bytes,
        });
    }

    let mut bytes = Vec::new();
    entry
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    let actual_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_bytes > max_bytes {
        return Err(PluginVerifyError::EntryTooLarge {
            entry: name.to_owned(),
            max_bytes,
            actual_bytes,
        });
    }
    Ok(bytes)
}

/// Returns `true` when `entrypoint` is a non-empty relative path made only
/// of normal components, so it cannot escape an extraction directory.
fn is_safe_entrypoint(entrypoint: &str) -> bool {
    let path = Path::new(entrypoint);
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}
