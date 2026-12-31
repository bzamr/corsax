//! Pure Android plugin-service candidate parsing and deterministic selection.
//!
//! `PackageManager.queryIntentServices` yields `"package|serviceClass"` entries
//! and each bound service reports its plugin id through `hello`. This module
//! keeps the parsing and deterministic case-insensitive deduplication testable
//! on the host, matching Linux discovery's deterministic ordering: duplicate
//! ids keep the lexicographically first candidate (by service entry), then
//! results are sorted by plugin id and path.

#![cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use corsax_core::{is_safe_plugin_id, plugin_id_key};

/// Separator between package name and service class in discovery entries.
const SERVICE_ENTRY_SEPARATOR: char = '|';

/// One discovered plugin service before its `hello`-reported id is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceCandidate {
    /// Plugin id reported by the service's `hello` response.
    pub(crate) id: String,
    /// Plugin version reported by the service's `hello` response.
    pub(crate) version: String,
    /// Android package name that owns the service.
    pub(crate) package: String,
    /// Fully qualified service class name.
    pub(crate) service_class: String,
}

/// A validated, deduplicated service candidate with its synthetic plugin path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiscoveredService {
    /// Plugin id reported by the service's `hello` response.
    pub(crate) id: String,
    /// Plugin version reported by the service's `hello` response.
    pub(crate) version: String,
    /// Synthetic plugin folder `<files>/plugins/<id>`.
    pub(crate) path: PathBuf,
    /// Android package name that owns the service.
    pub(crate) package: String,
    /// Fully qualified service class name.
    pub(crate) service_class: String,
}

/// Parses a `"package|serviceClass"` entry returned by Java discovery.
#[must_use]
pub(crate) fn parse_service_entry(entry: &str) -> Option<(String, String)> {
    let (package, service_class) = entry.split_once(SERVICE_ENTRY_SEPARATOR)?;
    if package.is_empty()
        || service_class.is_empty()
        || package.trim() != package
        || service_class.trim() != service_class
        || package.contains(SERVICE_ENTRY_SEPARATOR)
        || service_class.contains(SERVICE_ENTRY_SEPARATOR)
    {
        return None;
    }
    Some((package.to_owned(), service_class.to_owned()))
}

/// Filters, deduplicates, and sorts service candidates deterministically.
///
/// Unsafe ids and empty components are dropped. Case-only id variants keep the
/// candidate with the lexicographically first `(package, service_class)` pair
/// before results are sorted by `(plugin id, path)`.
#[must_use]
pub(crate) fn finalize_candidates(
    discovery_root: &Path,
    mut candidates: Vec<ServiceCandidate>,
) -> Vec<DiscoveredService> {
    candidates.retain(|candidate| {
        is_safe_plugin_id(&candidate.id)
            && !candidate.package.is_empty()
            && !candidate.service_class.is_empty()
    });
    candidates.sort_by(|left, right| {
        left.package
            .cmp(&right.package)
            .then_with(|| left.service_class.cmp(&right.service_class))
            .then_with(|| left.id.cmp(&right.id))
    });
    let mut seen = BTreeSet::new();
    candidates.retain(|candidate| seen.insert(plugin_id_key(&candidate.id)));

    let mut discovered: Vec<DiscoveredService> = candidates
        .into_iter()
        .map(|candidate| DiscoveredService {
            path: discovery_root.join(&candidate.id),
            id: candidate.id,
            version: candidate.version,
            package: candidate.package,
            service_class: candidate.service_class,
        })
        .collect();
    discovered.sort_by(|left, right| {
        left.id
            .cmp(&right.id)
            .then_with(|| left.path.cmp(&right.path))
            .then_with(|| left.package.cmp(&right.package))
            .then_with(|| left.service_class.cmp(&right.service_class))
    });
    discovered
}

#[cfg(test)]
mod tests;
