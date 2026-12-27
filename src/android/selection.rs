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
mod tests {
    use super::*;

    #[test]
    fn parses_only_well_formed_service_entries() {
        assert_eq!(
            parse_service_entry("com.example.plugin|com.example.PluginService"),
            Some((
                "com.example.plugin".to_owned(),
                "com.example.PluginService".to_owned()
            ))
        );
        for invalid in [
            "",
            "com.example.plugin",
            "|com.example.PluginService",
            "com.example.plugin|",
            " com.example.plugin|com.example.PluginService",
            "com.example.plugin|com.example.PluginService|extra",
        ] {
            assert_eq!(parse_service_entry(invalid), None, "{invalid:?}");
        }
    }

    #[test]
    fn finalize_is_deterministic_across_orderings_and_dedupes_case_insensitively() {
        let root = Path::new("/data/user/0/io.github.bzamr.corsax/files/plugins");
        let build = |order: [usize; 4]| {
            let all = [
                ServiceCandidate {
                    id: "io.example.alpha".to_owned(),
                    package: "com.zeta.plugin".to_owned(),
                    service_class: "com.zeta.PluginService".to_owned(),
                },
                ServiceCandidate {
                    id: "io.example.Duplicate".to_owned(),
                    package: "com.b.plugin".to_owned(),
                    service_class: "com.b.PluginService".to_owned(),
                },
                ServiceCandidate {
                    id: "io.example.duplicate".to_owned(),
                    package: "com.a.plugin".to_owned(),
                    service_class: "com.a.PluginService".to_owned(),
                },
                ServiceCandidate {
                    id: "../unsafe".to_owned(),
                    package: "com.c.plugin".to_owned(),
                    service_class: "com.c.PluginService".to_owned(),
                },
            ];
            order
                .into_iter()
                .map(|index| all[index].clone())
                .collect::<Vec<_>>()
        };

        let first = finalize_candidates(root, build([0, 1, 2, 3]));
        let second = finalize_candidates(root, build([3, 2, 0, 1]));
        assert_eq!(first, second);
        assert_eq!(first.len(), 2);

        assert_eq!(first[0].id, "io.example.alpha");
        assert_eq!(first[0].path, root.join("io.example.alpha"));
        assert_eq!(first[0].package, "com.zeta.plugin");

        // Case variants keep the lexicographically first package/service pair
        // (com.a.plugin), and the path is the required `<plugins>/<id>` folder.
        assert_eq!(first[1].id, "io.example.duplicate");
        assert_eq!(first[1].path, root.join("io.example.duplicate"));
        assert_eq!(first[1].package, "com.a.plugin");
        assert_eq!(first[1].service_class, "com.a.PluginService");
    }
}
