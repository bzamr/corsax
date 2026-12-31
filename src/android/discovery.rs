//! Android plugin discovery through `PackageManager.queryIntentServices`.
//!
//! Each candidate is bound with an explicit component, validated with a
//! `hello` request, unbound, deduplicated case-insensitively, and registered by
//! plugin id. Registered plugins get a synthetic folder
//! `<app_files>/plugins/<plugin_id>` that holds `config.json`.

#![cfg(target_os = "android")]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use corsax_core::plugin_id_eq;

use crate::discovery::DiscoveredPlugin;
use crate::plugin_rpc::RpcClient;

use super::jni;
use super::selection::{self, ServiceCandidate};
use super::transport::AndroidTransport;

/// Timeout for binding one candidate service during discovery.
const BIND_TIMEOUT_MS: i64 = 5_000;
/// Timeout for the discovery `hello` handshake.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// Android service component registered for a discovered plugin id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PluginService {
    /// Android package name that owns the service.
    pub(crate) package_name: String,
    /// Fully qualified service class name.
    pub(crate) service_class: String,
}

static REGISTRY: OnceLock<Mutex<BTreeMap<String, PluginService>>> = OnceLock::new();

fn registry() -> &'static Mutex<BTreeMap<String, PluginService>> {
    REGISTRY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Looks up a discovered plugin's service component by plugin id.
#[must_use]
pub(crate) fn lookup_service(plugin_id: &str) -> Option<PluginService> {
    let registry = registry().lock().unwrap_or_else(|error| error.into_inner());
    if let Some(service) = registry.get(plugin_id) {
        return Some(service.clone());
    }
    registry
        .iter()
        .find(|(id, _)| plugin_id_eq(id, plugin_id))
        .map(|(_, service)| service.clone())
}

fn replace_registry(services: &[selection::DiscoveredService]) {
    let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
    registry.clear();
    for service in services {
        registry.insert(
            service.id.clone(),
            PluginService {
                package_name: service.package.clone(),
                service_class: service.service_class.clone(),
            },
        );
    }
}

/// Queries, binds, validates, and registers installed Android plugin services.
///
/// Entries that cannot be parsed, bound, or validated are skipped with a
/// warning. Candidate folders are created under `discovery_root` so config
/// loading can target `<app_files>/plugins/<plugin_id>/config.json`.
pub(crate) fn discover_plugins(discovery_root: &Path) -> Vec<DiscoveredPlugin> {
    let entries = match jni::query_plugin_services() {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(
                target: "corsax_android",
                "failed to query Android plugin services: {error}"
            );
            return Vec::new();
        }
    };

    let mut candidates = Vec::new();
    for entry in entries {
        let Some((package_name, service_class)) = selection::parse_service_entry(&entry) else {
            tracing::warn!(
                target: "corsax_android",
                "skipping malformed Android plugin service entry {entry:?}"
            );
            continue;
        };
        if let Err(error) = jni::bind_plugin(&package_name, &service_class, BIND_TIMEOUT_MS) {
            tracing::warn!(
                target: "corsax_android",
                package = %package_name,
                service = %service_class,
                "skipping unavailable Android plugin service: {error}"
            );
            continue;
        }
        let mut client =
            RpcClient::new(format!("{package_name}/{service_class}"), AndroidTransport);
        let hello = client.hello(None, HELLO_TIMEOUT);
        if let Err(error) = jni::unbind_plugin() {
            tracing::warn!(
                target: "corsax_android",
                package = %package_name,
                service = %service_class,
                "failed to unbind Android plugin service after discovery: {error}"
            );
        }
        match hello {
            Ok(hello) => candidates.push(ServiceCandidate {
                id: hello.id,
                version: hello.version,
                package: package_name,
                service_class,
            }),
            Err(error) => {
                tracing::warn!(
                    target: "corsax_android",
                    package = %package_name,
                    service = %service_class,
                    "skipping Android plugin service with invalid hello response: {error}"
                );
            }
        }
    }

    let discovered = selection::finalize_candidates(discovery_root, candidates);
    let mut valid = Vec::with_capacity(discovered.len());
    for service in discovered {
        match fs::create_dir_all(&service.path) {
            Ok(()) => valid.push(service),
            Err(error) => {
                tracing::warn!(
                    target: "corsax_android",
                    path = %service.path.display(),
                    "failed to create Android plugin folder: {error}"
                );
            }
        }
    }
    replace_registry(&valid);
    valid
        .into_iter()
        .map(|service| DiscoveredPlugin {
            name: service.id.clone(),
            id: service.id,
            version: service.version,
            path: service.path,
        })
        .collect()
}
