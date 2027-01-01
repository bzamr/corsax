//! Settings metadata and action commands on the connection worker.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;

use corsax_core::{
    ConfigSchema, GetSchemasResult, HelloResult, HostError, InvokeActionParams, InvokeActionResult,
    ListLocationsParams, Location,
};
use serde_json::Value;

use super::locations::{data_config_path, files_dir};
use super::{WorkerEvent, WorkerSettings, WorkerState};

/// Handshake and optional schema metadata for the settings panel.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PluginMetadata {
    pub(crate) hello: HelloResult,
    pub(crate) schemas: GetSchemasResult,
}

/// Location discovery result returned by the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocationDiscovery {
    pub(crate) has_locations: bool,
    pub(crate) locations: Vec<Location>,
}

/// A response routed back to the settings controller.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum PluginSettingsEvent {
    Metadata {
        request_id: u64,
        result: Result<PluginMetadata, String>,
    },
    Action {
        request_id: u64,
        result: Result<InvokeActionResult, String>,
    },
}

pub(super) fn handle_metadata(
    request_id: u64,
    plugin_path: PathBuf,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
) {
    let result = with_host(state, &plugin_path, |host| {
        let hello = host
            .hello()
            .ok_or_else(|| "plugin handshake metadata is unavailable".to_owned())?;
        let schemas = host.get_schemas().map_err(|error| error.to_string())?;
        Ok(PluginMetadata { hello, schemas })
    });
    let _ = events.send(WorkerEvent::PluginSettings(PluginSettingsEvent::Metadata {
        request_id,
        result,
    }));
}

pub(super) fn handle_action(
    request_id: u64,
    plugin_path: PathBuf,
    params: InvokeActionParams,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
) {
    let result = with_host(state, &plugin_path, |host| {
        host.invoke_action(params)
            .map_err(|error| error.to_string())
    });
    let _ = events.send(WorkerEvent::PluginSettings(PluginSettingsEvent::Action {
        request_id,
        result,
    }));
}

pub(super) fn handle_locations(
    request_id: u64,
    plugin_path: PathBuf,
    settings: &WorkerSettings,
    state: &mut WorkerState,
    events: &Sender<WorkerEvent>,
) {
    let result = with_host(state, &plugin_path, |host| {
        let hello = host
            .hello()
            .ok_or_else(|| "plugin handshake metadata is unavailable".to_owned())?;
        if !hello.has_locations {
            return Ok(LocationDiscovery {
                has_locations: false,
                locations: Vec::new(),
            });
        }
        let params = location_params(settings, host, &plugin_path)?;
        let result = host
            .list_locations(params)
            .map_err(|error| error.to_string())?;
        Ok(LocationDiscovery {
            has_locations: true,
            locations: result.locations,
        })
    });
    let _ = events.send(WorkerEvent::Locations {
        request_id,
        plugin_path,
        result,
    });
}

trait ControlHost {
    fn plugin_id(&self) -> &str;
    fn plugin_dir(&self) -> &Path;
    fn launch(&mut self) -> Result<HelloResult, HostError>;
    fn hello(&self) -> Option<HelloResult>;
    fn get_schemas(&mut self) -> Result<GetSchemasResult, HostError>;
    fn invoke_action(
        &mut self,
        params: InvokeActionParams,
    ) -> Result<InvokeActionResult, HostError>;
    fn list_locations(
        &mut self,
        params: ListLocationsParams,
    ) -> Result<corsax_core::ListLocationsResult, HostError>;
    fn shutdown(&mut self) -> Result<(), String>;
}

#[cfg(all(unix, not(target_os = "android")))]
impl ControlHost for corsax_core::PluginHost {
    fn plugin_id(&self) -> &str {
        &self.manifest().id
    }

    fn plugin_dir(&self) -> &Path {
        self.plugin_dir()
    }

    fn launch(&mut self) -> Result<HelloResult, HostError> {
        self.launch()
    }

    fn hello(&self) -> Option<HelloResult> {
        self.hello()
    }

    fn get_schemas(&mut self) -> Result<GetSchemasResult, HostError> {
        self.get_schemas()
    }

    fn invoke_action(
        &mut self,
        params: InvokeActionParams,
    ) -> Result<InvokeActionResult, HostError> {
        self.invoke_action(params)
    }

    fn list_locations(
        &mut self,
        params: ListLocationsParams,
    ) -> Result<corsax_core::ListLocationsResult, HostError> {
        self.list_locations(params)
    }

    fn shutdown(&mut self) -> Result<(), String> {
        self.stop().map(|_| ()).map_err(|error| error.to_string())
    }
}

#[cfg(target_os = "android")]
impl ControlHost for crate::android::AndroidPluginHost {
    fn plugin_id(&self) -> &str {
        &self.manifest().id
    }

    fn plugin_dir(&self) -> &Path {
        self.plugin_dir()
    }

    fn launch(&mut self) -> Result<HelloResult, HostError> {
        self.launch()
    }

    fn hello(&self) -> Option<HelloResult> {
        self.hello()
    }

    fn get_schemas(&mut self) -> Result<GetSchemasResult, HostError> {
        self.get_schemas()
    }

    fn invoke_action(
        &mut self,
        params: InvokeActionParams,
    ) -> Result<InvokeActionResult, HostError> {
        self.invoke_action(params)
    }

    fn list_locations(
        &mut self,
        params: ListLocationsParams,
    ) -> Result<corsax_core::ListLocationsResult, HostError> {
        self.list_locations(params)
    }

    fn shutdown(&mut self) -> Result<(), String> {
        let stopped = self.stop().map(|_| ()).map_err(|error| error.to_string());
        let unbound = self.unbind();
        stopped.and(unbound)
    }
}

fn location_params(
    settings: &WorkerSettings,
    host: &mut dyn ControlHost,
    _plugin_path: &Path,
) -> Result<ListLocationsParams, String> {
    let plugin_id = host.plugin_id().to_owned();
    let data_config = data_config_path(settings, &plugin_id);
    let config = crate::config::load_config_for_plugin_paths(
        host.plugin_dir(),
        data_config.as_deref(),
        settings.config.as_ref(),
    )?;
    let schemas = host.get_schemas().map_err(|error| error.to_string())?;
    let secret_keys = schemas
        .config_schema
        .as_ref()
        .and_then(|schema| ConfigSchema::from_value(Value::Object(schema.clone())).ok())
        .map(|schema| {
            schema
                .fields()
                .iter()
                .filter(|field| field.secret)
                .map(|field| field.name.clone())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let secret_refs = secret_keys.iter().map(String::as_str).collect::<Vec<_>>();
    let secrets = settings
        .secret_store
        .load_secrets(&plugin_id, &secret_refs)
        .map_err(|error| format!("could not load plugin secrets: {error}"))?
        .into_iter()
        .map(|(key, value)| (key, Value::String(value)))
        .collect();
    Ok(ListLocationsParams {
        config,
        secrets,
        files_dir: files_dir(settings, &plugin_id),
    })
}

fn with_host<T>(
    state: &mut WorkerState,
    plugin_path: &Path,
    operation: impl FnOnce(&mut dyn ControlHost) -> Result<T, String>,
) -> Result<T, String> {
    #[cfg(unix)]
    if let Some(active) = state.active.as_mut()
        && (ControlHost::plugin_dir(&active.host) == plugin_path
            || active.host.plugin_id()
                == plugin_path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or_default())
    {
        return operation(&mut active.host);
    }

    let mut host = open_host(plugin_path)?;
    host.launch().map_err(|error| error.to_string())?;
    let result = operation(host.as_mut());
    let cleanup = host.shutdown();
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error),
    }
}

#[cfg(all(unix, not(target_os = "android")))]
fn open_host(plugin_path: &Path) -> Result<Box<dyn ControlHost>, String> {
    corsax_core::PluginHost::load(plugin_path)
        .map(|host| Box::new(host) as Box<dyn ControlHost>)
        .map_err(|error| error.to_string())
}

#[cfg(target_os = "android")]
fn open_host(plugin_path: &Path) -> Result<Box<dyn ControlHost>, String> {
    crate::android::AndroidPluginHost::open(plugin_path)
        .map(|host| Box::new(host) as Box<dyn ControlHost>)
        .map_err(|error| error.to_string())
}

#[cfg(not(unix))]
fn open_host(_plugin_path: &Path) -> Result<Box<dyn ControlHost>, String> {
    Err("the out-of-process plugin host requires a Unix platform".to_owned())
}
