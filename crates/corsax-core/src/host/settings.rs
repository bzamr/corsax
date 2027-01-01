//! Optional schema and action requests on a launched plugin host.

use std::time::{Duration, Instant};

use corsax_plugin_sdk::{
    ERROR_METHOD_NOT_FOUND, GetSchemasResult, InvokeActionParams, InvokeActionResult,
    ListLocationsParams, ListLocationsResult, METHOD_GET_SCHEMAS, METHOD_INVOKE_ACTION,
    METHOD_LIST_LOCATIONS,
};
use jsonrpc_lite::Params;
use serde_json::Value;

use crate::error::HostError;

use super::PluginHost;

const SCHEMA_TIMEOUT: Duration = Duration::from_secs(10);
const ACTION_TIMEOUT: Duration = Duration::from_secs(30);

impl PluginHost {
    /// Requests optional schemas, treating method-not-found as no schemas.
    pub fn get_schemas(&mut self) -> Result<GetSchemasResult, HostError> {
        let value =
            match self.call_settings(METHOD_GET_SCHEMAS, serde_json::json!({}), SCHEMA_TIMEOUT) {
                Ok(value) => value,
                Err(error) if is_method_not_found(&error) => {
                    return Ok(GetSchemasResult::default());
                }
                Err(error) => return Err(error),
            };
        decode_schemas(value)
    }

    /// Requests the optional location list without changing lifecycle state.
    ///
    /// Method-not-found is treated as an empty list for older v1 plugins.
    pub fn list_locations(
        &mut self,
        params: ListLocationsParams,
    ) -> Result<ListLocationsResult, HostError> {
        let params = serde_json::to_value(params).map_err(|source| HostError::Serialize {
            method: METHOD_LIST_LOCATIONS,
            source,
        })?;
        let value = match self.call_settings(METHOD_LIST_LOCATIONS, params, SCHEMA_TIMEOUT) {
            Ok(value) => value,
            Err(error) if is_method_not_found(&error) => {
                return Ok(ListLocationsResult::default());
            }
            Err(error) => return Err(error),
        };
        serde_json::from_value(value).map_err(|source| HostError::InvalidResponse {
            method: METHOD_LIST_LOCATIONS,
            source,
        })
    }

    /// Invokes an action without changing the host lifecycle state.
    pub fn invoke_action(
        &mut self,
        params: InvokeActionParams,
    ) -> Result<InvokeActionResult, HostError> {
        let params = serde_json::to_value(params).map_err(|source| HostError::Serialize {
            method: METHOD_INVOKE_ACTION,
            source,
        })?;
        let value = self.call_settings(METHOD_INVOKE_ACTION, params, ACTION_TIMEOUT)?;
        decode_action(value)
    }

    fn call_settings(
        &mut self,
        method: &'static str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, HostError> {
        let runtime = self.runtime.as_mut().ok_or(HostError::NotLaunched)?;
        runtime.call(method, Params::from(params), Instant::now() + timeout)
    }
}

fn decode_schemas(value: Value) -> Result<GetSchemasResult, HostError> {
    serde_json::from_value(value).map_err(|source| HostError::InvalidResponse {
        method: METHOD_GET_SCHEMAS,
        source,
    })
}

fn decode_action(value: Value) -> Result<InvokeActionResult, HostError> {
    serde_json::from_value(value).map_err(|source| HostError::InvalidResponse {
        method: METHOD_INVOKE_ACTION,
        source,
    })
}

fn is_method_not_found(error: &HostError) -> bool {
    matches!(error, HostError::Rpc { code, .. } if *code == i64::from(ERROR_METHOD_NOT_FOUND))
}
