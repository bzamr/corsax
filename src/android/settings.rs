//! Optional schema and action requests for Android plugin services.

#![cfg(target_os = "android")]

use std::time::Duration;

use corsax_core::{GetSchemasResult, HostError, InvokeActionParams, InvokeActionResult};

use super::host::{AndroidPluginHost, rpc_to_host_error};

const SCHEMA_TIMEOUT: Duration = Duration::from_secs(10);
const ACTION_TIMEOUT: Duration = Duration::from_secs(30);

impl AndroidPluginHost {
    pub(crate) fn get_schemas(&mut self) -> Result<GetSchemasResult, HostError> {
        let client = self.client.as_mut().ok_or(HostError::NotLaunched)?;
        client
            .get_schemas(SCHEMA_TIMEOUT)
            .map_err(rpc_to_host_error)
    }

    pub(crate) fn invoke_action(
        &mut self,
        params: InvokeActionParams,
    ) -> Result<InvokeActionResult, HostError> {
        let client = self.client.as_mut().ok_or(HostError::NotLaunched)?;
        client
            .invoke_action(params, ACTION_TIMEOUT)
            .map_err(rpc_to_host_error)
    }
}
