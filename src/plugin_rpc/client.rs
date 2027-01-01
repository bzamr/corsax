//! JSON-RPC request/response matching for the Android transport.

use std::time::{Duration, Instant};

#[cfg(target_os = "android")]
use corsax_core::{
    ERROR_METHOD_NOT_FOUND, GetSchemasResult, InvokeActionParams, InvokeActionResult,
    ListLocationsParams, ListLocationsResult, METHOD_GET_SCHEMAS, METHOD_INVOKE_ACTION,
    METHOD_LIST_LOCATIONS,
};
use corsax_core::{LogParams, METHOD_LOG};
use serde_json::Value;

use super::{RpcClient, RpcError, RpcTransport, TransportReceive};

impl<T: RpcTransport> RpcClient<T> {
    #[cfg(target_os = "android")]
    pub(crate) fn get_schemas(&mut self, timeout: Duration) -> Result<GetSchemasResult, RpcError> {
        let value = match self.call(METHOD_GET_SCHEMAS, serde_json::json!({}), timeout) {
            Ok(value) => value,
            Err(RpcError::Rpc { code, .. }) if code == i64::from(ERROR_METHOD_NOT_FOUND) => {
                return Ok(GetSchemasResult::default());
            }
            Err(error) => return Err(error),
        };
        if value.is_null() {
            return Ok(GetSchemasResult::default());
        }
        serde_json::from_value(value).map_err(|source| RpcError::InvalidResponse {
            method: METHOD_GET_SCHEMAS,
            source,
        })
    }

    #[cfg(target_os = "android")]
    pub(crate) fn list_locations(
        &mut self,
        params: ListLocationsParams,
        timeout: Duration,
    ) -> Result<ListLocationsResult, RpcError> {
        let params = serde_json::to_value(params).map_err(|source| RpcError::Serialize {
            method: METHOD_LIST_LOCATIONS,
            source,
        })?;
        let value = match self.call(METHOD_LIST_LOCATIONS, params, timeout) {
            Ok(value) => value,
            Err(RpcError::Rpc { code, .. }) if code == i64::from(ERROR_METHOD_NOT_FOUND) => {
                return Ok(ListLocationsResult::default());
            }
            Err(error) => return Err(error),
        };
        serde_json::from_value(value).map_err(|source| RpcError::InvalidResponse {
            method: METHOD_LIST_LOCATIONS,
            source,
        })
    }

    #[cfg(target_os = "android")]
    pub(crate) fn invoke_action(
        &mut self,
        params: InvokeActionParams,
        timeout: Duration,
    ) -> Result<InvokeActionResult, RpcError> {
        let params = serde_json::to_value(params).map_err(|source| RpcError::Serialize {
            method: METHOD_INVOKE_ACTION,
            source,
        })?;
        let value = self.call(METHOD_INVOKE_ACTION, params, timeout)?;
        serde_json::from_value(value).map_err(|source| RpcError::InvalidResponse {
            method: METHOD_INVOKE_ACTION,
            source,
        })
    }

    pub(super) fn call(
        &mut self,
        method: &'static str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, RpcError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let message = serde_json::to_string(&request)
            .map_err(|source| RpcError::Serialize { method, source })?;
        self.transport
            .send(&message)
            .map_err(|message| RpcError::Transport {
                context: "sending JSON-RPC request",
                message,
            })?;

        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_default();
            if remaining.is_zero() {
                return Err(RpcError::Timeout { operation: method });
            }
            let received =
                self.transport
                    .receive(remaining)
                    .map_err(|message| RpcError::Transport {
                        context: "receiving JSON-RPC response",
                        message,
                    })?;
            let raw = match received {
                TransportReceive::Message(raw) => raw,
                TransportReceive::Timeout => {
                    return Err(RpcError::Timeout { operation: method });
                }
                TransportReceive::Disconnected => {
                    return Err(RpcError::Disconnected {
                        reason: "plugin disconnected".to_owned(),
                    });
                }
            };
            let parsed: Value =
                serde_json::from_str(&raw).map_err(|error| RpcError::Malformed {
                    detail: format!("invalid JSON: {error}"),
                })?;
            let Some(object) = parsed.as_object() else {
                return Err(RpcError::Malformed {
                    detail: "JSON-RPC message must be an object".to_owned(),
                });
            };
            if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                return Err(RpcError::Malformed {
                    detail: "missing or unsupported jsonrpc version".to_owned(),
                });
            }

            let response_id = object.get("id");
            let has_id = response_id.is_some_and(|value| !value.is_null());
            if !has_id {
                if let Some(notification_method) = object.get("method").and_then(Value::as_str) {
                    if notification_method == METHOD_LOG {
                        let params = object.get("params").cloned().unwrap_or(Value::Null);
                        match serde_json::from_value::<LogParams>(params) {
                            Ok(params) => tracing::trace!(
                                target: "corsax_rpc",
                                plugin = %self.plugin_id,
                                level = ?params.level,
                                message = %params.message,
                                "plugin log notification"
                            ),
                            Err(error) => tracing::warn!(
                                target: "corsax_rpc",
                                plugin = %self.plugin_id,
                                "plugin sent invalid log notification: {error}"
                            ),
                        }
                    } else {
                        tracing::warn!(
                            target: "corsax_rpc",
                            plugin = %self.plugin_id,
                            method = %notification_method,
                            "ignoring unknown plugin notification"
                        );
                    }
                    continue;
                }
                return Err(RpcError::Malformed {
                    detail: "JSON-RPC message has neither id nor method".to_owned(),
                });
            }

            if object.contains_key("method") {
                tracing::warn!(
                    target: "corsax_rpc",
                    plugin = %self.plugin_id,
                    "ignoring unexpected request from plugin"
                );
                continue;
            }

            let expected_id = Value::from(id);
            if response_id != Some(&expected_id) {
                tracing::warn!(
                    target: "corsax_rpc",
                    plugin = %self.plugin_id,
                    expected = id,
                    "ignoring response with unexpected id"
                );
                continue;
            }

            if let Some(error) = object.get("error").filter(|value| !value.is_null()) {
                let code = error.get("code").and_then(Value::as_i64).ok_or_else(|| {
                    RpcError::Malformed {
                        detail: "JSON-RPC error is missing an integer code".to_owned(),
                    }
                })?;
                let message = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("plugin error")
                    .to_owned();
                return Err(RpcError::Rpc { code, message });
            }
            if let Some(result) = object.get("result") {
                return Ok(result.clone());
            }
            return Err(RpcError::Malformed {
                detail: "JSON-RPC response has neither result nor error".to_owned(),
            });
        }
    }
}
