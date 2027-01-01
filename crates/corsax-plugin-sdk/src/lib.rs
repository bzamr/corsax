//! Wire types and constants for the Corsax out-of-process plugin protocol.
//!
//! The protocol is documented in `docs/plugin-protocol.md`. This crate contains
//! data types, their Serde implementations, method-name constants, and JSON-RPC
//! error codes. It has no dependency on the Corsax Host, an async runtime, or an
//! RPC framework.
//!
//! # Examples
//!
//! ```
//! use corsax_plugin_sdk::{Manifest, SDK_VERSION};
//!
//! let manifest = Manifest {
//!     id: "io.example.plugin".to_owned(),
//!     name: "Example Plugin".to_owned(),
//!     version: "0.1.0".to_owned(),
//!     sdk_version: SDK_VERSION,
//!     entrypoint: "bin/plugin".to_owned(),
//! };
//! let json = serde_json::to_string(&manifest)?;
//! let decoded: Manifest = serde_json::from_str(&json)?;
//! assert_eq!(decoded, manifest);
//! # Ok::<(), serde_json::Error>(())
//! ```

mod locations;
mod manifest;
mod messages;

pub use locations::{ListLocationsParams, ListLocationsResult, Location};
pub use manifest::{Manifest, is_safe_plugin_id, plugin_id_eq, plugin_id_key};
pub use messages::{
    ActionDescriptor, GetSchemasResult, HelloResult, InvokeActionParams, InvokeActionResult,
    LogLevel, LogParams, PluginState, StartParams, StartResult, StatusResult, StopResult,
};
pub use serde_json::{Map, Value};

/// Wire protocol version implemented by this crate.
pub const SDK_VERSION: u32 = 1;

/// JSON-RPC method name for the `hello` request.
pub const METHOD_HELLO: &str = "hello";
/// JSON-RPC method name for the `start` request.
pub const METHOD_START: &str = "start";
/// JSON-RPC method name for the `stop` request.
pub const METHOD_STOP: &str = "stop";
/// JSON-RPC method name for the `status` request.
pub const METHOD_STATUS: &str = "status";
/// JSON-RPC method name for the `log` notification.
pub const METHOD_LOG: &str = "log";
/// JSON-RPC method name for the optional `get_schemas` request.
pub const METHOD_GET_SCHEMAS: &str = "get_schemas";
/// JSON-RPC method name for the optional `invoke_action` request.
pub const METHOD_INVOKE_ACTION: &str = "invoke_action";
/// JSON-RPC method name for the optional `list_locations` request.
pub const METHOD_LIST_LOCATIONS: &str = "list_locations";

/// JSON-RPC 2.0 parse error code.
pub const ERROR_PARSE_ERROR: i32 = -32700;
/// JSON-RPC 2.0 invalid request error code.
pub const ERROR_INVALID_REQUEST: i32 = -32600;
/// JSON-RPC 2.0 method not found error code.
pub const ERROR_METHOD_NOT_FOUND: i32 = -32601;
/// JSON-RPC 2.0 invalid params error code.
pub const ERROR_INVALID_PARAMS: i32 = -32602;
/// JSON-RPC 2.0 internal error code.
pub const ERROR_INTERNAL_ERROR: i32 = -32603;
