//! Corsax Host core: event bus, signed plugin loading, and chain orchestration.

/// Broadcast event hub for connection state, telemetry, and log events.
pub mod events;
/// Chain orchestration over out-of-process plugin child processes.
pub mod orchestrator;
/// Signed `.cxp` bundle verification and the plugin trust store.
pub mod plugin;

pub use events::{CorsaxEvent, EventBus};
pub use orchestrator::{ChainOrchestrator, HopCommand, OrchestratorError};
pub use plugin::{PluginVerifyError, TrustStore, VerifiedPlugin};
