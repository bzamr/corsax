//! Broadcast event hub connecting the chain orchestrator to the UI.
//!
//! The orchestrator publishes [`CorsaxEvent`]s; any number of subscribers
//! (UI surfaces, a speedometer, a logger) receive copies through
//! [`EventBus::subscribe`]. Publishing with no subscribers is a no-op that
//! returns `0`.

use std::fmt;

use corsax_domain::{ConnectionState, LogEvent, TelemetrySnapshot};
use tokio::sync::broadcast;

/// Number of events retained for each subscriber when the bus is created
/// with [`EventBus::new`].
pub const DEFAULT_EVENT_BUS_CAPACITY: usize = 256;

/// An event published on the [`EventBus`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CorsaxEvent {
    /// The lifecycle state of the connection changed.
    StateChanged(ConnectionState),
    /// A fresh throughput snapshot is available.
    Telemetry(TelemetrySnapshot),
    /// A structured log record was produced.
    Log(LogEvent),
}

/// A broadcast hub for [`CorsaxEvent`]s.
///
/// Cloning an `EventBus` is cheap: every clone publishes to and subscribes
/// from the same broadcast channel.
#[derive(Clone)]
#[non_exhaustive]
pub struct EventBus {
    sender: broadcast::Sender<CorsaxEvent>,
}

impl fmt::Debug for EventBus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventBus")
            .field("receiver_count", &self.sender.receiver_count())
            .finish()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    /// Creates a bus retaining [`DEFAULT_EVENT_BUS_CAPACITY`] events per
    /// subscriber.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_EVENT_BUS_CAPACITY)
    }

    /// Creates a bus retaining `capacity` events per subscriber.
    ///
    /// A capacity of `0` is clamped to `1`, because the underlying broadcast
    /// channel cannot have zero capacity. Subscribers that lag behind by
    /// more than `capacity` events miss the oldest ones and observe a
    /// [`broadcast::error::RecvError::Lagged`] error on receipt.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity.max(1));
        Self { sender }
    }

    /// Publishes `event` to every current subscriber.
    ///
    /// Returns the number of subscribers the event was delivered to, or `0`
    /// when nobody is subscribed (the event is then dropped by design).
    #[must_use]
    pub fn publish(&self, event: CorsaxEvent) -> usize {
        // `SendError` only means there are no subscribers; the count
        // defaults to the correct `0` in that case.
        self.sender.send(event).unwrap_or_default()
    }

    /// Subscribes to future events. The returned receiver only observes
    /// events published after this call.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<CorsaxEvent> {
        self.sender.subscribe()
    }

    /// Returns the number of active subscribers.
    #[must_use]
    pub fn receiver_count(&self) -> usize {
        self.sender.receiver_count()
    }
}
