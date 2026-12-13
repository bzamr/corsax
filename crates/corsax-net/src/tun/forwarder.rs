//! Construction and lifecycle of the userspace TUN forwarder.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::os::fd::OwnedFd;

use smoltcp::time::Instant;
#[cfg(unix)]
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::sleep;
use tracing::{debug, warn};

use crate::speedometer::Speedometer;

#[cfg(unix)]
use super::set_fd_nonblocking;
use super::{
    Engine, InternalEvent, QueueCloseGuard, QueueInner, Transport, TunConfig, TunError,
    VirtualTunHandle, spawn_pumps,
};

/// Capacity of the channel carrying flow and pump events to the engine.
const ENGINE_EVENT_CAPACITY: usize = 256;
/// Upper bound on one engine wait, so lost wakeups still make progress
/// within a few milliseconds instead of stalling until a stack timer.
const MAX_ENGINE_WAIT: Duration = Duration::from_millis(5);

/// Userspace TUN forwarder terminating TCP flows into SOCKS5 tunnels.
///
/// Bind with [`TunForwarder::bind`] (creates the TUN device, needs
/// privilege), [`TunForwarder::from_async_device`] or
/// [`TunForwarder::from_owned_fd`] (adopt a device a privileged helper
/// created), or [`TunForwarder::with_virtual_device`] (unprivileged
/// tests). Then drive it with [`TunForwarder::run`], passing a [`watch`]
/// receiver to request shutdown; sending `true` (or dropping the sender)
/// aborts active relays and returns cleanly.
///
/// # Examples
///
/// ```no_run
/// #[tokio::main(flavor = "current_thread")]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     use std::net::SocketAddr;
///
///     use corsax_net::{TunConfig, TunForwarder};
///     use tokio::sync::watch;
///
///     let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
///     let forwarder = TunForwarder::bind(TunConfig::new(upstream))?;
///     let (shutdown_tx, shutdown_rx) = watch::channel(false);
///     let task = tokio::spawn(forwarder.run(shutdown_rx));
///     shutdown_tx.send(true)?;
///     task.await??;
///     Ok(())
/// }
/// ```
#[non_exhaustive]
pub struct TunForwarder {
    config: TunConfig,
    speedometer: Speedometer,
    queues: Arc<QueueInner>,
    transport: Transport,
}

impl fmt::Debug for TunForwarder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunForwarder")
            .field("config", &self.config)
            .field("speedometer", &self.speedometer)
            .field("queues", &self.queues)
            .field("transport", &self.transport.kind_name())
            .finish()
    }
}

impl TunForwarder {
    /// Creates the TUN device described by `config` (requires privilege
    /// such as `CAP_NET_ADMIN` on Linux) with a fresh [`Speedometer`].
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config and
    /// [`TunError::CreateDevice`] when the device cannot be created.
    pub fn bind(config: TunConfig) -> Result<Self, TunError> {
        Self::bind_with_speedometer(config, Speedometer::new())
    }

    /// Creates the TUN device described by `config`, counting relayed
    /// bytes into `speedometer`.
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config and
    /// [`TunError::CreateDevice`] when the device cannot be created.
    pub fn bind_with_speedometer(
        config: TunConfig,
        speedometer: Speedometer,
    ) -> Result<Self, TunError> {
        config.validate()?;
        let device = tun_rs::DeviceBuilder::new()
            .name(config.interface_name.clone())
            .ipv4(config.ipv4_addr, config.prefix_len, None)
            .mtu(config.mtu)
            .build_async()
            .map_err(|source| TunError::CreateDevice {
                interface_name: config.interface_name.clone(),
                source,
            })?;
        debug!(
            interface = %config.interface_name,
            ipv4_addr = %config.ipv4_addr,
            prefix_len = config.prefix_len,
            mtu = config.mtu,
            upstream_socks_addr = %config.upstream_socks_addr,
            "TUN device created"
        );
        Ok(Self {
            queues: Arc::new(QueueInner::new()),
            config,
            speedometer,
            transport: Transport::Tun(Arc::new(device)),
        })
    }

    /// Adopts an already-created `tun-rs` async device, for example one
    /// a privileged helper built from a handed-over descriptor, with a
    /// fresh [`Speedometer`]. See
    /// [`TunForwarder::from_async_device_with_speedometer`].
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config.
    pub fn from_async_device(
        device: tun_rs::AsyncDevice,
        config: TunConfig,
    ) -> Result<Self, TunError> {
        Self::from_async_device_with_speedometer(device, config, Speedometer::new())
    }

    /// Adopts an already-created `tun-rs` async device, counting
    /// relayed bytes into `speedometer`. The device must already carry
    /// `config`'s address and MTU; adopting it involves no `unsafe` in
    /// this crate because the workspace forbids `unsafe` code outright.
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config.
    pub fn from_async_device_with_speedometer(
        device: tun_rs::AsyncDevice,
        config: TunConfig,
        speedometer: Speedometer,
    ) -> Result<Self, TunError> {
        config.validate()?;
        Ok(Self {
            queues: Arc::new(QueueInner::new()),
            config,
            speedometer,
            transport: Transport::Tun(Arc::new(device)),
        })
    }

    /// Attaches to a TUN descriptor handed over by the privileged
    /// `corsax-netd` helper (Unix only) with a fresh [`Speedometer`]. See
    /// [`TunForwarder::from_owned_fd_with_speedometer`].
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config and
    /// [`TunError::Io`] when the descriptor cannot be prepared.
    #[cfg(unix)]
    pub fn from_owned_fd(fd: OwnedFd, config: TunConfig) -> Result<Self, TunError> {
        Self::from_owned_fd_with_speedometer(fd, config, Speedometer::new())
    }

    /// Attaches to a TUN descriptor handed over by the privileged
    /// `corsax-netd` helper (Unix only), counting relayed bytes into
    /// `speedometer`. The descriptor must refer to an L3
    /// TUN device opened with `IFF_NO_PI`; it is switched to
    /// non-blocking mode here (consuming it makes that safe and
    /// intended) and stays owned through the returned forwarder,
    /// closing when the forwarder is dropped after
    /// [`TunForwarder::run`] ends.
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config and
    /// [`TunError::Io`] when the descriptor cannot be prepared or
    /// registered with the async runtime.
    #[cfg(unix)]
    #[expect(
        deprecated,
        reason = "AsyncFd::new is deprecated for lack of I/O safety in the generic case; \
                  an owned File cannot have its descriptor swapped while registered, \
                  and the non-deprecated register API is unsafe, which this workspace forbids"
    )]
    pub fn from_owned_fd_with_speedometer(
        fd: OwnedFd,
        config: TunConfig,
        speedometer: Speedometer,
    ) -> Result<Self, TunError> {
        config.validate()?;
        let file = File::from(fd);
        set_fd_nonblocking(&file)?;
        let async_fd = AsyncFd::new(file).map_err(|source| TunError::Io { source })?;
        Ok(Self {
            queues: Arc::new(QueueInner::new()),
            config,
            speedometer,
            transport: Transport::Fd(Arc::new(async_fd)),
        })
    }

    /// Builds a forwarder over an in-memory virtual TUN device with a
    /// fresh [`Speedometer`] (reachable via
    /// [`TunForwarder::speedometer`]) and returns it with the peer
    /// [`VirtualTunHandle`]. See
    /// [`TunForwarder::with_virtual_device_with_speedometer`].
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config.
    pub fn with_virtual_device(config: TunConfig) -> Result<(Self, VirtualTunHandle), TunError> {
        Self::with_virtual_device_with_speedometer(config, Speedometer::new())
    }

    /// Builds a forwarder over an in-memory virtual TUN device,
    /// counting relayed bytes into `speedometer`, and returns it with
    /// the peer [`VirtualTunHandle`]. This path needs no privilege and
    /// never touches host networking; it exists for tests and
    /// simulation.
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] for an unusable config.
    pub fn with_virtual_device_with_speedometer(
        config: TunConfig,
        speedometer: Speedometer,
    ) -> Result<(Self, VirtualTunHandle), TunError> {
        config.validate()?;
        let queues = Arc::new(QueueInner::new());
        let handle = VirtualTunHandle {
            inner: Arc::clone(&queues),
            mtu: usize::from(config.mtu),
        };
        Ok((
            Self {
                queues,
                config,
                speedometer,
                transport: Transport::Virtual,
            },
            handle,
        ))
    }

    /// Returns the configuration this forwarder was built with.
    #[must_use]
    pub fn config(&self) -> &TunConfig {
        &self.config
    }

    /// Returns the SOCKS5 upstream every flow is tunnelled to.
    #[must_use]
    pub fn upstream_socks_addr(&self) -> SocketAddr {
        self.config.upstream_socks_addr
    }

    /// Returns the meter counting payload bytes relayed by this
    /// forwarder.
    #[must_use]
    pub fn speedometer(&self) -> &Speedometer {
        &self.speedometer
    }

    /// Runs the packet pump and TCP termination until shutdown.
    ///
    /// Shutdown is signalled by sending `true` on the watched channel
    /// (or dropping its sender), matching
    /// [`crate::LocalProxyServer::run`]. Active
    /// relays are aborted, pump tasks stop, and the future resolves. A
    /// forwarder that has been shut down cannot be run again because it
    /// is consumed.
    ///
    /// Per-flow upstream failures reset only that flow (they do not
    /// fail this future); a failed transport read or write fails the
    /// forwarder with [`TunError::Io`].
    ///
    /// # Errors
    ///
    /// Returns [`TunError::InvalidConfig`] if the config was mutated
    /// into an unusable state after construction (construction already
    /// validates, so this is defensive), [`TunError::Io`] when packet
    /// I/O on the transport fails, and the setup errors from building
    /// the stack interface.
    ///
    /// # Panics
    ///
    /// Panics if a queue lock has been poisoned by a panicked task.
    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), TunError> {
        let Self {
            config,
            speedometer,
            queues,
            transport,
        } = self;
        // Close the queues on drop (including error returns and future
        // cancellation) so peer waits on a virtual device always end.
        let _close_guard = QueueCloseGuard(Arc::clone(&queues));
        config.validate()?;

        // Control events (pump failures, ready/failure) are never
        // gated; only flow-data events (and the EOF that must stay
        // ordered behind them) pause under backpressure, so a stalled
        // client cannot delay other flows' lifecycle events.
        let (control_tx, mut control_rx) = mpsc::channel(ENGINE_EVENT_CAPACITY);
        let (data_tx, mut data_rx) = mpsc::channel(ENGINE_EVENT_CAPACITY);
        // Build the engine before spawning pumps: if stack setup
        // fails, no pump task has touched the queues yet.
        let mut engine = Engine::new(
            &config,
            speedometer,
            Arc::clone(&queues),
            control_tx,
            data_tx,
        )?;
        let mut pumps = JoinSet::new();
        spawn_pumps(
            &transport,
            &queues,
            config.mtu,
            &engine.control_tx,
            &mut pumps,
        );
        let mut outcome: Result<(), TunError> = Ok(());

        'engine: loop {
            let now = Instant::now();
            engine.sniff_new_listeners();
            engine
                .iface
                .poll(now, &mut engine.device, &mut engine.sockets);
            let immediate = engine.service_flows();

            if *shutdown_rx.borrow() {
                debug!("TUN forwarder shutdown requested");
                break 'engine;
            }
            if immediate {
                continue 'engine;
            }

            let wait = engine
                .iface
                .poll_delay(Instant::now(), &engine.sockets)
                .map_or(MAX_ENGINE_WAIT, |delay| {
                    std::time::Duration::from(delay).min(MAX_ENGINE_WAIT)
                });
            // Captured before the select: while backpressured, only
            // flow-data events wait until pending bytes drain into
            // their sockets again; control events stay ungated.
            let backpressured = engine.rx_backpressured();

            tokio::select! {
                changed = shutdown_rx.wait_for(|value| *value) => {
                    if changed.is_ok() {
                        debug!("TUN forwarder shutdown requested");
                    } else {
                        debug!("TUN forwarder shutdown sender dropped");
                    }
                    break 'engine;
                }
                () = queues.rx_notify.notified() => {}
                event = control_rx.recv() => {
                    match event {
                        Some(InternalEvent::PumpFailed(source)) => {
                            outcome = Err(TunError::Io { source });
                            break 'engine;
                        }
                        Some(other) => engine.handle_event(other),
                        None => break 'engine,
                    }
                }
                data_event = data_rx.recv(), if !backpressured => {
                    match data_event {
                        Some(other) => engine.handle_event(other),
                        None => break 'engine,
                    }
                }
                joined = engine.flow_tasks.join_next(), if !engine.flow_tasks.is_empty() => {
                    if let Some(Err(error)) = joined
                        && !error.is_cancelled() {
                            warn!(%error, "TUN upstream relay task failed");
                        }
                }
                () = sleep(wait) => {}
            }
        }

        abort_and_join(pumps, "packet pump").await;
        abort_and_join(engine.flow_tasks, "upstream relay").await;
        queues.close();
        outcome
    }
}

/// Aborts every task in the set and joins them, warning about any
/// that panicked (cancellations are expected here).
async fn abort_and_join(mut tasks: JoinSet<()>, label: &'static str) {
    tasks.abort_all();
    while let Some(joined) = tasks.join_next().await {
        if let Err(error) = joined
            && !error.is_cancelled()
        {
            warn!(%error, task = label, "TUN task failed during shutdown");
        }
    }
}
