//! Unix TUN → SOCKS5 forwarder shared by Linux and Android.
//!
//! TUN packets are read and written by dedicated std threads so the NSH UI and
//! tray never block. A separate current-thread tokio runtime owns `ipstack-geph`
//! and all per-connection relay tasks. Stopping the forwarder sets an atomic
//! flag, closes the shutdown channel, joins every worker, and drops the TUN
//! descriptor last.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{IntoRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use async_channel::{Receiver, Sender};
use bytes::Bytes;
use ipstack_geph::stream::IpStackStream;
use ipstack_geph::{IpStack, IpStackConfig};
use tun_rs::SyncDevice;

use corsax_telemetry::TrafficCounters;

mod device_io;
mod relay;

use device_io::{TunIo, join_thread, run_reader, run_writer};
use relay::{relay_tcp, relay_udp};

/// Interface MTU advertised to `ipstack-geph` for generated IP packets.
const TUN_MTU: u16 = 1500;
/// Capacity of each packet channel between TUN threads and `ipstack-geph`.
const PACKET_CHANNEL_CAPACITY: usize = 1024;

/// Failure to start the TUN forwarder.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ForwarderError {
    /// The received fd could not be adopted as a TUN device.
    #[error("TUN device adoption failed: {0}")]
    Device(#[source] io::Error),
    /// The TUN device could not be configured for nonblocking I/O.
    #[error("failed to configure TUN device: {0}")]
    Configure(#[source] io::Error),
    /// The dedicated tokio runtime could not be built.
    #[error("failed to build TUN runtime: {0}")]
    Runtime(#[source] io::Error),
    /// A worker thread could not be spawned.
    #[error("failed to spawn {name} thread: {source}")]
    Spawn {
        /// Logical worker name.
        name: &'static str,
        /// OS thread creation failure.
        #[source]
        source: io::Error,
    },
    /// The configured SOCKS5 endpoint is unusable.
    #[error("invalid SOCKS5 proxy address {0}")]
    InvalidProxy(SocketAddr),
}

/// Owned TUN descriptor passed from `corsax-netd` on Linux or `VpnService` on
/// Android.
pub(crate) type TunDescriptor = OwnedFd;

/// Running unprivileged TUN → SOCKS5 forwarder.
pub(crate) struct TunForwarder {
    socks5_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    shutdown_tx: Sender<()>,
    device: Option<Arc<dyn TunIo>>,
    counters: TrafficCounters,
    runtime_thread: Option<JoinHandle<()>>,
    reader_thread: Option<JoinHandle<()>>,
    writer_thread: Option<JoinHandle<()>>,
}

impl fmt::Debug for TunForwarder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TunForwarder")
            .field("socks5_addr", &self.socks5_addr)
            .field("stopping", &self.stop.load(Ordering::Relaxed))
            .field("device_open", &self.device.is_some())
            .finish_non_exhaustive()
    }
}

impl TunForwarder {
    /// Adopts `tun_fd` and starts forwarding to `socks5_addr`.
    ///
    /// # Errors
    /// Returns [`ForwarderError`] if the proxy address is invalid, the fd is not
    /// an adoptable TUN device, or a worker thread or runtime cannot be created.
    pub(crate) fn start(
        tun_fd: TunDescriptor,
        socks5_addr: SocketAddr,
    ) -> Result<Self, ForwarderError> {
        validate_proxy_addr(socks5_addr)?;
        let raw_fd = tun_fd.into_raw_fd();
        // SAFETY: `raw_fd` is an owned, open TUN descriptor transferred by
        // `corsax-netd` via `SCM_RIGHTS` on Linux or detached by the Android
        // `VpnService`; on Linux it is configured with `IFF_TUN | IFF_NO_PI`
        // and without `IFF_VNET_HDR`. Ownership transfers on call, including on
        // failure, so `from_fd` closes the descriptor either way.
        let device = unsafe { SyncDevice::from_fd(raw_fd) }.map_err(ForwarderError::Device)?;
        device
            .set_nonblocking(true)
            .map_err(ForwarderError::Configure)?;
        let device: Arc<dyn TunIo> = Arc::new(device);
        Self::start_with_device(device, socks5_addr)
    }

    fn start_with_device(
        device: Arc<dyn TunIo>,
        socks5_addr: SocketAddr,
    ) -> Result<Self, ForwarderError> {
        validate_proxy_addr(socks5_addr)?;
        let stop = Arc::new(AtomicBool::new(false));
        let (packets_in_tx, packets_in_rx) =
            async_channel::bounded::<Bytes>(PACKET_CHANNEL_CAPACITY);
        let (packets_out_tx, packets_out_rx) =
            async_channel::bounded::<Bytes>(PACKET_CHANNEL_CAPACITY);
        let (shutdown_tx, shutdown_rx) = async_channel::bounded::<()>(1);
        let counters = TrafficCounters::new();
        let reader_counters = counters.clone();
        let writer_counters = counters.clone();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(ForwarderError::Runtime)?;

        let mut forwarder = Self {
            socks5_addr,
            stop: Arc::clone(&stop),
            shutdown_tx,
            device: Some(Arc::clone(&device)),
            counters,
            runtime_thread: None,
            reader_thread: None,
            writer_thread: None,
        };

        let runtime_thread = thread::Builder::new()
            .name("corsax-tun-ipstack".to_owned())
            .spawn(move || {
                runtime.block_on(async move {
                    let stack = IpStack::new(
                        IpStackConfig {
                            mtu: TUN_MTU,
                            ..IpStackConfig::default()
                        },
                        packets_in_rx,
                        packets_out_tx,
                    );
                    run_accept_loop(&stack, socks5_addr, shutdown_rx).await;
                    drop(stack);
                });
                // Dropping the runtime cancels any still-running relay tasks
                // and closes their sender clones to the writer thread.
                drop(runtime);
            })
            .map_err(|source| ForwarderError::Spawn {
                name: "ipstack",
                source,
            })?;
        forwarder.runtime_thread = Some(runtime_thread);

        let reader_device = Arc::clone(&device);
        let reader_stop = Arc::clone(&stop);
        let reader_thread = thread::Builder::new()
            .name("corsax-tun-reader".to_owned())
            .spawn(move || run_reader(reader_device, reader_stop, packets_in_tx, reader_counters))
            .map_err(|source| ForwarderError::Spawn {
                name: "reader",
                source,
            })?;
        forwarder.reader_thread = Some(reader_thread);

        let writer_stop = Arc::clone(&stop);
        let writer_thread = thread::Builder::new()
            .name("corsax-tun-writer".to_owned())
            .spawn(move || run_writer(device, writer_stop, packets_out_rx, writer_counters))
            .map_err(|source| ForwarderError::Spawn {
                name: "writer",
                source,
            })?;
        forwarder.writer_thread = Some(writer_thread);

        Ok(forwarder)
    }

    /// Returns a shared handle to this forwarder's byte counters.
    pub(crate) fn traffic_counters(&self) -> TrafficCounters {
        self.counters.clone()
    }

    /// Stops the data plane and joins every worker thread.
    ///
    /// This is idempotent and also runs from [`Drop`].
    pub(crate) fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.shutdown_tx.close();
        join_thread("ipstack", self.runtime_thread.take());
        join_thread("reader", self.reader_thread.take());
        join_thread("writer", self.writer_thread.take());
        // Close the TUN descriptor only after the threads that use it exit.
        self.device.take();
    }
}

impl Drop for TunForwarder {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn validate_proxy_addr(socks5_addr: SocketAddr) -> Result<(), ForwarderError> {
    if socks5_addr.port() == 0 {
        return Err(ForwarderError::InvalidProxy(socks5_addr));
    }
    Ok(())
}

async fn run_accept_loop(stack: &IpStack, socks5_addr: SocketAddr, shutdown_rx: Receiver<()>) {
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.recv() => break,
            accepted = stack.accept() => match accepted {
                Ok(stream) => {
                    tokio::spawn(handle_stream(stream, socks5_addr));
                }
                Err(err) => {
                    if !shutdown_rx.is_closed() {
                        tracing::debug!(target: "corsax", "IP stack accept failed: {err}");
                    }
                    break;
                }
            }
        }
    }
}

async fn handle_stream(stream: IpStackStream, socks5_addr: SocketAddr) {
    match stream {
        IpStackStream::Tcp(tcp) => relay_tcp(tcp, socks5_addr).await,
        IpStackStream::Udp(udp) => relay_udp(udp, socks5_addr).await,
        IpStackStream::UnknownTransport(unknown) => {
            tracing::debug!(
                target: "corsax",
                peer = %unknown.dst_addr(),
                protocol = ?unknown.ip_protocol(),
                "dropping unsupported IP transport"
            );
        }
        IpStackStream::UnknownNetwork(packet) => {
            tracing::debug!(
                target: "corsax",
                len = packet.len(),
                "dropping unparsed IP packet"
            );
        }
    }
}

#[cfg(test)]
#[path = "tun/tests.rs"]
mod tests;
