//! Unix TUN → SOCKS5 forwarder shared by Linux and Android.
//!
//! TUN packets are read and written by dedicated std threads so the NSH UI and
//! tray never block. A separate current-thread tokio runtime owns `ipstack-geph`
//! and all per-connection relay tasks. Stopping the forwarder sets an atomic
//! flag, closes the shutdown channel, joins every worker, and drops the TUN
//! descriptor last.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use async_channel::{Receiver, Sender, TrySendError};
use bytes::Bytes;
use ipstack_geph::stream::{IpStackStream, IpStackTcpStream, IpStackUdpStream};
use ipstack_geph::{IpStack, IpStackConfig};
use tokio::io::{AsyncReadExt, copy_bidirectional};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tun_rs::SyncDevice;

use crate::telemetry::TrafficCounters;

use super::socks5::{self, Address, Command, ReplyCode, Socks5Error};

/// Interface MTU advertised to `ipstack-geph` for generated IP packets.
const TUN_MTU: u16 = 1500;
/// Buffer size for a single TUN packet read (covers IPv4 and IPv6 packets).
const TUN_READ_BUFFER_LEN: usize = 65_536;
/// Maximum UDP datagram buffer accepted from a SOCKS5 relay.
const UDP_DATAGRAM_BUFFER_LEN: usize = 65_535;
/// Capacity of each packet channel between TUN threads and `ipstack-geph`.
const PACKET_CHANNEL_CAPACITY: usize = 1024;
/// Poll timeout used by TUN reader/writer threads to observe the stop flag.
const POLL_TIMEOUT_MS: libc::c_int = 50;
/// Upper bound for dialing the plugin and completing the SOCKS5 handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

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

/// Synchronous Unix TUN I/O shared by the reader and writer threads.
trait TunIo: Send + Sync {
    fn raw_fd(&self) -> RawFd;
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn send(&self, buf: &[u8]) -> io::Result<usize>;
}

impl TunIo for SyncDevice {
    fn raw_fd(&self) -> RawFd {
        self.as_raw_fd()
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        SyncDevice::recv(self, buf)
    }

    fn send(&self, buf: &[u8]) -> io::Result<usize> {
        SyncDevice::send(self, buf)
    }
}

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

fn join_thread(name: &str, handle: Option<JoinHandle<()>>) {
    if let Some(handle) = handle
        && handle.join().is_err()
    {
        tracing::warn!(target: "corsax", "TUN {name} thread panicked during shutdown");
    }
}

fn run_reader(
    device: Arc<dyn TunIo>,
    stop: Arc<AtomicBool>,
    packets_in: Sender<Bytes>,
    counters: TrafficCounters,
) {
    let mut buf = vec![0_u8; TUN_READ_BUFFER_LEN];
    while !stop.load(Ordering::Acquire) {
        match poll_fd(device.raw_fd(), libc::POLLIN, POLL_TIMEOUT_MS) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                if !stop.load(Ordering::Acquire) {
                    tracing::warn!(target: "corsax", "TUN poll for read failed: {err}");
                }
                break;
            }
        }
        match device.recv(&mut buf) {
            Ok(0) => {}
            Ok(len) => {
                let packet = Bytes::copy_from_slice(&buf[..len]);
                match packets_in.try_send(packet) {
                    Ok(()) => counters.add_tx(len),
                    Err(TrySendError::Full(_)) => {
                        tracing::debug!(target: "corsax", "dropping TUN packet: IP stack queue full");
                    }
                    Err(TrySendError::Closed(_)) => break,
                }
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                if !stop.load(Ordering::Acquire) {
                    tracing::warn!(target: "corsax", "TUN read failed: {err}");
                }
                break;
            }
        }
    }
}

fn run_writer(
    device: Arc<dyn TunIo>,
    stop: Arc<AtomicBool>,
    packets_out: Receiver<Bytes>,
    counters: TrafficCounters,
) {
    while let Ok(packet) = packets_out.recv_blocking() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        if let Err(err) = send_packet(device.as_ref(), &packet, &stop) {
            if stop.load(Ordering::Acquire) || err.kind() == io::ErrorKind::BrokenPipe {
                break;
            }
            tracing::debug!(target: "corsax", "TUN write failed: {err}");
        } else {
            counters.add_rx(packet.len());
        }
    }
}

fn send_packet(device: &dyn TunIo, packet: &[u8], stop: &AtomicBool) -> io::Result<()> {
    loop {
        match device.send(packet) {
            Ok(len) if len == packet.len() => return Ok(()),
            Ok(len) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("short TUN write: {len} of {} bytes", packet.len()),
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if stop.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "TUN forwarder stopping",
                    ));
                }
                poll_fd(device.raw_fd(), libc::POLLOUT, POLL_TIMEOUT_MS)?;
            }
            Err(err) => return Err(err),
        }
    }
}

fn poll_fd(raw_fd: RawFd, events: libc::c_short, timeout_ms: libc::c_int) -> io::Result<bool> {
    let mut poll_fd = libc::pollfd {
        fd: raw_fd,
        events,
        revents: 0,
    };
    // SAFETY: `poll_fd` points to one initialized pollfd entry; the kernel
    // writes only revents and the descriptor stays owned by `device`.
    let result = unsafe { libc::poll(&mut poll_fd, 1, timeout_ms) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if result == 0 {
        return Ok(false);
    }
    if poll_fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "TUN device hung up",
        ));
    }
    Ok(poll_fd.revents & events != 0)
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

#[derive(Debug)]
enum ConnectError {
    Dial(io::Error),
    Socks5(Socks5Error),
}

async fn connect_through_socks5(
    socks5_addr: SocketAddr,
    peer: SocketAddr,
) -> Result<TcpStream, ConnectError> {
    let mut upstream = TcpStream::connect(socks5_addr)
        .await
        .map_err(ConnectError::Dial)?;
    let reply = socks5::perform_request(&mut upstream, Command::Connect, &Address::Ip(peer))
        .await
        .map_err(ConnectError::Socks5)?;
    if reply.code != ReplyCode::Succeeded {
        return Err(ConnectError::Socks5(Socks5Error::Rejected(reply.code)));
    }
    Ok(upstream)
}

async fn relay_tcp(mut stream: IpStackTcpStream, socks5_addr: SocketAddr) {
    let peer = stream.peer_addr();
    let outcome = timeout(HANDSHAKE_TIMEOUT, connect_through_socks5(socks5_addr, peer)).await;
    let mut upstream = match outcome {
        Ok(Ok(upstream)) => upstream,
        Ok(Err(ConnectError::Dial(err))) => {
            if err.kind() == io::ErrorKind::ConnectionRefused {
                stream.reset();
                tracing::debug!(target: "corsax", %peer, "SOCKS5 proxy refused TCP connection");
            } else {
                tracing::debug!(target: "corsax", %peer, "SOCKS5 proxy dial failed: {err}");
            }
            return;
        }
        Ok(Err(ConnectError::Socks5(Socks5Error::Rejected(code)))) => {
            if code.is_refusal() {
                stream.reset();
            }
            tracing::debug!(target: "corsax", %peer, "SOCKS5 CONNECT rejected: {code}");
            return;
        }
        Ok(Err(ConnectError::Socks5(err))) => {
            tracing::debug!(target: "corsax", %peer, "SOCKS5 CONNECT failed: {err}");
            return;
        }
        Err(_elapsed) => {
            tracing::debug!(target: "corsax", %peer, "SOCKS5 CONNECT timed out");
            return;
        }
    };
    match copy_bidirectional(&mut stream, &mut upstream).await {
        Ok((to_proxy, from_proxy)) => {
            tracing::debug!(
                target: "corsax",
                %peer,
                to_proxy,
                from_proxy,
                "TCP relay finished"
            );
        }
        Err(err) => {
            tracing::debug!(target: "corsax", %peer, "TCP relay failed: {err}");
        }
    }
}

struct UdpAssociation {
    control: TcpStream,
    socket: UdpSocket,
    relay: SocketAddr,
    peer: SocketAddr,
}

async fn establish_udp_association(
    peer: SocketAddr,
    socks5_addr: SocketAddr,
) -> Result<UdpAssociation, Socks5Error> {
    let bind_addr = match socks5_addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    let local = socket.local_addr()?;
    let mut control = TcpStream::connect(socks5_addr).await?;
    let reply =
        socks5::perform_request(&mut control, Command::UdpAssociate, &Address::Ip(local)).await?;
    if reply.code != ReplyCode::Succeeded {
        return Err(Socks5Error::Rejected(reply.code));
    }
    let relay = socks5::relay_socket_addr(&reply.bound, socks5_addr)?;
    tracing::debug!(target: "corsax", %peer, %relay, "UDP association established");
    Ok(UdpAssociation {
        control,
        socket,
        relay,
        peer,
    })
}

async fn relay_udp(stream: IpStackUdpStream, socks5_addr: SocketAddr) {
    let peer = stream.peer_addr();
    let association = match timeout(
        HANDSHAKE_TIMEOUT,
        establish_udp_association(peer, socks5_addr),
    )
    .await
    {
        Ok(Ok(association)) => association,
        Ok(Err(err)) => {
            tracing::debug!(target: "corsax", %peer, "UDP ASSOCIATE failed: {err}");
            return;
        }
        Err(_elapsed) => {
            tracing::debug!(target: "corsax", %peer, "UDP ASSOCIATE timed out");
            return;
        }
    };
    run_udp_relay(&stream, association).await;
}

async fn run_udp_relay(stream: &IpStackUdpStream, association: UdpAssociation) {
    let UdpAssociation {
        mut control,
        socket,
        relay,
        peer,
    } = association;
    let mut control_buf = [0_u8; 16];
    let mut datagram_buf = vec![0_u8; UDP_DATAGRAM_BUFFER_LEN];
    loop {
        tokio::select! {
            biased;
            read_result = control.read(&mut control_buf) => match read_result {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) => {
                    tracing::debug!(target: "corsax", %peer, "SOCKS5 UDP control closed: {err}");
                    break;
                }
            },
            payload = stream.recv() => {
                let payload = match payload {
                    Ok(payload) => payload,
                    Err(err) => {
                        tracing::debug!(target: "corsax", %peer, "UDP stream closed: {err}");
                        break;
                    }
                };
                let datagram = match socks5::encode_udp_datagram(&Address::Ip(peer), &payload) {
                    Ok(datagram) => datagram,
                    Err(err) => {
                        tracing::debug!(target: "corsax", %peer, "could not encode UDP datagram: {err}");
                        continue;
                    }
                };
                if let Err(err) = socket.send_to(&datagram, relay).await {
                    tracing::debug!(target: "corsax", %peer, %relay, "UDP send failed: {err}");
                    break;
                }
            },
            received = socket.recv_from(&mut datagram_buf) => match received {
                Ok((len, _from)) => match socks5::decode_udp_datagram(&datagram_buf[..len]) {
                    Ok((_source, payload)) => {
                        let payload = payload.to_vec();
                        if let Err(err) = stream.send(&payload).await {
                            tracing::debug!(target: "corsax", %peer, "UDP delivery failed: {err}");
                            break;
                        }
                    }
                    Err(err) => {
                        tracing::debug!(target: "corsax", %peer, "dropping malformed UDP datagram: {err}");
                    }
                },
                Err(err) => {
                    tracing::debug!(target: "corsax", %peer, "UDP receive failed: {err}");
                    break;
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddrV4;
    use std::os::fd::FromRawFd;
    use std::sync::Mutex;
    use std::time::Instant;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    struct FakeDevice {
        read_fd: OwnedFd,
        _write_fd: OwnedFd,
        writes: Mutex<Vec<Vec<u8>>>,
    }

    impl FakeDevice {
        fn new() -> Self {
            let mut fds = [0_i32; 2];
            // SAFETY: `fds` has room for the two descriptors written by pipe(2).
            let result = unsafe { libc::pipe(fds.as_mut_ptr()) };
            assert_eq!(result, 0, "pipe failed: {}", io::Error::last_os_error());
            // SAFETY: pipe returned two open, owned descriptors.
            let (read_fd, write_fd) =
                unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
            Self {
                read_fd,
                _write_fd: write_fd,
                writes: Mutex::new(Vec::new()),
            }
        }

        fn write_bytes(&self, bytes: &[u8]) {
            // SAFETY: `bytes` is valid for reads of `bytes.len()` bytes and the
            // owned pipe write end is open.
            let written = unsafe {
                libc::write(
                    self._write_fd.as_raw_fd(),
                    bytes.as_ptr().cast::<libc::c_void>(),
                    bytes.len(),
                )
            };
            assert_eq!(written, isize::try_from(bytes.len()).expect("fits isize"));
        }
    }

    impl TunIo for FakeDevice {
        fn raw_fd(&self) -> RawFd {
            self.read_fd.as_raw_fd()
        }

        fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            // SAFETY: `buf` is valid for writes of `buf.len()` bytes and the fd
            // is owned and open.
            let result = unsafe {
                libc::read(
                    self.raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if result < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(result as usize)
            }
        }

        fn send(&self, buf: &[u8]) -> io::Result<usize> {
            self.writes
                .lock()
                .expect("lock poisoned")
                .push(buf.to_vec());
            Ok(buf.len())
        }
    }

    #[test]
    fn shutdown_joins_all_threads_and_is_idempotent() {
        let device: Arc<dyn TunIo> = Arc::new(FakeDevice::new());
        let mut forwarder = TunForwarder::start_with_device(
            device,
            "127.0.0.1:1080".parse().expect("valid proxy addr"),
        )
        .expect("start forwarder");
        let started = Instant::now();
        forwarder.stop_and_join();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "shutdown took {:?}",
            started.elapsed()
        );
        assert!(forwarder.runtime_thread.is_none());
        assert!(forwarder.reader_thread.is_none());
        assert!(forwarder.writer_thread.is_none());
        assert!(forwarder.device.is_none());
        forwarder.stop_and_join();
    }

    #[test]
    fn shutdown_consumes_forwarder_and_drops_on_drop() {
        let device: Arc<dyn TunIo> = Arc::new(FakeDevice::new());
        let forwarder = TunForwarder::start_with_device(
            device,
            "127.0.0.1:1080".parse().expect("valid proxy addr"),
        )
        .expect("start forwarder");
        let started = Instant::now();
        forwarder.shutdown();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "shutdown took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn data_plane_counters_track_reader_and_writer_bytes() {
        let fake = Arc::new(FakeDevice::new());
        let device: Arc<dyn TunIo> = fake.clone();
        let counters = TrafficCounters::new();

        // Reader: bytes read from the TUN device are outbound (tx) traffic.
        fake.write_bytes(b"inbound");
        let reader_stop = Arc::new(AtomicBool::new(false));
        let (packets_in_tx, _packets_in_rx) = async_channel::bounded(1);
        let reader_device = device.clone();
        let reader_stop_thread = Arc::clone(&reader_stop);
        let reader_counters = counters.clone();
        let reader = thread::spawn(move || {
            run_reader(
                reader_device,
                reader_stop_thread,
                packets_in_tx,
                reader_counters,
            );
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while counters.snapshot().tx_bytes != 7 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(counters.snapshot().tx_bytes, 7);
        reader_stop.store(true, Ordering::Release);
        reader.join().expect("reader thread exits");

        // Writer: bytes written back to the TUN device are inbound (rx) traffic.
        let writer_stop = Arc::new(AtomicBool::new(false));
        let (packets_out_tx, packets_out_rx) = async_channel::bounded(1);
        let writer_device = device.clone();
        let writer_counters = counters.clone();
        let writer = thread::spawn(move || {
            run_writer(writer_device, writer_stop, packets_out_rx, writer_counters);
        });
        packets_out_tx
            .send_blocking(Bytes::from_static(b"outbound"))
            .expect("queue outbound packet");
        let deadline = Instant::now() + Duration::from_secs(2);
        while counters.snapshot().rx_bytes != 8 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(counters.snapshot().rx_bytes, 8);
        packets_out_tx.close();
        writer.join().expect("writer thread exits");
    }

    #[test]
    fn start_rejects_zero_proxy_port() {
        let device: Arc<dyn TunIo> = Arc::new(FakeDevice::new());
        let error =
            TunForwarder::start_with_device(device, "127.0.0.1:0".parse().expect("valid addr"))
                .expect_err("zero port must be rejected");
        assert!(matches!(error, ForwarderError::InvalidProxy(_)));
    }

    #[test]
    fn connect_through_socks5_performs_connect_handshake() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind fake socks5 server");
            let proxy_addr = listener.local_addr().expect("server addr");
            let peer: SocketAddr = "198.51.100.20:443".parse().expect("peer addr");
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.expect("accept client");
                let mut greeting = [0_u8; 3];
                socket
                    .read_exact(&mut greeting)
                    .await
                    .expect("read greeting");
                assert_eq!(greeting, [0x05, 0x01, 0x00]);
                socket.write_all(&[0x05, 0x00]).await.expect("write method");
                let mut header = [0_u8; 4];
                socket
                    .read_exact(&mut header)
                    .await
                    .expect("read request header");
                assert_eq!(header, [0x05, 0x01, 0x00, 0x01]);
                let mut body = [0_u8; 6];
                socket
                    .read_exact(&mut body)
                    .await
                    .expect("read request body");
                assert_eq!(body, [198, 51, 100, 20, 0x01, 0xbb]);
                socket
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00])
                    .await
                    .expect("write reply");
            });
            let upstream = connect_through_socks5(proxy_addr, peer)
                .await
                .expect("socks5 connect");
            assert_eq!(upstream.peer_addr().expect("upstream peer"), proxy_addr);
            server.await.expect("fake server task");
        });
    }

    #[test]
    fn establish_udp_association_uses_wildcard_relay_host() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind fake socks5 server");
            let proxy_addr = listener.local_addr().expect("server addr");
            let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 5353));
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.expect("accept client");
                let mut greeting = [0_u8; 3];
                socket
                    .read_exact(&mut greeting)
                    .await
                    .expect("read greeting");
                socket.write_all(&[0x05, 0x00]).await.expect("write method");
                let mut header = [0_u8; 4];
                socket
                    .read_exact(&mut header)
                    .await
                    .expect("read request header");
                assert_eq!(header, [0x05, 0x03, 0x00, 0x01]);
                let mut body = [0_u8; 6];
                socket
                    .read_exact(&mut body)
                    .await
                    .expect("read request body");
                assert_eq!(&body[..4], &[0, 0, 0, 0]);
                assert_ne!(u16::from_be_bytes([body[4], body[5]]), 0);
                // Wildcard relay address: client must substitute the proxy IP.
                socket
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0x0f, 0xa0])
                    .await
                    .expect("write reply");
                socket
            });
            let association = establish_udp_association(peer, proxy_addr)
                .await
                .expect("establish association");
            assert_eq!(association.relay.ip(), proxy_addr.ip());
            assert_eq!(association.relay.port(), 4000);
            assert_eq!(association.peer, peer);
            // Keep the control socket open until the server task finishes.
            let _control = server.await.expect("fake server task");
            let _ = association.control;
        });
    }
}
