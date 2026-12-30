use super::device_io::{TunIo, run_reader, run_writer};
use super::relay::{connect_through_socks5, establish_udp_association};
use super::*;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    let error = TunForwarder::start_with_device(device, "127.0.0.1:0".parse().expect("valid addr"))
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
