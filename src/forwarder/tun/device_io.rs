//! TUN descriptor access and blocking reader/writer threads.

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use async_channel::{Receiver, Sender, TrySendError};
use bytes::Bytes;
use tun_rs::SyncDevice;

use corsax_telemetry::TrafficCounters;

/// Buffer size for a single TUN packet read (covers IPv4 and IPv6 packets).
const TUN_READ_BUFFER_LEN: usize = 65_536;
/// Poll timeout used by TUN reader/writer threads to observe the stop flag.
const POLL_TIMEOUT_MS: libc::c_int = 50;

/// Synchronous Unix TUN I/O shared by the reader and writer threads.
pub(super) trait TunIo: Send + Sync {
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

pub(super) fn join_thread(name: &str, handle: Option<JoinHandle<()>>) {
    if let Some(handle) = handle
        && handle.join().is_err()
    {
        tracing::warn!(target: "corsax", "TUN {name} thread panicked during shutdown");
    }
}

pub(super) fn run_reader(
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

pub(super) fn run_writer(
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
