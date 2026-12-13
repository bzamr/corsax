//! Async packet pumps adapting transports to the bounded TUN queues.

use std::io;
use std::sync::Arc;

#[cfg(unix)]
use std::fs::File;

#[cfg(unix)]
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::{InternalEvent, QueueInner, Transport, TunError};

/// Sets `O_NONBLOCK` on an owned TUN descriptor via the safe `nix`
/// `fcntl` wrapper (this workspace forbids `unsafe`, and safe `std`
/// exposes no setter for arbitrary files). All other status flags are
/// preserved.
#[cfg(unix)]
pub(crate) fn set_fd_nonblocking(file: &File) -> Result<(), TunError> {
    use nix::fcntl::{FcntlArg, OFlag};
    let io_error = |error: nix::errno::Errno| TunError::Io {
        source: io::Error::from_raw_os_error(error as i32),
    };
    let flags = nix::fcntl::fcntl(file, FcntlArg::F_GETFL).map_err(io_error)?;
    let mut oflags = OFlag::from_bits_retain(flags);
    if !oflags.contains(OFlag::O_NONBLOCK) {
        oflags |= OFlag::O_NONBLOCK;
        nix::fcntl::fcntl(file, FcntlArg::F_SETFL(oflags)).map_err(io_error)?;
    }
    Ok(())
}

/// Spawns the pump tasks moving packets between the transport and the
/// queues. The virtual transport needs none.
pub(crate) fn spawn_pumps(
    transport: &Transport,
    queues: &Arc<QueueInner>,
    mtu: u16,
    events_tx: &mpsc::Sender<InternalEvent>,
    pumps: &mut JoinSet<()>,
) {
    match transport {
        Transport::Tun(device) => {
            let device_rx = Arc::clone(device);
            let queues_rx = Arc::clone(queues);
            let events_rx = events_tx.clone();
            pumps.spawn(async move {
                pump_tun_rx(device_rx, queues_rx, events_rx, mtu).await;
            });
            let device_tx = Arc::clone(device);
            let queues_tx = Arc::clone(queues);
            let events_tx = events_tx.clone();
            pumps.spawn(async move {
                pump_tun_tx(device_tx, queues_tx, events_tx).await;
            });
        }
        #[cfg(unix)]
        Transport::Fd(fd) => {
            let fd_rx = Arc::clone(fd);
            let queues_rx = Arc::clone(queues);
            let events_rx = events_tx.clone();
            pumps.spawn(async move {
                pump_fd_rx(fd_rx, queues_rx, events_rx, mtu).await;
            });
            let fd_tx = Arc::clone(fd);
            let queues_tx = Arc::clone(queues);
            let events_tx = events_tx.clone();
            pumps.spawn(async move {
                pump_fd_tx(fd_tx, queues_tx, events_tx).await;
            });
        }
        Transport::Virtual => {}
    }
}

/// Reports a pump failure to the engine; returns whether it was sent.
async fn report_pump_failure(events_tx: &mpsc::Sender<InternalEvent>, source: io::Error) -> bool {
    events_tx
        .send(InternalEvent::PumpFailed(source))
        .await
        .is_ok()
}

/// Reads TUN packets into the inbound queue until the device fails.
async fn pump_tun_rx(
    device: Arc<tun_rs::AsyncDevice>,
    queues: Arc<QueueInner>,
    events_tx: mpsc::Sender<InternalEvent>,
    mtu: u16,
) -> bool {
    let mut buffer = vec![0_u8; usize::from(mtu)];
    loop {
        match device.recv(&mut buffer).await {
            Ok(0) => {
                let source = io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TUN device returned a zero-length packet",
                );
                return report_pump_failure(&events_tx, source).await;
            }
            Ok(count) => {
                queues.push_rx(buffer[..count].to_vec());
            }
            Err(source) => return report_pump_failure(&events_tx, source).await,
        }
    }
}

/// Writes queued packets to the TUN device until it fails or the
/// engine closes the queues.
async fn pump_tun_tx(
    device: Arc<tun_rs::AsyncDevice>,
    queues: Arc<QueueInner>,
    events_tx: mpsc::Sender<InternalEvent>,
) -> bool {
    loop {
        let Some(packet) = wait_for_tx(&queues).await else {
            return true;
        };
        // TUN writes are packet-framed: a short write must fail loudly
        // instead of re-sending the tail as a corrupt extra packet.
        loop {
            match device.send(&packet).await {
                Ok(count) if count == packet.len() => break,
                Ok(count) => {
                    let source = io::Error::other(format!(
                        "TUN device accepted {count} of {} packet bytes",
                        packet.len()
                    ));
                    return report_pump_failure(&events_tx, source).await;
                }
                Err(ref source) if source.kind() == io::ErrorKind::Interrupted => {}
                Err(source) => return report_pump_failure(&events_tx, source).await,
            }
        }
    }
}

/// Reads packets from an adopted descriptor into the inbound queue.
#[cfg(unix)]
async fn pump_fd_rx(
    fd: Arc<AsyncFd<File>>,
    queues: Arc<QueueInner>,
    events_tx: mpsc::Sender<InternalEvent>,
    mtu: u16,
) -> bool {
    let mut buffer = vec![0_u8; usize::from(mtu)];
    loop {
        let mut guard = match fd.readable().await {
            Ok(guard) => guard,
            Err(source) => return report_pump_failure(&events_tx, source).await,
        };
        loop {
            match guard.try_io(|async_fd| {
                let mut file_ref = async_fd.get_ref();
                std::io::Read::read(&mut file_ref, &mut buffer)
            }) {
                Ok(Ok(0)) => {
                    let source = io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "adopted TUN descriptor reached EOF",
                    );
                    return report_pump_failure(&events_tx, source).await;
                }
                Ok(Ok(count)) => {
                    guard.clear_ready();
                    queues.push_rx(buffer[..count].to_vec());
                    break;
                }
                Ok(Err(ref source)) if source.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(source)) => return report_pump_failure(&events_tx, source).await,
                Err(_would_block) => break,
            }
        }
    }
}

/// Writes queued packets to an adopted descriptor.
#[cfg(unix)]
async fn pump_fd_tx(
    fd: Arc<AsyncFd<File>>,
    queues: Arc<QueueInner>,
    events_tx: mpsc::Sender<InternalEvent>,
) -> bool {
    loop {
        let Some(packet) = wait_for_tx(&queues).await else {
            return true;
        };
        let mut written = 0_usize;
        while written < packet.len() {
            let mut guard = match fd.writable().await {
                Ok(guard) => guard,
                Err(source) => return report_pump_failure(&events_tx, source).await,
            };
            loop {
                match guard.try_io(|async_fd| {
                    let mut file_ref = async_fd.get_ref();
                    std::io::Write::write(&mut file_ref, &packet[written..])
                }) {
                    Ok(Ok(count)) if count == packet.len() - written => {
                        guard.clear_ready();
                        written += count;
                        break;
                    }
                    Ok(Ok(count)) => {
                        // Packet-framed descriptor: never re-send a tail.
                        let source = io::Error::other(format!(
                            "adopted TUN descriptor accepted {count} of {} packet bytes",
                            packet.len() - written
                        ));
                        return report_pump_failure(&events_tx, source).await;
                    }
                    Ok(Err(ref source)) if source.kind() == io::ErrorKind::Interrupted => {}
                    Ok(Err(source)) => return report_pump_failure(&events_tx, source).await,
                    Err(_would_block) => break,
                }
            }
        }
    }
}

/// Waits for the next outbound packet, or `None` once queues closed and
/// drained.
async fn wait_for_tx(queues: &QueueInner) -> Option<Vec<u8>> {
    loop {
        if let Some(packet) = queues.pop_tx() {
            return Some(packet);
        }
        if queues.is_closed() {
            return None;
        }
        queues.tx_notify.notified().await;
    }
}
