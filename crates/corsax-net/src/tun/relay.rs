//! SOCKS5 `CONNECT` tunnel setup and per-flow payload relay.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use smoltcp::iface::SocketHandle;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::debug;

use crate::speedometer::Speedometer;

use super::{FlowAbort, FlowChannels, InternalEvent};

/// Bytes buffered per relay step in each direction.
pub(crate) const RELAY_CHUNK_BYTES: usize = 8192;
/// How long a SOCKS5 connect plus handshake may take before the flow is
/// reset. Matches the local proxy upstream timeout.
const SOCKS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Why one flow's upstream tunnel failed.
///
/// SOCKS5 failures are deliberately not part of the public
/// [`TunError`](crate::TunError): they never escape [`TunForwarder::run`](crate::TunForwarder::run), they only
/// reset the affected flow (and are logged there), so callers cannot
/// act on them beyond what the forwarder already does.
#[derive(Debug, Error)]
pub(crate) enum RelayError {
    /// Connecting to, or exchanging bytes with, the SOCKS5 upstream failed.
    #[error("failed to reach SOCKS5 upstream at {upstream}: {source}")]
    SocksConnect {
        /// SOCKS5 server address that was contacted.
        upstream: SocketAddr,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The SOCKS5 server answered with bytes that are not a valid reply.
    #[error("SOCKS5 handshake with {upstream} failed: {reason}")]
    SocksHandshake {
        /// SOCKS5 server address that was contacted.
        upstream: SocketAddr,
        /// What was wrong with the reply.
        reason: String,
    },
    /// The SOCKS5 server refused the `CONNECT` request.
    #[error("SOCKS5 upstream at {upstream} rejected CONNECT with reply code {reply_code}")]
    SocksRejected {
        /// SOCKS5 server address that was contacted.
        upstream: SocketAddr,
        /// SOCKS5 reply code (`REP`) from the server.
        reply_code: u8,
    },
    /// The flow destination is not an IPv4 address this IPv4-only stack
    /// can relay.
    #[error("unsupported destination {dest} for SOCKS5 CONNECT (IPv4 only)")]
    UnsupportedDestination {
        /// Destination the client asked for.
        dest: SocketAddr,
    },
    /// Relaying payload to or from the upstream failed.
    #[error("upstream relay I/O failed: {source}")]
    Io {
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
}

/// Establishes the SOCKS5 tunnel for one flow and relays payload in
/// both directions until either side ends, fails, or the engine aborts
/// the flow. The stream is split into owned halves driven concurrently
/// ([`relay_writer`] and [`relay_reader`] under `tokio::join!`), so a
/// blocked write in one direction never stalls reads in the other, and
/// each direction ends independently (half-close). Terminal failures
/// are reported as events; this task never panics the forwarder.
pub(crate) async fn upstream_relay(
    handle: SocketHandle,
    dest: SocketAddr,
    upstream_socks_addr: SocketAddr,
    from_engine: mpsc::Receiver<Vec<u8>>,
    channels: FlowChannels,
    speedometer: Speedometer,
    abort: Arc<FlowAbort>,
) {
    let control_tx = channels.control.clone();
    let connect = async {
        let mut stream = TcpStream::connect(upstream_socks_addr)
            .await
            .map_err(|source| RelayError::SocksConnect {
                upstream: upstream_socks_addr,
                source,
            })?;
        socks5_connect(&mut stream, upstream_socks_addr, dest).await?;
        Ok::<TcpStream, RelayError>(stream)
    };
    let stream = match timeout(SOCKS_CONNECT_TIMEOUT, connect).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            send_flow_failed(&control_tx, handle, error).await;
            return;
        }
        Err(_elapsed) => {
            let error = RelayError::SocksConnect {
                upstream: upstream_socks_addr,
                source: io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 connect timed out"),
            };
            send_flow_failed(&control_tx, handle, error).await;
            return;
        }
    };
    if let Err(error) = stream.set_nodelay(true) {
        debug!(%error, upstream = %upstream_socks_addr, "failed to set TCP_NODELAY on SOCKS5 upstream");
    }

    if control_tx
        .send(InternalEvent::FlowReady(handle))
        .await
        .is_err()
    {
        return;
    }

    let (read_half, write_half) = stream.into_split();
    let writer_events = control_tx.clone();
    let writer_abort = Arc::clone(&abort);
    let reader_abort = Arc::clone(&abort);
    let relay_both = async move {
        tokio::join!(
            relay_writer(
                write_half,
                from_engine,
                writer_events,
                handle,
                speedometer,
                writer_abort,
            ),
            relay_reader(read_half, channels, handle, reader_abort),
        );
    };
    tokio::select! {
        () = relay_both => {}
        () = abort.wait() => {
            debug!(%handle, %dest, "TUN upstream relay aborted by engine");
        }
    }
}

/// Writes engine chunks to the upstream write half until the engine
/// signals client EOF (channel close), the write fails, or the flow
/// is aborted.
async fn relay_writer(
    mut write_half: tokio::net::tcp::OwnedWriteHalf,
    mut from_engine: mpsc::Receiver<Vec<u8>>,
    events_tx: mpsc::Sender<InternalEvent>,
    handle: SocketHandle,
    speedometer: Speedometer,
    abort: Arc<FlowAbort>,
) {
    loop {
        tokio::select! {
            chunk = from_engine.recv() => {
                if let Some(bytes) = chunk {
                    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                    match write_half.write_all(&bytes).await {
                        Ok(()) => speedometer.record_tx(len),
                        Err(source) => {
                            send_flow_failed(&events_tx, handle, RelayError::Io { source }).await;
                            return;
                        }
                    }
                } else {
                    // The engine forwarded the client's FIN.
                    match write_half.shutdown().await {
                        Ok(()) => return,
                        Err(source) => {
                            send_flow_failed(&events_tx, handle, RelayError::Io { source }).await;
                            return;
                        }
                    }
                }
            }
            () = abort.wait() => return,
        }
    }
}

/// Reads payload from the upstream read half to the engine until EOF,
/// failure, or flow abort.
async fn relay_reader(
    mut read_half: tokio::net::tcp::OwnedReadHalf,
    channels: FlowChannels,
    handle: SocketHandle,
    abort: Arc<FlowAbort>,
) {
    let mut buffer = vec![0_u8; RELAY_CHUNK_BYTES];
    loop {
        tokio::select! {
            read = read_half.read(&mut buffer) => {
                match read {
                    Ok(0) => {
                        // EOF travels on the data channel so it can
                        // never overtake payload events from this flow
                        // that are still queued there.
                        if channels
                            .data
                            .send(InternalEvent::FlowEof(handle))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        return;
                    }
                    Ok(count) => {
                        let bytes = buffer[..count].to_vec();
                        if channels
                            .data
                            .send(InternalEvent::FlowData(handle, bytes))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(source) => {
                        send_flow_failed(&channels.control, handle, RelayError::Io { source })
                            .await;
                        return;
                    }
                }
            }
            () = abort.wait() => return,
        }
    }
}

/// Reports a flow failure to the engine, ignoring a closed channel
/// (the engine is already gone).
async fn send_flow_failed(
    events_tx: &mpsc::Sender<InternalEvent>,
    handle: SocketHandle,
    error: RelayError,
) {
    if events_tx
        .send(InternalEvent::FlowFailed(handle, error))
        .await
        .is_err()
    {
        debug!(%handle, "engine gone while reporting TUN flow failure");
    }
}

/// Runs the SOCKS5 no-auth greeting and one `CONNECT` against `dest` on
/// an already-connected stream. Only the exact greeting and reply bytes
/// are read, so relayed payload that arrives in the same segment as the
/// reply is left for the relay loop.
pub(crate) async fn socks5_connect<S>(
    stream: &mut S,
    upstream: SocketAddr,
    dest: SocketAddr,
) -> Result<(), RelayError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let dest_ip = match dest.ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => return Err(RelayError::UnsupportedDestination { dest }),
    };
    let io_error = |source: io::Error| RelayError::SocksConnect { upstream, source };
    let handshake_error = |reason: String| RelayError::SocksHandshake { upstream, reason };

    stream.write_all(&[5, 1, 0]).await.map_err(io_error)?;
    let mut greeting = [0_u8; 2];
    stream.read_exact(&mut greeting).await.map_err(io_error)?;
    if greeting[0] != 5 || greeting[1] != 0 {
        return Err(handshake_error(format!(
            "unexpected SOCKS5 greeting version {} with method {}",
            greeting[0], greeting[1]
        )));
    }

    let mut request = Vec::with_capacity(10);
    request.extend_from_slice(&[5, 1, 0, 1]);
    request.extend_from_slice(&dest_ip.octets());
    request.extend_from_slice(&dest.port().to_be_bytes());
    stream.write_all(&request).await.map_err(io_error)?;

    let mut reply = [0_u8; 4];
    stream.read_exact(&mut reply).await.map_err(io_error)?;
    if reply[0] != 5 {
        return Err(handshake_error(format!(
            "unexpected SOCKS5 reply version {}",
            reply[0]
        )));
    }
    if reply[1] != 0 {
        return Err(RelayError::SocksRejected {
            upstream,
            reply_code: reply[1],
        });
    }
    // Consume the bound address exactly; its value is not needed here.
    let bound_len = match reply[3] {
        1 => 6,
        3 => {
            let mut len_byte = [0_u8; 1];
            stream.read_exact(&mut len_byte).await.map_err(io_error)?;
            usize::from(len_byte[0]) + 2
        }
        4 => 18,
        atyp => {
            return Err(handshake_error(format!(
                "SOCKS5 reply used unknown address type {atyp}"
            )));
        }
    };
    let mut bound = vec![0_u8; bound_len];
    stream.read_exact(&mut bound).await.map_err(io_error)?;
    Ok(())
}
