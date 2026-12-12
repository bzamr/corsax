//! Local TCP proxy listener forwarding raw streams to the chain upstream.
//!
//! [`LocalProxyServer`] accepts TCP connections locally and relays each
//! one, unchanged, to the active chain's upstream address (the exit
//! hop's SOCKS5 listen address allocated by
//! `corsax_core::ChainOrchestrator`). Relayed bytes are counted into a
//! shared [`Speedometer`] as they are written: client-to-upstream bytes
//! as `tx` and upstream-to-client bytes as `rx`, so totals are visible
//! on long-lived connections and survive relay errors and aborts.
//!
//! This listener deliberately forwards raw TCP payloads. IP-level
//! termination lives in the [`crate::tun`] module instead, and the
//! privileged `corsax-netd` helper (TUN creation, system routing) is
//! deferred to a later step, keeping this listener rootless and
//! testable over loopback.
//! [`corsax_domain::TunnelMode::Tun`] therefore has no listener of its own: binding
//! fails unless LAN sharing is enabled, in which case the listener
//! exists purely to serve LAN clients.
//!
//! Enabling LAN sharing binds `0.0.0.0` and forwards any LAN client's
//! streams to the upstream. This crate has no authentication concept;
//! only enable it on networks where every host is trusted to use the
//! tunnel.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use corsax_domain::{LanShareConfig, TunnelMode};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::speedometer::Speedometer;

/// How long to wait for an upstream connection before dropping the
/// client. Matches the plugin request timeout in `corsax-core`.
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Why binding or running a [`LocalProxyServer`] failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProxyError {
    /// The listener socket could not be bound.
    #[error("failed to bind local proxy listener on {addr}: {source}")]
    Bind {
        /// Address the listener was asked to bind.
        addr: SocketAddr,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Accepting a connection on the listener failed.
    #[error("local proxy listener accept failed: {source}")]
    Accept {
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The tunnel mode has no TCP listener without LAN sharing.
    #[error("local proxy listener is unsupported for tunnel mode without LAN sharing: {mode:?}")]
    UnsupportedMode {
        /// Tunnel mode that was requested.
        mode: TunnelMode,
    },
}

/// Settings for a [`LocalProxyServer`].
///
/// `upstream_addr` is the address every accepted connection is forwarded
/// to. [`corsax_domain::TunnelMode::LocalProxy`] and [`corsax_domain::TunnelMode::SystemProxy`] bind a
/// loopback listener; [`corsax_domain::TunnelMode::Tun`] is rejected unless
/// [`LanShareConfig`] sharing is enabled (see
/// [`ProxyError::UnsupportedMode`]). Construct with
/// [`LocalProxyConfig::new`] or [`Default`], then adjust the public
/// fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LocalProxyConfig {
    /// How traffic reaches this listener.
    pub mode: TunnelMode,
    /// Whether the listener is also reachable from the LAN.
    ///
    /// Enabling this binds `0.0.0.0` and forwards any LAN client's
    /// streams without authentication; see the module documentation.
    pub lan_share: LanShareConfig,
    /// Port to listen on; `0` asks the OS for an ephemeral port.
    ///
    /// When LAN sharing is enabled and
    /// [`LanShareConfig::listen_port`] is non-zero, that port takes
    /// precedence instead.
    pub listen_port: u16,
    /// Address accepted connections are forwarded to.
    pub upstream_addr: SocketAddr,
}

impl LocalProxyConfig {
    /// Creates a loopback-only config forwarding to `upstream_addr` with
    /// an ephemeral listen port.
    #[must_use]
    pub fn new(mode: TunnelMode, upstream_addr: SocketAddr) -> Self {
        Self {
            mode,
            lan_share: LanShareConfig::default(),
            listen_port: 0,
            upstream_addr,
        }
    }
}

impl Default for LocalProxyConfig {
    /// Returns a `Tun`, loopback-only config with an ephemeral port and
    /// an unset loopback upstream. Set `mode` and `upstream_addr`
    /// before binding; a default config is rejected by
    /// [`LocalProxyServer::bind`] until LAN sharing or a proxy mode is
    /// chosen.
    fn default() -> Self {
        Self::new(TunnelMode::default(), SocketAddr::from(([127, 0, 0, 1], 0)))
    }
}

/// Resolves the bind address for `config`.
///
/// LAN sharing binds `0.0.0.0` so other hosts can connect; otherwise the
/// listener is loopback-only. An enabled LAN share with a non-zero
/// [`LanShareConfig::listen_port`] overrides [`LocalProxyConfig::listen_port`].
fn bind_addr(config: &LocalProxyConfig) -> SocketAddr {
    let ip = if config.lan_share.enabled {
        Ipv4Addr::UNSPECIFIED
    } else {
        Ipv4Addr::LOCALHOST
    };
    let port = if config.lan_share.enabled && config.lan_share.listen_port != 0 {
        config.lan_share.listen_port
    } else {
        config.listen_port
    };
    SocketAddr::new(IpAddr::V4(ip), port)
}

/// A bound local proxy listener.
///
/// Bind with [`LocalProxyServer::bind`], then drive the accept loop with
/// [`LocalProxyServer::run`], passing a [`watch`] receiver to request
/// shutdown. Dropping the sender, or sending `true`, stops the
/// loop: the listener closes and in-flight relays are aborted.
///
/// # Examples
///
/// ```no_run
/// #[tokio::main(flavor = "current_thread")]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     use std::net::SocketAddr;
///
///     use corsax_domain::TunnelMode;
///     use corsax_net::{LocalProxyConfig, LocalProxyServer};
///     use tokio::sync::watch;
///
///     let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
///     let config = LocalProxyConfig::new(TunnelMode::LocalProxy, upstream);
///     let server = LocalProxyServer::bind(config).await?;
///     let (shutdown_tx, shutdown_rx) = watch::channel(false);
///     let task = tokio::spawn(server.run(shutdown_rx));
///     shutdown_tx.send(true)?;
///     task.await??;
///     Ok(())
/// }
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub struct LocalProxyServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    mode: TunnelMode,
    lan_share: LanShareConfig,
    upstream_addr: SocketAddr,
    speedometer: Speedometer,
}

const _: () = {
    const fn assert_send<T: Send>() {}
    const fn assert_sync<T: Sync>() {}
    assert_send::<LocalProxyServer>();
    assert_sync::<LocalProxyServer>();
};

impl LocalProxyServer {
    /// Binds the listener described by `config` with a fresh
    /// [`Speedometer`].
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::UnsupportedMode`] for
    /// [`corsax_domain::TunnelMode::Tun`] without LAN sharing, and
    /// [`ProxyError::Bind`] when the listen address is taken or cannot
    /// be bound.
    pub async fn bind(config: LocalProxyConfig) -> Result<Self, ProxyError> {
        Self::bind_with_speedometer(config, Speedometer::new()).await
    }

    /// Binds the listener described by `config`, counting relayed bytes
    /// into `speedometer` so callers can share the meter with their own
    /// sampler.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::UnsupportedMode`] for
    /// [`corsax_domain::TunnelMode::Tun`] without LAN sharing, and
    /// [`ProxyError::Bind`] when the listen address is taken or cannot
    /// be bound.
    pub async fn bind_with_speedometer(
        config: LocalProxyConfig,
        speedometer: Speedometer,
    ) -> Result<Self, ProxyError> {
        if config.mode == TunnelMode::Tun && !config.lan_share.enabled {
            return Err(ProxyError::UnsupportedMode { mode: config.mode });
        }
        let addr = bind_addr(&config);
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| ProxyError::Bind { addr, source })?;
        let local_addr = listener
            .local_addr()
            .map_err(|source| ProxyError::Bind { addr, source })?;
        debug!(
            mode = ?config.mode,
            lan_enabled = config.lan_share.enabled,
            %local_addr,
            upstream_addr = %config.upstream_addr,
            "local proxy listener bound"
        );
        Ok(Self {
            listener,
            local_addr,
            mode: config.mode,
            lan_share: config.lan_share,
            upstream_addr: config.upstream_addr,
            speedometer,
        })
    }

    /// Returns the actual address the listener is bound to, with the
    /// OS-assigned port filled in when `0` was requested.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the address accepted connections are forwarded to.
    #[must_use]
    pub fn upstream_addr(&self) -> SocketAddr {
        self.upstream_addr
    }

    /// Returns how traffic reaches this listener.
    #[must_use]
    pub fn mode(&self) -> TunnelMode {
        self.mode
    }

    /// Returns the LAN sharing settings this listener was bound with.
    #[must_use]
    pub fn lan_share(&self) -> LanShareConfig {
        self.lan_share
    }

    /// Returns the meter counting bytes relayed by this server.
    #[must_use]
    pub fn speedometer(&self) -> &Speedometer {
        &self.speedometer
    }

    /// Accepts connections and relays them until shutdown is requested.
    ///
    /// Shutdown is signalled by sending `true` on the watched channel
    /// (or dropping its sender). The listener is then closed and any
    /// in-flight relay is aborted; the returned future resolves once
    /// every relay task has stopped. A server that has been shut down
    /// cannot be run again because its listener is consumed.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Accept`] when accepting a connection fails.
    /// Per-connection upstream failures are logged and drop only that
    /// connection.
    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), ProxyError> {
        let mut connections = JoinSet::new();
        let outcome = loop {
            tokio::select! {
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((client, peer)) => {
                            debug!(
                                %peer,
                                upstream_addr = %self.upstream_addr,
                                "accepted proxy connection"
                            );
                            let upstream_addr = self.upstream_addr;
                            let speedometer = self.speedometer.clone();
                            connections.spawn(async move {
                                relay(client, upstream_addr, speedometer).await;
                            });
                        }
                        Err(source) => break Err(ProxyError::Accept { source }),
                    }
                }
                shutdown = shutdown_rx.wait_for(|value| *value) => {
                    if shutdown.is_ok() {
                        debug!("local proxy shutdown requested");
                    } else {
                        debug!("local proxy shutdown sender dropped");
                    }
                    break Ok(());
                }
                joined = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(error)) = joined
                        && !error.is_cancelled() {
                            warn!(%error, "proxy connection task failed");
                        }
                }
            }
        };

        connections.abort_all();
        while let Some(joined) = connections.join_next().await {
            if let Err(error) = joined
                && !error.is_cancelled()
            {
                warn!(%error, "proxy connection task failed during shutdown");
            }
        }
        outcome
    }
}

/// Relays one client stream to `upstream_addr` in both directions.
///
/// Both streams are wrapped in [`MeteredStream`], so bytes are counted
/// into `speedometer` as each write succeeds: writes toward the
/// upstream as `tx`, writes back to the client as `rx`. Totals are
/// therefore visible while a connection is still open, and bytes
/// relayed before a relay error or a shutdown abort are not lost. The
/// counts returned by [`copy_bidirectional`] are intentionally not
/// recorded again.
async fn relay(client: TcpStream, upstream_addr: SocketAddr, speedometer: Speedometer) {
    let upstream = match timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(upstream_addr)).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            warn!(%upstream_addr, %error, "failed to connect to proxy upstream");
            return;
        }
        Err(_) => {
            warn!(
                %upstream_addr,
                timeout_secs = UPSTREAM_CONNECT_TIMEOUT.as_secs(),
                "timed out connecting to proxy upstream"
            );
            return;
        }
    };
    let mut client = MeteredStream::new(client, speedometer.clone(), WriteDirection::Rx);
    let mut upstream = MeteredStream::new(upstream, speedometer, WriteDirection::Tx);
    if let Err(error) = copy_bidirectional(&mut client, &mut upstream).await {
        warn!(%upstream_addr, %error, "proxy connection relay failed");
    } else {
        debug!(%upstream_addr, "proxy connection closed");
    }
}

/// Which counter a successful write to a [`MeteredStream`] feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteDirection {
    /// Bytes written toward the upstream (upload).
    Tx,
    /// Bytes written back to the client (download).
    Rx,
}

/// A stream wrapper counting successfully written bytes into a
/// [`Speedometer`]. Reads pass through uncounted; the peer stream's
/// writes count the matching direction, so each relayed byte is
/// counted exactly once, when it lands.
#[derive(Debug)]
struct MeteredStream<S> {
    inner: S,
    speedometer: Speedometer,
    direction: WriteDirection,
}

impl<S> MeteredStream<S> {
    fn new(inner: S, speedometer: Speedometer, direction: WriteDirection) -> Self {
        Self {
            inner,
            speedometer,
            direction,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MeteredStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MeteredStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Only delegate `poll_write`: the default `poll_write_vectored`
        // forwards to it with the first non-empty buffer, so vectored
        // writes are counted too, one buffer at a time.
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                match self.direction {
                    WriteDirection::Tx => self
                        .speedometer
                        .record_tx(u64::try_from(written).unwrap_or(u64::MAX)),
                    WriteDirection::Rx => self
                        .speedometer
                        .record_rx(u64::try_from(written).unwrap_or(u64::MAX)),
                }
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_bind_addr_for_local_modes() {
        let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
        for mode in [TunnelMode::LocalProxy, TunnelMode::SystemProxy] {
            let config = LocalProxyConfig::new(mode, upstream);
            assert_eq!(
                bind_addr(&config),
                SocketAddr::from(([127, 0, 0, 1], 0)),
                "mode {mode:?} should bind loopback"
            );
        }
    }

    #[test]
    fn lan_share_binds_unspecified_and_prefers_its_port() {
        let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
        let mut lan_share = LanShareConfig::default();
        lan_share.enabled = true;
        lan_share.listen_port = 8080;
        let mut config = LocalProxyConfig::new(TunnelMode::LocalProxy, upstream);
        config.lan_share = lan_share;
        config.listen_port = 1080;

        assert_eq!(bind_addr(&config), SocketAddr::from(([0, 0, 0, 0], 8080)));
    }

    #[tokio::test]
    async fn tun_mode_without_lan_share_is_rejected() {
        let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
        let config = LocalProxyConfig::new(TunnelMode::Tun, upstream);
        let error = LocalProxyServer::bind(config)
            .await
            .expect_err("Tun without LAN sharing should be rejected");
        assert!(
            matches!(
                error,
                ProxyError::UnsupportedMode {
                    mode: TunnelMode::Tun
                }
            ),
            "expected UnsupportedMode for Tun, got {error:?}"
        );
    }

    #[tokio::test]
    async fn tun_mode_with_lan_share_binds_wildcard() {
        let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
        let mut lan_share = LanShareConfig::default();
        lan_share.enabled = true;
        let mut config = LocalProxyConfig::new(TunnelMode::Tun, upstream);
        config.lan_share = lan_share;
        let server = LocalProxyServer::bind(config)
            .await
            .expect("Tun with LAN sharing should bind");
        assert!(server.local_addr().ip().is_unspecified());
        assert_eq!(server.mode(), TunnelMode::Tun);
    }

    #[test]
    fn lan_share_without_port_falls_back_to_listen_port() {
        let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
        let mut lan_share = LanShareConfig::default();
        lan_share.enabled = true;
        let mut config = LocalProxyConfig::new(TunnelMode::LocalProxy, upstream);
        config.lan_share = lan_share;
        config.listen_port = 1080;

        assert_eq!(bind_addr(&config), SocketAddr::from(([0, 0, 0, 0], 1080)));
    }
}
