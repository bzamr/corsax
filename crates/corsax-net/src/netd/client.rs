//! Synchronous Unix-socket client for the privileged `corsax-netd` helper.

use std::path::{Path, PathBuf};

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use corsax_domain::DnsConfig;

use super::{
    DEFAULT_SOCKET_PATH, DnsUpstreamPath, NetdError, NetdRequest, NetdResponse, NetdStatus,
    TunSetupConfig, decode_frame, encode_frame, recv_message, send_message,
};

/// How long a client request may wait for the daemon to answer before
/// the client gives up. Daemon operations are local syscalls and `ip`
/// invocations, so this is generous headroom, not an expected wait.
#[cfg(unix)]
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Synchronous client for `corsax-netd` over a Unix domain socket.
///
/// One client holds one connection and issues one request at a
/// time. Methods validate their inputs locally before sending, map
/// daemon `Error` responses to [`NetdError::Daemon`], and enforce
/// the descriptor contract of each operation (exactly one passed
/// descriptor for `OpenTun`, none for any other response).
///
/// After a protocol or I/O failure the byte stream can no longer
/// be trusted to be in sync with the daemon, so the client marks
/// itself broken and refuses further requests: reconnect with a
/// fresh [`NetdClient::connect`] instead of retrying. Daemon
/// `Error` responses and local validation failures do not break
/// the connection.
#[cfg(unix)]
#[derive(Debug)]
#[non_exhaustive]
pub struct NetdClient {
    stream: UnixStream,
    socket_path: PathBuf,
    broken: bool,
}

#[cfg(unix)]
impl NetdClient {
    /// Connects to the daemon socket at `socket_path` and applies
    /// the client I/O timeout.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::Connect`] when the socket cannot be
    /// reached and [`NetdError::Io`] when the timeouts cannot be
    /// applied.
    pub fn connect(socket_path: impl AsRef<Path>) -> Result<Self, NetdError> {
        let socket_path = socket_path.as_ref().to_path_buf();
        let stream = UnixStream::connect(&socket_path).map_err(|source| NetdError::Connect {
            path: socket_path.clone(),
            source,
        })?;
        stream
            .set_read_timeout(Some(CLIENT_IO_TIMEOUT))
            .map_err(NetdError::io)?;
        stream
            .set_write_timeout(Some(CLIENT_IO_TIMEOUT))
            .map_err(NetdError::io)?;
        Ok(Self {
            stream,
            socket_path,
            broken: false,
        })
    }

    /// Connects to [`DEFAULT_SOCKET_PATH`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`NetdClient::connect`].
    pub fn connect_default() -> Result<Self, NetdError> {
        Self::connect(DEFAULT_SOCKET_PATH)
    }

    /// Returns the socket path this client is connected to.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns whether a previous protocol or I/O failure may have
    /// desynchronized this connection, after which only a fresh
    /// connection is meaningful.
    #[must_use]
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// Fails with a protocol error when this client is broken.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::Protocol`] when the connection is
    /// unusable; the original failure was already returned to the
    /// caller that caused it, so this only carries reconnect
    /// guidance.
    fn ensure_usable(&self) -> Result<(), NetdError> {
        if self.broken {
            Err(NetdError::protocol(
                "connection is unusable after a previous protocol or I/O error; reconnect to netd"
                    .to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    /// Marks the connection broken and returns a protocol error.
    fn protocol_failure<T>(&mut self, reason: String) -> Result<T, NetdError> {
        self.broken = true;
        Err(NetdError::protocol(reason))
    }

    /// Asks the daemon to create the TUN described by `config` and
    /// returns the TUN descriptor it passes back, ready for
    /// [`TunForwarder::from_owned_fd`](crate::TunForwarder::from_owned_fd)
    /// together with `config.tun_config(upstream)`.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::InvalidConfig`] before sending when
    /// `config` fails validation, [`NetdError::Daemon`] when the
    /// daemon refuses (already active, unauthorized, backend
    /// failure, ...), and [`NetdError::Protocol`] when the response
    /// does not carry exactly one descriptor.
    pub fn open_tun(&mut self, config: &TunSetupConfig) -> Result<OwnedFd, NetdError> {
        self.ensure_usable()?;
        config.validate()?;
        let (response, fds) = self.request(
            &NetdRequest::OpenTun {
                config: config.clone(),
            },
            None,
        )?;
        let NetdResponse::TunOpened { interface_name } = response else {
            return self.protocol_failure(format!("unexpected response to open_tun: {response:?}"));
        };
        if interface_name != config.interface_name {
            return self.protocol_failure(format!(
                "daemon opened interface {interface_name:?}, expected {:?}",
                config.interface_name
            ));
        }
        if fds.len() != 1 {
            return self.protocol_failure(format!(
                "open_tun response carried {} descriptors, expected exactly 1",
                fds.len()
            ));
        }
        match fds.into_iter().next() {
            Some(fd) => Ok(fd),
            None => self.protocol_failure(
                "open_tun response carried no descriptor after the count check".to_owned(),
            ),
        }
    }

    /// Asks the daemon to tear down the active TUN and roll its
    /// routes back.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::Daemon`] when no TUN is active, this
    /// connection did not open it, or the caller is unauthorized.
    pub fn close_tun(&mut self) -> Result<(), NetdError> {
        self.ensure_usable()?;
        let (response, _) = self.request(&NetdRequest::CloseTun, None)?;
        match response {
            NetdResponse::TunClosed => Ok(()),
            other => self.protocol_failure(format!("unexpected response to close_tun: {other:?}")),
        }
    }

    /// Asks the daemon to apply `SO_MARK` (`fwmark`) to `socket`,
    /// passing its descriptor to the daemon. Call this before
    /// connecting the socket (or at least before traffic flows) so
    /// the mark is in place for the first packet.
    ///
    /// `socket` may be any descriptor-holding socket type via
    /// [`AsFd`], such as a `TcpStream` or `UnixStream`; the socket
    /// itself stays owned by the caller. No TUN needs to be active:
    /// marking has no daemon-side state, so sockets can be
    /// protected before `OpenTun` and the mark applies whenever the
    /// socket sends.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::InvalidConfig`] for a zero `fwmark`
    /// before sending, and [`NetdError::Daemon`] when the daemon
    /// cannot mark the socket (for example a non-socket descriptor)
    /// or the caller is unauthorized.
    pub fn protect_socket(&mut self, socket: &impl AsFd, fwmark: u32) -> Result<(), NetdError> {
        self.ensure_usable()?;
        if fwmark == 0 {
            return Err(NetdError::invalid_config(
                "fwmark must not be zero".to_owned(),
            ));
        }
        let (response, _) =
            self.request(&NetdRequest::ProtectSocket { fwmark }, Some(socket.as_fd()))?;
        match response {
            NetdResponse::SocketProtected { fwmark: applied } if applied == fwmark => Ok(()),
            NetdResponse::SocketProtected { fwmark: applied } => self.protocol_failure(format!(
                "daemon applied fwmark {applied}, expected {fwmark}"
            )),
            other => {
                self.protocol_failure(format!("unexpected response to protect_socket: {other:?}"))
            }
        }
    }

    /// Asks the daemon for its active TUN state.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::Daemon`] when the caller is
    /// unauthorized.
    pub fn status(&mut self) -> Result<NetdStatus, NetdError> {
        self.ensure_usable()?;
        let (response, _) = self.request(&NetdRequest::Status, None)?;
        match response {
            NetdResponse::Status { status } => Ok(status),
            other => self.protocol_failure(format!("unexpected response to status: {other:?}")),
        }
    }

    /// Asks the daemon to hot-swap its hosted DNS server to
    /// `config` over `upstream_path`, without rebinding the DNS
    /// listener. The typical sequence is
    /// [`DnsUpstreamPath::Socks5`] once the exit proxy is up and
    /// [`DnsUpstreamPath::Direct`] when it goes away; the daemon
    /// also reverts to `Direct` itself when the TUN it owns is
    /// closed or its owner disconnects, so system DNS never points
    /// at a dead SOCKS5 port.
    ///
    /// # Errors
    ///
    /// Returns [`NetdError::Daemon`] with code
    /// [`ERROR_CODE_DNS_NOT_ENABLED`](super::ERROR_CODE_DNS_NOT_ENABLED) when the daemon was not
    /// started with `--dns-listen`, with code
    /// [`ERROR_CODE_INVALID_CONFIG`](super::ERROR_CODE_INVALID_CONFIG) when the daemon rejects the
    /// configuration (for example `System` mode, no usable
    /// servers, or a mode the path cannot carry), with code
    /// [`ERROR_CODE_DNS_IN_USE`](super::ERROR_CODE_DNS_IN_USE) when a `Socks5` path is already
    /// owned by another live client, and with code
    /// [`ERROR_CODE_UNAUTHORIZED`](super::ERROR_CODE_UNAUTHORIZED) when the caller is not
    /// authorized.
    pub fn set_dns(
        &mut self,
        config: &DnsConfig,
        upstream_path: DnsUpstreamPath,
    ) -> Result<(), NetdError> {
        self.ensure_usable()?;
        let (response, _) = self.request(
            &NetdRequest::SetDns {
                config: config.clone(),
                upstream_path,
            },
            None,
        )?;
        match response {
            NetdResponse::DnsUpdated {
                config: applied_config,
                upstream_path: applied_path,
            } if applied_config == *config && applied_path == upstream_path => Ok(()),
            NetdResponse::DnsUpdated {
                config: applied_config,
                upstream_path: applied_path,
            } => self.protocol_failure(format!(
                "daemon applied DNS config {applied_config:?} over {applied_path:?}, \
                 expected {config:?} over {upstream_path:?}"
            )),
            other => self.protocol_failure(format!("unexpected response to set_dns: {other:?}")),
        }
    }

    /// Sends one request (optionally with a descriptor) and decodes
    /// the response, mapping daemon errors and enforcing that
    /// responses other than `TunOpened` carry no descriptors.
    ///
    /// # Errors
    ///
    /// Returns the errors documented on the individual methods.
    fn request(
        &mut self,
        request: &NetdRequest,
        fd: Option<BorrowedFd<'_>>,
    ) -> Result<(NetdResponse, Vec<OwnedFd>), NetdError> {
        self.ensure_usable()?;
        // Encoding is local: a failure here sends nothing and does
        // not desynchronize the stream.
        let frame = encode_frame(request)?;
        if let Err(error) = send_message(&self.stream, &frame, fd) {
            self.broken = true;
            return Err(error);
        }
        let (payload, fds) = match recv_message(&self.stream) {
            Ok(message) => message,
            Err(error) => {
                self.broken = true;
                return Err(error);
            }
        };
        if payload.is_empty() {
            return self
                .protocol_failure("daemon closed the connection without responding".to_owned());
        }
        let response: NetdResponse = match decode_frame(&payload) {
            Ok(response) => response,
            Err(error) => {
                self.broken = true;
                return Err(error);
            }
        };
        if let NetdResponse::Error { code, message } = response {
            // The daemon framed a complete error answer, so the
            // stream is still in sync and the client stays usable.
            return Err(NetdError::Daemon { code, message });
        }
        if !matches!(response, NetdResponse::TunOpened { .. }) && !fds.is_empty() {
            return self.protocol_failure(format!(
                "response carried {} unexpected descriptor(s)",
                fds.len()
            ));
        }
        Ok((response, fds))
    }
}

#[cfg(unix)]
const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<NetdClient>();
    assert_send::<NetdError>();
};
