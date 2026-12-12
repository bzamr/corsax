//! Upstream forwarding: plain DNS, `DoH`, `DoT`, and `DoQ` over either direct
//! sockets or a `SOCKS5` `CONNECT` tunnel.

use std::sync::{Arc, OnceLock};

use corsax_domain::DnsMode;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::timeout;
use tracing::debug;

use crate::config::{
    DnsRoutingState, DnsServerOptions, DnsUpstreamPath, UpstreamTarget, resolve_targets,
};
use crate::error::DnsError;
use crate::socks5::connect_via_socks5;
use crate::wire;

/// Forwards raw DNS query bytes to the upstream(s) described by a routing snapshot.
#[derive(Debug, Clone)]
pub(crate) struct Forwarder {
    options: Arc<DnsServerOptions>,
}

impl Forwarder {
    pub(crate) fn new(options: Arc<DnsServerOptions>) -> Self {
        Self { options }
    }

    /// Tries each eligible upstream in order until one returns a response
    /// that validates against `query`.
    ///
    /// # Errors
    ///
    /// Returns the last attempt's [`DnsError`] when every upstream fails;
    /// the server layer turns that into `SERVFAIL` for the client.
    pub(crate) async fn forward(
        &self,
        state: &DnsRoutingState,
        query: &[u8],
        query_message: &hickory_proto::op::Message,
    ) -> Result<Vec<u8>, DnsError> {
        let targets = resolve_targets(state, &self.options)?;
        let mut last_error: Option<DnsError> = None;
        for target in &targets {
            let attempt = timeout(
                self.options.query_timeout,
                self.query_one(state, target, query),
            )
            .await;
            match attempt {
                Ok(Ok(bytes)) => match wire::validate_response(&bytes, query_message) {
                    Ok(()) => return Ok(bytes),
                    Err(reason) => {
                        debug!(server = %target.server, mode = ?state.config.mode, %reason, "discarding invalid upstream DNS response");
                        last_error = Some(DnsError::Upstream {
                            server: target.server,
                            reason,
                        });
                    }
                },
                Ok(Err(error)) => {
                    debug!(server = %target.server, mode = ?state.config.mode, %error, "upstream DNS attempt failed");
                    last_error = Some(error);
                }
                Err(_elapsed) => {
                    debug!(server = %target.server, mode = ?state.config.mode, "upstream DNS attempt timed out");
                    last_error = Some(DnsError::Upstream {
                        server: target.server,
                        reason: format!("timed out after {:?}", self.options.query_timeout),
                    });
                }
            }
        }
        Err(last_error.unwrap_or_else(|| DnsError::Upstream {
            server: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            reason: "no upstream servers configured".to_owned(),
        }))
    }

    async fn query_one(
        &self,
        state: &DnsRoutingState,
        target: &UpstreamTarget,
        query: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        match state.config.mode {
            DnsMode::Plain => match state.upstream_path {
                DnsUpstreamPath::Direct => self.query_plain_udp(target, query).await,
                DnsUpstreamPath::Socks5(_) => {
                    // Plain DNS over the tunnel rides TCP (RFC 7766
                    // framing) through SOCKS5 CONNECT: leak-free and
                    // supported by every CONNECT-only exit proxy.
                    let mut stream = self.tcp_stream(state, target).await?;
                    framed_exchange(&mut stream, target, query).await
                }
            },
            DnsMode::DoT => {
                let stream = self.tcp_stream(state, target).await?;
                let mut tls = self
                    .tls_connect(stream, target, b"dot")
                    .await
                    .map_err(|reason| upstream(target, format!("DoT handshake: {reason}")))?;
                framed_exchange(&mut tls, target, query).await
            }
            DnsMode::DoH => self.query_doh(state, target, query).await,
            DnsMode::DoQ => self.query_doq(target, query).await,
            _ => Err(unknown_mode(target)),
        }
    }

    async fn query_plain_udp(
        &self,
        target: &UpstreamTarget,
        query: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        let bind_addr = unspecified_addr(target.server.is_ipv6());
        let socket = UdpSocket::bind(bind_addr)
            .await
            .map_err(|error| upstream(target, format!("binding UDP socket: {error}")))?;
        if let Some(hook) = self.options.socket_hook.as_deref() {
            hook.on_udp_socket(&socket)
                .map_err(|error| upstream(target, format!("socket hook on UDP socket: {error}")))?;
        }
        socket
            .connect(target.server)
            .await
            .map_err(|error| upstream(target, format!("connecting UDP socket: {error}")))?;
        socket
            .send(query)
            .await
            .map_err(|error| upstream(target, format!("sending UDP query: {error}")))?;
        let mut buffer = vec![0u8; 4096];
        let received = socket
            .recv(&mut buffer)
            .await
            .map_err(|error| upstream(target, format!("receiving UDP response: {error}")))?;
        buffer.truncate(received);
        Ok(buffer)
    }

    async fn query_doh(
        &self,
        state: &DnsRoutingState,
        target: &UpstreamTarget,
        query: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        let stream = self.tcp_stream(state, target).await?;
        let mut tls = self
            .tls_connect(stream, target, b"http/1.1")
            .await
            .map_err(|reason| upstream(target, format!("DoH handshake: {reason}")))?;
        let host_header = wire::host_header(&target.tls_server_name, target.server.port());
        let request = wire::build_doh_request(&target.doh_path, &host_header, query);
        tokio::io::AsyncWriteExt::write_all(&mut tls, &request)
            .await
            .map_err(|error| upstream(target, format!("writing DoH request: {error}")))?;
        wire::read_doh_response(&mut tls, target.server).await
    }

    async fn query_doq(&self, target: &UpstreamTarget, query: &[u8]) -> Result<Vec<u8>, DnsError> {
        let Some(config) = self
            .options
            .quic_client_config
            .clone()
            .or_else(default_quic_config)
        else {
            return Err(upstream(
                target,
                "no QUIC client configuration available".to_owned(),
            ));
        };
        let bind_addr = unspecified_addr(target.server.is_ipv6());
        // Per-query endpoint (v1 simplification): a per-attempt timeout
        // drops this future, skipping the explicit close below; dropping
        // the endpoint still tears the connection down.
        let mut endpoint = quinn::Endpoint::client(bind_addr)
            .map_err(|error| upstream(target, format!("creating QUIC endpoint: {error}")))?;
        endpoint.set_default_client_config((*config).clone());
        let result = self.query_doq_on_endpoint(&endpoint, target, query).await;
        endpoint.close(quinn::VarInt::from(0u32), b"corsax-dns query complete");
        result
    }

    async fn query_doq_on_endpoint(
        &self,
        endpoint: &quinn::Endpoint,
        target: &UpstreamTarget,
        query: &[u8],
    ) -> Result<Vec<u8>, DnsError> {
        let connection = endpoint
            .connect(target.server, &target.tls_server_name)
            .map_err(|error| upstream(target, format!("starting QUIC connection: {error}")))?
            .await
            .map_err(|error| upstream(target, format!("QUIC handshake: {error}")))?;
        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|error| upstream(target, format!("opening QUIC stream: {error}")))?;
        wire::write_length_prefixed(&mut send, query)
            .await
            .map_err(|error| upstream(target, format!("writing QUIC query: {error}")))?;
        send.finish()
            .map_err(|error| upstream(target, format!("finishing QUIC stream: {error}")))?;
        let response = wire::read_length_prefixed(&mut recv)
            .await
            .map_err(|error| upstream(target, format!("reading QUIC response: {error}")))?;
        let response = response
            .ok_or_else(|| upstream(target, "QUIC stream closed without a response".to_owned()))?;
        connection.close(quinn::VarInt::from(0u32), b"corsax-dns query complete");
        Ok(response)
    }

    /// Opens a TCP stream to the target, directly or through `SOCKS5`.
    async fn tcp_stream(
        &self,
        state: &DnsRoutingState,
        target: &UpstreamTarget,
    ) -> Result<TcpStream, DnsError> {
        match state.upstream_path {
            DnsUpstreamPath::Direct => {
                let socket = if target.server.is_ipv6() {
                    TcpSocket::new_v6()
                } else {
                    TcpSocket::new_v4()
                }
                .map_err(|error| upstream(target, format!("creating TCP socket: {error}")))?;
                if let Some(hook) = self.options.socket_hook.as_deref() {
                    hook.on_tcp_socket(&socket).map_err(|error| {
                        upstream(target, format!("socket hook on TCP socket: {error}"))
                    })?;
                }
                timeout(self.options.query_timeout, socket.connect(target.server))
                    .await
                    .map_err(|_| upstream(target, "TCP connect timed out".to_owned()))?
                    .map_err(|error| upstream(target, format!("TCP connect: {error}")))
            }
            DnsUpstreamPath::Socks5(proxy) => {
                connect_via_socks5(
                    proxy,
                    target.server,
                    self.options.socket_hook.as_deref(),
                    self.options.query_timeout,
                )
                .await
            }
        }
    }

    /// Wraps `stream` in TLS with `alpn` negotiated.
    async fn tls_connect(
        &self,
        stream: TcpStream,
        target: &UpstreamTarget,
        alpn: &[u8],
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
        let base = self
            .options
            .tls_client_config
            .clone()
            .unwrap_or_else(default_tls_config);
        let mut config = (*base).clone();
        config.alpn_protocols = vec![alpn.to_vec()];
        let server_name = rustls::pki_types::ServerName::try_from(target.tls_server_name.clone())
            .map_err(|error| {
            format!(
                "invalid TLS server name {:?}: {error}",
                target.tls_server_name
            )
        })?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        connector
            .connect(server_name, stream)
            .await
            .map_err(|error| error.to_string())
    }
}

/// Ephemeral bind address on the same family as an upcoming connect.
pub(crate) fn unspecified_addr(ipv6: bool) -> std::net::SocketAddr {
    if ipv6 {
        std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    } else {
        std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
    }
}

fn upstream(target: &UpstreamTarget, reason: String) -> DnsError {
    DnsError::Upstream {
        server: target.server,
        reason,
    }
}

fn unknown_mode(target: &UpstreamTarget) -> DnsError {
    upstream(target, "unknown DNS mode".to_owned())
}

/// Sends `query` length-prefixed on `stream` and reads one framed response.
async fn framed_exchange<S>(
    stream: &mut S,
    target: &UpstreamTarget,
    query: &[u8],
) -> Result<Vec<u8>, DnsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    wire::write_length_prefixed(stream, query)
        .await
        .map_err(|error| upstream(target, format!("writing framed query: {error}")))?;
    let response = wire::read_length_prefixed(stream)
        .await
        .map_err(|error| upstream(target, format!("reading framed response: {error}")))?;
    response.ok_or_else(|| upstream(target, "stream closed without a response".to_owned()))
}

pub(crate) fn default_tls_config() -> Arc<rustls::ClientConfig> {
    static CACHE: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CACHE
        .get_or_init(|| Arc::new(build_default_tls_config()))
        .clone()
}

#[expect(
    deprecated,
    reason = "ring provider is pinned by Cargo features to avoid the aws-lc-sys C build; rustls 0.23.x keeps this API and DNS transports do not require post-quantum key exchange"
)]
fn build_default_tls_config() -> rustls::ClientConfig {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("static TLS versions are supported by the ring provider")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn default_quic_config() -> Option<Arc<quinn::ClientConfig>> {
    static CACHE: OnceLock<Option<Arc<quinn::ClientConfig>>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let mut config = (*default_tls_config()).clone();
            config.alpn_protocols = vec![b"doq".to_vec()];
            let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(config).ok()?;
            Some(Arc::new(quinn::ClientConfig::new(Arc::new(quic_config))))
        })
        .clone()
}
