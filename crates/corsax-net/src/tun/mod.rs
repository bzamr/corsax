//! Userspace TUN data plane: `smoltcp` TCP termination relayed over
//! SOCKS5 `CONNECT` to the chain upstream.
//!
//! [`TunForwarder`] owns a [`smoltcp`](https://docs.rs/smoltcp) interface
//! (`Medium::Ip`, IPv4 only) and terminates incoming TCP flows inside the
//! stack. For every established flow it opens a SOCKS5 `CONNECT` tunnel
//! to [`TunConfig::upstream_socks_addr`] for the flow's original
//! destination IP and port, then relays bytes in both directions,
//! counting payload bytes into a shared [`Speedometer`]: bytes read from
//! the TUN side and written upstream as `tx`, bytes read from upstream
//! and written into the stack socket as `rx`. SOCKS5 framing bytes are
//! never counted.
//!
//! # Packet pump shape
//!
//! `smoltcp`'s [`smoltcp::phy::Device`] token API is
//! synchronous, while `tun-rs` and file descriptors are async. The
//! forwarder therefore always drives `smoltcp` over a bounded in-memory
//! queue device (`Medium::Ip`) and adapts each transport to those queues
//! with an async packet pump:
//!
//! * production runs over a `tun-rs` [`tun_rs::AsyncDevice`]
//!   created from [`TunConfig`] ([`TunForwarder::bind`]), adopted from an
//!   existing device ([`TunForwarder::from_async_device`]), or attached
//!   from an owned file descriptor passed by a privileged helper
//!   ([`TunForwarder::from_owned_fd`]);
//! * tests run completely unprivileged over the same queue device via
//!   [`TunForwarder::with_virtual_device`] and its
//!   [`VirtualTunHandle`], without touching host networking.
//!
//! Queues are bounded; under overload the pump drops packets rather than
//! growing memory without limit. TCP retransmission covers the loss for
//! terminated flows.
//!
//! # Privileged path in `corsax-netd`
//!
//! [`TunForwarder::bind`] still creates the TUN device in-process and needs
//! `CAP_NET_ADMIN`. Unprivileged callers instead let the privileged helper in
//! `bins/corsax-netd` create the device and routes: it hands the descriptor
//! to [`TunForwarder::from_owned_fd`] and marks protected upstream sockets
//! with `SO_MARK` (`fwmark`) so traffic cannot loop back through the TUN.
//!
//! # Still deferred
//!
//! * UDP-over-SOCKS5: UDP packets arriving on the TUN are dropped.
//! * IPv6: the stack is configured IPv4-only for now.
//!
//! Clean shutdown follows the local proxy server: send `true` on the
//! watched channel (or drop its sender) and [`TunForwarder::run`]
//! aborts active relays and returns.

mod config;
mod engine;
mod forwarder;
mod pumps;
mod queue;
mod relay;
mod virtual_device;

pub use config::{TunConfig, TunError};
pub use forwarder::TunForwarder;
pub use virtual_device::VirtualTunHandle;

pub(crate) use engine::{Engine, FlowAbort, FlowChannels, InternalEvent};
#[cfg(test)]
pub(crate) use engine::{Flow, MAX_PENDING_RX_BYTES};
#[cfg(unix)]
pub(crate) use pumps::set_fd_nonblocking;
pub(crate) use pumps::spawn_pumps;
pub(crate) use queue::{QueueCloseGuard, QueueDevice, QueueInner, Transport};
#[cfg(test)]
pub(crate) use queue::{SYN_GATE_HOLD, syn_destination};
#[cfg(test)]
pub(crate) use relay::socks5_connect;
pub(crate) use relay::{RELAY_CHUNK_BYTES, RelayError, upstream_relay};

const _: () = {
    const fn assert_send<T: Send>() {}
    const fn assert_sync<T: Sync>() {}
    assert_send::<TunForwarder>();
    assert_sync::<TunForwarder>();
    assert_send::<VirtualTunHandle>();
    assert_sync::<VirtualTunHandle>();
    assert_send::<TunConfig>();
    assert_sync::<TunError>();
};

#[cfg(test)]
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;

#[cfg(test)]
use smoltcp::iface::SocketHandle;
#[cfg(test)]
use smoltcp::wire::IpAddress;
#[cfg(test)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(test)]
use tokio::sync::mpsc;

#[cfg(test)]
use crate::speedometer::Speedometer;

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> TunConfig {
        TunConfig::new(SocketAddr::from(([127, 0, 0, 1], 1080)))
    }

    #[test]
    fn default_config_is_usable_after_setting_upstream() {
        let config = TunConfig {
            upstream_socks_addr: SocketAddr::from(([127, 0, 0, 1], 1080)),
            ..Default::default()
        };
        config.validate().expect("defaulted config should validate");
        assert_eq!(config.prefix_len, 24);
        assert_eq!(config.mtu, 1500);
    }

    #[test]
    fn validate_rejects_unusable_configs() {
        let cases: [fn(&mut TunConfig); 8] = [
            |config| config.interface_name.clear(),
            |config| config.interface_name = "x".repeat(16),
            |config| config.interface_name = "bad name".to_owned(),
            |config| config.ipv4_addr = Ipv4Addr::UNSPECIFIED,
            |config| config.ipv4_addr = Ipv4Addr::new(224, 0, 0, 1),
            |config| config.prefix_len = 33,
            |config| config.mtu = 100,
            |config| {
                config.upstream_socks_addr = SocketAddr::from(([127, 0, 0, 1], 0));
            },
        ];
        for (index, mutate) in cases.iter().enumerate() {
            let mut config = test_config();
            mutate(&mut config);
            let error = config
                .validate()
                .expect_err("mutated config should be rejected");
            assert!(
                matches!(error, TunError::InvalidConfig { .. }),
                "case {index}: expected InvalidConfig, got {error:?}"
            );
        }
    }

    #[test]
    fn syn_peek_extracts_destination_and_ignores_non_syn() {
        let mut packet = vec![0_u8; 40];
        packet[0] = 0x45; // IPv4, 20-byte header
        packet[9] = 6; // TCP
        packet[20 + 2] = 0x1f;
        packet[20 + 3] = 0x90; // port 8080
        packet[20 + 13] = 0x02; // SYN
        packet[16] = 93;
        packet[17] = 184;
        packet[18] = 216;
        packet[19] = 34;
        let dest = syn_destination(&packet).expect("SYN should yield a destination");
        assert_eq!(dest.port, 8080);
        assert_eq!(
            dest.addr,
            Some(IpAddress::from(Ipv4Addr::new(93, 184, 216, 34)))
        );

        packet[20 + 13] = 0x12; // SYN+ACK is a response, not a new flow
        assert!(
            syn_destination(&packet).is_none(),
            "SYN+ACK must be ignored"
        );
        packet[20 + 13] = 0x10; // pure ACK
        assert!(syn_destination(&packet).is_none(), "ACK must be ignored");
        assert!(
            syn_destination(&packet[..10]).is_none(),
            "short packet must be ignored"
        );
    }

    #[test]
    fn syn_peek_handles_ip_options_header() {
        // IHL 6 (24-byte IP header with options): the TCP header moves
        // but the destination address stays at offset 16.
        let mut packet = vec![0_u8; 44];
        packet[0] = 0x46;
        packet[9] = 6;
        packet[24 + 3] = 80;
        packet[24 + 13] = 0x02;
        packet[16] = 10;
        packet[19] = 9;
        let dest =
            syn_destination(&packet).expect("SYN behind IP options should yield a destination");
        assert_eq!(dest.port, 80);
        assert_eq!(dest.addr, Some(IpAddress::from(Ipv4Addr::new(10, 0, 0, 9))));
    }

    #[test]
    fn syn_gate_holds_unready_syn_until_ready_or_stale() {
        let inner = QueueInner::new();
        let mut packet = vec![0_u8; 40];
        packet[0] = 0x45;
        packet[9] = 6;
        packet[20 + 2] = 0x01;
        packet[20 + 3] = 0xbb; // port 443
        packet[20 + 13] = 0x02;
        packet[16] = 93;
        packet[17] = 184;
        packet[18] = 216;
        packet[19] = 34;

        assert!(inner.push_rx(packet.clone()));
        assert!(
            inner.pop_rx_for_stack().is_none(),
            "unready SYN must be held for the listener to appear"
        );

        let endpoint = syn_destination(&packet).expect("packet is a SYN");
        inner.mark_listener_ready(endpoint);
        assert_eq!(
            inner.pop_rx_for_stack(),
            Some(packet.clone()),
            "ready SYN must be released to the stack"
        );

        // A stale SYN whose listener never appeared is released so it
        // cannot poison the queue head forever; the stack resets it.
        assert!(inner.push_rx(packet.clone()));
        {
            let mut state = inner.lock_state();
            state.ready_listeners.clear();
            if let Some(front) = state.rx.front_mut() {
                front.enqueued_at = std::time::Instant::now()
                    .checked_sub(SYN_GATE_HOLD + Duration::from_millis(1))
                    .expect("test instant subtraction should not underflow");
            }
        }
        assert_eq!(
            inner.pop_rx_for_stack(),
            Some(packet),
            "stale SYN must be released to the stack"
        );
    }

    #[test]
    fn rx_backpressure_tracks_pending_bytes_past_high_water() {
        let (control_tx, _control_rx) = mpsc::channel(1);
        let (data_tx, _data_rx) = mpsc::channel(1);
        let mut engine = Engine::new(
            &test_config(),
            Speedometer::new(),
            Arc::new(QueueInner::new()),
            control_tx,
            data_tx,
        )
        .expect("engine should build");
        assert!(
            !engine.rx_backpressured(),
            "empty pending must not press back"
        );

        let dest = SocketAddr::from(([93, 184, 216, 34], 443));
        let remote = SocketAddr::from(([10, 200, 0, 2], 40_000));
        let mut flow = Flow::new(dest, remote);
        flow.queue_to_client(&vec![0_u8; MAX_PENDING_RX_BYTES + 1]);
        flow.pending_pos = 1; // exactly MAX_PENDING_RX_BYTES remain
        engine.flows.insert(SocketHandle::default(), flow);
        assert!(
            !engine.rx_backpressured(),
            "remaining bytes at the high-water mark must not press back yet"
        );

        let flow = engine
            .flows
            .get_mut(&SocketHandle::default())
            .expect("flow inserted");
        flow.pending_pos = 0;
        assert!(
            engine.rx_backpressured(),
            "remaining bytes past the high-water mark must press back"
        );
    }

    #[tokio::test]
    async fn socks5_connect_success_preserves_coalesced_payload() {
        use tokio::io::duplex;

        let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
        let dest = SocketAddr::from(([93, 184, 216, 34], 443));
        let (mut client, mut server) = duplex(64);
        let serve = tokio::spawn(async move {
            let mut greeting = [0_u8; 3];
            server
                .read_exact(&mut greeting)
                .await
                .expect("server reads greeting");
            assert_eq!(greeting, [5, 1, 0]);
            server
                .write_all(&[5, 0])
                .await
                .expect("server writes greeting");
            let mut request = [0_u8; 10];
            server
                .read_exact(&mut request)
                .await
                .expect("server reads request");
            assert_eq!(request, [5, 1, 0, 1, 93, 184, 216, 34, 0x01, 0xbb]);
            // Reply and first relay payload in a single write.
            server
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80, b'h', b'i'])
                .await
                .expect("server writes reply and payload");
        });

        socks5_connect(&mut client, upstream, dest)
            .await
            .expect("connect should succeed");
        let mut payload = [0_u8; 2];
        client
            .read_exact(&mut payload)
            .await
            .expect("payload should be readable after connect");
        assert_eq!(
            &payload, b"hi",
            "coalesced payload must be preserved for relay"
        );
        serve.await.expect("server task should not panic");
    }

    #[tokio::test]
    async fn socks5_connect_reply_variants() {
        use tokio::io::duplex;

        #[derive(Debug, Clone, Copy)]
        enum Expect {
            Ok,
            Rejected(u8),
            Handshake,
        }

        let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
        let dest = SocketAddr::from(([93, 184, 216, 34], 443));
        let cases: &[(&[u8], Expect)] = &[
            (&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80], Expect::Ok),
            (&[5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 80], Expect::Ok),
            (
                &[
                    5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 80,
                ],
                Expect::Ok,
            ),
            (&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0], Expect::Rejected(5)),
            (&[5, 0, 0, 9, 0, 0], Expect::Handshake),
        ];

        for (index, (reply, expect)) in cases.iter().enumerate() {
            let (mut client, mut server) = duplex(64);
            let reply = *reply;
            let serve = tokio::spawn(async move {
                let mut greeting = [0_u8; 3];
                server
                    .read_exact(&mut greeting)
                    .await
                    .expect("server reads greeting");
                server
                    .write_all(&[5, 0])
                    .await
                    .expect("server writes greeting");
                let mut request = [0_u8; 10];
                server
                    .read_exact(&mut request)
                    .await
                    .expect("server reads request");
                server.write_all(reply).await.expect("server writes reply");
            });
            let result = socks5_connect(&mut client, upstream, dest).await;
            serve.await.expect("server task should not panic");
            match expect {
                Expect::Ok => assert!(result.is_ok(), "case {index}: expected Ok, got {result:?}"),
                Expect::Rejected(code) => assert!(
                    matches!(result, Err(RelayError::SocksRejected { reply_code, .. }) if reply_code == *code),
                    "case {index}: expected Rejected({code}), got {result:?}"
                ),
                Expect::Handshake => assert!(
                    matches!(result, Err(RelayError::SocksHandshake { .. })),
                    "case {index}: expected Handshake, got {result:?}"
                ),
            }
        }
    }

    #[tokio::test]
    async fn socks5_connect_rejects_bad_greeting_truncated_and_ipv6() {
        use tokio::io::duplex;

        let upstream = SocketAddr::from(([127, 0, 0, 1], 1080));
        let dest = SocketAddr::from(([93, 184, 216, 34], 443));

        // Greeting method rejection.
        let (mut client, mut server) = duplex(64);
        let serve = tokio::spawn(async move {
            let mut greeting = [0_u8; 3];
            server
                .read_exact(&mut greeting)
                .await
                .expect("server reads greeting");
            server
                .write_all(&[5, 2])
                .await
                .expect("server writes greeting refusal");
        });
        let result = socks5_connect(&mut client, upstream, dest).await;
        serve.await.expect("server task should not panic");
        assert!(
            matches!(result, Err(RelayError::SocksHandshake { .. })),
            "non-zero greeting method must fail the handshake, got {result:?}"
        );

        let (mut client, mut server) = duplex(64);
        let serve = tokio::spawn(async move {
            let mut greeting = [0_u8; 3];
            server
                .read_exact(&mut greeting)
                .await
                .expect("server reads greeting");
            server
                .write_all(&[5, 0])
                .await
                .expect("server writes greeting");
            let mut request = [0_u8; 10];
            server
                .read_exact(&mut request)
                .await
                .expect("server reads request");
            server
                .write_all(&[5, 0])
                .await
                .expect("server writes truncated reply");
        });
        let result = socks5_connect(&mut client, upstream, dest).await;
        serve.await.expect("server task should not panic");
        assert!(
            matches!(result, Err(RelayError::SocksConnect { .. })),
            "truncated reply must fail as a connect error, got {result:?}"
        );

        // IPv6 destinations are rejected before any I/O.
        let (mut client, _server) = duplex(64);
        let dest_v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        let result = socks5_connect(&mut client, upstream, dest_v6).await;
        assert!(
            matches!(result, Err(RelayError::UnsupportedDestination { .. })),
            "IPv6 destination must be rejected, got {result:?}"
        );
    }
}
