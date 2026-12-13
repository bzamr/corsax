//! Unix-socket IPC with the privileged `corsax-netd` helper.
//!
//! Unprivileged Host code never creates TUN devices or installs routes
//! itself: those operations need `CAP_NET_ADMIN`, so they belong to the
//! privileged daemon in `bins/corsax-netd`. Privileged callers can still
//! use [`TunForwarder::bind`](crate::TunForwarder::bind) to create a device
//! in-process; the preferred unprivileged path is a descriptor from the
//! helper via
//! [`TunForwarder::from_owned_fd`](crate::TunForwarder::from_owned_fd).
//! This module is the shared wire protocol and client half of that
//! boundary, used by both the daemon and the unprivileged Host:
//!
//! * [`NetdRequest`] / [`NetdResponse`] are the typed JSON messages
//!   exchanged over a Unix domain socket. [`TunSetupConfig`] carries
//!   everything the daemon needs to create one TUN device and its
//!   routes (interface name, IPv4 CIDR, MTU, `fwmark`, and the
//!   bypass/route options).
//! * [`NetdClient`] connects to the daemon socket, sends one request
//!   at a time, and receives results. For an `OpenTun` request the
//!   response travels in one `sendmsg` together with the TUN file
//!   descriptor as `SCM_RIGHTS` ancillary data; the client returns it
//!   as an [`std::os::fd::OwnedFd`] that pairs directly with
//!   [`TunForwarder::from_owned_fd`](crate::TunForwarder::from_owned_fd).
//!   For `ProtectSocket` the direction reverses: the client passes
//!   one of its own socket descriptors and the daemon applies
//!   `SO_MARK` to it, so traffic sent on that socket can be routed
//!   around the TUN (`fwmark` loop prevention).
//! * [`send_message`] / [`recv_message`] are the framing primitives
//!   both sides share. Every message is a single `sendmsg` carrying a
//!   4-byte big-endian length prefix followed by the JSON payload,
//!   with at most one passed descriptor attached. The synchronous
//!   request/response shape (one outstanding request per connection)
//!   keeps `SCM_RIGHTS` attachment unambiguous on a stream socket:
//!   the ancillary data belongs to the message it was sent with.
//!
//! Authorization is the daemon's job, not this module's: it verifies
//! every connecting peer with `SO_PEERCRED` before serving requests
//! (see ADR-002). This client is Unix-only and synchronous; async
//! callers can run it with `spawn_blocking`.
//!
//! The daemon may also host the always-on local DNS server (started
//! with `--dns-listen`): [`NetdRequest::SetDns`] hot-swaps its
//! resolver configuration and upstream path ([`DnsUpstreamPath::Direct`]
//! while the tunnel is down, [`DnsUpstreamPath::Socks5`] while it is
//! up), and [`NetdStatus::dns`] reports the hosted state. The path
//! type here is the wire mirror of the DNS crate's routing path;
//! keeping it local keeps this crate free of the DNS server's
//! transport dependencies, and the daemon converts between the two.

mod client;
mod config;
mod framing;
mod types;

#[cfg(unix)]
pub use client::NetdClient;
pub use config::{
    DEFAULT_FWMARK, DEFAULT_FWMARK_TABLE, DEFAULT_SOCKET_PATH, ERROR_CODE_ALREADY_ACTIVE,
    ERROR_CODE_BACKEND_ERROR, ERROR_CODE_DNS_IN_USE, ERROR_CODE_DNS_NOT_ENABLED,
    ERROR_CODE_INVALID_CONFIG, ERROR_CODE_INVALID_REQUEST, ERROR_CODE_NOT_ACTIVE,
    ERROR_CODE_SHUTTING_DOWN, ERROR_CODE_UNAUTHORIZED, MAX_BYPASS_ROUTES, MAX_IPC_MESSAGE_BYTES,
    TunSetupConfig,
};
pub use framing::{decode_frame, encode_frame};
#[cfg(unix)]
pub use framing::{recv_message, send_message};
pub use types::{DnsUpstreamPath, NetdDnsStatus, NetdError, NetdRequest, NetdResponse, NetdStatus};

#[cfg(test)]
use std::net::{Ipv4Addr, SocketAddr};

#[cfg(test)]
use corsax_domain::DnsConfig;

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a valid baseline config for validation mutations.
    fn valid_config() -> TunSetupConfig {
        TunSetupConfig::default()
    }

    #[test]
    fn default_config_is_valid() {
        let config = valid_config();
        config.validate().expect("default config should validate");
        assert_eq!(config.interface_name, "corsax-tun");
        assert_eq!(config.ipv4_cidr(), "10.200.0.1/24");
        assert_eq!(config.fwmark, DEFAULT_FWMARK);
    }

    #[test]
    fn validate_rejects_unsafe_interface_names() {
        for name in [
            "",
            "-evil",
            ".hidden",
            "has space",
            "a/b",
            "a\\b",
            "semi;colon",
            "dollar$name",
            "sixteen_chars_xy",
            "ctl\tname",
        ] {
            let mut config = valid_config();
            config.interface_name = name.to_owned();
            let error = config.validate().expect_err("name should be rejected");
            assert!(
                matches!(error, NetdError::InvalidConfig { .. }),
                "name {name:?} should give InvalidConfig, got {error:?}"
            );
        }
        for name in ["corsax-tun", "tun0", "a", "x-y_z.1"] {
            let mut config = valid_config();
            config.interface_name = name.to_owned();
            config.validate().expect("name should be accepted");
        }
    }

    #[test]
    fn validate_rejects_bad_addresses_prefixes_mtu_and_marks() {
        let mut config = valid_config();
        config.ipv4_addr = Ipv4Addr::UNSPECIFIED;
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        let mut config = valid_config();
        config.ipv4_addr = Ipv4Addr::BROADCAST;
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        let mut config = valid_config();
        config.prefix_len = 33;
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        let mut config = valid_config();
        config.mtu = 575;
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        let mut config = valid_config();
        config.mtu = 9001;
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        let mut config = valid_config();
        config.fwmark = 0;
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        for table in [0, 253, 254, 255, 1_000_000] {
            let mut config = valid_config();
            config.fwmark_table = table;
            assert!(
                matches!(config.validate(), Err(NetdError::InvalidConfig { .. })),
                "table {table} should be rejected"
            );
        }
    }

    #[test]
    fn validate_parses_bypass_cidrs() {
        let mut config = valid_config();
        config.bypass_ipv4_cidrs = vec!["203.0.113.0/24".to_owned(), "198.51.100.7/32".to_owned()];
        let routes = config.bypass_routes().expect("bypass routes should parse");
        assert_eq!(
            routes,
            vec![
                (Ipv4Addr::new(203, 0, 113, 0), 24),
                (Ipv4Addr::new(198, 51, 100, 7), 32),
            ]
        );
        config.validate().expect("config should validate");
    }

    #[test]
    fn validate_rejects_malformed_bypass_cidrs() {
        for cidr in [
            "203.0.113.0",
            "203.0.113.0/33",
            "203.0.113.0/0",
            "203.0.113.0/",
            "/24",
            "203.0.113.0/24/extra",
            "999.0.0.0/24",
            "0.0.0.0/0",
            "224.0.0.1/32",
            "not-an-ip/24",
            "203.0.113.0/-1",
            "",
        ] {
            let mut config = valid_config();
            config.bypass_ipv4_cidrs = vec![cidr.to_owned()];
            assert!(
                matches!(config.validate(), Err(NetdError::InvalidConfig { .. })),
                "cidr {cidr:?} should be rejected"
            );
        }
    }

    #[test]
    fn validate_rejects_duplicate_and_excess_bypass_cidrs() {
        let mut config = valid_config();
        config.bypass_ipv4_cidrs = vec!["203.0.113.0/24".to_owned(), "203.0.113.0/24".to_owned()];
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        let mut config = valid_config();
        config.bypass_ipv4_cidrs = vec!["203.0.113.0/24".to_owned(); MAX_BYPASS_ROUTES + 1];
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn bypass_cidrs_are_masked_to_their_network_address() {
        // Host bits are canonicalized away, so the kernel sees one
        // unambiguous network route per entry.
        let mut config = valid_config();
        config.bypass_ipv4_cidrs = vec!["203.0.113.7/24".to_owned()];
        assert_eq!(
            config.bypass_routes().expect("route should parse"),
            vec![(Ipv4Addr::new(203, 0, 113, 0), 24)]
        );

        // Two spellings of the same network are duplicates.
        let mut config = valid_config();
        config.bypass_ipv4_cidrs = vec!["203.0.113.7/24".to_owned(), "203.0.113.0/24".to_owned()];
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn bypass_routes_require_default_route_capture() {
        let mut config = valid_config();
        config.install_default_route = false;
        config.bypass_ipv4_cidrs = vec!["203.0.113.0/24".to_owned()];
        assert!(matches!(
            config.validate(),
            Err(NetdError::InvalidConfig { .. })
        ));

        config.bypass_ipv4_cidrs.clear();
        config.validate().expect("no bypasses should validate");
    }

    #[test]
    fn unknown_wire_fields_are_rejected() {
        // The daemon must never guess at fields it does not know.
        let config: Result<TunSetupConfig, _> =
            serde_json::from_str(r#"{"interface_name":"tun0","surprise":true}"#);
        assert!(config.is_err(), "unknown config field should be rejected");

        let status: Result<NetdStatus, _> = serde_json::from_str(
            r#"{"active":false,"interface_name":null,"ipv4_cidr":null,"mtu":null,"fwmark":null,"fwmark_table":null,"install_default_route":false,"surprise":1}"#,
        );
        assert!(status.is_err(), "unknown status field should be rejected");

        let request: Result<NetdRequest, _> =
            serde_json::from_str(r#"{"type":"status","surprise":1}"#);
        assert!(request.is_err(), "unknown request field should be rejected");
    }

    #[test]
    fn tun_config_conversion_matches_setup_fields() {
        let upstream: SocketAddr = "127.0.0.1:1080".parse().expect("upstream parses");
        let tun = valid_config().tun_config(upstream);
        assert_eq!(tun.interface_name, "corsax-tun");
        assert_eq!(tun.ipv4_addr, Ipv4Addr::new(10, 200, 0, 1));
        assert_eq!(tun.prefix_len, 24);
        assert_eq!(tun.mtu, 1500);
        assert_eq!(tun.upstream_socks_addr, upstream);
        tun.validate().expect("converted config should validate");
    }

    /// Builds a DNS config pointing at one plain resolver.
    fn dns_config() -> DnsConfig {
        let mut config = DnsConfig::default();
        config.mode = corsax_domain::DnsMode::Plain;
        config.servers = vec![std::net::IpAddr::from(Ipv4Addr::new(192, 0, 2, 53))];
        config
    }

    #[test]
    fn request_and_response_frames_round_trip() {
        let request = NetdRequest::OpenTun {
            config: valid_config(),
        };
        let frame = encode_frame(&request).expect("request should encode");
        let decoded: NetdRequest = decode_frame(&frame).expect("request should decode");
        assert_eq!(decoded, request);

        for response in [
            NetdResponse::TunClosed,
            NetdResponse::SocketProtected { fwmark: 7 },
            NetdResponse::Status {
                status: NetdStatus::inactive(),
            },
            NetdResponse::Error {
                code: ERROR_CODE_UNAUTHORIZED.to_owned(),
                message: "nope".to_owned(),
            },
            NetdResponse::TunOpened {
                interface_name: "corsax-tun".to_owned(),
            },
            NetdResponse::DnsUpdated {
                config: dns_config(),
                upstream_path: DnsUpstreamPath::Socks5(
                    "127.0.0.1:1080".parse().expect("addr parses"),
                ),
            },
        ] {
            let frame = encode_frame(&response).expect("response should encode");
            let decoded: NetdResponse = decode_frame(&frame).expect("response should decode");
            assert_eq!(decoded, response);
        }
    }

    #[test]
    fn set_dns_request_round_trips_both_paths() {
        for upstream_path in [
            DnsUpstreamPath::Direct,
            DnsUpstreamPath::Socks5("127.0.0.1:1080".parse().expect("addr parses")),
        ] {
            let request = NetdRequest::SetDns {
                config: dns_config(),
                upstream_path,
            };
            let frame = encode_frame(&request).expect("request should encode");
            let decoded: NetdRequest = decode_frame(&frame).expect("request should decode");
            assert_eq!(decoded, request);
        }
        assert_eq!(DnsUpstreamPath::default(), DnsUpstreamPath::Direct);
    }

    #[test]
    fn dns_upstream_path_json_uses_snake_case_tags() {
        let direct = serde_json::to_string(&DnsUpstreamPath::Direct).expect("direct serializes");
        assert_eq!(direct, "\"direct\"");
        let socks5 = serde_json::to_string(&DnsUpstreamPath::Socks5(
            "127.0.0.1:1080".parse().expect("addr parses"),
        ))
        .expect("socks5 serializes");
        assert_eq!(socks5, "{\"socks5\":\"127.0.0.1:1080\"}");
    }

    #[test]
    fn status_without_dns_field_decodes_as_no_dns_hosting() {
        // Peers from a daemon that predates DNS hosting omit the
        // field entirely; the client must still decode the status.
        let status: NetdStatus = serde_json::from_str(
            r#"{"active":false,"interface_name":null,"ipv4_cidr":null,"mtu":null,"fwmark":null,"fwmark_table":null,"install_default_route":false}"#,
        )
        .expect("dns-less status should decode");
        assert_eq!(status.dns, None);
    }

    #[test]
    fn status_with_dns_snapshot_round_trips() {
        let status = NetdStatus::inactive().with_dns(Some(NetdDnsStatus::new(
            "127.0.0.1:53".parse().expect("addr parses"),
            dns_config(),
            DnsUpstreamPath::Direct,
        )));
        let frame = encode_frame(&NetdResponse::Status {
            status: status.clone(),
        })
        .expect("status should encode");
        let decoded: NetdResponse = decode_frame(&frame).expect("status should decode");
        assert_eq!(decoded, NetdResponse::Status { status });
    }

    #[test]
    fn single_listener_dns_status_omits_the_extended_address_list() {
        let single = NetdDnsStatus::new(
            "127.0.0.1:53".parse().expect("addr parses"),
            dns_config(),
            DnsUpstreamPath::Direct,
        );
        let json = serde_json::to_string(&single).expect("status serializes");
        assert!(
            !json.contains("listen_addrs"),
            "a single listener must keep the old payload shape: {json}"
        );
        let decoded: NetdDnsStatus = serde_json::from_str(&json).expect("status decodes");
        assert_eq!(decoded, single, "empty address lists decode as absent");
    }

    #[test]
    fn multi_listener_dns_status_reports_every_address() {
        let addresses: Vec<SocketAddr> = vec![
            "127.0.0.1:53".parse().expect("addr parses"),
            "[::1]:53".parse().expect("addr parses"),
        ];
        let multi = NetdDnsStatus::new(addresses[0], dns_config(), DnsUpstreamPath::Direct)
            .with_listen_addrs(addresses.clone());
        let json = serde_json::to_string(&multi).expect("status serializes");
        assert!(
            json.contains("listen_addrs"),
            "multi status carries the list"
        );
        let decoded: NetdDnsStatus = serde_json::from_str(&json).expect("status decodes");
        assert_eq!(decoded.listen_addrs, addresses);
        assert_eq!(decoded.listen_addr, addresses[0]);
    }

    #[test]
    fn with_listen_addrs_normalizes_single_and_misordered_lists() {
        let primary: SocketAddr = "127.0.0.1:53".parse().expect("addr parses");
        let secondary: SocketAddr = "[::1]:53".parse().expect("addr parses");

        // A one-element list carries nothing beyond listen_addr and
        // must not change the single-listener wire shape.
        let single = NetdDnsStatus::new(primary, dns_config(), DnsUpstreamPath::Direct)
            .with_listen_addrs(vec![primary]);
        assert!(
            single.listen_addrs.is_empty(),
            "single-element lists are dropped, got {:?}",
            single.listen_addrs
        );

        // A multi-element list not starting with listen_addr is
        // normalized so the primary address is first (once).
        let reordered = NetdDnsStatus::new(primary, dns_config(), DnsUpstreamPath::Direct)
            .with_listen_addrs(vec![secondary, primary]);
        assert_eq!(reordered.listen_addrs, vec![primary, secondary]);

        // Duplicates collapse before the length check: `[primary,
        // primary]` is a single distinct listener, and repeated
        // secondary addresses are stored once.
        let duplicates = NetdDnsStatus::new(primary, dns_config(), DnsUpstreamPath::Direct)
            .with_listen_addrs(vec![primary, primary]);
        assert!(
            duplicates.listen_addrs.is_empty(),
            "a fully duplicated list is single-listener, got {:?}",
            duplicates.listen_addrs
        );
        let repeated = NetdDnsStatus::new(primary, dns_config(), DnsUpstreamPath::Direct)
            .with_listen_addrs(vec![secondary, secondary, primary]);
        assert_eq!(repeated.listen_addrs, vec![primary, secondary]);
    }

    #[test]
    fn decode_frame_rejects_truncated_and_mismatched_frames() {
        assert!(matches!(
            decode_frame::<NetdRequest>(&[1, 2]),
            Err(NetdError::Protocol { .. })
        ));

        let mut frame = encode_frame(&NetdRequest::Status).expect("status encodes");
        frame.truncate(frame.len() - 1);
        assert!(matches!(
            decode_frame::<NetdRequest>(&frame),
            Err(NetdError::Protocol { .. })
        ));

        let mut frame = encode_frame(&NetdRequest::Status).expect("status encodes");
        frame[3] = frame[3].saturating_add(1);
        assert!(matches!(
            decode_frame::<NetdRequest>(&frame),
            Err(NetdError::Protocol { .. })
        ));
    }

    #[test]
    fn encode_frame_rejects_oversized_payloads() {
        let mut config = valid_config();
        config.bypass_ipv4_cidrs = vec!["203.0.113.0/24".to_owned(); 4096];
        let request = NetdRequest::OpenTun { config };
        assert!(matches!(
            encode_frame(&request),
            Err(NetdError::Protocol { .. })
        ));
    }

    #[test]
    fn config_json_missing_fields_fall_back_to_defaults() {
        let decoded: TunSetupConfig =
            serde_json::from_str("{}").expect("empty object should decode with defaults");
        assert_eq!(decoded, TunSetupConfig::default());
    }
}
