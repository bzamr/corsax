//! Public-API integration tests for `corsax-domain`.
//!
//! This test crate is external to the library, so it also exercises the
//! `#[non_exhaustive]` construction path available to downstream crates:
//! `Default` plus field assignment.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use corsax_domain::{
    ConnectionChain, ConnectionChainError, ConnectionState, DnsConfig, DnsMode, HopConfig,
    LanShareConfig, LogEvent, LogLevel, TelemetrySnapshot, TunnelMode,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

fn hop(hop_id: &str) -> HopConfig {
    let mut config = HopConfig::default();
    hop_id.clone_into(&mut config.hop_id);
    "wireguard".clone_into(&mut config.plugin_id);
    config
}

fn roundtrip<T>(value: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let json = serde_json::to_string(value).expect("value should serialize");
    let back: T = serde_json::from_str(&json).expect("serialized value should deserialize");
    assert_eq!(&back, value, "round-trip mismatch for {json}");
}

#[test]
fn valid_multi_hop_chain_validates() {
    let mut chain = ConnectionChain::default();
    chain.hops = vec![hop("hop-1"), hop("hop-2"), hop("hop-3")];
    chain
        .validate()
        .expect("distinct non-empty hops should validate");
}

#[test]
fn empty_chain_is_rejected() {
    let chain = ConnectionChain::default();
    assert_eq!(
        chain.validate(),
        Err(ConnectionChainError::EmptyChain),
        "empty chain should be rejected"
    );
}

#[test]
fn duplicate_hop_ids_are_rejected() {
    let mut chain = ConnectionChain::default();
    chain.hops = vec![hop("hop-1"), hop("hop-2"), hop("hop-1")];
    assert_eq!(
        chain.validate(),
        Err(ConnectionChainError::DuplicateHopId("hop-1".to_owned())),
        "duplicate hop_id should be rejected"
    );
}

#[test]
fn hop_config_roundtrips() {
    let mut with_params = hop("hop-1");
    with_params.plugin_id = "wireguard".to_owned();
    with_params.endpoint = Some("203.0.113.7:51820".to_owned());
    with_params.params = serde_json::json!({
        "region": "eu-west",
        "port": 51820,
        "udp": true,
        "tags": ["fast", "ipv6"]
    });
    roundtrip(&with_params);
    roundtrip(&hop("hop-2")); // endpoint: None, params: null
}

#[test]
fn connection_chain_roundtrips() {
    let mut chain = ConnectionChain::default();
    chain.hops = vec![hop("hop-1"), hop("hop-2")];
    roundtrip(&chain);
}

#[test]
fn tunnel_and_dns_modes_roundtrip() {
    for mode in [
        TunnelMode::Tun,
        TunnelMode::SystemProxy,
        TunnelMode::LocalProxy,
    ] {
        roundtrip(&mode);
    }
    for mode in [
        DnsMode::System,
        DnsMode::Plain,
        DnsMode::DoH,
        DnsMode::DoT,
        DnsMode::DoQ,
    ] {
        roundtrip(&mode);
    }
    let doh = serde_json::to_string(&DnsMode::DoH).expect("DoH should serialize");
    assert_eq!(doh, "\"doh\"", "DoH wire name should be lowercase doh");
    let plain = serde_json::to_string(&DnsMode::Plain).expect("Plain should serialize");
    assert_eq!(
        plain, "\"plain\"",
        "Plain wire name should be lowercase plain"
    );
    let local_proxy =
        serde_json::to_string(&TunnelMode::LocalProxy).expect("LocalProxy should serialize");
    assert_eq!(
        local_proxy, "\"local_proxy\"",
        "LocalProxy wire name should be snake_case"
    );
}

#[test]
fn mode_defaults_are_tun_and_system() {
    assert_eq!(TunnelMode::default(), TunnelMode::Tun);
    assert_eq!(DnsMode::default(), DnsMode::System);
}

#[test]
fn dns_config_default_is_dual_stack() {
    let config = DnsConfig::default();
    assert_eq!(config.mode, DnsMode::System);
    assert_eq!(config.servers, [] as [IpAddr; 0]);
    assert!(config.endpoint.is_none());
    assert!(config.enable_ipv6);
}

#[test]
fn dns_config_roundtrips_with_ipv4_and_ipv6_servers() {
    let mut config = DnsConfig::default();
    config.mode = DnsMode::Plain;
    config.servers = vec![
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    ];
    config.endpoint = Some("dns.example.test".to_owned());
    config.enable_ipv6 = true;

    assert!(config.servers.iter().any(IpAddr::is_ipv4));
    assert!(config.servers.iter().any(IpAddr::is_ipv6));
    roundtrip(&config);
}

#[test]
fn lan_share_config_roundtrips() {
    let mut config = LanShareConfig::default();
    config.enabled = true;
    config.listen_port = 10_880;
    roundtrip(&config);
}

#[test]
fn non_exhaustive_configs_can_be_built_from_defaults_outside_the_crate() {
    // A struct literal is not allowed here; Default + assignment is the path.
    let mut dns = DnsConfig::default();
    dns.mode = DnsMode::DoQ;
    assert_eq!(dns.mode, DnsMode::DoQ);
    assert_eq!(dns.servers, [] as [IpAddr; 0]);
    assert!(dns.endpoint.is_none());
    assert!(dns.enable_ipv6, "dual-stack DNS should be the default");

    let mut lan = LanShareConfig::default();
    lan.listen_port = 10_880;
    assert!(!lan.enabled);
    assert_eq!(lan.listen_port, 10_880);

    let mut chain = ConnectionChain::default();
    chain.hops = vec![hop("hop-1")];
    chain
        .validate()
        .expect("distinct non-empty hops should validate");
}

#[test]
fn connection_states_roundtrip() {
    let states = [
        ConnectionState::Disconnected,
        ConnectionState::Connecting,
        ConnectionState::Connected {
            exit_ip: "203.0.113.7".to_owned(),
            country: "NL".to_owned(),
            started_at_unix: 1_765_000_000,
        },
        ConnectionState::Disconnecting,
        ConnectionState::Error("handshake timed out".to_owned()),
    ];
    for state in &states {
        roundtrip(state);
    }
}

#[test]
fn telemetry_snapshot_roundtrips() {
    let mut snapshot = TelemetrySnapshot::default();
    snapshot.rx_bytes_per_sec = 1_250_000;
    snapshot.tx_bytes_per_sec = 40_000;
    snapshot.total_rx_bytes = 9_876_543_210;
    snapshot.total_tx_bytes = 123_456_789;
    snapshot.uptime_secs = 3_600;
    roundtrip(&snapshot);
}

#[test]
fn log_events_roundtrip() {
    let mut event = LogEvent::default();
    event.timestamp_unix_ms = 1_765_000_000_123;
    event.level = LogLevel::Warn;
    event.target = "chain".to_owned();
    event.message = "hop latency above threshold".to_owned();
    roundtrip(&event);
    for level in [
        LogLevel::Trace,
        LogLevel::Debug,
        LogLevel::Info,
        LogLevel::Warn,
        LogLevel::Error,
    ] {
        roundtrip(&level);
    }
}
