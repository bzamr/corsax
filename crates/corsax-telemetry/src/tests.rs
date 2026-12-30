use super::*;

#[test]
fn telemetry_handle_resets_session_and_retains_protocol_label() {
    let handle = TelemetryHandle::new();
    let addr = "127.0.0.1:1080"
        .parse::<SocketAddr>()
        .expect("valid address");
    handle.set_connected(
        Some("WireGuard".to_owned()),
        Some("Plugin".to_owned()),
        Some(addr),
    );
    handle.publish_stats(SessionStats {
        rx_bytes: 1024,
        tx_bytes: 2048,
        rx_bps: 512,
        tx_bps: 1024,
    });
    let connected = handle.snapshot();
    assert!(connected.connected);
    assert_eq!(connected.protocol_label, "WireGuard");
    assert_eq!(connected.socks5_addr, Some(addr));
    assert_eq!(connected.stats.rx_bytes, 1024);

    handle.set_disconnected();
    let disconnected = handle.snapshot();
    assert!(!disconnected.connected);
    assert_eq!(disconnected.stats, SessionStats::default());
    assert_eq!(disconnected.socks5_addr, None);
    assert_eq!(disconnected.protocol_label, "WireGuard");
}
