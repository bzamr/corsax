use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "corsax-telemetry-iface-{}-{index}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create interface test dir");
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const ROUTE_HEADER: &str =
    "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT";

fn default_route_line(iface: &str, metric: u32) -> String {
    format!("{iface}\t00000000\t010011AC\t0003\t0\t0\t{metric}\t00000000\t0\t0\t0")
}

#[test]
fn parses_lowest_metric_default_route() {
    let route = format!(
        "{ROUTE_HEADER}\n{}\n{}\n",
        default_route_line("eth0", 200),
        default_route_line("wlan0", 50)
    );
    assert_eq!(parse_default_route(&route).as_deref(), Some("wlan0"));
}

#[test]
fn ignores_corsax0_and_loopback_default_routes() {
    let route = format!(
        "{ROUTE_HEADER}\n{}\n{}\n{}\n",
        default_route_line("corsax0", 0),
        default_route_line("lo", 1),
        default_route_line("eth0", 100)
    );
    assert_eq!(parse_default_route(&route).as_deref(), Some("eth0"));

    let only_ignored = format!(
        "{ROUTE_HEADER}\n{}\n{}\n",
        default_route_line("corsax0", 0),
        default_route_line("lo", 1)
    );
    assert_eq!(parse_default_route(&only_ignored), None);
}

#[test]
fn ignores_non_default_and_down_routes() {
    let route = format!(
        "{ROUTE_HEADER}\n\
         eth0\t0011A8C0\t00000000\t0003\t0\t0\t10\t00FFFFFF\t0\t0\t0\n\
         eth1\t00000000\t010011AC\t0002\t0\t0\t10\t00000000\t0\t0\t0\n"
    );
    assert_eq!(parse_default_route(&route), None);
}

#[test]
fn missing_empty_and_header_only_route_inputs_fall_back_to_none() {
    assert_eq!(parse_default_route(""), None);
    assert_eq!(parse_default_route(ROUTE_HEADER), None);
    assert_eq!(parse_default_route("not a route table\n"), None);
}

#[test]
fn classifies_wired_interface_and_formats_label() {
    let temp = TestDir::new();
    fs::create_dir_all(temp.0.join("sys/class/net/eth0/device")).expect("create wired sysfs entry");
    let route = format!("{ROUTE_HEADER}\n{}\n", default_route_line("eth0", 10));
    let interface = detect_interface_from(&route, &temp.0, |_| None).expect("detected interface");
    assert_eq!(interface.kind, InterfaceKind::Wired);
    assert_eq!(interface.label(), "Wired · eth0");
}

#[test]
fn classifies_wireless_interface_and_uses_ssid_when_available() {
    let temp = TestDir::new();
    fs::create_dir_all(temp.0.join("sys/class/net/wlan0/wireless"))
        .expect("create wireless sysfs entry");
    let route = format!("{ROUTE_HEADER}\n{}\n", default_route_line("wlan0", 10));

    let with_ssid = detect_interface_from(&route, &temp.0, |iface| {
        assert_eq!(iface, "wlan0");
        Some("  Home Wi-Fi  ".to_owned())
    })
    .expect("detected wireless");
    assert_eq!(with_ssid.kind, InterfaceKind::Wireless);
    assert_eq!(with_ssid.ssid.as_deref(), Some("Home Wi-Fi"));
    assert_eq!(with_ssid.label(), "Wi-Fi · Home Wi-Fi");

    let without_ssid = detect_interface_from(&route, &temp.0, |_| None).expect("detected wireless");
    assert_eq!(without_ssid.ssid, None);
    assert_eq!(without_ssid.label(), "Wi-Fi · wlan0");
}

#[test]
fn unknown_interface_type_falls_back_to_raw_name() {
    let temp = TestDir::new();
    let route = format!("{ROUTE_HEADER}\n{}\n", default_route_line("eth2", 10));
    let interface = detect_interface_from(&route, &temp.0, |_| None).expect("detected interface");
    assert_eq!(interface.kind, InterfaceKind::Unknown);
    assert_eq!(interface.label(), "eth2");
}
