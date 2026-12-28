//! Read-only detection of the underlying physical network interface.
//!
//! On Linux the default route is read from `/proc/net/route`; the interface
//! type comes from `/sys/class/net/<iface>` (with `/proc/net/wireless` as a
//! fallback). Wi-Fi SSID lookup is best-effort and read-only. No routes are
//! changed and no privileges are required.

use std::path::Path;

/// Interface name created by `corsax-netd` for TUN mode.
pub const TUN_INTERFACE: &str = "corsax0";
/// Linux loopback interface name.
pub const LOOPBACK_INTERFACE: &str = "lo";

/// Physical interface kind used for the friendly label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceKind {
    /// A wireless interface (Wi-Fi).
    Wireless,
    /// A wired Ethernet interface.
    Wired,
    /// The interface type could not be determined.
    Unknown,
}

/// Active physical interface and its best-effort display metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveInterface {
    /// Interface name from the default route (for example `wlan0`).
    pub name: String,
    /// Detected interface kind.
    pub kind: InterfaceKind,
    /// Read-only SSID lookup result for wireless interfaces.
    pub ssid: Option<String>,
}

impl ActiveInterface {
    /// Formats the friendly label shown by telemetry consumers.
    #[must_use]
    pub fn label(&self) -> String {
        match self.kind {
            InterfaceKind::Wireless => match self.ssid.as_deref() {
                Some(ssid) if !ssid.trim().is_empty() => format!("Wi-Fi · {}", ssid.trim()),
                _ => format!("Wi-Fi · {}", self.name),
            },
            InterfaceKind::Wired => format!("Wired · {}", self.name),
            InterfaceKind::Unknown => self.name.clone(),
        }
    }
}

/// Detects the underlying default-route interface without mutating routing.
///
/// Returns `None` when no non-TUN, non-loopback default route is readable or
/// on platforms without `/proc/net/route`.
#[must_use]
pub fn detect_active_interface() -> Option<ActiveInterface> {
    #[cfg(target_os = "linux")]
    {
        let route = std::fs::read_to_string("/proc/net/route").ok()?;
        detect_interface_from(&route, Path::new("/"), lookup_wifi_ssid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Testable detection core with explicit route contents, sysfs root, and SSID
/// lookup hook.
#[must_use]
pub fn detect_interface_from(
    route_contents: &str,
    sysfs_root: &Path,
    ssid_lookup: impl Fn(&str) -> Option<String>,
) -> Option<ActiveInterface> {
    let name = parse_default_route(route_contents)?;
    let kind = classify_interface(sysfs_root, &name);
    let ssid = if kind == InterfaceKind::Wireless {
        ssid_lookup(&name).and_then(|value| sanitize_ssid(&value))
    } else {
        None
    };
    Some(ActiveInterface { name, kind, ssid })
}

/// Parses `/proc/net/route` and returns the interface with the lowest-metric
/// default route, ignoring loopback and the `corsax0` TUN interface.
#[must_use]
pub fn parse_default_route(contents: &str) -> Option<String> {
    let mut candidates: Vec<(u32, usize, String)> = Vec::new();
    for (index, line) in contents.lines().enumerate() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        let iface = fields[0];
        if iface == "Iface" || !is_safe_iface_name(iface) || is_ignored_interface(iface) {
            continue;
        }
        let Ok(destination) = u32::from_str_radix(fields[1], 16) else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(fields[3], 16) else {
            continue;
        };
        let Ok(metric) = fields[6].parse::<u32>() else {
            continue;
        };
        let Ok(mask) = u32::from_str_radix(fields[7], 16) else {
            continue;
        };
        // RTF_UP (0x1) with the default destination and mask.
        if destination != 0 || mask != 0 || flags & 0x1 == 0 {
            continue;
        }
        candidates.push((metric, index, iface.to_owned()));
    }
    candidates.sort_by_key(|(metric, index, _)| (*metric, *index));
    candidates.into_iter().next().map(|(_, _, iface)| iface)
}

fn is_ignored_interface(iface: &str) -> bool {
    iface == LOOPBACK_INTERFACE || iface == TUN_INTERFACE
}

fn is_safe_iface_name(iface: &str) -> bool {
    !iface.is_empty()
        && !matches!(iface, "." | "..")
        && !iface
            .chars()
            .any(|character| character == '/' || character == '\0' || character.is_control())
}

fn classify_interface(sysfs_root: &Path, iface: &str) -> InterfaceKind {
    let base = sysfs_root.join("sys/class/net").join(iface);
    if base.join("wireless").exists() || proc_wireless_contains(sysfs_root, iface) {
        return InterfaceKind::Wireless;
    }
    if base.join("device").exists()
        || std::fs::read_to_string(base.join("type")).is_ok_and(|value| value.trim() == "1")
    {
        return InterfaceKind::Wired;
    }
    InterfaceKind::Unknown
}

fn proc_wireless_contains(sysfs_root: &Path, iface: &str) -> bool {
    let Ok(contents) = std::fs::read_to_string(sysfs_root.join("proc/net/wireless")) else {
        return false;
    };
    contents.lines().skip(2).any(|line| {
        let trimmed = line.trim_start();
        trimmed
            .split_once(':')
            .is_some_and(|(name, _)| name.trim() == iface)
    })
}

fn sanitize_ssid(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Attempts a read-only Wi-Fi SSID lookup using common tools, returning `None`
/// cleanly when no tool is installed or the lookup fails.
#[cfg(target_os = "linux")]
fn lookup_wifi_ssid(iface: &str) -> Option<String> {
    if let Some(ssid) = command_output("iwgetid", &["-r", iface]) {
        let ssid = ssid.trim();
        if !ssid.is_empty() {
            return Some(ssid.to_owned());
        }
    }
    let info = command_output("iw", &["dev", iface, "info"])?;
    info.lines().find_map(|line| {
        line.trim()
            .strip_prefix("ssid ")
            .map(str::trim)
            .filter(|ssid| !ssid.is_empty())
            .map(str::to_owned)
    })
}

#[cfg(target_os = "linux")]
fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

#[cfg(test)]
mod tests {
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
        fs::create_dir_all(temp.0.join("sys/class/net/eth0/device"))
            .expect("create wired sysfs entry");
        let route = format!("{ROUTE_HEADER}\n{}\n", default_route_line("eth0", 10));
        let interface =
            detect_interface_from(&route, &temp.0, |_| None).expect("detected interface");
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

        let without_ssid =
            detect_interface_from(&route, &temp.0, |_| None).expect("detected wireless");
        assert_eq!(without_ssid.ssid, None);
        assert_eq!(without_ssid.label(), "Wi-Fi · wlan0");
    }

    #[test]
    fn unknown_interface_type_falls_back_to_raw_name() {
        let temp = TestDir::new();
        let route = format!("{ROUTE_HEADER}\n{}\n", default_route_line("eth2", 10));
        let interface =
            detect_interface_from(&route, &temp.0, |_| None).expect("detected interface");
        assert_eq!(interface.kind, InterfaceKind::Unknown);
        assert_eq!(interface.label(), "eth2");
    }
}
