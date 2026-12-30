//! Read-only detection of the underlying physical network interface.
//!
//! On Linux the default route is read from `/proc/net/route`; the interface
//! type comes from `/sys/class/net/<iface>` (with `/proc/net/wireless` as a
//! fallback). Wi-Fi SSID lookup is best-effort and read-only. No routes are
//! changed and no privileges are required.
//!
//! The OS-interaction parts (`detect_active_interface`, `lookup_wifi_ssid`,
//! `command_output`) are gated behind the `linux-iface` Cargo feature. When the
//! feature is disabled (e.g. Android), `detect_active_interface` returns `None`.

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
#[cfg(feature = "linux-iface")]
pub fn detect_active_interface() -> Option<ActiveInterface> {
    let route = std::fs::read_to_string("/proc/net/route").ok()?;
    detect_interface_from(&route, Path::new("/"), lookup_wifi_ssid)
}

/// No-op fallback for platforms without Linux interface detection.
#[must_use]
#[cfg(not(feature = "linux-iface"))]
pub fn detect_active_interface() -> Option<ActiveInterface> {
    None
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
#[cfg(feature = "linux-iface")]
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

#[cfg(feature = "linux-iface")]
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
mod tests;
