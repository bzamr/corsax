//! Persisted UI settings and hop drafts: plain data plus parsing into the
//! typed configs the backends consume. No NSH, no I/O beyond the serde
//! forms the store keeps in nsh storage.

use std::net::IpAddr;
use std::path::PathBuf;

use corsax_domain::{DnsConfig, DnsMode};
use serde::{Deserialize, Serialize};

#[cfg(unix)]
use corsax_net::TunSetupConfig;

/// Default `corsax-netd` socket path shown before the user edits it.
#[cfg(unix)]
const DEFAULT_NETD_SOCKET: &str = corsax_net::DEFAULT_SOCKET_PATH;
/// The same path as a literal off Unix, where the constant does not exist.
#[cfg(not(unix))]
const DEFAULT_NETD_SOCKET: &str = "/run/corsax/netd.sock";

/// Every user-editable setting of the shell, persisted as one JSON value.
///
/// Numeric and address settings stay text while edited (a half-typed port
/// is not a parse error yet); the `parse_*` helpers turn them into typed
/// values only when the backend needs them, with the error shown inline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct AppSettings {
    /// Active `corsax-theme` preset identifier.
    pub theme_id: String,
    /// `"light"` or `"dark"`.
    pub appearance: String,
    /// Corner radius in points (`corsax_theme::MIN_RADIUS..=MAX_RADIUS`).
    pub radius: f32,
    /// Local proxy listen port text (`"0"` asks the OS for one).
    pub listen_port: String,
    /// Whether the proxy listener also accepts LAN clients.
    pub lan_share: bool,
    /// LAN listen port text, used when `lan_share` is on.
    pub lan_port: String,
    /// `--netd-socket` path for TUN mode.
    pub netd_socket: String,
    /// TUN interface name text (empty keeps the daemon default).
    pub tun_name: String,
    /// TUN IPv4 CIDR text, e.g. `10.200.0.1/24`.
    pub tun_cidr: String,
    /// Routing mark text, decimal or `0x…` hex (empty keeps the default).
    pub fwmark: String,
    /// Bypass CIDRs, comma separated.
    pub bypass_cidrs: String,
    /// DNS mode name: `system`, `plain`, `doh`, `dot`, or `doq`.
    pub dns_mode: String,
    /// DNS server addresses, comma separated.
    pub dns_servers: String,
    /// `DoH` URL or `DoT`/`DoQ` host name (empty when the mode does not need it).
    pub dns_endpoint: String,
    /// Whether IPv6 DNS servers are used.
    pub dns_enable_ipv6: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme_id: corsax_theme::TWILIGHT_ID.to_owned(),
            appearance: "dark".to_owned(),
            radius: 8.0,
            listen_port: "0".to_owned(),
            lan_share: false,
            lan_port: "0".to_owned(),
            netd_socket: DEFAULT_NETD_SOCKET.to_owned(),
            tun_name: String::new(),
            tun_cidr: "10.200.0.1/24".to_owned(),
            fwmark: "0xCA05".to_owned(),
            bypass_cidrs: String::new(),
            dns_mode: "system".to_owned(),
            dns_servers: String::new(),
            dns_endpoint: String::new(),
            dns_enable_ipv6: true,
        }
    }
}

impl AppSettings {
    /// Parses the effective proxy listener port: `lan_port` when LAN
    /// sharing is on (required then), else `listen_port`.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when neither port parses.
    pub fn proxy_port(&self) -> Result<u16, String> {
        if self.lan_share {
            parse_port(&self.lan_port, "LAN port")
        } else {
            parse_port(&self.listen_port, "listen port")
        }
    }

    /// Builds the domain [`DnsConfig`] for the DNS fields.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for an unknown mode or a server
    /// entry that is not an IP address.
    pub fn dns_config(&self) -> Result<DnsConfig, String> {
        let mode = parse_dns_mode(&self.dns_mode)?;
        let servers = parse_ip_list(&self.dns_servers)?;
        let endpoint =
            (!self.dns_endpoint.trim().is_empty()).then(|| self.dns_endpoint.trim().to_owned());
        let mut config = DnsConfig::default();
        config.mode = mode;
        config.servers = servers;
        config.endpoint = endpoint;
        config.enable_ipv6 = self.dns_enable_ipv6;
        Ok(config)
    }

    /// The `corsax-netd` socket path, or the platform default when blank.
    #[must_use]
    pub fn netd_socket_path(&self) -> PathBuf {
        let trimmed = self.netd_socket.trim();
        if trimmed.is_empty() {
            PathBuf::from(DEFAULT_NETD_SOCKET)
        } else {
            PathBuf::from(trimmed)
        }
    }

    /// Builds and validates the daemon TUN setup config (Unix).
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for a malformed CIDR, port-like
    /// field, fwmark, or a config the daemon would reject.
    #[cfg(unix)]
    pub fn tun_setup(&self) -> Result<TunSetupConfig, String> {
        let mut config = TunSetupConfig::default();
        if !self.tun_name.trim().is_empty() {
            self.tun_name.trim().clone_into(&mut config.interface_name);
        }
        let (addr, prefix) = parse_ipv4_cidr(self.tun_cidr.trim()).ok_or_else(|| {
            format!(
                "TUN CIDR {:?} is not an IPv4 address with a prefix length",
                self.tun_cidr
            )
        })?;
        config.ipv4_addr = addr;
        config.prefix_len = prefix;
        if !self.fwmark.trim().is_empty() {
            config.fwmark = parse_fwmark(&self.fwmark)?;
        }
        config.bypass_ipv4_cidrs = split_list(&self.bypass_cidrs);
        config.validate().map_err(|error| error.to_string())?;
        Ok(config)
    }

    /// Clamps `radius` into the range `corsax-theme` accepts.
    pub fn clamp_radius(&mut self) {
        self.radius = self
            .radius
            .clamp(corsax_theme::MIN_RADIUS, corsax_theme::MAX_RADIUS);
    }

    /// Restores the DNS fields to their defaults (`system` mode, no
    /// servers or endpoint, IPv6 enabled), leaving every other setting
    /// untouched.
    pub fn reset_dns(&mut self) {
        let defaults = Self::default();
        self.dns_mode = defaults.dns_mode;
        self.dns_servers = defaults.dns_servers;
        self.dns_endpoint = defaults.dns_endpoint;
        self.dns_enable_ipv6 = defaults.dns_enable_ipv6;
    }
}

/// Parses a port field.
///
/// # Errors
///
/// Returns a user-facing message naming `what` when the text is no port.
pub fn parse_port(text: &str, what: &str) -> Result<u16, String> {
    text.trim()
        .parse::<u16>()
        .map_err(|_| format!("{what} {:?} is not a port number", text.trim()))
}

/// Parses a fwmark: decimal, or hex with a `0x`/`0X` prefix.
///
/// # Errors
///
/// Returns a user-facing message when the text is no `u32`.
pub fn parse_fwmark(text: &str) -> Result<u32, String> {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16)
            .map_err(|_| format!("fwmark {trimmed:?} is not a hex number (expected e.g. 0xCA05)"))
    } else {
        trimmed.parse::<u32>().map_err(|_| {
            format!("fwmark {trimmed:?} is not a number (expected e.g. 51717 or 0xCA05)")
        })
    }
}

/// Splits a comma/whitespace separated list, dropping empty entries.
#[must_use]
pub fn split_list(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|part| !part.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Parses a comma separated IP address list.
///
/// # Errors
///
/// Returns a user-facing message naming the first bad entry.
pub fn parse_ip_list(text: &str) -> Result<Vec<IpAddr>, String> {
    let mut servers = Vec::new();
    for part in split_list(text) {
        let addr: IpAddr = part
            .parse()
            .map_err(|_| format!("DNS server {part:?} is not an IP address"))?;
        servers.push(addr);
    }
    Ok(servers)
}

/// Parses an IPv4 `ADDR/PREFIX` CIDR.
#[must_use]
pub fn parse_ipv4_cidr(text: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    let (addr_text, prefix_text) = text.split_once('/')?;
    if prefix_text.contains('/') {
        return None;
    }
    let addr: std::net::Ipv4Addr = addr_text.trim().parse().ok()?;
    let prefix: u8 = prefix_text.trim().parse().ok()?;
    (prefix <= 32).then_some((addr, prefix))
}

/// Parses a DNS mode name.
///
/// # Errors
///
/// Returns a user-facing message for an unknown mode.
pub fn parse_dns_mode(text: &str) -> Result<DnsMode, String> {
    match text.trim().to_ascii_lowercase().as_str() {
        "system" => Ok(DnsMode::System),
        "plain" => Ok(DnsMode::Plain),
        "doh" => Ok(DnsMode::DoH),
        "dot" => Ok(DnsMode::DoT),
        "doq" => Ok(DnsMode::DoQ),
        other => Err(format!("unknown DNS mode {other:?}")),
    }
}

/// The lowercase name of a [`DnsMode`], for badges and selects.
#[must_use]
pub const fn dns_mode_name(mode: DnsMode) -> &'static str {
    match mode {
        DnsMode::Plain => "plain",
        DnsMode::DoH => "doh",
        DnsMode::DoT => "dot",
        DnsMode::DoQ => "doq",
        _ => "system",
    }
}

/// One user-configured hop: where its signed bundle and verifying key
/// live, and the JSON params handed to its `start` request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct HopDraft {
    /// Stable identity for keyed UI rows (never a list index).
    pub id: u64,
    /// Path of the `.cxp` bundle.
    pub bundle_path: String,
    /// Path of the publisher's 32-byte Ed25519 verifying key.
    pub pubkey_path: String,
    /// Plugin identifier from the verified manifest (empty until verified).
    pub plugin_id: String,
    /// Plugin params as editable JSON text.
    pub config_json: String,
    /// The manifest `config_schema` as JSON text (empty until verified).
    pub schema_json: String,
    /// Last verification result, shown under the hop.
    pub status: String,
}

impl Default for HopDraft {
    fn default() -> Self {
        Self::new(0)
    }
}

impl HopDraft {
    /// Creates a draft with the given stable identity.
    #[must_use]
    pub fn new(id: u64) -> Self {
        Self {
            id,
            bundle_path: String::new(),
            pubkey_path: String::new(),
            plugin_id: String::new(),
            config_json: "{}".to_owned(),
            schema_json: String::new(),
            status: String::new(),
        }
    }

    /// Base accessible name for this hop's Remove button: names the hop
    /// (`Remove hop geph5`, or plain `Remove hop` for an unnamed draft,
    /// where neither a plugin id nor a bundle stem is known yet — a
    /// plugin literally named "hop" keeps its name). The store appends
    /// the 1-based chain position so same-label hops stay
    /// distinguishable too (see `hop_remove_name_in`).
    #[must_use]
    pub fn remove_label(&self) -> String {
        if self.plugin_id.trim().is_empty() && bundle_stem(&self.bundle_path).is_empty() {
            "Remove hop".to_owned()
        } else {
            format!("Remove hop {}", self.label())
        }
    }

    /// The label shown in the hop strip: the plugin id when known, else
    /// the bundle file name without `.cxp`, else a generic hop name.
    #[must_use]
    pub fn label(&self) -> String {
        if !self.plugin_id.trim().is_empty() {
            return self.plugin_id.trim().to_owned();
        }
        let stem = bundle_stem(&self.bundle_path);
        if stem.is_empty() {
            "hop".to_owned()
        } else {
            stem
        }
    }
}

/// The file stem of a bundle path, without a trailing `.cxp`.
#[must_use]
pub fn bundle_stem(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path).trim();
    let stem = name.strip_suffix(".cxp").unwrap_or(name);
    stem.trim().to_owned()
}

/// One field of a plugin `config_schema`, as the plugins sheet edits it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SchemaField {
    /// Property name in the config object.
    pub name: String,
    /// JSON Schema `type` (`string`, `number`, `integer`, `boolean`, …).
    pub kind: String,
    /// Whether the schema lists the property under `required`.
    pub required: bool,
    /// Human-readable `description`, when the schema gives one.
    pub description: String,
}

/// Reads the editable fields out of a manifest `config_schema` JSON text:
/// the `properties` of an object schema, in document order. A schema
/// without object properties yields no fields (free-form JSON editing
/// still applies).
#[must_use]
pub fn schema_fields(schema_json: &str) -> Vec<SchemaField> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(schema_json) else {
        return Vec::new();
    };
    let Some(properties) = value
        .get("properties")
        .and_then(serde_json::Value::as_object)
    else {
        return Vec::new();
    };
    let required: Vec<&str> = value
        .get("required")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect();
    properties
        .iter()
        .map(|(name, field)| SchemaField {
            name: name.clone(),
            kind: field
                .get("type")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("string")
                .to_owned(),
            required: required.contains(&name.as_str()),
            description: field
                .get("description")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        })
        .collect()
}

/// Sets `key` in a JSON-object config text, returning the new text.
/// Non-object or invalid JSON starts from an empty object.
#[must_use]
pub fn config_with_field(config_json: &str, key: &str, value: serde_json::Value) -> String {
    let mut object = serde_json::from_str::<serde_json::Value>(config_json)
        .ok()
        .and_then(|value| match value {
            serde_json::Value::Object(map) => Some(map),
            _ => None,
        })
        .unwrap_or_default();
    object.insert(key.to_owned(), value);
    serde_json::Value::Object(object).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_round_trip_and_parse() {
        let settings = AppSettings::default();
        assert_eq!(settings.theme_id, corsax_theme::TWILIGHT_ID);
        assert_eq!(settings.proxy_port(), Ok(0));
        let dns = settings.dns_config().expect("defaults parse");
        assert_eq!(dns.mode, DnsMode::System);
        assert!(
            settings
                .netd_socket_path()
                .to_string_lossy()
                .contains("netd.sock")
        );
    }

    #[test]
    fn fwmark_accepts_decimal_and_hex() {
        assert_eq!(parse_fwmark("51717"), Ok(0xCA05));
        assert_eq!(parse_fwmark(" 0xCA05 "), Ok(0xCA05));
        assert!(parse_fwmark("banana").is_err());
        assert!(parse_fwmark("").is_err());
    }

    #[test]
    fn ip_list_and_cidr_parse() {
        let servers = parse_ip_list("192.0.2.53, 2001:db8::53").expect("servers parse");
        assert_eq!(servers.len(), 2);
        assert!(parse_ip_list("nope").is_err());
        assert_eq!(
            parse_ipv4_cidr("10.200.0.1/24"),
            Some((std::net::Ipv4Addr::new(10, 200, 0, 1), 24))
        );
        assert_eq!(parse_ipv4_cidr("10.200.0.1/33"), None);
        assert_eq!(parse_ipv4_cidr("10.200.0.1"), None);
    }

    #[test]
    fn tun_setup_builds_from_fields() {
        #[cfg(unix)]
        {
            let setup = AppSettings::default().tun_setup().expect("defaults build");
            assert_eq!(setup.ipv4_cidr(), "10.200.0.1/24");
            assert_eq!(setup.fwmark, 0xCA05);
            let bad = AppSettings {
                tun_cidr: "banana".to_owned(),
                ..AppSettings::default()
            };
            assert!(bad.tun_setup().is_err());
        }
    }

    #[test]
    fn radius_clamps_to_theme_range() {
        let mut settings = AppSettings {
            radius: 1000.0,
            ..AppSettings::default()
        };
        settings.clamp_radius();
        assert_eq!(settings.radius, corsax_theme::MAX_RADIUS);
        settings.radius = -5.0;
        settings.clamp_radius();
        assert_eq!(settings.radius, corsax_theme::MIN_RADIUS);
    }

    #[test]
    fn schema_fields_read_properties_and_required() {
        let schema = r#"{"type":"object","required":["endpoint"],"properties":{
            "endpoint":{"type":"string","description":"Server host:port"},
            "retries":{"type":"integer"}}}"#;
        let fields = schema_fields(schema);
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].name, "endpoint");
        assert!(fields[0].required);
        assert_eq!(fields[0].description, "Server host:port");
        assert!(!fields[1].required);
        assert_eq!(schema_fields("not json"), Vec::new());
        assert_eq!(schema_fields("{}"), Vec::new());
    }

    #[test]
    fn config_with_field_edits_json_object() {
        let edited = config_with_field(r#"{"a":1}"#, "endpoint", serde_json::json!("x:443"));
        let value: serde_json::Value = serde_json::from_str(&edited).expect("edited parses");
        assert_eq!(value["endpoint"], "x:443");
        assert_eq!(value["a"], 1);
    }

    #[test]
    fn hop_label_prefers_plugin_id_then_bundle_stem() {
        let mut hop = HopDraft::new(7);
        hop.bundle_path = "/tmp/plugins/geph5.cxp".to_owned();
        assert_eq!(hop.label(), "geph5");
        hop.plugin_id = "geph5".to_owned();
        assert_eq!(hop.label(), "geph5");
        assert_eq!(HopDraft::new(1).label(), "hop");
    }

    #[test]
    fn hop_remove_label_names_the_hop() {
        let mut hop = HopDraft::new(7);
        hop.bundle_path = "/tmp/plugins/geph5.cxp".to_owned();
        assert_eq!(hop.remove_label(), "Remove hop geph5");
        assert_eq!(
            HopDraft::new(1).remove_label(),
            "Remove hop",
            "unnamed drafts keep the plain name"
        );
        let mut named_hop = HopDraft::new(2);
        named_hop.plugin_id = "hop".to_owned();
        assert_eq!(
            named_hop.remove_label(),
            "Remove hop hop",
            "a plugin literally named hop is still named"
        );
    }

    #[test]
    fn reset_dns_restores_dns_defaults_and_keeps_other_settings() {
        let mut settings = AppSettings {
            theme_id: "dracula".to_owned(),
            listen_port: "1081".to_owned(),
            dns_mode: "doh".to_owned(),
            dns_servers: "9.9.9.9".to_owned(),
            dns_endpoint: "https://dns.quad9.net/dns-query".to_owned(),
            dns_enable_ipv6: false,
            ..AppSettings::default()
        };
        settings.reset_dns();
        let defaults = AppSettings::default();
        assert_eq!(settings.dns_mode, defaults.dns_mode);
        assert_eq!(settings.dns_servers, defaults.dns_servers);
        assert_eq!(settings.dns_endpoint, defaults.dns_endpoint);
        assert_eq!(settings.dns_enable_ipv6, defaults.dns_enable_ipv6);
        assert_eq!(settings.theme_id, "dracula");
        assert_eq!(settings.listen_port, "1081");
    }
}
