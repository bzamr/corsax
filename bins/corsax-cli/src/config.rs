//! Hop configs, listen/LAN settings, DNS config, and `up` flag resolution.

use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use corsax_domain::{DnsConfig, DnsMode, LanShareConfig, TunnelMode};
use corsax_net::LocalProxyConfig;
#[cfg(unix)]
use corsax_net::TunSetupConfig;

use crate::cli::{CliError, UpMode};

/// Maximum accepted hop config size, matching the 1 MiB manifest-entry
/// limit enforced by `corsax-core`.
const MAX_HOP_CONFIG_BYTES: usize = 1024 * 1024;
/// Maximum accepted `--dns-config` size. A `DnsConfig` is a handful of
/// fields; the cap only bounds a mistaken or hostile file the same way
/// hop configs are bounded.
const MAX_DNS_CONFIG_BYTES: usize = 64 * 1024;
/// Default Unix socket path of the privileged `corsax-netd` helper on
/// non-Unix platforms, where `corsax_net::DEFAULT_SOCKET_PATH` does
/// not exist. On Unix the resolver uses the crate constant directly
/// (see `default_netd_socket_path`); the literal stays in sync with
/// it so `--mode tun` validation behaves the same everywhere before
/// the unsupported-platform error.
#[cfg(not(unix))]
const DEFAULT_NETD_SOCKET_PATH: &str = "/run/corsax/netd.sock";

/// Returns the default `corsax-netd` socket path for `--mode tun`
/// when `--netd-socket` is not given.
#[must_use]
fn default_netd_socket_path() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from(corsax_net::DEFAULT_SOCKET_PATH)
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(DEFAULT_NETD_SOCKET_PATH)
    }
}

/// Resolves `--config` and `--hop-config` arguments into one params
/// value per hop.
///
/// `--config` files apply positionally (first to hop 0, second to hop 1,
/// and so on); `--hop-config INDEX=PATH` files apply to the named
/// zero-based hop. A hop targeted by both forms, or twice by either, is
/// an error, as is an index beyond `hop_count`. Hops with no config keep
/// the empty-object default.
///
/// # Errors
///
/// Returns [`CliError::HopIndexOutOfRange`] for an index beyond the
/// chain, [`CliError::DuplicateHopConfig`] when a hop is targeted twice,
/// [`CliError::InvalidHopConfigSpec`] for a malformed `--hop-config`
/// argument, or the read/parse error for an unreadable or invalid file.
pub(crate) fn load_hop_params(
    config_paths: &[PathBuf],
    hop_config_specs: &[String],
    hop_count: usize,
) -> Result<Vec<serde_json::Value>, CliError> {
    let mut slots: Vec<Option<serde_json::Value>> = vec![None; hop_count];
    let mut sources: Vec<Option<String>> = vec![None; hop_count];

    for (index, path) in config_paths.iter().enumerate() {
        check_hop_index(index, hop_count)?;
        let source = format!("--config {}", path.display());
        check_unassigned(&sources, index, &source)?;
        let params = read_hop_config(path)?;
        assign_hop_param(&mut slots, &mut sources, index, params, source);
    }
    for spec in hop_config_specs {
        let (index, path) = parse_hop_config_spec(spec)?;
        check_hop_index(index, hop_count)?;
        let source = format!("--hop-config {spec}");
        check_unassigned(&sources, index, &source)?;
        let params = read_hop_config(&path)?;
        assign_hop_param(&mut slots, &mut sources, index, params, source);
    }

    Ok(slots
        .into_iter()
        .map(|slot| slot.unwrap_or_else(|| serde_json::json!({})))
        .collect())
}

/// Returns [`CliError::HopIndexOutOfRange`] when `index` names no hop.
///
/// # Errors
///
/// Returns the error described above.
fn check_hop_index(index: usize, hop_count: usize) -> Result<(), CliError> {
    if index >= hop_count {
        return Err(CliError::HopIndexOutOfRange { index, hop_count });
    }
    Ok(())
}

/// Returns [`CliError::DuplicateHopConfig`] when `sources[index]` is set.
///
/// # Errors
///
/// Returns the error described above.
fn check_unassigned(
    sources: &[Option<String>],
    index: usize,
    source: &str,
) -> Result<(), CliError> {
    if let Some(first) = &sources[index] {
        return Err(CliError::DuplicateHopConfig {
            index,
            first: first.clone(),
            second: source.to_owned(),
        });
    }
    Ok(())
}

/// Stores `params` for `index`, recording `source` for duplicate reports.
fn assign_hop_param(
    slots: &mut [Option<serde_json::Value>],
    sources: &mut [Option<String>],
    index: usize,
    params: serde_json::Value,
    source: String,
) {
    slots[index] = Some(params);
    sources[index] = Some(source);
}

/// Splits a `--hop-config` argument into its hop index and config path.
///
/// # Errors
///
/// Returns [`CliError::InvalidHopConfigSpec`] when the argument has no
/// `=` separator, a non-numeric index, or an empty path.
fn parse_hop_config_spec(spec: &str) -> Result<(usize, PathBuf), CliError> {
    let invalid = |reason: String| CliError::InvalidHopConfigSpec {
        spec: spec.to_owned(),
        reason,
    };
    let Some((index_text, path_text)) = spec.split_once('=') else {
        return Err(invalid("missing '=' separator".to_owned()));
    };
    let index: usize = index_text
        .trim()
        .parse()
        .map_err(|_| invalid(format!("invalid hop index {index_text:?}")))?;
    let path_text = path_text.trim();
    if path_text.is_empty() {
        return Err(invalid("empty config path".to_owned()));
    }
    Ok((index, PathBuf::from(path_text)))
}

/// Reads and parses one hop config file.
///
/// Any JSON value is accepted: `HopConfig::params` is an unconstrained
/// [`serde_json::Value`] and each plugin validates it against the
/// `config_schema` declared in its own manifest, so the CLI must not
/// invent a narrower contract (such as object-only) that a bundle with
/// a different schema could not satisfy. The read is bounded like the
/// key-file reads elsewhere in this crate, so an oversized config is
/// rejected instead of being loaded whole.
///
/// # Errors
///
/// Returns [`CliError::ReadFile`] when the file cannot be read,
/// [`CliError::HopConfigTooLarge`] when it exceeds
/// [`MAX_HOP_CONFIG_BYTES`], or [`CliError::InvalidHopConfigJson`] when
/// it is not valid JSON.
fn read_hop_config(path: &Path) -> Result<serde_json::Value, CliError> {
    let file = File::open(path).map_err(|source| CliError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let limit = u64::try_from(MAX_HOP_CONFIG_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > MAX_HOP_CONFIG_BYTES {
        return Err(CliError::HopConfigTooLarge {
            path: path.to_path_buf(),
            max_bytes: MAX_HOP_CONFIG_BYTES,
            actual_bytes: bytes.len(),
        });
    }
    serde_json::from_slice(&bytes).map_err(|source| CliError::InvalidHopConfigJson {
        path: path.to_path_buf(),
        source,
    })
}

/// Listen endpoint resolved from `--listen` / `--lan-port`.
///
/// The variant carries the single authoritative port (`0` asks the OS
/// for an ephemeral port), so loopback and LAN settings can never
/// disagree about which port the one listener binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolvedListen {
    /// Loopback-only listener on this port.
    Loopback(u16),
    /// LAN-shared listener on the wildcard address and this port.
    Lan(u16),
}

/// Resolves `--listen` and `--lan-port` into listener settings.
///
/// Neither flag means an ephemeral loopback listener. A loopback
/// `--listen` pins the loopback port; a wildcard `--listen` or any
/// `--lan-port` enables LAN sharing on that port. The two flag forms
/// cannot be combined because the proxy has a single listener, and a
/// specific non-loopback `--listen` address is rejected rather than
/// silently rebound to loopback or wildcard (the only addresses
/// `corsax_net` binds).
///
/// # Errors
///
/// Returns [`CliError::ConflictingListenOptions`] when both flags are
/// given, or [`CliError::UnsupportedListenAddr`] for an address that is
/// neither `127.0.0.1` nor `0.0.0.0`.
fn resolve_listen(
    listen: Option<SocketAddr>,
    lan_port: Option<u16>,
) -> Result<ResolvedListen, CliError> {
    match (listen, lan_port) {
        (Some(_), Some(_)) => Err(CliError::ConflictingListenOptions),
        (Some(addr), None) if addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) => {
            Ok(ResolvedListen::Loopback(addr.port()))
        }
        (Some(addr), None) if addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) => {
            Ok(ResolvedListen::Lan(addr.port()))
        }
        (Some(addr), None) => Err(CliError::UnsupportedListenAddr { addr }),
        (None, Some(port)) => Ok(ResolvedListen::Lan(port)),
        (None, None) => Ok(ResolvedListen::Loopback(0)),
    }
}

/// Applies LAN sharing on `port` to a proxy config.
///
/// Setting both ports to the same value keeps the bind address
/// unambiguous even when `port` is 0 (ephemeral): `corsax-net` falls
/// back to `listen_port` when the LAN port is 0, and both are 0 here.
pub(crate) fn apply_lan_share(config: &mut LocalProxyConfig, port: u16) {
    config.listen_port = port;
    config.lan_share = lan_share_config(port);
}

/// Builds an enabled [`LanShareConfig`] for `port`.
#[must_use]
fn lan_share_config(port: u16) -> LanShareConfig {
    let mut config = LanShareConfig::default();
    config.enabled = true;
    config.listen_port = port;
    config
}

/// TUN-mode settings resolved from the `--mode tun` flags.
///
/// Fields the user did not give stay `None` here and fall back to the
/// defaults of the daemon setup config when it is built (Unix), so the
/// CLI never keeps a second copy of those defaults in sync. Only the
/// socket path is defaulted during resolution, because it selects
/// where to connect rather than what to ask the daemon for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TunOptions {
    /// `corsax-netd` socket path (`--netd-socket` or its default).
    pub(crate) netd_socket: PathBuf,
    /// Explicit TUN interface name, if given.
    pub(crate) interface_name: Option<String>,
    /// Explicit TUN IPv4 address and prefix length, if given.
    pub(crate) tun_cidr: Option<(Ipv4Addr, u8)>,
    /// Explicit routing mark, if given.
    pub(crate) fwmark: Option<u32>,
    /// Bypass CIDRs, in argument order.
    pub(crate) bypass_cidrs: Vec<String>,
    /// Explicit resolver config from `--dns-config`, already loaded
    /// and validated during resolution, when given.
    pub(crate) dns_config: Option<DnsConfig>,
}

/// How `up` exposes the connected chain, after mode/listener/TUN
/// validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResolvedUp {
    /// A local proxy listener in the given tunnel mode.
    Proxy {
        /// Listener tunnel mode matching the `--mode` selection.
        tunnel_mode: TunnelMode,
        /// Resolved listen endpoint.
        listen: ResolvedListen,
    },
    /// A TUN device opened through `corsax-netd`.
    Tun {
        /// Resolved TUN settings. Boxed because the settings (a full
        /// `DnsConfig` among them) dwarf the proxy variant.
        options: Box<TunOptions>,
        /// LAN sharing port, when `--lan-port` was explicitly given:
        /// in TUN mode that port also gets a LAN proxy listener, which
        /// is the only listener shape `corsax-net` supports alongside
        /// a TUN (`TunnelMode::Tun` without LAN sharing has none, and
        /// `--listen` is therefore rejected in this mode).
        lan_port: Option<u16>,
        /// Fully built and validated daemon setup config. Built during
        /// resolution (Unix) so an invalid TUN configuration fails
        /// before any bundle is verified or plugin started.
        #[cfg(unix)]
        setup: TunSetupConfig,
    },
}

/// The mode/listener/TUN flags of `up`, grouped by name so every
/// resolution call site spells out which flag each value belongs to
/// instead of passing eight positional `Option`s.
#[derive(Debug, Default)]
pub(crate) struct ModeFlags {
    /// Requested mode (`--mode`).
    pub(crate) mode: UpMode,
    /// Local proxy listener address (`--listen`), if given.
    pub(crate) listen: Option<SocketAddr>,
    /// LAN sharing port (`--lan-port`), if given.
    pub(crate) lan_port: Option<u16>,
    /// Explicit `corsax-netd` socket path (`--netd-socket`), if given.
    pub(crate) netd_socket: Option<PathBuf>,
    /// Explicit TUN interface name (`--tun-name`), if given.
    pub(crate) tun_name: Option<String>,
    /// Explicit TUN IPv4 CIDR text (`--tun-cidr`), if given.
    pub(crate) tun_cidr: Option<String>,
    /// Explicit routing mark (`--fwmark`), if given.
    pub(crate) fwmark: Option<u32>,
    /// Bypass CIDRs (`--bypass-cidr`), in argument order.
    pub(crate) bypass_cidr: Vec<String>,
    /// DNS config file (`--dns-config`), if given.
    pub(crate) dns_config: Option<PathBuf>,
}

/// Resolves `--mode`, `--listen`/`--lan-port`, and the TUN-only flags
/// into the settings `up` runs with.
///
/// Every check here is portable and runs before bundle verification:
///
/// - `--mode tun` rejects `--listen` loudly (TUN mode has no local
///   listener of its own; `--lan-port` is its supported LAN-sharing
///   listener), and validates the TUN CIDR text and a non-zero
///   `--fwmark`. On Unix the remaining TUN rules (interface name,
///   bypass CIDRs, address usability, ...) are checked by building
///   and validating the daemon setup config (`build_tun_setup_config`).
/// - The proxy modes reject every explicitly given TUN-only flag
///   (`--netd-socket`, `--tun-name`, `--tun-cidr`, `--fwmark`,
///   `--bypass-cidr`) instead of silently ignoring it, then resolve
///   the listen endpoint exactly as before this mode existed.
///
/// # Errors
///
/// Returns [`CliError::ListenWithTunMode`] for `--listen` with
/// `--mode tun`, [`CliError::TunFlagWithNonTunMode`] for a TUN-only
/// flag outside TUN mode, [`CliError::InvalidTunCidr`] or
/// [`CliError::ZeroFwmark`] for malformed TUN values, the
/// listen-option errors from [`resolve_listen`], or (Unix) the
/// TUN setup validation error.
pub(crate) fn resolve_up_options(flags: ModeFlags) -> Result<ResolvedUp, CliError> {
    let ModeFlags {
        mode,
        listen,
        lan_port,
        netd_socket,
        tun_name,
        tun_cidr,
        fwmark,
        bypass_cidr: bypass_cidrs,
        dns_config,
    } = flags;
    match mode {
        UpMode::Tun => {
            if listen.is_some() {
                return Err(CliError::ListenWithTunMode);
            }
            if fwmark == Some(0) {
                return Err(CliError::ZeroFwmark);
            }
            let tun_cidr = tun_cidr.as_deref().map(parse_tun_cidr).transpose()?;
            // Fail fast: a `--dns-config` that cannot be read, parsed,
            // or applied over the tunnelled path is rejected here,
            // before any bundle is verified or plugin started.
            let dns_config = dns_config.as_deref().map(load_dns_config).transpose()?;
            let options = TunOptions {
                netd_socket: netd_socket.unwrap_or_else(default_netd_socket_path),
                interface_name: tun_name,
                tun_cidr,
                fwmark,
                bypass_cidrs,
                dns_config,
            };
            #[cfg(unix)]
            let setup = build_tun_setup_config(&options)?;
            #[cfg(unix)]
            return Ok(ResolvedUp::Tun {
                options: Box::new(options),
                lan_port,
                setup,
            });
            #[cfg(not(unix))]
            return Ok(ResolvedUp::Tun {
                options: Box::new(options),
                lan_port,
            });
        }
        UpMode::LocalProxy | UpMode::SystemProxy => {
            let misuse = |flag: &'static str| CliError::TunFlagWithNonTunMode { flag, mode };
            if netd_socket.is_some() {
                return Err(misuse("--netd-socket"));
            }
            if tun_name.is_some() {
                return Err(misuse("--tun-name"));
            }
            if tun_cidr.is_some() {
                return Err(misuse("--tun-cidr"));
            }
            if fwmark.is_some() {
                return Err(misuse("--fwmark"));
            }
            if !bypass_cidrs.is_empty() {
                return Err(misuse("--bypass-cidr"));
            }
            if dns_config.is_some() {
                return Err(misuse("--dns-config"));
            }
            let tunnel_mode = match mode {
                UpMode::LocalProxy => TunnelMode::LocalProxy,
                UpMode::SystemProxy => TunnelMode::SystemProxy,
                // Handled by the TUN arm above; this match only exists
                // to keep `mode` exhaustive without a panic path.
                UpMode::Tun => TunnelMode::Tun,
            };
            Ok(ResolvedUp::Proxy {
                tunnel_mode,
                listen: resolve_listen(listen, lan_port)?,
            })
        }
    }
}

/// Parses one `--tun-cidr` argument as an IPv4 `ADDR/PREFIX` value.
///
/// # Errors
///
/// Returns [`CliError::InvalidTunCidr`] when the `/` separator is
/// missing or repeated, the address is not an IPv4 address, or the
/// prefix length is not a number in `0..=32`. Whether the address is
/// usable on a TUN interface is left to the setup validation, which
/// also runs before verification.
fn parse_tun_cidr(spec: &str) -> Result<(Ipv4Addr, u8), CliError> {
    let invalid = |reason: String| CliError::InvalidTunCidr {
        spec: spec.to_owned(),
        reason,
    };
    let Some((addr_text, prefix_text)) = spec.split_once('/') else {
        return Err(invalid("missing '/' separator".to_owned()));
    };
    if prefix_text.contains('/') {
        return Err(invalid("more than one '/' separator".to_owned()));
    }
    let addr: Ipv4Addr = addr_text
        .trim()
        .parse()
        .map_err(|_| invalid(format!("invalid IPv4 address {addr_text:?}")))?;
    let prefix_len: u8 = prefix_text
        .trim()
        .parse()
        .map_err(|_| invalid(format!("invalid prefix length {prefix_text:?}")))?;
    if prefix_len > 32 {
        return Err(invalid(format!("prefix length {prefix_len} exceeds 32")));
    }
    Ok((addr, prefix_len))
}

/// Parses a `--fwmark` value: decimal, or hex with a `0x`/`0X` prefix
/// (the notation marks are usually written in, e.g. `0xCA05`).
///
/// This is the clap `value_parser` for `--fwmark`; returning the error
/// as a `String` is clap's required shape for value parsers.
///
/// # Errors
///
/// Returns a description of why the value is not a `u32`.
pub(crate) fn parse_fwmark(text: &str) -> Result<u32, String> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex fwmark {text:?} (expected e.g. 0xCA05)"))
    } else {
        text.parse()
            .map_err(|_| format!("invalid fwmark {text:?} (expected e.g. 51717 or 0xCA05)"))
    }
}

/// Loads and validates one `--dns-config` file.
///
/// The read is bounded like the hop-config reads, the JSON must be a
/// [`DnsConfig`], and the result must be applicable over the
/// `SOCKS5`-tunnelled path TUN mode always selects (see
/// [`validate_dns_config`]). All of this runs during option
/// resolution, before any bundle is verified.
///
/// # Errors
///
/// Returns [`CliError::ReadFile`] when the file cannot be read,
/// [`CliError::DnsConfigTooLarge`] when it exceeds
/// [`MAX_DNS_CONFIG_BYTES`], [`CliError::InvalidDnsConfigJson`] when
/// it is not a valid `DnsConfig`, or [`CliError::InvalidDnsConfig`]
/// when the daemon could not apply it.
fn load_dns_config(path: &Path) -> Result<DnsConfig, CliError> {
    let file = File::open(path).map_err(|source| CliError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    let limit = u64::try_from(MAX_DNS_CONFIG_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > MAX_DNS_CONFIG_BYTES {
        return Err(CliError::DnsConfigTooLarge {
            path: path.to_path_buf(),
            max_bytes: MAX_DNS_CONFIG_BYTES,
            actual_bytes: bytes.len(),
        });
    }
    let config: DnsConfig =
        serde_json::from_slice(&bytes).map_err(|source| CliError::InvalidDnsConfigJson {
            path: path.to_path_buf(),
            source,
        })?;
    validate_dns_config(path, &config)?;
    Ok(config)
}

/// Checks one loaded DNS config against the rules the daemon applies
/// on `SetDns`, using the same validator the DNS server binds with.
///
/// TUN mode always applies the config over `Socks5(exit)`, so `DoQ`
/// is rejected up front with a TUN-specific reason (the shared
/// validator would name only the placeholder proxy address used for
/// the check). The remaining rules — no `System` mode, at least one
/// usable server after IPv6 filtering, a parseable endpoint — come
/// from [`corsax_dns::DnsRoutingState::validate`] so the CLI cannot
/// drift from what `corsax-netd` would accept.
///
/// # Errors
///
/// Returns [`CliError::InvalidDnsConfig`] describing the rejection.
fn validate_dns_config(path: &Path, config: &DnsConfig) -> Result<(), CliError> {
    let invalid = |reason: String| CliError::InvalidDnsConfig {
        path: path.to_path_buf(),
        reason,
    };
    if matches!(config.mode, DnsMode::DoQ) {
        return Err(invalid(
            "DNS mode doq cannot be tunnelled through SOCKS5 in --mode tun; choose plain, doh, or dot"
                .to_owned(),
        ));
    }
    let state = corsax_dns::DnsRoutingState::new(
        config.clone(),
        corsax_dns::DnsUpstreamPath::Socks5(SocketAddr::from(([127, 0, 0, 1], 1080))),
    );
    state.validate().map_err(|error| invalid(error.to_string()))
}

/// Builds the `corsax-netd` setup config from the resolved TUN options
/// and validates it.
///
/// Unset fields keep the defaults of [`TunSetupConfig::default`];
/// validation then applies every daemon rule (interface-name safety,
/// usable unicast address, MTU/range checks on the defaults, non-zero
/// `fwmark`, bypass CIDR syntax/duplicates/limits) in one place, so
/// the CLI cannot drift from what the daemon would accept.
///
/// # Errors
///
/// Returns [`CliError::Netd`] wrapping the validation failure.
#[cfg(unix)]
fn build_tun_setup_config(options: &TunOptions) -> Result<TunSetupConfig, CliError> {
    let mut config = TunSetupConfig::default();
    if let Some(interface_name) = &options.interface_name {
        config.interface_name.clone_from(interface_name);
    }
    if let Some((ipv4_addr, prefix_len)) = options.tun_cidr {
        config.ipv4_addr = ipv4_addr;
        config.prefix_len = prefix_len;
    }
    if let Some(fwmark) = options.fwmark {
        config.fwmark = fwmark;
    }
    config.bypass_ipv4_cidrs.clone_from(&options.bypass_cidrs);
    config.validate()?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use std::process::id;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use clap::Parser;

    use crate::cli::{Cli, Command};

    /// Counter keeping parallel unit-test directories unique.
    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// A temporary directory removed when the test finishes.
    struct TempDir {
        /// Directory created for this test.
        path: PathBuf,
    }

    impl TempDir {
        /// Creates a fresh directory below the shared test root.
        fn new(test_name: &str) -> Self {
            let ordinal = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
            let path =
                env::temp_dir().join(format!("corsax-cli-unit-{test_name}-{}-{ordinal}", id()));
            fs::create_dir_all(&path).expect("temporary test directory should be creatable");
            Self { path }
        }

        /// Writes `contents` to `name` inside this directory.
        fn write(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.path.join(name);
            fs::write(&path, contents).expect("fixture config should be writable");
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            // Best-effort test cleanup: a leftover temp dir must not panic.
            match fs::remove_dir_all(&self.path) {
                Ok(()) | Err(_) => {}
            }
        }
    }

    #[test]
    fn parse_hop_config_spec_reads_index_and_path() {
        let (index, path) = parse_hop_config_spec("1=hop-one.json").expect("spec should parse");
        assert_eq!(index, 1, "index should be the hop number");
        assert_eq!(path, PathBuf::from("hop-one.json"));
    }

    #[test]
    fn parse_hop_config_spec_rejects_malformed_arguments() {
        for spec in ["hop.json", "x=hop.json", "-1=hop.json", "0="] {
            let error = parse_hop_config_spec(spec).expect_err("malformed spec should be rejected");
            assert!(
                matches!(error, CliError::InvalidHopConfigSpec { .. }),
                "spec {spec:?} should give InvalidHopConfigSpec, got {error:?}"
            );
        }
    }

    #[test]
    fn resolve_listen_defaults_to_ephemeral_loopback() {
        let resolved = resolve_listen(None, None).expect("defaults should resolve");
        assert_eq!(
            resolved,
            ResolvedListen::Loopback(0),
            "the default should be an ephemeral loopback listener"
        );
    }

    #[test]
    fn resolve_listen_maps_loopback_wildcard_and_lan_port() {
        let loopback = "127.0.0.1:1080"
            .parse::<SocketAddr>()
            .expect("loopback fixture should parse");
        let resolved = resolve_listen(Some(loopback), None).expect("loopback should resolve");
        assert_eq!(resolved, ResolvedListen::Loopback(1080));

        let wildcard = "0.0.0.0:1081"
            .parse::<SocketAddr>()
            .expect("wildcard fixture should parse");
        let resolved = resolve_listen(Some(wildcard), None).expect("wildcard should resolve");
        assert_eq!(
            resolved,
            ResolvedListen::Lan(1081),
            "wildcard should enable LAN sharing"
        );

        let resolved = resolve_listen(None, Some(8080)).expect("LAN port should resolve");
        assert_eq!(resolved, ResolvedListen::Lan(8080));

        // Port 0 keeps its ephemeral meaning on the LAN form too.
        let resolved = resolve_listen(None, Some(0)).expect("ephemeral LAN port should resolve");
        assert_eq!(resolved, ResolvedListen::Lan(0));
        let wildcard_zero = "0.0.0.0:0"
            .parse::<SocketAddr>()
            .expect("wildcard fixture should parse");
        let resolved =
            resolve_listen(Some(wildcard_zero), None).expect("ephemeral wildcard should resolve");
        assert_eq!(resolved, ResolvedListen::Lan(0));
    }

    #[test]
    fn resolve_listen_rejects_conflicts_and_unsupported_addresses() {
        let listen = "127.0.0.1:1080"
            .parse::<SocketAddr>()
            .expect("loopback fixture should parse");
        let error = resolve_listen(Some(listen), Some(8080))
            .expect_err("combined listen options should be rejected");
        assert!(
            matches!(error, CliError::ConflictingListenOptions),
            "expected ConflictingListenOptions, got {error:?}"
        );

        for text in ["192.0.2.10:1080", "[::1]:1080"] {
            let addr = text.parse::<SocketAddr>().expect("fixture should parse");
            let error =
                resolve_listen(Some(addr), None).expect_err("unsupported address should fail");
            assert!(
                matches!(error, CliError::UnsupportedListenAddr { .. }),
                "address {text} should give UnsupportedListenAddr, got {error:?}"
            );
        }
    }

    #[test]
    fn load_hop_params_applies_positional_configs_and_defaults() {
        let temp = TempDir::new("positional");
        let first = temp.write("hop0.json", r#"{"endpoint":"one"}"#);
        let second = temp.write("hop1.json", r#"{"endpoint":"two","count":2}"#);

        let params =
            load_hop_params(&[first, second], &[], 2).expect("positional configs should load");
        assert_eq!(params[0]["endpoint"], "one");
        assert_eq!(params[1]["endpoint"], "two");
        assert_eq!(params[1]["count"], 2);

        let unconfigured = load_hop_params(&[], &[], 2).expect("no configs should give defaults");
        assert_eq!(
            unconfigured,
            vec![serde_json::json!({}), serde_json::json!({})],
            "unconfigured hops keep the empty-object default"
        );
    }

    #[test]
    fn load_hop_params_applies_indexed_config_to_named_hop() {
        let temp = TempDir::new("indexed");
        let second = temp.write("hop1.json", r#"{"endpoint":"two"}"#);

        let params = load_hop_params(&[], &[format!("1={}", second.display())], 2)
            .expect("indexed config should load");
        assert_eq!(params[0], serde_json::json!({}), "hop 0 keeps the default");
        assert_eq!(params[1]["endpoint"], "two");
    }

    #[test]
    fn load_hop_params_rejects_duplicates_and_out_of_range_indexes() {
        let temp = TempDir::new("duplicates");
        let first = temp.write("hop0.json", r#"{"endpoint":"one"}"#);
        let second = temp.write("other.json", r#"{"endpoint":"other"}"#);

        let duplicate = load_hop_params(
            std::slice::from_ref(&first),
            &[format!("0={}", second.display())],
            1,
        )
        .expect_err("a hop configured twice should be rejected");
        assert!(
            matches!(duplicate, CliError::DuplicateHopConfig { index: 0, .. }),
            "expected DuplicateHopConfig for hop 0, got {duplicate:?}"
        );

        let out_of_range = load_hop_params(&[], &[format!("5={}", first.display())], 1)
            .expect_err("hop index 5 in a one-hop chain should be rejected");
        assert!(
            matches!(
                out_of_range,
                CliError::HopIndexOutOfRange {
                    index: 5,
                    hop_count: 1
                }
            ),
            "expected HopIndexOutOfRange, got {out_of_range:?}"
        );

        let excess_positional = load_hop_params(&[first, second], &[], 1)
            .expect_err("a second positional config in a one-hop chain should fail");
        assert!(
            matches!(
                excess_positional,
                CliError::HopIndexOutOfRange {
                    index: 1,
                    hop_count: 1
                }
            ),
            "expected positional HopIndexOutOfRange, got {excess_positional:?}"
        );
    }

    #[test]
    fn load_hop_params_rejects_invalid_missing_and_oversized_configs() {
        let temp = TempDir::new("invalid-files");
        let invalid = temp.write("bad.json", "{ not json");
        let error =
            load_hop_params(&[invalid], &[], 1).expect_err("invalid JSON should be rejected");
        assert!(
            matches!(error, CliError::InvalidHopConfigJson { .. }),
            "expected InvalidHopConfigJson, got {error:?}"
        );

        // Any JSON value is accepted here: the plugin validates params
        // against its own manifest schema, so the CLI must not impose
        // an object-only contract the SDK types do not have.
        let array = temp.write("array.json", "[1, 2, 3]");
        let params = load_hop_params(&[array], &[], 1)
            .expect("a JSON array config should be handed to the plugin");
        assert_eq!(params[0], serde_json::json!([1, 2, 3]));

        let oversized = temp.path.join("oversized.json");
        fs::write(&oversized, vec![b'x'; MAX_HOP_CONFIG_BYTES + 1])
            .expect("oversized fixture should be writable");
        let error = load_hop_params(&[oversized], &[], 1)
            .expect_err("an oversized config should be rejected");
        assert!(
            matches!(error, CliError::HopConfigTooLarge { .. }),
            "expected HopConfigTooLarge, got {error:?}"
        );

        let missing = temp.path.join("missing.json");
        let error =
            load_hop_params(&[missing], &[], 1).expect_err("a missing file should be rejected");
        assert!(
            matches!(error, CliError::ReadFile { .. }),
            "expected ReadFile, got {error:?}"
        );
    }

    /// Parses `corsax up` arguments with the two required flags preset.
    fn parse_up(args: &[&str]) -> Command {
        let mut cli_args = vec!["corsax", "up", "--plugin", "a.cxp", "--pubkey", "k.pub"];
        cli_args.extend_from_slice(args);
        Cli::try_parse_from(cli_args)
            .expect("fixture up arguments should parse")
            .command
    }

    /// Extracts the mode from a parsed `up` command.
    fn up_mode(command: Command) -> UpMode {
        match command {
            Command::Up { mode, .. } => mode,
            other => panic!("expected the up subcommand, got {other:?}"),
        }
    }

    /// Resolves up options with every TUN flag unset.
    fn resolve_with_defaults(
        mode: UpMode,
        listen: Option<SocketAddr>,
        lan_port: Option<u16>,
    ) -> Result<ResolvedUp, CliError> {
        resolve_up_options(ModeFlags {
            mode,
            listen,
            lan_port,
            ..ModeFlags::default()
        })
    }

    #[test]
    fn mode_flag_selects_each_mode_and_defaults_to_local_proxy() {
        assert_eq!(
            up_mode(parse_up(&[])),
            UpMode::LocalProxy,
            "omitting --mode keeps the pre-existing local-proxy behavior"
        );
        for (flag, expected) in [
            ("local-proxy", UpMode::LocalProxy),
            ("system-proxy", UpMode::SystemProxy),
            ("tun", UpMode::Tun),
        ] {
            assert_eq!(
                up_mode(parse_up(&["--mode", flag])),
                expected,
                "--mode {flag} should select {expected:?}"
            );
        }
        let rejected = Cli::try_parse_from([
            "corsax", "up", "--plugin", "a.cxp", "--pubkey", "k.pub", "--mode", "banana",
        ]);
        assert!(
            rejected.is_err(),
            "an unknown --mode value should be rejected by clap"
        );
    }

    #[test]
    fn fwmark_flag_accepts_decimal_and_hex_values() {
        assert_eq!(
            parse_fwmark("51717").expect("decimal fwmark should parse"),
            0xCA05,
            "51717 is 0xCA05 in decimal"
        );
        assert_eq!(
            parse_fwmark("0xCA05").expect("hex fwmark should parse"),
            0xCA05,
            "hex marks keep their usual notation"
        );
        assert_eq!(
            parse_fwmark("0X10").expect("uppercase hex fwmark should parse"),
            16
        );
        for bad in ["", "0x", "0xZZ", "-1", "1.5", "99999999999999999999"] {
            assert!(
                parse_fwmark(bad).is_err(),
                "fwmark {bad:?} should be rejected"
            );
        }

        // The clap wiring uses the same parser for --fwmark.
        match parse_up(&["--fwmark", "0xCA05"]) {
            Command::Up { fwmark, .. } => {
                assert_eq!(fwmark, Some(0xCA05), "clap should store the parsed fwmark");
            }
            other => panic!("expected the up subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parse_tun_cidr_reads_ipv4_cidrs_and_rejects_malformed_values() {
        let (addr, prefix) =
            parse_tun_cidr("10.200.0.1/24").expect("the documented default CIDR should parse");
        assert_eq!(addr, Ipv4Addr::new(10, 200, 0, 1));
        assert_eq!(prefix, 24);
        let (addr, prefix) = parse_tun_cidr("192.0.2.7 / 32").expect("padded parts should parse");
        assert_eq!(addr, Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!(prefix, 32);

        for bad in [
            "10.200.0.1",
            "10.200.0.1/",
            "/24",
            "10.200.0.1/33",
            "10.200.0.1/-1",
            "10.200.0.1/24/extra",
            "999.200.0.1/24",
            "::1/128",
            "",
        ] {
            let error = parse_tun_cidr(bad).expect_err("malformed CIDR should be rejected");
            assert!(
                matches!(error, CliError::InvalidTunCidr { .. }),
                "cidr {bad:?} should give InvalidTunCidr, got {error:?}"
            );
        }
    }

    #[test]
    fn resolve_up_options_tun_mode_defaults_the_socket_and_keeps_overrides() {
        let resolved =
            resolve_with_defaults(UpMode::Tun, None, None).expect("bare tun mode should resolve");
        match resolved {
            ResolvedUp::Tun {
                options, lan_port, ..
            } => {
                assert_eq!(
                    options.netd_socket,
                    PathBuf::from("/run/corsax/netd.sock"),
                    "the netd socket default must stay /run/corsax/netd.sock"
                );
                assert_eq!(options.interface_name, None);
                assert_eq!(options.tun_cidr, None);
                assert_eq!(options.fwmark, None);
                assert_eq!(
                    options.bypass_cidrs,
                    Vec::<String>::new(),
                    "no --bypass-cidr means no bypass routes"
                );
                assert_eq!(lan_port, None, "no --lan-port means no LAN listener");
                assert_eq!(
                    options.dns_config, None,
                    "no --dns-config means the daemon's active config is kept"
                );
            }
            other @ ResolvedUp::Proxy { .. } => {
                panic!("expected a resolved TUN configuration, got {other:?}")
            }
        }

        let resolved = resolve_up_options(ModeFlags {
            mode: UpMode::Tun,
            lan_port: Some(8080),
            netd_socket: Some(PathBuf::from("/tmp/example-netd.sock")),
            tun_name: Some("tun9".to_owned()),
            tun_cidr: Some("10.201.0.1/24".to_owned()),
            fwmark: Some(0xCA05),
            bypass_cidr: vec!["203.0.113.0/24".to_owned(), "198.51.100.7/32".to_owned()],
            ..ModeFlags::default()
        })
        .expect("fully specified tun mode should resolve");
        match resolved {
            ResolvedUp::Tun {
                options, lan_port, ..
            } => {
                assert_eq!(options.netd_socket, PathBuf::from("/tmp/example-netd.sock"));
                assert_eq!(options.interface_name.as_deref(), Some("tun9"));
                assert_eq!(
                    options.tun_cidr,
                    Some((Ipv4Addr::new(10, 201, 0, 1), 24)),
                    "the CIDR flag should be parsed during resolution"
                );
                assert_eq!(options.fwmark, Some(0xCA05));
                assert_eq!(
                    options.bypass_cidrs,
                    vec!["203.0.113.0/24".to_owned(), "198.51.100.7/32".to_owned()],
                    "bypass CIDRs keep argument order"
                );
                assert_eq!(
                    lan_port,
                    Some(8080),
                    "an explicit --lan-port stays available in tun mode"
                );
            }
            other @ ResolvedUp::Proxy { .. } => {
                panic!("expected a resolved TUN configuration, got {other:?}")
            }
        }
    }

    #[test]
    fn resolve_up_options_rejects_listen_in_tun_mode() {
        let listen = "127.0.0.1:1080"
            .parse::<SocketAddr>()
            .expect("loopback fixture should parse");
        for lan_port in [None, Some(8080)] {
            let error = resolve_with_defaults(UpMode::Tun, Some(listen), lan_port)
                .expect_err("--listen with --mode tun should be rejected");
            assert!(
                matches!(error, CliError::ListenWithTunMode),
                "expected ListenWithTunMode, got {error:?}"
            );
            assert!(
                error.to_string().contains("--lan-port"),
                "the rejection should point at the supported alternative: {error}"
            );
        }
    }

    #[test]
    fn resolve_up_options_rejects_tun_flags_in_proxy_modes() {
        let cases: Vec<(&'static str, Result<ResolvedUp, CliError>)> = vec![
            (
                "--netd-socket",
                resolve_up_options(ModeFlags {
                    mode: UpMode::LocalProxy,
                    netd_socket: Some(PathBuf::from("/tmp/x.sock")),
                    ..ModeFlags::default()
                }),
            ),
            (
                "--tun-name",
                resolve_up_options(ModeFlags {
                    mode: UpMode::SystemProxy,
                    tun_name: Some("tun0".to_owned()),
                    ..ModeFlags::default()
                }),
            ),
            (
                "--tun-cidr",
                resolve_up_options(ModeFlags {
                    mode: UpMode::LocalProxy,
                    tun_cidr: Some("10.200.0.1/24".to_owned()),
                    ..ModeFlags::default()
                }),
            ),
            (
                "--fwmark",
                resolve_up_options(ModeFlags {
                    mode: UpMode::LocalProxy,
                    fwmark: Some(7),
                    ..ModeFlags::default()
                }),
            ),
            (
                "--bypass-cidr",
                resolve_up_options(ModeFlags {
                    mode: UpMode::LocalProxy,
                    bypass_cidr: vec!["203.0.113.0/24".to_owned()],
                    ..ModeFlags::default()
                }),
            ),
            (
                "--dns-config",
                resolve_up_options(ModeFlags {
                    mode: UpMode::SystemProxy,
                    dns_config: Some(PathBuf::from("/tmp/dns.json")),
                    ..ModeFlags::default()
                }),
            ),
        ];
        for (flag, result) in cases {
            let error = result.expect_err("a TUN-only flag outside tun mode should be rejected");
            assert!(
                matches!(
                    error,
                    CliError::TunFlagWithNonTunMode {
                        flag: found,
                        mode: UpMode::LocalProxy | UpMode::SystemProxy
                    } if found == flag
                ),
                "flag {flag} should give TunFlagWithNonTunMode, got {error:?}"
            );
            assert!(
                error.to_string().contains(flag) && error.to_string().contains("--mode tun"),
                "the rejection should name the flag and the required mode: {error}"
            );
        }
    }

    #[test]
    fn resolve_up_options_rejects_zero_fwmark_and_bad_cidr_in_tun_mode() {
        let error = resolve_up_options(ModeFlags {
            mode: UpMode::Tun,
            fwmark: Some(0),
            ..ModeFlags::default()
        })
        .expect_err("--fwmark 0 should be rejected during resolution");
        assert!(
            matches!(error, CliError::ZeroFwmark),
            "expected ZeroFwmark, got {error:?}"
        );

        let error = resolve_up_options(ModeFlags {
            mode: UpMode::Tun,
            tun_cidr: Some("10.200.0.1/33".to_owned()),
            ..ModeFlags::default()
        })
        .expect_err("a prefix over 32 should be rejected during resolution");
        assert!(
            matches!(error, CliError::InvalidTunCidr { .. }),
            "expected InvalidTunCidr, got {error:?}"
        );
    }

    #[test]
    fn resolve_up_options_proxy_modes_keep_existing_listen_resolution() {
        let resolved = resolve_with_defaults(UpMode::LocalProxy, None, None)
            .expect("default local-proxy should resolve");
        assert_eq!(
            resolved,
            ResolvedUp::Proxy {
                tunnel_mode: TunnelMode::LocalProxy,
                listen: ResolvedListen::Loopback(0),
            },
            "the default must stay an ephemeral loopback local proxy"
        );

        let listen = "127.0.0.1:1080"
            .parse::<SocketAddr>()
            .expect("loopback fixture should parse");
        let resolved = resolve_with_defaults(UpMode::SystemProxy, Some(listen), None)
            .expect("system-proxy with a loopback listen should resolve");
        assert_eq!(
            resolved,
            ResolvedUp::Proxy {
                tunnel_mode: TunnelMode::SystemProxy,
                listen: ResolvedListen::Loopback(1080),
            }
        );

        let resolved = resolve_with_defaults(UpMode::LocalProxy, None, Some(8080))
            .expect("local-proxy with --lan-port should resolve");
        assert_eq!(
            resolved,
            ResolvedUp::Proxy {
                tunnel_mode: TunnelMode::LocalProxy,
                listen: ResolvedListen::Lan(8080),
            }
        );

        let error = resolve_with_defaults(UpMode::LocalProxy, Some(listen), Some(8080))
            .expect_err("--listen plus --lan-port should stay rejected outside tun mode");
        assert!(
            matches!(error, CliError::ConflictingListenOptions),
            "expected ConflictingListenOptions, got {error:?}"
        );
    }

    /// Builds baseline TUN options a test can mutate one field at a time.
    #[cfg(unix)]
    fn tun_options() -> TunOptions {
        TunOptions {
            netd_socket: default_netd_socket_path(),
            interface_name: None,
            tun_cidr: None,
            fwmark: None,
            bypass_cidrs: Vec::new(),
            dns_config: None,
        }
    }

    #[cfg(unix)]
    #[test]
    fn build_tun_setup_config_applies_overrides_and_keeps_defaults() {
        let defaults = build_tun_setup_config(&tun_options())
            .expect("default TUN options should build a valid setup");
        assert_eq!(
            defaults,
            TunSetupConfig::default(),
            "unset flags keep defaults"
        );

        let mut options = tun_options();
        options.interface_name = Some("tun9".to_owned());
        options.tun_cidr = Some((Ipv4Addr::new(10, 201, 0, 1), 24));
        options.fwmark = Some(42);
        options.bypass_cidrs = vec!["203.0.113.0/24".to_owned()];
        let config = build_tun_setup_config(&options).expect("overridden options should build");
        assert_eq!(config.interface_name, "tun9");
        assert_eq!(config.ipv4_cidr(), "10.201.0.1/24");
        assert_eq!(config.fwmark, 42);
        assert_eq!(config.bypass_ipv4_cidrs, vec!["203.0.113.0/24".to_owned()]);
    }

    #[cfg(unix)]
    #[test]
    fn build_tun_setup_config_rejects_invalid_tun_values() {
        let mut cases = Vec::new();

        let mut options = tun_options();
        options.interface_name = Some("bad;name".to_owned());
        cases.push(("unsafe interface name", options));

        let mut options = tun_options();
        options.interface_name = Some("sixteen_chars_xy".to_owned());
        cases.push(("over-long interface name", options));

        let mut options = tun_options();
        options.tun_cidr = Some((Ipv4Addr::UNSPECIFIED, 24));
        cases.push(("unspecified TUN address", options));

        let mut options = tun_options();
        options.tun_cidr = Some((Ipv4Addr::new(10, 200, 0, 1), 33));
        cases.push(("prefix over 32 built directly", options));

        let mut options = tun_options();
        options.fwmark = Some(0);
        cases.push(("zero fwmark built directly", options));

        for bypass in [
            vec!["203.0.113.0/33".to_owned()],
            vec!["203.0.113.0".to_owned()],
            vec!["203.0.113.0/0".to_owned()],
            vec!["203.0.113.7/24".to_owned(), "203.0.113.0/24".to_owned()],
            vec!["203.0.113.0/24".to_owned(); corsax_net::MAX_BYPASS_ROUTES + 1],
        ] {
            let mut options = tun_options();
            options.bypass_cidrs = bypass;
            cases.push(("invalid bypass CIDRs", options));
        }

        for (context, options) in cases {
            let error = build_tun_setup_config(&options)
                .expect_err("an invalid TUN setup should be rejected before anything starts");
            assert!(
                matches!(error, CliError::Netd(_)),
                "{context} should give a netd validation error, got {error:?}"
            );
        }
    }

    /// A valid plain-DNS `--dns-config` document for the tests below.
    const VALID_DNS_CONFIG_JSON: &str =
        r#"{"mode":"plain","servers":["192.0.2.53"],"endpoint":null,"enable_ipv6":false}"#;

    #[test]
    fn load_dns_config_accepts_valid_and_rejects_invalid_files() {
        let temp = TempDir::new("dns-config-load");
        let valid = temp.write("dns.json", VALID_DNS_CONFIG_JSON);
        let config = load_dns_config(&valid).expect("valid DNS config should load");
        assert_eq!(config.mode, DnsMode::Plain);
        assert_eq!(
            config.servers,
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]
        );
        assert!(!config.enable_ipv6);

        let invalid_json = temp.write("bad.json", "{ not json");
        let error = load_dns_config(&invalid_json).expect_err("invalid JSON should be rejected");
        assert!(
            matches!(error, CliError::InvalidDnsConfigJson { .. }),
            "expected InvalidDnsConfigJson, got {error:?}"
        );

        for (name, contents) in [
            (
                "system.json",
                r#"{"mode":"system","servers":["192.0.2.53"],"endpoint":null,"enable_ipv6":true}"#,
            ),
            (
                "empty.json",
                r#"{"mode":"plain","servers":[],"endpoint":null,"enable_ipv6":true}"#,
            ),
            (
                "doq.json",
                r#"{"mode":"doq","servers":["192.0.2.53"],"endpoint":null,"enable_ipv6":true}"#,
            ),
        ] {
            let path = temp.write(name, contents);
            let error = load_dns_config(&path)
                .expect_err("a config the daemon cannot apply should be rejected");
            assert!(
                matches!(error, CliError::InvalidDnsConfig { .. }),
                "config {name} should give InvalidDnsConfig, got {error:?}"
            );
        }

        let missing = temp.path.join("missing.json");
        let error = load_dns_config(&missing).expect_err("a missing file should be rejected");
        assert!(
            matches!(error, CliError::ReadFile { .. }),
            "expected ReadFile, got {error:?}"
        );
    }

    #[test]
    fn resolve_up_options_loads_dns_config_only_in_tun_mode() {
        let temp = TempDir::new("dns-config-resolve");
        let dns_path = temp.write("dns.json", VALID_DNS_CONFIG_JSON);

        // The clap wiring carries the path into the up command.
        match parse_up(&["--mode", "tun", "--dns-config", "dns.json"]) {
            Command::Up { dns_config, .. } => {
                assert_eq!(dns_config, Some(PathBuf::from("dns.json")));
            }
            other => panic!("expected the up subcommand, got {other:?}"),
        }

        let resolved = resolve_up_options(ModeFlags {
            mode: UpMode::Tun,
            dns_config: Some(dns_path.clone()),
            ..ModeFlags::default()
        })
        .expect("tun mode with a valid --dns-config should resolve");
        match resolved {
            ResolvedUp::Tun { options, .. } => {
                let config = options
                    .dns_config
                    .expect("the loaded DNS config should be carried");
                assert_eq!(config.mode, DnsMode::Plain);
                assert_eq!(
                    config.servers,
                    vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))]
                );
            }
            other @ ResolvedUp::Proxy { .. } => {
                panic!("expected a resolved TUN configuration, got {other:?}")
            }
        }

        // An inapplicable config fails resolution itself, i.e. before
        // verification would ever run.
        let system_path = temp.write(
            "system.json",
            r#"{"mode":"system","servers":[],"endpoint":null,"enable_ipv6":true}"#,
        );
        let error = resolve_up_options(ModeFlags {
            mode: UpMode::Tun,
            dns_config: Some(system_path),
            ..ModeFlags::default()
        })
        .expect_err("tun mode with a System --dns-config should be rejected");
        assert!(
            matches!(error, CliError::InvalidDnsConfig { .. }),
            "expected InvalidDnsConfig, got {error:?}"
        );
    }
}
