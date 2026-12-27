//! Connection routing mode shared by the CLI, UI store, and worker.

use std::fmt;
use std::str::FromStr;

use nsh_core::prelude::PropEnum;
use serde::{Deserialize, Serialize};

/// How Corsax routes system traffic while connected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PropEnum, Serialize, Deserialize)]
pub enum RouteMode {
    /// Use only the active plugin's local SOCKS5 endpoint; never touch netd or
    /// create a TUN device.
    #[default]
    #[prop(rename = "proxy_only", alias = "proxy-only")]
    #[serde(rename = "proxy_only", alias = "proxy-only")]
    ProxyOnly,
    /// Route system traffic through `corsax-netd` and the TUN forwarder.
    ///
    /// Linux only; requires `corsax-netd` to be running on its default Unix
    /// socket (`/run/corsax-netd/netd.sock`) with peer authorization for the
    /// desktop user.
    #[serde(rename = "tun")]
    Tun,
}

impl RouteMode {
    /// Returns the canonical CLI spelling of this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProxyOnly => "proxy_only",
            Self::Tun => "tun",
        }
    }
}

impl fmt::Display for RouteMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for RouteMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "proxy_only" | "proxy-only" => Ok(Self::ProxyOnly),
            "tun" => Ok(Self::Tun),
            other => Err(format!(
                "unknown mode `{other}`; expected `proxy_only` or `tun`"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mode_is_proxy_only() {
        assert_eq!(RouteMode::default(), RouteMode::ProxyOnly);
    }

    #[test]
    fn parses_proxy_only_spellings() {
        for raw in ["proxy_only", "proxy-only"] {
            let mode = raw.parse::<RouteMode>().expect("valid proxy_only spelling");
            assert_eq!(mode, RouteMode::ProxyOnly, "input {raw:?}");
        }
    }

    #[test]
    fn parses_tun_mode() {
        let mode = "tun".parse::<RouteMode>().expect("valid tun mode");
        assert_eq!(mode, RouteMode::Tun);
    }

    #[test]
    fn rejects_unknown_mode() {
        let error = "system".parse::<RouteMode>().expect_err("unknown mode");
        assert!(error.contains("unknown mode"), "{error}");
        assert!(error.contains("proxy_only"), "{error}");
        assert!(error.contains("tun"), "{error}");
    }

    #[test]
    fn displays_canonical_cli_spelling() {
        assert_eq!(RouteMode::ProxyOnly.to_string(), "proxy_only");
        assert_eq!(RouteMode::Tun.to_string(), "tun");
    }
}
