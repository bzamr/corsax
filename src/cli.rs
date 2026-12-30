//! Command-line parsing for the desktop binary.

use std::ffi::OsString;
use std::path::PathBuf;

use corsax_storage::mode::RouteMode;

/// The usage text shown for `--help` and argument errors.
pub const USAGE: &str = "\
Usage: corsax [--plugin <path>] [--config <path.json>] [--mode proxy_only|tun]

Options:
  --plugin <path>        Plugin folder override (otherwise auto-discovered)
  --config <path.json>   Override the plugin folder's JSON start config
  --mode <mode>          Routing mode: proxy_only (default) or tun
                         (uses the saved mode when omitted)
  -h, --help             Print this help and exit

Modes:
  proxy_only  Use only the plugin's local SOCKS5 endpoint; never contacts
              corsax-netd or creates a TUN device.
  tun         Route system traffic through corsax-netd and the TUN forwarder.
              Requires corsax-netd running at /run/corsax-netd/netd.sock.";

/// The action requested on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    /// Run with an optional plugin folder, JSON config file, and route mode.
    Run {
        /// Plugin folder passed to the connection worker.
        plugin_path: Option<PathBuf>,
        /// JSON object file passed as the plugin `start` config.
        config_path: Option<PathBuf>,
        /// Routing mode for connections; defaults to `proxy_only`.
        mode: RouteMode,
    },
    /// Print usage and exit successfully.
    Help,
}

/// A parsed command line that also records an explicit mode override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliInvocation {
    action: CliAction,
    mode_override: Option<RouteMode>,
}

impl CliInvocation {
    /// Returns the explicit `--mode` value, if one was supplied.
    #[must_use]
    pub const fn mode_override(&self) -> Option<RouteMode> {
        self.mode_override
    }

    /// Consumes the invocation and returns its requested action.
    #[must_use]
    pub fn into_action(self) -> CliAction {
        self.action
    }
}

/// Parses desktop arguments after the executable name.
///
/// # Errors
/// Returns a usage-formatted message for a missing option value, an unknown
/// option, an unexpected positional argument, or an unknown `--mode` value.
pub fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<CliAction, String> {
    parse_invocation(args).map(CliInvocation::into_action)
}

/// Parses desktop arguments and retains whether `--mode` was explicit.
///
/// # Errors
/// Returns the same usage-formatted errors as [`parse_args`].
pub fn parse_invocation(args: impl IntoIterator<Item = OsString>) -> Result<CliInvocation, String> {
    let mut plugin_path = None;
    let mut config_path = None;
    let mut mode_override = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy();
        match text.as_ref() {
            "-h" | "--help" => {
                return Ok(CliInvocation {
                    action: CliAction::Help,
                    mode_override: None,
                });
            }
            "--plugin" => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("--plugin requires a path\n{USAGE}"))?;
                plugin_path = Some(PathBuf::from(value));
            }
            "--config" => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("--config requires a path\n{USAGE}"))?;
                config_path = Some(PathBuf::from(value));
            }
            "--mode" => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("--mode requires a value\n{USAGE}"))?;
                mode_override = Some(
                    value
                        .to_string_lossy()
                        .parse::<RouteMode>()
                        .map_err(|error| format!("{error}\n{USAGE}"))?,
                );
            }
            _ => {
                if let Some(value) = text.strip_prefix("--plugin=") {
                    if value.is_empty() {
                        return Err(format!("--plugin requires a path\n{USAGE}"));
                    }
                    plugin_path = Some(PathBuf::from(value));
                } else if let Some(value) = text.strip_prefix("--config=") {
                    if value.is_empty() {
                        return Err(format!("--config requires a path\n{USAGE}"));
                    }
                    config_path = Some(PathBuf::from(value));
                } else if let Some(value) = text.strip_prefix("--mode=") {
                    if value.is_empty() {
                        return Err(format!("--mode requires a value\n{USAGE}"));
                    }
                    mode_override = Some(
                        value
                            .parse::<RouteMode>()
                            .map_err(|error| format!("{error}\n{USAGE}"))?,
                    );
                } else if text.starts_with('-') {
                    return Err(format!("unknown option `{text}`\n{USAGE}"));
                } else {
                    return Err(format!("unexpected argument `{text}`\n{USAGE}"));
                }
            }
        }
    }
    Ok(CliInvocation {
        action: CliAction::Run {
            plugin_path,
            config_path,
            mode: mode_override.unwrap_or_default(),
        },
        mode_override,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plugin_path() {
        let action = parse_args([
            OsString::from("--plugin"),
            OsString::from("/tmp/dummy plugin"),
        ])
        .expect("valid arguments");
        assert_eq!(
            action,
            CliAction::Run {
                plugin_path: Some(PathBuf::from("/tmp/dummy plugin")),
                config_path: None,
                mode: RouteMode::ProxyOnly,
            }
        );
    }

    #[test]
    fn parses_plugin_and_config_paths() {
        let action = parse_args([
            OsString::from("--plugin"),
            OsString::from("/tmp/dummy plugin"),
            OsString::from("--config"),
            OsString::from("/tmp/config.json"),
        ])
        .expect("valid arguments");
        assert_eq!(
            action,
            CliAction::Run {
                plugin_path: Some(PathBuf::from("/tmp/dummy plugin")),
                config_path: Some(PathBuf::from("/tmp/config.json")),
                mode: RouteMode::ProxyOnly,
            }
        );
    }

    #[test]
    fn parses_equals_forms_in_any_order() {
        let action = parse_args([
            OsString::from("--config=/tmp/config.json"),
            OsString::from("--plugin=/tmp/plugin"),
        ])
        .expect("valid arguments");
        assert_eq!(
            action,
            CliAction::Run {
                plugin_path: Some(PathBuf::from("/tmp/plugin")),
                config_path: Some(PathBuf::from("/tmp/config.json")),
                mode: RouteMode::ProxyOnly,
            }
        );
    }

    #[test]
    fn rejects_missing_plugin_path() {
        let error = parse_args([OsString::from("--plugin")]).expect_err("missing path");
        assert!(error.contains("--plugin requires a path"));
    }

    #[test]
    fn rejects_missing_config_path() {
        let error = parse_args([OsString::from("--config")]).expect_err("missing path");
        assert!(error.contains("--config requires a path"));
    }

    #[test]
    fn rejects_empty_config_equals_value() {
        let error = parse_args([OsString::from("--config=")]).expect_err("empty path");
        assert!(error.contains("--config requires a path"));
    }

    #[test]
    fn parses_tun_mode() {
        let action = parse_args([
            OsString::from("--plugin"),
            OsString::from("/tmp/plugin"),
            OsString::from("--mode"),
            OsString::from("tun"),
        ])
        .expect("valid arguments");
        assert_eq!(
            action,
            CliAction::Run {
                plugin_path: Some(PathBuf::from("/tmp/plugin")),
                config_path: None,
                mode: RouteMode::Tun,
            }
        );
    }

    #[test]
    fn parses_proxy_only_mode_spellings_and_equals_form() {
        for raw in ["--mode=proxy_only", "--mode=proxy-only"] {
            let action = parse_args([OsString::from(raw)]).expect("valid arguments");
            assert_eq!(
                action,
                CliAction::Run {
                    plugin_path: None,
                    config_path: None,
                    mode: RouteMode::ProxyOnly,
                },
                "argument {raw:?}"
            );
        }
        let action = parse_args([OsString::from("--mode"), OsString::from("proxy-only")])
            .expect("valid arguments");
        assert_eq!(
            action,
            CliAction::Run {
                plugin_path: None,
                config_path: None,
                mode: RouteMode::ProxyOnly,
            }
        );
    }

    #[test]
    fn rejects_unknown_mode() {
        let error =
            parse_args([OsString::from("--mode"), OsString::from("system")]).expect_err("bad mode");
        assert!(error.contains("unknown mode"), "{error}");
        assert!(error.contains("proxy_only"), "{error}");
        assert!(error.contains("tun"), "{error}");
    }

    #[test]
    fn rejects_missing_mode_value() {
        let error = parse_args([OsString::from("--mode")]).expect_err("missing value");
        assert!(error.contains("--mode requires a value"), "{error}");
    }

    #[test]
    fn rejects_empty_mode_equals_value() {
        let error = parse_args([OsString::from("--mode=")]).expect_err("empty value");
        assert!(error.contains("--mode requires a value"), "{error}");
    }

    #[test]
    fn help_is_an_action() {
        assert_eq!(
            parse_args([OsString::from("--help")]).expect("help"),
            CliAction::Help
        );
    }

    #[test]
    fn invocation_distinguishes_an_explicit_mode_from_the_default() {
        let explicit = parse_invocation([OsString::from("--mode"), OsString::from("tun")])
            .expect("valid explicit mode");
        assert_eq!(explicit.mode_override(), Some(RouteMode::Tun));
        assert_eq!(
            explicit.into_action(),
            CliAction::Run {
                plugin_path: None,
                config_path: None,
                mode: RouteMode::Tun,
            }
        );

        let implicit = parse_invocation([]).expect("valid empty arguments");
        assert_eq!(implicit.mode_override(), None);
        assert_eq!(
            implicit.into_action(),
            CliAction::Run {
                plugin_path: None,
                config_path: None,
                mode: RouteMode::ProxyOnly,
            }
        );
    }

    #[test]
    fn usage_documents_modes_and_netd_requirement() {
        assert!(USAGE.contains("--mode"), "{USAGE}");
        assert!(USAGE.contains("proxy_only (default)"), "{USAGE}");
        assert!(USAGE.contains("tun"), "{USAGE}");
        assert!(USAGE.contains("/run/corsax-netd/netd.sock"), "{USAGE}");
    }
}
