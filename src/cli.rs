//! Command-line parsing for the desktop binary.

use std::ffi::OsString;
use std::path::PathBuf;

/// The usage text shown for `--help` and argument errors.
pub const USAGE: &str = "Usage: corsax [--plugin <path>] [--config <path.json>]";

/// The action requested on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    /// Run with an optional plugin folder and JSON config file.
    Run {
        /// Plugin folder passed to the connection worker.
        plugin_path: Option<PathBuf>,
        /// JSON object file passed as the plugin `start` config.
        config_path: Option<PathBuf>,
    },
    /// Print usage and exit successfully.
    Help,
}

/// Parses desktop arguments after the executable name.
pub fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<CliAction, String> {
    let mut plugin_path = None;
    let mut config_path = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy();
        match text.as_ref() {
            "-h" | "--help" => return Ok(CliAction::Help),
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
                } else if text.starts_with('-') {
                    return Err(format!("unknown option `{text}`\n{USAGE}"));
                } else {
                    return Err(format!("unexpected argument `{text}`\n{USAGE}"));
                }
            }
        }
    }
    Ok(CliAction::Run {
        plugin_path,
        config_path,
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
    fn help_is_an_action() {
        assert_eq!(
            parse_args([OsString::from("--help")]).expect("help"),
            CliAction::Help
        );
    }
}
