//! Command-line parsing for the desktop binary.

use std::ffi::OsString;
use std::path::PathBuf;

/// The usage text shown for `--help` and argument errors.
pub const USAGE: &str = "Usage: corsax [--plugin <path>]";

/// The action requested on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    /// Run with an optional plugin folder.
    Run(Option<PathBuf>),
    /// Print usage and exit successfully.
    Help,
}

/// Parses desktop arguments after the executable name.
pub fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<CliAction, String> {
    let mut plugin_path = None;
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
            _ => {
                if let Some(value) = text.strip_prefix("--plugin=") {
                    if value.is_empty() {
                        return Err(format!("--plugin requires a path\n{USAGE}"));
                    }
                    plugin_path = Some(PathBuf::from(value));
                } else if text.starts_with('-') {
                    return Err(format!("unknown option `{text}`\n{USAGE}"));
                } else {
                    return Err(format!("unexpected argument `{text}`\n{USAGE}"));
                }
            }
        }
    }
    Ok(CliAction::Run(plugin_path))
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
            CliAction::Run(Some(PathBuf::from("/tmp/dummy plugin")))
        );
    }

    #[test]
    fn rejects_missing_plugin_path() {
        let error = parse_args([OsString::from("--plugin")]).expect_err("missing path");
        assert!(error.contains("--plugin requires a path"));
    }

    #[test]
    fn help_is_an_action() {
        assert_eq!(
            parse_args([OsString::from("--help")]).expect("help"),
            CliAction::Help
        );
    }
}
