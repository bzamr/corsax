#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[cfg(target_os = "linux")]
use nsh_platform_linux as platform;
#[cfg(target_os = "macos")]
use nsh_platform_macos as platform;
#[cfg(target_os = "windows")]
use nsh_platform_windows as platform;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn main() -> impl std::process::Termination {
    tracing_subscriber::fmt::init();
    let invocation = match corsax::parse_invocation(std::env::args_os().skip(1)) {
        Ok(invocation) => invocation,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    let mode_override = invocation.mode_override();
    let (plugin_override, config_path) = match invocation.into_action() {
        corsax::CliAction::Run {
            plugin_path,
            config_path,
            mode: _,
        } => (plugin_path, config_path),
        corsax::CliAction::Help => {
            println!("{}", corsax::USAGE);
            std::process::exit(0);
        }
    };

    let DesktopPaths {
        discovery_root,
        state_path,
    } = desktop_paths();
    let persisted = state_path
        .as_deref()
        .map(corsax::load_state)
        .unwrap_or_default();
    let config = match config_path {
        Some(path) => match corsax::load_plugin_config(&path) {
            Ok(config) => Some(config),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(2);
            }
        },
        None => None,
    };

    let mut startup = corsax::StartupOptions::default();
    startup.plugin_path = plugin_override.clone();
    startup.config = config;
    startup.mode = persisted.mode();
    startup.state_path = state_path;
    startup.discovery_root = discovery_root;
    startup.selected_plugin_id = persisted.selected_plugin_id().map(str::to_owned);
    startup.plugin_override = plugin_override;
    startup.mode_override = mode_override;
    let root = corsax::root_with_startup(startup);
    platform::run_app(
        platform::AppSource::Rust(root),
        platform::AppOptions {
            title: "Corsax".to_owned(),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            app_id: "io.github.bzamr.corsax".to_owned(),
            size: (460, 500),
            ..Default::default()
        },
    )
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
struct DesktopPaths {
    discovery_root: Option<PathBuf>,
    state_path: Option<PathBuf>,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn desktop_paths() -> DesktopPaths {
    let home = home_dir();
    paths_from(home.as_deref())
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn paths_from(home: Option<&Path>) -> DesktopPaths {
    // HOME must be absolute so the managed layout cannot depend on the
    // process working directory.
    let home = home.filter(|path| path.is_absolute());
    DesktopPaths {
        discovery_root: home.as_ref().map(|home| home.join(".corsax/plugins")),
        state_path: home.map(|home| home.join(".corsax/state.json")),
    }
}

#[cfg(target_os = "windows")]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .or_else(|| {
            let drive = std::env::var_os("HOMEDRIVE")?;
            let path = std::env::var_os("HOMEPATH")?;
            let mut home = std::ffi::OsString::from(drive);
            home.push(path);
            Some(PathBuf::from(home))
        })
}

#[cfg(all(
    not(target_os = "windows"),
    any(target_os = "linux", target_os = "macos")
))]
fn home_dir() -> Option<PathBuf> {
    for variable in ["HOME", "USERPROFILE"] {
        if let Some(path) = std::env::var_os(variable)
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty())
        {
            return Some(path);
        }
    }
    None
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn absolute_home_uses_the_single_corsax_layout() {
        let home = PathBuf::from("/home/test");
        let paths = paths_from(Some(&home));
        assert_eq!(
            paths.discovery_root,
            Some(home.join(".corsax/plugins")),
            "discovered plugins live under the managed .corsax directory"
        );
        assert_eq!(
            paths.state_path,
            Some(home.join(".corsax/state.json")),
            "state lives alongside the managed plugin directory"
        );
    }

    #[test]
    fn relative_or_missing_home_disables_managed_paths() {
        for home in [None, Some(Path::new("relative-home")), Some(Path::new(""))] {
            let paths = paths_from(home);
            assert_eq!(paths.discovery_root, None);
            assert_eq!(paths.state_path, None);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
compile_error!(
    "Run this binary on macOS, Windows or Linux; use `nsh run --target ios` or `--target android` for mobile."
);
