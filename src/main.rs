#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[cfg(target_os = "linux")]
use nsh_platform_linux as platform;
#[cfg(target_os = "macos")]
use nsh_platform_macos as platform;
#[cfg(target_os = "windows")]
use nsh_platform_windows as platform;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn main() -> impl std::process::Termination {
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

    // The NSH package runner builds `Root` directly and does not execute this
    // `main`, so CLI flags and `AppOptions` apply only to the direct binary;
    // paths, persisted state, and tracing come from the shared helper.
    let corsax::DesktopStartup {
        paths, persisted, ..
    } = corsax::desktop_startup();
    let corsax::DesktopPaths {
        discovery_root,
        state_path,
        settings_file,
        ..
    } = paths;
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
    startup.settings_path = settings_file;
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

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
compile_error!(
    "Run this binary on macOS, Windows or Linux; use `nsh run --target ios` or `--target android` for mobile."
);
