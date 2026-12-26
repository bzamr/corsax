#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[cfg(target_os = "linux")]
use nsh_platform_linux as platform;
#[cfg(target_os = "macos")]
use nsh_platform_macos as platform;
#[cfg(target_os = "windows")]
use nsh_platform_windows as platform;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn main() -> impl std::process::Termination {
    tracing_subscriber::fmt::init();
    let (plugin_path, config_path, mode) = match corsax::parse_args(std::env::args_os().skip(1)) {
        Ok(corsax::CliAction::Run {
            plugin_path,
            config_path,
            mode,
        }) => (plugin_path, config_path, mode),
        Ok(corsax::CliAction::Help) => {
            println!("{}", corsax::USAGE);
            std::process::exit(0);
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    let root = match config_path {
        Some(path) => match corsax::load_plugin_config(&path) {
            Ok(config) => corsax::root_with_config_and_mode(plugin_path, config, mode),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(2);
            }
        },
        None => corsax::root_with_mode(plugin_path, mode),
    };
    platform::run_app(
        platform::AppSource::Rust(root),
        platform::AppOptions {
            title: "Corsax".to_owned(),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            app_id: "io.github.bzamr.corsax".to_owned(),
            size: (360, 240),
            ..Default::default()
        },
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
compile_error!(
    "Run this binary on macOS, Windows or Linux; use `nsh run --target ios` or `--target android` for mobile."
);
