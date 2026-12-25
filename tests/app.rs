#![cfg(unix)]

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use nsh_core::desktop::{DesktopCommand, MenuAction, MenuItem, Tray};
use nsh_core::{Command as CoreCommand, EventKind, EventPayload, PayloadValue, ROOT_ID};
use nsh_engine::EngineConfig;
use nsh_testing::{Headless, Screen};
use serde_json::json;

use common::{PluginFixture, read_trimmed};

fn start(fixture: &PluginFixture) -> Result<Headless, String> {
    start_with_root(corsax::root_with_plugin(Some(fixture.path().to_path_buf())))
}

fn start_with_config(
    fixture: &PluginFixture,
    config: serde_json::Map<String, serde_json::Value>,
) -> Result<Headless, String> {
    start_with_root(corsax::root_with_config(
        Some(fixture.path().to_path_buf()),
        config,
    ))
}

fn start_with_root(root: nsh_core::element::Root) -> Result<Headless, String> {
    let mut config = EngineConfig::new(root);
    // Headless starts as iOS; this app's tray and close-to-tray paths are
    // desktop behavior, so run the same Linux desktop environment as the app.
    config.environment.os = nsh_core::platform::Os::Linux;
    config.environment.idiom = nsh_core::platform::Idiom::Desktop;
    Headless::start(config).map_err(|error| error.to_string())
}

fn latest_tray(screen: &Screen) -> Option<Tray> {
    screen.commands().iter().rev().find_map(|(_, command)| {
        let CoreCommand::Desktop(desktop) = command else {
            return None;
        };
        match desktop.as_ref() {
            DesktopCommand::SetTray(Some(tray)) => Some(tray.clone()),
            _ => None,
        }
    })
}

fn tray_action<'a>(tray: &'a Tray, label: &str) -> Option<&'a MenuAction> {
    tray.menu.iter().find_map(|item| match item {
        MenuItem::Action(action) if action.label == label => Some(action),
        _ => None,
    })
}

fn tray_labels(tray: &Tray) -> Vec<&str> {
    tray.menu
        .iter()
        .filter_map(|item| match item {
            MenuItem::Action(action) => Some(action.label.as_str()),
            _ => None,
        })
        .collect()
}

fn tray_title(tray: &Tray) -> String {
    tray.title.iter().map(|run| run.text.as_str()).collect()
}

fn choose_tray_item(app: &mut Headless, label: &str) -> Result<(), String> {
    let tray = latest_tray(app.screen()).ok_or("tray has not been set")?;
    let action = tray_action(&tray, label).ok_or_else(|| format!("tray has no `{label}` item"))?;
    if !action.enabled {
        return Err(format!("tray item `{label}` is disabled"));
    }
    app.engine().control().dispatch_event(
        ROOT_ID,
        EventKind::Menu,
        EventPayload::Map(vec![("id", PayloadValue::Number(f64::from(action.id)))]),
    );
    app.catch_up();
    Ok(())
}

fn wait_for_tray(
    app: &mut Headless,
    what: &str,
    timeout: Duration,
    done: impl Fn(&Tray) -> bool,
) -> Result<(), String> {
    app.wait_until(what, timeout, |screen| {
        latest_tray(screen).as_ref().is_some_and(&done)
    })
}

fn wait_for_tray_status(app: &mut Headless, status: &str, timeout: Duration) -> Result<(), String> {
    wait_for_tray(app, &format!("tray shows {status}"), timeout, |tray| {
        tray_title(tray) == status && tray.tooltip.ends_with(status)
    })
}

fn wait_for_tray_action(
    app: &mut Headless,
    label: &str,
    enabled: bool,
    timeout: Duration,
) -> Result<(), String> {
    wait_for_tray(
        app,
        &format!("tray `{label}` enabled={enabled}"),
        timeout,
        |tray| tray_action(tray, label).is_some_and(|action| action.enabled == enabled),
    )
}

fn process_exists(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn wait_for_quit(app: &mut Headless, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        if app.quit() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("app did not quit within {timeout:?}"));
        }
        app.next_change(Duration::from_millis(50))?;
    }
}

#[test]
fn window_connect_and_disconnect() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let mut app = start(&fixture)?;
    app.wait_for("Status: Disconnected")?;

    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    assert!(app.screen().enabled("role:button[Disconnect]")?);

    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}

#[test]
fn tray_reflects_status_and_exposes_menu_actions() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let mut app = start(&fixture)?;
    app.wait_for("Status: Disconnected")?;

    let tray = latest_tray(app.screen()).ok_or("tray has not been set")?;
    let icon = tray.icon.as_ref().ok_or("tray icon is missing")?;
    assert!(
        !icon.uri.is_empty() && icon.data.is_some(),
        "the tray icon must carry inline SVG pixels"
    );
    assert_eq!(
        tray_labels(&tray),
        ["Connect", "Disconnect", "Open window", "Quit"]
    );
    assert!(tray_action(&tray, "Connect").is_some_and(|action| action.enabled));
    assert!(tray_action(&tray, "Disconnect").is_some_and(|action| !action.enabled));
    assert!(tray_action(&tray, "Open window").is_some_and(|action| action.enabled));
    assert!(tray_action(&tray, "Quit").is_some_and(|action| action.enabled));
    assert_eq!(tray_title(&tray), "Disconnected");
    assert_eq!(tray.tooltip, "Corsax — Disconnected");

    choose_tray_item(&mut app, "Connect")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    wait_for_tray_status(&mut app, "Connected", Duration::from_secs(5))?;
    let tray = latest_tray(app.screen()).ok_or("tray has not been set")?;
    assert!(tray_action(&tray, "Connect").is_some_and(|action| !action.enabled));
    assert!(tray_action(&tray, "Disconnect").is_some_and(|action| action.enabled));

    choose_tray_item(&mut app, "Disconnect")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    wait_for_tray_status(&mut app, "Disconnected", Duration::from_secs(5))?;
    Ok(())
}

#[test]
fn window_close_hides_to_tray_without_disconnecting() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    }));
    let mut app = start(&fixture)?;
    app.wait_for("Status: Disconnected")?;
    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;

    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");
    assert!(socket_path.exists(), "socket should exist while connected");
    assert!(process_exists(pid), "plugin should be running");

    app.press_window_close("main")?;
    let state = app
        .window_state("main")?
        .ok_or("the window closed instead of hiding")?;
    assert!(!state.visible, "closing the window must hide it");
    assert!(!app.quit(), "hiding the window must not quit the app");
    assert!(socket_path.exists(), "hide must keep the UDS socket");
    assert!(process_exists(pid), "hide must keep the plugin process");
    wait_for_tray_status(&mut app, "Connected", Duration::from_secs(2))?;

    choose_tray_item(&mut app, "Open window")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(5))?;
    let state = app
        .window_state("main")?
        .ok_or("the window did not reopen from the tray")?;
    assert!(state.visible, "Open window must show the window again");

    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    assert!(
        !socket_path.exists(),
        "disconnect must remove the UDS socket"
    );
    assert!(
        !process_exists(pid),
        "disconnect must reap the plugin process"
    );
    Ok(())
}

#[test]
fn tray_connect_and_disconnect_do_not_block_the_ui() -> Result<(), String> {
    let slow = PluginFixture::dummy(json!({ "connect_delay_ms": 12_000 }));
    let mut app = start(&slow)?;
    app.wait_for("Status: Disconnected")?;
    let started = Instant::now();
    choose_tray_item(&mut app, "Connect")?;
    app.wait_for_within("Status: Connecting", Duration::from_secs(1))?;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "tray Connect blocked the UI for {:?}",
        started.elapsed()
    );
    app.wait_for_within("Status: Error", Duration::from_secs(15))?;

    let hang = PluginFixture::dummy(json!({ "hang_on_stop": true }));
    let mut app = start(&hang)?;
    app.wait_for("Status: Disconnected")?;
    choose_tray_item(&mut app, "Connect")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    let started = Instant::now();
    choose_tray_item(&mut app, "Disconnect")?;
    wait_for_tray_action(&mut app, "Disconnect", false, Duration::from_secs(1))?;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "tray Disconnect blocked the UI for {:?}",
        started.elapsed()
    );
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}

#[test]
fn tray_quit_cleans_up_plugin_and_quits_app() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    }));
    let mut app = start(&fixture)?;
    app.wait_for("Status: Disconnected")?;
    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;

    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");
    assert!(socket_path.exists(), "socket should exist while connected");
    assert!(process_exists(pid), "plugin should be running");

    app.press_window_close("main")?;
    let state = app
        .window_state("main")?
        .ok_or("the window closed instead of hiding")?;
    assert!(
        !state.visible,
        "the window should be hidden before tray Quit"
    );

    choose_tray_item(&mut app, "Quit")?;
    wait_for_quit(&mut app, Duration::from_secs(8))?;
    assert!(!socket_path.exists(), "quit must remove the UDS socket");
    assert!(!process_exists(pid), "quit must reap the plugin process");
    Ok(())
}

#[test]
fn crashed_plugin_reports_error_and_connect_retries_cleanly() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    }));
    let mut app = start(&fixture)?;
    app.wait_for("Status: Disconnected")?;
    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;

    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");
    let status = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -KILL {pid} failed");

    app.wait_for_within("Status: Error", Duration::from_secs(5))?;
    assert!(!socket_path.exists(), "crash must remove the UDS socket");

    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}

#[test]
fn startup_timeout_does_not_block_the_window() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({ "connect_delay_ms": 12_000 }));
    let mut app = start(&fixture)?;
    app.wait_for("Status: Disconnected")?;

    let started = Instant::now();
    app.press("role:button[Connect]")?;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "Connect blocked the UI for {:?}",
        started.elapsed()
    );
    app.wait_for("Status: Connecting")?;
    app.wait_for_within("Status: Error", Duration::from_secs(15))?;
    Ok(())
}

#[test]
fn hung_stop_does_not_block_the_window() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({
        "hang_on_stop": true,
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    }));
    let mut app = start(&fixture)?;
    app.wait_for("Status: Disconnected")?;
    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));

    let started = Instant::now();
    app.press("role:button[Disconnect]")?;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "Disconnect blocked the UI for {:?}",
        started.elapsed()
    );
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    assert!(!socket_path.exists(), "stop must remove the UDS socket");
    Ok(())
}

#[test]
fn window_connect_passes_config_object_to_plugin() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({
        "start_config_file": "start-config.json",
    }));
    let config = json!({
        "ovpn_path": "/tmp/profile.ovpn",
        "keyring_service": "corsax",
        "keyring_key": "vpn-primary",
        "keyring_username": "alice",
        "dns_servers": ["1.1.1.1", "9.9.9.9"],
    })
    .as_object()
    .expect("config object")
    .clone();
    let mut app = start_with_config(&fixture, config)?;
    app.wait_for("Status: Disconnected")?;
    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;

    let received =
        fs::read(fixture.path().join("start-config.json")).expect("read captured start config");
    let received: serde_json::Value =
        serde_json::from_slice(&received).expect("captured config is JSON");
    assert_eq!(
        received,
        json!({
            "ovpn_path": "/tmp/profile.ovpn",
            "keyring_service": "corsax",
            "keyring_key": "vpn-primary",
            "keyring_username": "alice",
            "dns_servers": ["1.1.1.1", "9.9.9.9"],
        })
    );

    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}

#[test]
fn window_connect_without_config_passes_empty_object() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({
        "start_config_file": "start-config.json",
    }));
    let mut app = start(&fixture)?;
    app.wait_for("Status: Disconnected")?;
    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;

    let received =
        fs::read(fixture.path().join("start-config.json")).expect("read captured start config");
    let received: serde_json::Value =
        serde_json::from_slice(&received).expect("captured config is JSON");
    assert_eq!(received, json!({}));

    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}
