#![cfg(unix)]

mod common;

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use nsh_core::desktop::{DesktopCommand, MenuAction, MenuItem, Tray};
use nsh_core::file_dialog::{FileRequest, OpenDialogKind};
use nsh_core::notifications::{Notification, NotificationCommand};
use nsh_core::{Command as CoreCommand, EventKind, EventPayload, PayloadValue, ROOT_ID};
use nsh_engine::EngineConfig;
use nsh_testing::{DragOptions, Headless, Screen};
use serde_json::json;

use common::{PluginFixture, TestDir, read_trimmed};

fn current_drawer_detent(app: &Headless) -> Result<String, String> {
    let node = app
        .screen()
        .accessibility(Some("role:adjustable[Resize drawer]"))?;
    node.as_ref()
        .and_then(|node| node.value.clone())
        .ok_or_else(|| format!("drawer grabber has no detent value: {node:?}"))
}

fn open_settings_tab(app: &mut Headless, tab: &str) -> Result<(), String> {
    app.press("role:button[Settings]")?;
    app.press(&format!("role:tab[{tab}]"))?;
    app.wait_for(&format!("role:tab[{tab}]"))
}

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

fn start_empty_drawer_app() -> Result<(TestDir, Headless), String> {
    let temp = TestDir::new();
    let discovery = temp.path().join("plugins");
    fs::create_dir_all(&discovery).map_err(|error| error.to_string())?;
    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(discovery);
    options.state_path = Some(temp.path().join("state.json"));

    let app = start_with_root(corsax::root_with_startup(options))?;
    Ok((temp, app))
}

fn start_with_notifications(root: nsh_core::element::Root) -> Result<Headless, String> {
    let mut config = EngineConfig::new(root);
    config.environment.os = nsh_core::platform::Os::Linux;
    config.environment.idiom = nsh_core::platform::Idiom::Desktop;
    config.environment.notifications = true;
    Headless::start(config).map_err(|error| error.to_string())
}

fn notification_shows(app: &Headless) -> Vec<Notification> {
    app.screen()
        .commands()
        .iter()
        .filter_map(|(_, command)| match command {
            CoreCommand::Notification(NotificationCommand::Show { notification, .. }) => {
                Some(notification.clone())
            }
            _ => None,
        })
        .collect()
}

fn wait_for_notifications(
    app: &mut Headless,
    expected: usize,
    timeout: Duration,
) -> Result<Vec<Notification>, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let shows = notification_shows(app);
        if shows.len() >= expected {
            return Ok(shows);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "expected at least {expected} notifications, saw {}",
                shows.len()
            ));
        }
        app.next_change(Duration::from_millis(50))?;
    }
}

fn write_settings(path: &Path, settings: &corsax::Settings) {
    settings.save(path).expect("save test settings.json");
}

#[cfg(target_os = "linux")]
fn start_tun_with_socket(
    fixture: &PluginFixture,
    socket_path: PathBuf,
    mode_override: Option<corsax::RouteMode>,
) -> Result<Headless, String> {
    let mut options = corsax::StartupOptions::default();
    options.plugin_path = Some(fixture.path().to_path_buf());
    options.plugin_override = Some(fixture.path().to_path_buf());
    options.mode = corsax::RouteMode::Tun;
    options.mode_override = mode_override;
    options.netd_socket = Some(socket_path);
    start_with_root(corsax::root_with_startup(options))
}

fn write_manifest(root: &Path, folder: &str, id: &str) {
    let plugin_dir = root.join(folder);
    fs::create_dir_all(&plugin_dir).expect("create discovered plugin folder");
    let manifest = json!({
        "id": id,
        "name": format!("Test Plugin {folder}"),
        "version": "1.0.0",
        "sdk_version": corsax_core::SDK_VERSION,
        "entrypoint": "bin/plugin",
    });
    fs::write(
        plugin_dir.join("manifest.json"),
        serde_json::to_vec(&manifest).expect("serialize test manifest"),
    )
    .expect("write test manifest");
}

fn wait_for_state(path: &Path, expected: &corsax::PersistedState) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let actual = corsax::load_state(path);
        if actual == *expected {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "state did not become {expected:?}; last value was {actual:?}"
            ));
        }
        thread::sleep(Duration::from_millis(20));
    }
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

fn click_tray_icon(app: &mut Headless) -> Result<(), String> {
    let tray = latest_tray(app.screen()).ok_or("tray has not been set")?;
    if tray.click == 0 {
        return Err("tray icon has no click handler".to_owned());
    }
    app.engine().control().dispatch_event(
        ROOT_ID,
        EventKind::Menu,
        EventPayload::Map(vec![("id", PayloadValue::Number(f64::from(tray.click)))]),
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
fn drawer_header_shows_selected_plugin_name() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let temp = TestDir::new();
    let plugins_root = temp.path().join("plugins");
    let installed = corsax::install_plugin(fixture.path(), &plugins_root)?;
    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(plugins_root);
    options.selected_plugin_id = Some(installed.id);
    options.state_path = Some(temp.path().join("state.json"));

    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("Dummy Plugin")?;
    Ok(())
}

#[test]
fn auto_connect_connects_last_active_plugin_on_launch() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    }));
    let temp = TestDir::new();
    let plugins_root = temp.path().join("plugins");
    let installed = corsax::install_plugin(fixture.path(), &plugins_root)?;
    let settings_path = temp.path().join(".corsax").join("settings.json");
    let mut settings = corsax::Settings {
        auto_connect: true,
        ..corsax::Settings::default()
    };
    settings.set_last_used(Some(installed.id.clone()), corsax::RouteMode::ProxyOnly);
    write_settings(&settings_path, &settings);

    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(plugins_root.clone());
    options.settings_path = Some(settings_path);
    options.selected_plugin_id = Some(installed.id.clone());
    let mut app = start_with_root(corsax::root_with_startup(options))?;

    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    assert!(
        plugins_root.join(&installed.id).join("dummy.pid").is_file(),
        "auto_connect must launch the last-active plugin without user action"
    );
    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}

#[test]
fn auto_connect_with_missing_plugin_stays_disconnected_and_notifies_once() -> Result<(), String> {
    let other = PluginFixture::dummy(json!({ "pid_file": "dummy.pid" }));
    let temp = TestDir::new();
    let plugins_root = temp.path().join("plugins");
    let installed_other = corsax::install_plugin(other.path(), &plugins_root)?;
    let settings_path = temp.path().join(".corsax").join("settings.json");
    let mut settings = corsax::Settings {
        auto_connect: true,
        ..corsax::Settings::default()
    };
    settings.set_last_used(
        Some("io.example.missing".to_owned()),
        corsax::RouteMode::ProxyOnly,
    );
    write_settings(&settings_path, &settings);

    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(plugins_root.clone());
    options.settings_path = Some(settings_path);
    options.selected_plugin_id = Some("io.example.missing".to_owned());
    let mut app = start_with_notifications(corsax::root_with_startup(options))?;

    app.wait_for("Status: Disconnected")?;
    let notifications = wait_for_notifications(&mut app, 1, Duration::from_secs(5))?;
    assert_eq!(notifications.len(), 1, "missing plugin must notify once");
    assert!(
        notifications[0].body.contains("skipped") || notifications[0].body.contains("no valid"),
        "unexpected notification body: {}",
        notifications[0].body
    );
    app.next_change(Duration::from_millis(250))?;
    assert_eq!(
        notification_shows(&app).len(),
        1,
        "auto_connect must not spam notifications"
    );
    assert!(
        !plugins_root
            .join(&installed_other.id)
            .join("dummy.pid")
            .exists(),
        "a stale last-selected plugin id must not fall back to another plugin"
    );
    app.wait_for("Status: Disconnected")?;
    Ok(())
}

#[test]
fn auto_connect_failure_notifies_once_and_stays_disconnected() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({ "fail_start": true }));
    let temp = TestDir::new();
    let settings_path = temp.path().join(".corsax").join("settings.json");
    let settings = corsax::Settings {
        auto_connect: true,
        ..corsax::Settings::default()
    };
    write_settings(&settings_path, &settings);

    let mut options = corsax::StartupOptions::default();
    options.plugin_path = Some(fixture.path().to_path_buf());
    options.plugin_override = Some(fixture.path().to_path_buf());
    options.settings_path = Some(settings_path);
    let mut app = start_with_notifications(corsax::root_with_startup(options))?;

    app.wait_for_within("Status: Error", Duration::from_secs(15))?;
    let notifications = wait_for_notifications(&mut app, 1, Duration::from_secs(5))?;
    assert_eq!(
        notifications.len(),
        1,
        "failed auto_connect must notify once"
    );
    assert!(
        notifications[0]
            .body
            .contains("Automatic connection failed"),
        "unexpected notification body: {}",
        notifications[0].body
    );
    app.next_change(Duration::from_millis(250))?;
    assert_eq!(
        notification_shows(&app).len(),
        1,
        "failed auto_connect must not spam notifications"
    );
    assert!(
        app.screen()
            .texts()
            .iter()
            .any(|text| text.contains("Status: Error")),
        "failure must remain a graceful disconnected error state"
    );
    Ok(())
}

#[test]
fn start_minimized_launches_hidden_in_tray_and_can_open_from_tray() -> Result<(), String> {
    let temp = TestDir::new();
    let settings_path = temp.path().join(".corsax").join("settings.json");
    let settings = corsax::Settings {
        start_minimized: true,
        ..corsax::Settings::default()
    };
    write_settings(&settings_path, &settings);
    let mut options = corsax::StartupOptions::default();
    options.settings_path = Some(settings_path);
    let mut app = start_with_root(corsax::root_with_startup(options))?;

    wait_for_tray(
        &mut app,
        "tray is installed",
        Duration::from_secs(5),
        |_| true,
    )?;
    let visible = app.window_state("main")?.is_some_and(|state| state.visible);
    assert!(
        !visible,
        "start_minimized must launch with the main window hidden in the tray"
    );
    choose_tray_item(&mut app, "Open window")?;
    app.next_change(Duration::from_millis(100))?;
    let state = app
        .window_state("main")?
        .ok_or("Open window did not create the main window")?;
    assert!(
        state.visible,
        "the tray must be able to show the hidden window"
    );
    Ok(())
}

#[test]
fn close_behavior_quit_stops_plugin_and_quits_app() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({
        "pid_file": "dummy.pid",
        "socket_path_file": "socket.path",
    }));
    let temp = TestDir::new();
    let settings_path = temp.path().join(".corsax").join("settings.json");
    let settings = corsax::Settings {
        close_behavior: corsax::CloseBehavior::Quit,
        ..corsax::Settings::default()
    };
    write_settings(&settings_path, &settings);

    let mut options = corsax::StartupOptions::default();
    options.plugin_path = Some(fixture.path().to_path_buf());
    options.plugin_override = Some(fixture.path().to_path_buf());
    options.settings_path = Some(settings_path);
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("role:button[Connect]")?;
    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;

    let socket_path = PathBuf::from(read_trimmed(&fixture.path().join("socket.path")));
    let pid: u32 = read_trimmed(&fixture.path().join("dummy.pid"))
        .parse()
        .expect("pid file contains a number");
    assert!(socket_path.exists(), "socket should exist while connected");
    assert!(process_exists(pid), "plugin should be running");

    app.press_window_close("main")?;
    wait_for_quit(&mut app, Duration::from_secs(8))?;
    assert!(
        !socket_path.exists(),
        "close_behavior=quit must remove the plugin socket"
    );
    assert!(
        !process_exists(pid),
        "close_behavior=quit must reap the plugin process"
    );
    Ok(())
}

#[test]
fn mode_switch_is_enabled_while_connected_only_when_live_switch_allowed() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let temp = TestDir::new();
    let settings_path = temp.path().join(".corsax").join("settings.json");
    let settings = corsax::Settings {
        allow_live_mode_switch: true,
        ..corsax::Settings::default()
    };
    write_settings(&settings_path, &settings);

    let mut options = corsax::StartupOptions::default();
    options.plugin_path = Some(fixture.path().to_path_buf());
    options.plugin_override = Some(fixture.path().to_path_buf());
    options.settings_path = Some(settings_path);
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("Status: Disconnected")?;
    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    assert!(
        app.screen().enabled("role:radio[TUN]")?,
        "live mode switch setting must keep the mode switch enabled while connected"
    );
    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;

    let default_settings_path = temp.path().join(".corsax-default").join("settings.json");
    write_settings(&default_settings_path, &corsax::Settings::default());
    let mut default_options = corsax::StartupOptions::default();
    default_options.plugin_path = Some(fixture.path().to_path_buf());
    default_options.plugin_override = Some(fixture.path().to_path_buf());
    default_options.settings_path = Some(default_settings_path);
    let mut default_app = start_with_root(corsax::root_with_startup(default_options))?;
    default_app.wait_for("Status: Disconnected")?;
    default_app.press("role:button[Connect]")?;
    default_app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    assert!(
        !default_app.screen().enabled("role:radio[TUN]")?,
        "live mode switch must stay disabled by default while connected"
    );
    default_app.press("role:button[Disconnect]")?;
    default_app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}

#[test]
fn window_connect_and_disconnect() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let mut app = start(&fixture)?;
    app.wait_for("role:button[Connect]")?;

    app.press("role:button[Connect]")?;
    app.wait_for_within("role:button[Disconnect]", Duration::from_secs(15))?;
    assert!(app.screen().enabled("role:button[Disconnect]")?);

    app.press("role:button[Disconnect]")?;
    app.wait_for_within("role:button[Connect]", Duration::from_secs(8))?;
    Ok(())
}

#[test]
fn non_utf8_plugin_path_preserves_identity() -> Result<(), String> {
    let source = PluginFixture::dummy(json!({}));
    let parent = TestDir::new();
    let plugin_path = parent
        .path()
        .join(OsString::from_vec(b"plugin-\xff\x80".to_vec()));
    fs::create_dir_all(plugin_path.join("bin")).expect("create non-UTF-8 plugin bin dir");
    for relative in ["manifest.json", "dummy-behavior.json", "bin/dummy_plugin"] {
        let _ = fs::copy(source.path().join(relative), plugin_path.join(relative))
            .expect("copy plugin fixture");
    }
    let mut app = start_with_root(corsax::root_with_plugin(Some(plugin_path)))?;
    app.wait_for("Status: Disconnected")?;

    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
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
fn tray_icon_click_shows_window_without_connecting() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let mut app = start(&fixture)?;
    app.wait_for("Status: Disconnected")?;
    app.press_window_close("main")?;
    let state = app
        .window_state("main")?
        .ok_or("the window closed instead of hiding")?;
    assert!(
        !state.visible,
        "the window should be hidden before the tray click"
    );

    click_tray_icon(&mut app)?;
    app.next_change(Duration::from_millis(200))?;
    let state = app
        .window_state("main")?
        .ok_or("the tray click removed the window")?;
    assert!(state.visible, "the tray icon must show the window");
    app.wait_for("Status: Disconnected")?;

    choose_tray_item(&mut app, "Connect")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    choose_tray_item(&mut app, "Disconnect")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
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

#[test]
fn startup_options_reach_connect_worker() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({
        "start_config_file": "start-config.json",
    }));
    let manifest: serde_json::Value = serde_json::from_slice(
        &fs::read(fixture.path().join("manifest.json")).expect("read test manifest"),
    )
    .expect("parse test manifest");
    let plugin_id = manifest["id"].as_str().expect("manifest id").to_owned();
    fs::write(
        fixture.path().join("config.json"),
        r#"{"source": "startup-options"}"#,
    )
    .expect("write plugin config");
    let state_path = fixture.path().join("state.json");
    let mut options = corsax::StartupOptions::default();
    options.plugin_path = Some(fixture.path().to_path_buf());
    options.mode = corsax::RouteMode::ProxyOnly;
    options.state_path = Some(state_path.clone());

    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("Status: Disconnected")?;
    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;

    let received =
        fs::read(fixture.path().join("start-config.json")).expect("read captured start config");
    let received: serde_json::Value =
        serde_json::from_slice(&received).expect("captured config is JSON");
    assert_eq!(received, json!({"source": "startup-options"}));
    let persisted = corsax::load_state(&state_path);
    assert_eq!(persisted.selected_plugin_id(), Some(plugin_id.as_str()));
    assert_eq!(persisted.mode(), corsax::RouteMode::ProxyOnly);

    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}

#[test]
fn plugin_picker_and_mode_switch_persist_choices() -> Result<(), String> {
    let temp = TestDir::new();
    let discovery = temp.path().join("plugins");
    write_manifest(&discovery, "first", "io.example.first");
    write_manifest(&discovery, "second", "io.example.second");
    let state_path = temp.path().join("state.json");
    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(discovery);
    options.state_path = Some(state_path.clone());

    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("role:button[Connect]")?;
    app.wait_for("Test Plugin first")?;

    app.drag(
        "id:drawer-pan-area",
        nsh_core::prelude::point(nsh_core::prelude::px(0.0), nsh_core::prelude::px(-220.0)),
        DragOptions::default(),
    )?;
    app.wait_for("role:radio[Test Plugin second (io.example.second)]")?;
    app.press("role:radio[Test Plugin second (io.example.second)]")?;
    wait_for_state(
        &state_path,
        &corsax::PersistedState::new(
            Some("io.example.second".to_owned()),
            corsax::RouteMode::ProxyOnly,
        ),
    )?;
    app.drag(
        "id:drawer-pan-area",
        nsh_core::prelude::point(nsh_core::prelude::px(0.0), nsh_core::prelude::px(220.0)),
        DragOptions::default(),
    )?;

    app.press("role:radio[TUN]")?;
    app.wait_for("TUN")?;
    wait_for_state(
        &state_path,
        &corsax::PersistedState::new(Some("io.example.second".to_owned()), corsax::RouteMode::Tun),
    )?;

    app.press("role:radio[Proxy]")?;
    app.wait_for("Proxy")?;
    wait_for_state(
        &state_path,
        &corsax::PersistedState::new(
            Some("io.example.second".to_owned()),
            corsax::RouteMode::ProxyOnly,
        ),
    )?;
    Ok(())
}

#[test]
fn plugin_scope_filter_and_radio_selection() -> Result<(), String> {
    let temp = TestDir::new();
    let discovery = temp.path().join("plugins");
    write_manifest(&discovery, "first", "io.example.first");
    write_manifest(&discovery, "second", "io.example.second");
    let state_path = temp.path().join("state.json");
    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(discovery);
    options.state_path = Some(state_path.clone());

    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("role:button[Connect]")?;
    app.drag(
        "id:drawer-pan-area",
        nsh_core::prelude::point(nsh_core::prelude::px(0.0), nsh_core::prelude::px(-220.0)),
        DragOptions::default(),
    )?;
    app.wait_for("All Plugins")?;
    app.wait_for("role:radio[Test Plugin first (io.example.first)]")?;
    app.wait_for("role:radio[Test Plugin second (io.example.second)]")?;
    assert!(
        app.screen()
            .selected("role:radio[Test Plugin first (io.example.first)]")?,
        "startup selection should check the first plugin"
    );

    app.press("role:combobox[Filter by plugin]")?;
    app.wait_for("role:listbox")?;
    app.press("role:option[Test Plugin second]")?;
    app.wait_for_gone(
        "role:radio[Test Plugin first (io.example.first)]",
        Duration::from_secs(5),
    )?;
    app.wait_for("role:radio[Test Plugin second (io.example.second)]")?;
    assert!(
        app.screen()
            .accessibility(Some("role:radio[Test Plugin first (io.example.first)]"))?
            .is_none(),
        "filtered-out plugin row should be hidden"
    );
    assert!(
        !app.screen()
            .selected("role:radio[Test Plugin second (io.example.second)]")?,
        "filtering must not change the selected plugin"
    );

    app.press("role:radio[Test Plugin second (io.example.second)]")?;
    wait_for_state(
        &state_path,
        &corsax::PersistedState::new(
            Some("io.example.second".to_owned()),
            corsax::RouteMode::ProxyOnly,
        ),
    )?;
    Ok(())
}

#[test]
fn telemetry_card_shows_totals_and_live_speed_columns() -> Result<(), String> {
    let (_temp, mut app) = start_empty_drawer_app()?;
    app.wait_for("role:button[Connect]")?;
    app.drag(
        "id:drawer-pan-area",
        nsh_core::prelude::point(nsh_core::prelude::px(0.0), nsh_core::prelude::px(-220.0)),
        DragOptions::default(),
    )?;
    app.wait_for("Session Total")?;
    app.wait_for("Live Speed")?;
    let texts = app.screen().texts();
    assert!(
        texts.iter().filter(|text| **text == "0 B").count() >= 2,
        "session totals column should show both byte totals: {texts:?}"
    );
    assert!(
        texts.iter().filter(|text| **text == "0 B/s").count() >= 2,
        "live speed column should show both byte rates: {texts:?}"
    );
    Ok(())
}

#[test]
fn drawer_shows_content_at_default_detent() -> Result<(), String> {
    let (_temp, mut app) = start_empty_drawer_app()?;
    app.wait_for("role:button[Connect]")?;
    app.wait_for("No plugins found")?;
    assert_eq!(current_drawer_detent(&app)?, "50%");
    assert!(
        app.screen()
            .accessibility(Some("role:button[Connect]"))?
            .is_some()
    );
    assert!(
        app.screen()
            .accessibility(Some("role:radio[TUN]"))?
            .is_some()
    );
    assert!(
        app.screen()
            .accessibility(Some("role:button[Open drawer]"))?
            .is_none()
    );
    assert!(
        app.screen()
            .accessibility(Some("role:button[Close drawer]"))?
            .is_none()
    );
    Ok(())
}

#[test]
fn drawer_header_drag_snaps_between_detents() -> Result<(), String> {
    let (_temp, mut app) = start_empty_drawer_app()?;
    app.wait_for("No plugins found")?;
    assert_eq!(current_drawer_detent(&app)?, "50%");

    app.drag(
        "id:drawer-pan-area",
        nsh_core::prelude::point(nsh_core::prelude::px(0.0), nsh_core::prelude::px(-220.0)),
        DragOptions::default(),
    )?;
    assert_eq!(current_drawer_detent(&app)?, "90%");

    app.drag(
        "id:drawer-pan-area",
        nsh_core::prelude::point(nsh_core::prelude::px(0.0), nsh_core::prelude::px(220.0)),
        DragOptions::default(),
    )?;
    assert_eq!(current_drawer_detent(&app)?, "50%");

    Ok(())
}

#[test]
fn drawer_summary_stays_fixed_while_body_scrolls() -> Result<(), String> {
    let temp = TestDir::new();
    let discovery = temp.path().join("plugins");
    for index in 0..8 {
        let id = format!("io.example.plugin{index}");
        let folder = format!("plugin{index}");
        write_manifest(&discovery, &folder, &id);
    }

    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(discovery);
    options.state_path = Some(temp.path().join("state.json"));
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("role:adjustable[Resize drawer]")?;
    assert_eq!(current_drawer_detent(&app)?, "50%");

    let summary_before = app
        .screen()
        .layout("id:drawer-fixed-summary")?
        .ok_or("drawer summary is not laid out")?;
    let body_before = app
        .screen()
        .layout("id:drawer-scroll-body")?
        .ok_or("drawer scroll body is not laid out")?;

    app.scroll("id:drawer-content-scroll", nsh_core::prelude::px(160.0))?;

    let summary_after = app
        .screen()
        .layout("id:drawer-fixed-summary")?
        .ok_or("drawer summary disappeared while scrolling")?;
    let body_after = app
        .screen()
        .layout("id:drawer-scroll-body")?
        .ok_or("drawer scroll body disappeared")?;
    assert_eq!(summary_before, summary_after);
    assert!(
        body_after.bounds.origin.y < body_before.bounds.origin.y,
        "scrolling should move the drawer body without moving its summary"
    );
    Ok(())
}

#[test]
fn drawer_does_not_close_on_escape() -> Result<(), String> {
    let (_temp, mut app) = start_empty_drawer_app()?;
    app.wait_for("No plugins found")?;
    app.press_key("escape")?;
    assert_eq!(current_drawer_detent(&app)?, "50%");
    Ok(())
}

#[test]
fn drawer_does_not_close_on_back_press() -> Result<(), String> {
    let (_temp, mut app) = start_empty_drawer_app()?;
    app.wait_for("No plugins found")?;
    app.back()?;
    assert_eq!(current_drawer_detent(&app)?, "50%");
    Ok(())
}

#[test]
fn zero_discovered_plugins_is_safe() -> Result<(), String> {
    let temp = TestDir::new();
    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(temp.path().join("missing"));
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("No plugins found")?;

    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Error", Duration::from_secs(5))?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn missing_netd_error_is_visible_and_use_proxy_connects() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let temp = TestDir::new();
    let socket_path = temp.path().join("missing-netd.sock");
    let socket_text = socket_path.display().to_string();
    let mut app = start_tun_with_socket(&fixture, socket_path, None)?;
    app.wait_for("Status: Disconnected")?;

    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Error", Duration::from_secs(15))?;
    app.wait_for("Use Proxy")?;
    let texts = app.screen().texts();
    assert!(
        texts
            .iter()
            .any(|text| text.contains("corsax-netd is not running")),
        "netd error detail is not visible: {texts:?}"
    );
    assert!(
        texts.iter().any(|text| text.contains(&socket_text)),
        "netd socket path is not visible: {texts:?}"
    );
    assert!(app.screen().enabled("role:button[Use Proxy]")?);

    app.press("role:button[Use Proxy]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    app.wait_for("Proxy")?;
    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn netd_error_respects_explicit_tun_mode_lock() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let temp = TestDir::new();
    let socket_path = temp.path().join("missing-netd.sock");
    let mut app = start_tun_with_socket(&fixture, socket_path, Some(corsax::RouteMode::Tun))?;
    app.wait_for("Status: Disconnected")?;

    choose_tray_item(&mut app, "Connect")?;
    app.wait_for_within("Status: Error", Duration::from_secs(15))?;
    app.wait_for("Use Proxy")?;
    app.wait_for("Install / Update Helper")?;
    let texts = app.screen().texts();
    assert!(
        texts
            .iter()
            .any(|text| text.contains("corsax-netd is not running")),
        "netd error detail is not visible: {texts:?}"
    );
    assert!(!app.screen().enabled("role:button[Use Proxy]")?);
    assert!(
        app.screen()
            .enabled("role:button[Install / Update Helper]")?,
        "installing the helper must stay available under a CLI mode lock"
    );
    assert!(
        texts.iter().any(|text| text.contains("TUN (CLI)")),
        "CLI mode lock is not visible: {texts:?}"
    );
    Ok(())
}

#[test]
fn cli_overrides_are_visible_and_locked() -> Result<(), String> {
    let temp = TestDir::new();
    let override_path = temp.path().join("override-plugin");
    let mut options = corsax::StartupOptions::default();
    options.plugin_path = Some(override_path.clone());
    options.plugin_override = Some(override_path);
    options.mode = corsax::RouteMode::Tun;
    options.mode_override = Some(corsax::RouteMode::Tun);
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("Status: Disconnected")?;

    assert!(!app.screen().enabled("role:radio[TUN (CLI)]")?);
    let texts = app.screen().texts();
    assert!(
        texts
            .iter()
            .any(|text| text.contains("override-plugin (CLI)")),
        "plugin override label is missing: {texts:?}"
    );
    assert!(
        texts.iter().any(|text| text.contains("TUN (CLI)")),
        "mode override label is missing: {texts:?}"
    );
    Ok(())
}

#[test]
fn explicit_path_without_discovery_match_keeps_identity() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({ "start_config_file": "start-config.json" }));
    let temp = TestDir::new();
    let discovery = temp.path().join("discovery");
    write_manifest(&discovery, "discovered", "io.example.discovered");
    let manifest: serde_json::Value = serde_json::from_slice(
        &fs::read(fixture.path().join("manifest.json")).expect("read explicit manifest"),
    )
    .expect("parse explicit manifest");
    let explicit_id = manifest["id"].as_str().expect("manifest id").to_owned();
    let state_path = temp.path().join("state.json");
    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(discovery);
    options.plugin_path = Some(fixture.path().to_path_buf());
    options.selected_plugin_id = Some("io.example.unrelated".to_owned());
    options.state_path = Some(state_path.clone());

    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("Status: Disconnected")?;
    let texts = app.screen().texts();
    assert!(
        texts
            .iter()
            .any(|text| text.contains(&fixture.path().display().to_string())),
        "explicit path label is missing: {texts:?}"
    );
    assert!(
        !texts.iter().any(|text| text.contains("No plugins found")),
        "an explicit path must not be shown as an empty discovery result: {texts:?}"
    );
    assert!(
        !texts
            .iter()
            .any(|text| text.contains("io.example.discovered")),
        "an unrelated discovered plugin must not replace the explicit identity: {texts:?}"
    );

    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    let persisted = corsax::load_state(&state_path);
    assert_eq!(persisted.selected_plugin_id(), Some(explicit_id.as_str()));
    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}

#[test]
fn explicit_path_with_empty_discovery_is_not_an_empty_state() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let temp = TestDir::new();
    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(temp.path().join("missing-discovery"));
    options.plugin_path = Some(fixture.path().to_path_buf());
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("Status: Disconnected")?;
    let texts = app.screen().texts();
    assert!(
        texts
            .iter()
            .any(|text| text.contains(&fixture.path().display().to_string())),
        "explicit path label is missing: {texts:?}"
    );
    assert!(
        !texts.iter().any(|text| text.contains("No plugins found")),
        "an explicit path must not be shown as an empty discovery result: {texts:?}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn explicit_mode_override_drives_store_and_worker() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let temp = TestDir::new();
    let socket_path = temp.path().join("missing-netd.sock");
    let mut app = start_tun_with_socket(&fixture, socket_path, Some(corsax::RouteMode::ProxyOnly))?;
    app.wait_for("Status: Disconnected")?;
    app.wait_for("Proxy (CLI)")?;
    assert!(!app.screen().enabled("role:radio[TUN]")?);

    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}

#[test]
fn startup_debug_marks_unsafe_selected_id() {
    let mut options = corsax::StartupOptions::default();
    options.selected_plugin_id = Some("bad:id".to_owned());
    let debug = format!("{options:?}");
    assert!(!debug.contains("bad:id"), "unsafe id leaked: {debug}");
    assert!(
        debug.contains("<invalid>"),
        "invalid id was not marked: {debug}"
    );
}

fn plugin_id(fixture: &PluginFixture) -> String {
    let manifest: serde_json::Value = serde_json::from_slice(
        &fs::read(fixture.path().join("manifest.json")).expect("read fixture manifest"),
    )
    .expect("parse fixture manifest");
    manifest["id"].as_str().expect("manifest id").to_owned()
}

fn wait_for_text(app: &mut Headless, expected: &str, timeout: Duration) -> Result<(), String> {
    app.wait_until(
        &format!("screen text containing {expected:?}"),
        timeout,
        |screen| screen.texts().iter().any(|text| text.contains(expected)),
    )
}

fn wait_for_button_enabled(
    app: &mut Headless,
    selector: &str,
    timeout: Duration,
) -> Result<(), String> {
    app.wait_until(&format!("{selector} enabled"), timeout, |screen| {
        screen.enabled(selector).unwrap_or(false)
    })
}

fn write_test_executable(path: &Path, contents: &str) {
    // Copy in a child process so concurrent test threads cannot inherit an
    // open write fd and trigger ETXTBSY when the executable is launched.
    let source = path.with_extension("tmp-src");
    fs::write(&source, contents).expect("write test executable source");
    let status = Command::new("cp")
        .arg(&source)
        .arg(path)
        .status()
        .expect("run cp for test executable");
    assert!(status.success(), "copying test executable failed: {status}");
    let _ = fs::remove_file(&source);
    let mut permissions = fs::metadata(path)
        .expect("test executable metadata")
        .permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).expect("chmod test executable");
}

#[cfg(target_os = "linux")]
fn read_recorded_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn install_plugin_picker_installs_and_selects_plugin() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let id = plugin_id(&fixture);
    let temp = TestDir::new();
    let plugins_root = temp.path().join("plugins");
    let state_path = temp.path().join("state.json");
    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(plugins_root.clone());
    options.state_path = Some(state_path.clone());
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("No plugins found")?;
    open_settings_tab(&mut app, "Plugins")?;
    assert!(app.screen().enabled("role:button[Install Plugin]")?);
    assert!(!app.screen().enabled("role:button[Import Config]")?);

    app.on_open_dialog(vec![fixture.path().to_path_buf()])?;
    app.press("role:button[Install Plugin]")?;
    wait_for_text(
        &mut app,
        &format!("Installed plugin {id}"),
        Duration::from_secs(5),
    )?;

    let destination = plugins_root.join(&id);
    assert!(
        destination.join("manifest.json").is_file(),
        "installed manifest is missing"
    );
    let entrypoint = destination.join("bin/dummy_plugin");
    assert!(entrypoint.is_file(), "installed entrypoint is missing");
    assert!(
        fs::metadata(&entrypoint)
            .expect("entrypoint metadata")
            .permissions()
            .mode()
            & 0o111
            != 0,
        "installed entrypoint must stay executable"
    );

    assert!(app.screen().enabled("role:combobox[Plugin]")?);
    let texts = app.screen().texts();
    assert!(
        texts.iter().any(|text| text.contains(&id)),
        "installed plugin is not selected in the picker: {texts:?}"
    );
    wait_for_state(
        &state_path,
        &corsax::PersistedState::new(Some(id.clone()), corsax::RouteMode::ProxyOnly),
    )?;

    let requests = app.screen().file_requests();
    assert!(
        requests.iter().any(|request| matches!(
            request,
            FileRequest::OpenDialog(dialog)
                if dialog.kind == OpenDialogKind::Folders
                    && !dialog.multiple
                    && dialog.title.as_deref() == Some("Install plugin folder")
                    && dialog.button_label.as_deref() == Some("Install")
        )),
        "unexpected file dialog requests: {requests:?}"
    );

    app.press("role:button[Main]")?;
    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}

#[test]
fn updating_plugin_preserves_existing_config_and_copies_new_files() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let id = plugin_id(&fixture);
    let temp = TestDir::new();
    let plugins_root = temp.path().join("plugins");
    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(plugins_root.clone());
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("No plugins found")?;
    open_settings_tab(&mut app, "Plugins")?;
    app.on_open_dialog(vec![fixture.path().to_path_buf()])?;
    app.press("role:button[Install Plugin]")?;
    wait_for_text(
        &mut app,
        &format!("Installed plugin {id}"),
        Duration::from_secs(5),
    )?;

    let destination = plugins_root.join(&id);
    let config_bytes = b"{\"keep\":\"yes\"}";
    fs::write(destination.join("config.json"), config_bytes).expect("write existing config");

    fs::write(fixture.path().join("extra.txt"), b"updated").expect("write new source file");
    let manifest_path = fixture.path().join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read source manifest"))
            .expect("parse source manifest");
    manifest["version"] = json!("0.2.0");
    fs::write(
        &manifest_path,
        serde_json::to_vec(&manifest).expect("serialize updated manifest"),
    )
    .expect("write updated manifest");

    wait_for_button_enabled(
        &mut app,
        "role:button[Install Plugin]",
        Duration::from_secs(5),
    )?;
    app.on_open_dialog(vec![fixture.path().to_path_buf()])?;
    app.press("role:button[Install Plugin]")?;
    wait_for_text(
        &mut app,
        &format!("Updated plugin {id}"),
        Duration::from_secs(5),
    )?;

    assert_eq!(
        fs::read(destination.join("config.json")).expect("read preserved config"),
        config_bytes,
        "updating a plugin must keep its existing config bytes"
    );
    assert_eq!(
        fs::read(destination.join("extra.txt")).expect("read updated file"),
        b"updated"
    );
    let installed_manifest: serde_json::Value = serde_json::from_slice(
        &fs::read(destination.join("manifest.json")).expect("read installed manifest"),
    )
    .expect("parse installed manifest");
    assert_eq!(installed_manifest["version"], json!("0.2.0"));
    Ok(())
}

#[test]
fn import_config_picker_writes_config_and_next_connect_uses_it() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({ "start_config_file": "start-config.json" }));
    let id = plugin_id(&fixture);
    let temp = TestDir::new();
    let plugins_root = temp.path().join("plugins");
    let installed = corsax::install_plugin(fixture.path(), &plugins_root).expect("install fixture");
    assert_eq!(installed.id, id);

    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(plugins_root.clone());
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("Status: Disconnected")?;
    app.wait_for(&id)?;
    open_settings_tab(&mut app, "Plugins")?;
    assert!(app.screen().enabled("role:button[Import Config]")?);

    let json_path = temp.path().join("import-config.json");
    let config_bytes = b"{\"secret\":\"hunter2\"}";
    fs::write(&json_path, config_bytes).expect("write import config");
    app.on_open_dialog(vec![json_path])?;
    app.press("role:button[Import Config]")?;
    wait_for_text(
        &mut app,
        &format!("Config imported for {id}"),
        Duration::from_secs(5),
    )?;

    let destination = plugins_root.join(&id);
    let target = destination.join("config.json");
    assert_eq!(
        fs::read(&target).expect("read imported config"),
        config_bytes,
        "import must preserve the exact config bytes"
    );
    assert_eq!(
        fs::metadata(&target)
            .expect("imported config metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "imported config must be user-only"
    );
    for text in app.screen().texts() {
        assert!(
            !text.contains("hunter2"),
            "config contents leaked into the UI: {text}"
        );
    }

    let requests = app.screen().file_requests();
    assert!(
        requests.iter().any(|request| matches!(
            request,
            FileRequest::OpenDialog(dialog)
                if dialog.kind == OpenDialogKind::Files
                    && !dialog.multiple
                    && dialog.title.as_deref() == Some("Import plugin config")
                    && dialog.button_label.as_deref() == Some("Import")
                    && dialog.filters.iter().any(|filter| {
                        filter.name == "JSON" && filter.extensions == ["json"]
                    })
        )),
        "unexpected file dialog requests: {requests:?}"
    );

    app.press("role:button[Main]")?;
    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Connected", Duration::from_secs(15))?;
    let received: serde_json::Value = serde_json::from_slice(
        &fs::read(destination.join("start-config.json")).expect("read captured start config"),
    )
    .expect("parse captured start config");
    assert_eq!(received, json!({ "secret": "hunter2" }));
    app.press("role:button[Disconnect]")?;
    app.wait_for_within("Status: Disconnected", Duration::from_secs(8))?;
    Ok(())
}

#[test]
fn import_config_rejects_invalid_json_without_leaking_contents() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let id = plugin_id(&fixture);
    let temp = TestDir::new();
    let plugins_root = temp.path().join("plugins");
    let _ = corsax::install_plugin(fixture.path(), &plugins_root).expect("install fixture");
    let destination = plugins_root.join(&id);
    let target = destination.join("config.json");
    fs::write(&target, b"{\"keep\":\"yes\"}").expect("write existing config");

    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(plugins_root.clone());
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("Status: Disconnected")?;
    open_settings_tab(&mut app, "Plugins")?;

    let bad_json = temp.path().join("bad.json");
    fs::write(&bad_json, b"{\"secret\":\"hunter2\"").expect("write invalid config");
    app.on_open_dialog(vec![bad_json])?;
    app.press("role:button[Import Config]")?;
    wait_for_text(&mut app, "Config import failed", Duration::from_secs(5))?;
    let texts = app.screen().texts();
    assert!(
        texts.iter().any(|text| text.contains("invalid JSON")),
        "invalid JSON error detail is missing: {texts:?}"
    );
    assert!(
        texts.iter().all(|text| !text.contains("hunter2")),
        "config contents leaked into an error notice: {texts:?}"
    );
    assert_eq!(
        fs::read(&target).expect("read unchanged config"),
        b"{\"keep\":\"yes\"}",
        "a failed import must leave the existing config untouched"
    );
    wait_for_button_enabled(
        &mut app,
        "role:button[Import Config]",
        Duration::from_secs(5),
    )?;
    Ok(())
}

#[test]
fn management_buttons_respect_root_selection_and_cli_override() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let temp = TestDir::new();
    {
        let mut options = corsax::StartupOptions::default();
        options.plugin_path = Some(fixture.path().to_path_buf());
        options.plugin_override = Some(fixture.path().to_path_buf());
        let mut app = start_with_root(corsax::root_with_startup(options))?;
        app.wait_for("Status: Disconnected")?;
        open_settings_tab(&mut app, "Plugins")?;
        assert!(
            !app.screen().enabled("role:button[Install Plugin]")?,
            "Install Plugin needs a managed plugins root"
        );
        assert!(
            !app.screen().enabled("role:button[Import Config]")?,
            "Import Config needs a managed plugins root"
        );
    }
    {
        let plugins_root = temp.path().join("plugins");
        let mut options = corsax::StartupOptions::default();
        options.discovery_root = Some(plugins_root);
        options.plugin_path = Some(fixture.path().to_path_buf());
        options.plugin_override = Some(fixture.path().to_path_buf());
        let mut app = start_with_root(corsax::root_with_startup(options))?;
        app.wait_for("Status: Disconnected")?;
        open_settings_tab(&mut app, "Plugins")?;
        assert!(app.screen().enabled("role:button[Install Plugin]")?);
        assert!(
            !app.screen().enabled("role:button[Import Config]")?,
            "Import Config must be locked by the CLI plugin override"
        );
    }
    {
        let empty_root = temp.path().join("empty-plugins");
        let mut options = corsax::StartupOptions::default();
        options.discovery_root = Some(empty_root);
        let mut app = start_with_root(corsax::root_with_startup(options))?;
        app.wait_for("No plugins found")?;
        open_settings_tab(&mut app, "Plugins")?;
        assert!(app.screen().enabled("role:button[Install Plugin]")?);
        assert!(
            !app.screen().enabled("role:button[Import Config]")?,
            "Import Config needs a selected installed plugin"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn helper_startup_options(
    fixture: &PluginFixture,
    socket_path: PathBuf,
    mode: corsax::RouteMode,
    mode_override: Option<corsax::RouteMode>,
    pkexec_program: Option<PathBuf>,
    helper_binary: Option<PathBuf>,
) -> corsax::StartupOptions {
    let mut options = corsax::StartupOptions::default();
    options.plugin_path = Some(fixture.path().to_path_buf());
    options.plugin_override = Some(fixture.path().to_path_buf());
    options.mode = mode;
    options.mode_override = mode_override;
    options.netd_socket = Some(socket_path);
    options.pkexec_program = pkexec_program;
    options.helper_binary = helper_binary;
    options.helper_user = Some("corsax-test-user".to_owned());
    options
}

#[cfg(target_os = "linux")]
fn write_fake_pkexec(dir: &Path, name: &str, behavior: &str) -> PathBuf {
    let path = dir.join(name);
    let body = format!(
        "#!/bin/sh\n\
         set -eu\n\
         record_dir=\"${{0%/*}}\"\n\
         printf '%s\\n' \"$0\" > \"$record_dir/program.txt\"\n\
         printf '%s\\n' \"$1\" \"$2\" \"$3\" \"$4\" \"$5\" > \"$record_dir/args.txt\"\n\
         {behavior}\n\
         printf 'completed\\n' > \"$record_dir/completed.txt\"\n"
    );
    write_test_executable(&path, &body);
    path
}

#[cfg(target_os = "linux")]
#[test]
fn helper_install_button_installs_helper_and_resets_stale_netd_error() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let temp = TestDir::new();
    let socket_path = temp.path().join("missing-netd.sock");
    let fake_pkexec = write_fake_pkexec(
        temp.path(),
        "fake-pkexec",
        "echo 'CORSAX_RELOGIN_REQUIRED=1'",
    );
    let dummy_netd = temp.path().join("dummy-corsax-netd");
    write_test_executable(&dummy_netd, "#!/bin/sh\nexit 0\n");
    let options = helper_startup_options(
        &fixture,
        socket_path,
        corsax::RouteMode::Tun,
        None,
        Some(fake_pkexec.clone()),
        Some(dummy_netd),
    );
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("Status: Disconnected")?;

    app.wait_for("Install / Update Helper")?;
    assert!(
        app.screen()
            .enabled("role:button[Install / Update Helper]")?
    );
    let texts = app.screen().texts();
    assert!(
        !texts
            .iter()
            .any(|text| text.contains("corsax-netd is not running")),
        "netd error should not be shown before connecting: {texts:?}"
    );

    app.press("role:button[Connect]")?;
    app.wait_for_within("Status: Error", Duration::from_secs(15))?;
    app.wait_for("Use Proxy")?;
    assert!(app.screen().enabled("role:button[Use Proxy]")?);
    assert!(
        app.screen()
            .enabled("role:button[Install / Update Helper]")?
    );

    app.press("role:button[Install / Update Helper]")?;
    wait_for_text(
        &mut app,
        "Log out and back in once",
        Duration::from_secs(10),
    )?;
    app.wait_for("Status: Disconnected")?;
    let texts = app.screen().texts();
    assert!(
        !texts
            .iter()
            .any(|text| text.contains("corsax-netd is not running")),
        "stale netd error lingered after helper install: {texts:?}"
    );
    assert!(
        app.screen()
            .enabled("role:button[Install / Update Helper]")?
    );

    let args = read_recorded_lines(&temp.path().join("args.txt"));
    assert_eq!(args.len(), 5, "unexpected pkexec argv: {args:?}");
    assert_eq!(args[0], "/bin/sh");
    assert_eq!(
        args[2], "corsax-test-user",
        "helper user override was not passed"
    );
    let script_path = PathBuf::from(&args[1]);
    let binary_path = PathBuf::from(&args[3]);
    let unit_path = PathBuf::from(&args[4]);
    assert_eq!(
        script_path.file_name().and_then(|name| name.to_str()),
        Some("install-helper.sh")
    );
    assert_eq!(
        binary_path.file_name().and_then(|name| name.to_str()),
        Some("corsax-netd")
    );
    assert_eq!(
        unit_path.file_name().and_then(|name| name.to_str()),
        Some("corsax-netd.service")
    );
    let staging = script_path.parent().expect("script has staging parent");
    assert_eq!(binary_path.parent(), Some(staging));
    assert_eq!(unit_path.parent(), Some(staging));
    assert!(
        staging
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(&format!("corsax-helper-{}-", std::process::id()))),
        "unexpected staging directory: {}",
        staging.display()
    );
    assert!(
        !staging.exists(),
        "staging directory must be cleaned up: {}",
        staging.display()
    );
    assert_eq!(
        read_trimmed(&temp.path().join("program.txt")),
        fake_pkexec.display().to_string(),
        "the fake pkexec override must be used instead of the system pkexec"
    );
    assert_eq!(
        read_trimmed(&temp.path().join("completed.txt")),
        "completed",
        "the fake pkexec script must run to completion"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn helper_install_failure_shows_error_notice_and_clears_busy() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let temp = TestDir::new();
    let socket_path = temp.path().join("missing-netd.sock");
    let fake_pkexec = write_fake_pkexec(temp.path(), "fake-pkexec-cancel", "exit 126");
    let dummy_netd = temp.path().join("dummy-corsax-netd");
    write_test_executable(&dummy_netd, "#!/bin/sh\nexit 0\n");
    let options = helper_startup_options(
        &fixture,
        socket_path,
        corsax::RouteMode::Tun,
        None,
        Some(fake_pkexec),
        Some(dummy_netd),
    );
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("Status: Disconnected")?;
    app.wait_for("Install / Update Helper")?;

    app.press("role:button[Install / Update Helper]")?;
    wait_for_text(&mut app, "cancelled", Duration::from_secs(10))?;
    let texts = app.screen().texts();
    assert!(
        texts
            .iter()
            .any(|text| text.contains("denied") || text.contains("cancelled")),
        "cancellation error notice is missing: {texts:?}"
    );
    app.wait_for("Status: Disconnected")?;
    wait_for_button_enabled(
        &mut app,
        "role:button[Install / Update Helper]",
        Duration::from_secs(5),
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn helper_button_hidden_outside_tun_or_when_socket_exists() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let temp = TestDir::new();
    {
        let missing = temp.path().join("missing.sock");
        let options = helper_startup_options(
            &fixture,
            missing,
            corsax::RouteMode::ProxyOnly,
            None,
            None,
            None,
        );
        let mut app = start_with_root(corsax::root_with_startup(options))?;
        app.wait_for("Status: Disconnected")?;
        assert!(
            !app.screen()
                .texts()
                .iter()
                .any(|text| text.contains("Install / Update Helper")),
            "helper action must be hidden in Proxy mode"
        );
    }
    {
        let existing = temp.path().join("existing.sock");
        fs::write(&existing, b"").expect("create placeholder netd socket path");
        let options =
            helper_startup_options(&fixture, existing, corsax::RouteMode::Tun, None, None, None);
        let mut app = start_with_root(corsax::root_with_startup(options))?;
        app.wait_for("Status: Disconnected")?;
        assert!(
            !app.screen()
                .texts()
                .iter()
                .any(|text| text.contains("Install / Update Helper")),
            "helper action must be hidden when the netd socket path exists"
        );
    }
    Ok(())
}

#[test]
fn about_page_shows_identity_runtime_plugins_and_resources() -> Result<(), String> {
    let (_temp, mut app) = start_empty_drawer_app()?;
    app.wait_for("role:button[Settings]")?;
    app.press("role:button[Settings]")?;
    app.press("role:tab[General]")?;
    app.press("role:button[About]")?;
    app.wait_for("Modular proxy & tunnel client")?;
    app.wait_for("RUNTIME PLUGINS")?;
    app.wait_for("No plugins installed")?;
    app.wait_for("corsax-netd")?;
    app.wait_for("Source Repository")?;
    app.press("role:button[Back to Settings]")?;
    app.wait_for("Start minimized")?;
    Ok(())
}

#[test]
fn about_page_lists_selected_plugin_with_active_state() -> Result<(), String> {
    let fixture = PluginFixture::dummy(json!({}));
    let temp = TestDir::new();
    let plugins_root = temp.path().join("plugins");
    let installed = corsax::install_plugin(fixture.path(), &plugins_root)?;
    let mut options = corsax::StartupOptions::default();
    options.discovery_root = Some(plugins_root);
    options.selected_plugin_id = Some(installed.id);
    options.state_path = Some(temp.path().join("state.json"));
    let mut app = start_with_root(corsax::root_with_startup(options))?;
    app.wait_for("role:button[Settings]")?;
    app.press("role:button[Settings]")?;
    app.press("role:tab[General]")?;
    app.press("role:button[About]")?;
    app.wait_for("Dummy Plugin")?;
    app.wait_for("Active plugin")?;
    app.wait_for("v0.1.0")?;
    Ok(())
}
