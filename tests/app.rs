//! Headless UI tests for the Corsax shell. The default headless
//! environment is not a desktop OS, so the root picks the mock backend:
//! no plugin processes, sockets, or netd are touched.

use nsh_engine::{EngineConfig, Root};
use nsh_testing::{Headless, MemoryStorage};

fn start() -> Headless {
    let mut app = Headless::start(EngineConfig::new(Root::of::<nsh_app_corsax::App>())).unwrap();
    // Presses search the current screen; wait for the first frame first.
    app.wait_for("Disconnected").unwrap();
    app
}

#[test]
fn power_connects_and_disconnects() -> Result<(), String> {
    let mut app = start();
    app.wait_for("Disconnected")?;
    app.press("label:Power")?;
    app.wait_for("Connected")?;
    // Exit IP reaches the top bar; the hero shows live mock speeds.
    assert!(
        app.screen()
            .texts()
            .iter()
            .any(|text| text.contains("203.0.113.7"))
    );
    assert!(app.screen().texts().iter().any(|text| text.contains("RX")));
    // The mock ticker lands on a deterministic rate and proxy address.
    app.wait_for("976.6 KiB/s")?;
    assert!(
        app.screen()
            .texts()
            .iter()
            .any(|text| text.contains("Proxy 127.0.0.1:1080")),
        "proxy line should show: {:?}",
        app.screen().texts()
    );
    app.press("label:Power")?;
    app.wait_for("Disconnected")?;
    Ok(())
}

#[test]
fn theme_cycle_radius_and_appearance_controls() -> Result<(), String> {
    let mut app = start();
    app.wait_for("Twilight · Exit —")?;
    app.press("label:Cycle theme")?;
    app.wait_for("Catppuccin Mocha · Exit —")?;
    app.press("label:Toggle appearance")?;

    app.press("label:Settings")?;
    app.wait_for("Corner radius")?;
    // The appearance select trigger now reads Light after the toggle.
    app.wait_for("Light")?;
    app.press("label:Radius larger")?;
    app.wait_for("10 pt")?;
    app.press("label:Radius smaller")?;
    app.wait_for("8 pt")?;
    // Flip the LAN switch and prove its checked state moved.
    app.press("label:Share on LAN")?;
    let state = app.screen().accessibility_state("label:Share on LAN")?;
    assert_eq!(state.checked, Some(nsh_core::Checked::True));
    // Drive the preset through its Select popup, not only the cycle button.
    app.press("label:Theme preset")?;
    app.press("Nord")?;
    app.wait_for("Nord · Exit —")?;
    Ok(())
}

#[test]
fn mode_switching_then_connect_in_tun_mode() -> Result<(), String> {
    let mut app = start();
    app.wait_for("Disconnected")?;
    app.press("System proxy")?;
    app.press("TUN")?;
    app.press("label:Power")?;
    app.wait_for("Connected")?;
    // The mock logs the mode it was handed, proving the dock selection
    // (not some default) is what connect received.
    app.press("Logs")?;
    app.wait_for("Info mock — connecting 1 hop(s) via Tun")?;
    Ok(())
}

#[test]
fn plugins_verify_add_and_remove_hops() -> Result<(), String> {
    let mut app = start();
    app.press("Plugins")?;
    app.wait_for("Bundle (.cxp)")?;
    assert_eq!(app.screen().count("text:Bundle (.cxp)")?, 1);

    app.press("Verify")?;
    app.wait_for("text:geph5: Verified (mock)")?;
    // The verified schema drives an editable endpoint field.
    app.wait_for("endpoint *")?;

    app.press("Add hop")?;
    app.wait_for("text:Bundle (.cxp)")?;
    assert_eq!(app.screen().count("text:Bundle (.cxp)")?, 2);

    // The added unnamed hop's sheet Remove, found by its accessible
    // name inside the Plugins sheet (the strip carries the same name
    // behind the sheet, hence the scope).
    app.press("label:Plugins >> label:Remove hop (2)")?;
    assert_eq!(
        app.screen().count("text:Bundle (.cxp)")?,
        1,
        "removing the added hop restores the original count: {:?}",
        app.screen().texts()
    );

    // Removing the only remaining hop empties the chain.
    app.press("label:Plugins >> label:Remove hop geph5 (1)")?;
    app.wait_for("No hops yet")?;
    assert_eq!(app.screen().count("text:Bundle (.cxp)")?, 0);
    Ok(())
}

#[test]
fn hop_strip_remove_button_removes_a_chip() -> Result<(), String> {
    let mut app = start();
    // The seeded hop's chip carries its own remove button on the main
    // screen; the closed plugins sheet contributes none. Names carry
    // the 1-based chain position, so same-label hops differ.
    assert_eq!(app.screen().count("label:Remove hop geph5 (1)")?, 1);

    // The strip's add button appends a hop and opens the sheet; close
    // the sheet so the strip buttons are the ones on screen. The sheet
    // keeps its content mounted while it animates out, so wait for that
    // content to leave before counting.
    app.press("label:Add a hop")?;
    app.wait_for("Bundle (.cxp)")?;
    app.press("label:Close")?;
    app.wait_for_gone("Bundle (.cxp)", std::time::Duration::from_secs(2))?;
    app.wait_for("label:Remove hop (2)")?;
    assert_eq!(app.screen().count("label:Remove hop (2)")?, 1);
    assert_eq!(app.screen().count("label:Remove hop geph5 (1)")?, 1);

    // Remove the added (unnamed) chip in place; the geph5 chip stays.
    app.press("label:Remove hop (2)")?;
    app.wait_until(
        "added chip gone",
        std::time::Duration::from_secs(2),
        |screen| screen.count("label:Remove hop (2)").unwrap_or(99) == 0,
    )?;
    assert_eq!(app.screen().count("label:Remove hop geph5 (1)")?, 1);

    // Grow to three hops and remove the middle chip from the strip:
    // the old third hop renumbers to position (2).
    app.press("label:Add a hop")?;
    app.wait_for("Bundle (.cxp)")?;
    app.press("Add hop")?;
    app.press("label:Close")?;
    app.wait_for_gone("Bundle (.cxp)", std::time::Duration::from_secs(2))?;
    app.wait_for("label:Remove hop (3)")?;
    assert_eq!(app.screen().count("label:Remove hop (2)")?, 1);
    app.press("label:Remove hop (2)")?;
    app.wait_until(
        "middle chip removed and third renumbered",
        std::time::Duration::from_secs(2),
        |screen| {
            screen.count("label:Remove hop (3)").unwrap_or(99) == 0
                && screen.count("label:Remove hop (2)").unwrap_or(0) == 1
        },
    )?;
    assert_eq!(app.screen().count("label:Remove hop geph5 (1)")?, 1);
    Ok(())
}

#[test]
fn removing_a_hop_persists_the_remaining_chain() -> Result<(), String> {
    let storage = MemoryStorage::new([]);
    let mut config = EngineConfig::new(Root::of::<nsh_app_corsax::App>());
    config.storage = Some(storage.clone());
    let mut app = Headless::start(config).unwrap();
    app.wait_for("Disconnected")?;

    app.press("Plugins")?;
    app.wait_for("Bundle (.cxp)")?;
    app.press("Add hop")?;
    let stored = storage.clone();
    app.wait_until(
        "two hops stored",
        std::time::Duration::from_secs(2),
        move |_screen| stored_hop_ids(&stored) == vec![1, 2],
    )?;

    app.press("label:Plugins >> label:Remove hop (2)")?;
    let stored = storage.clone();
    app.wait_until(
        "one hop stored after removal",
        std::time::Duration::from_secs(2),
        move |_screen| stored_hop_ids(&stored) == vec![1],
    )?;
    assert_eq!(stored_hop_ids(&storage), vec![1], "seeded hop survives");
    Ok(())
}

/// Hop ids in the persisted `corsax.hops.v1` JSON, in chain order.
fn stored_hop_ids(storage: &MemoryStorage) -> Vec<u64> {
    let entries = storage.entries();
    let Some(json) = entries.get("corsax.hops.v1") else {
        return Vec::new();
    };
    serde_json::from_str::<serde_json::Value>(json)
        .ok()
        .and_then(|value| value.as_array().cloned())
        .map_or_default(|hops| hops.iter().filter_map(|hop| hop["id"].as_u64()).collect())
}

#[test]
fn logs_filter_and_clear() -> Result<(), String> {
    let mut app = start();
    app.press("Logs")?;
    app.wait_for("Info ui — Corsax shell ready (Mock backend)")?;
    app.wait_until(
        "filter input",
        std::time::Duration::from_secs(2),
        |screen| {
            screen.count("text:Filter logs").unwrap_or(0) == 1
                && screen.enabled("text:Filter logs").unwrap_or(false)
        },
    )?;

    app.type_text("text:Filter logs", "nomatchxyz")?;
    app.wait_for_gone(
        "Info ui — Corsax shell ready (Mock backend)",
        std::time::Duration::from_secs(2),
    )?;

    // The input now holds the filter text, so its placeholder no longer matches.
    app.clear("text:nomatchxyz")?;
    app.wait_for("Info ui — Corsax shell ready (Mock backend)")?;

    app.press("Clear logs")?;
    app.wait_for("No log lines yet.")?;
    Ok(())
}

#[test]
fn diag_sheet_runs_mock_probes() -> Result<(), String> {
    let mut app = start();
    app.press("Diag")?;
    app.wait_for("Run diagnostics")?;
    app.press("Run diagnostics")?;
    app.wait_for("Exit IP: 203.0.113.7 (12 ms, mock)")?;
    app.wait_for("DNS: pass — example.com resolved to 93.184.215.14 (8 ms, mock)")?;
    Ok(())
}

#[test]
fn connect_without_hops_shows_the_error() -> Result<(), String> {
    let mut app = start();
    app.press("Plugins")?;
    app.wait_for("Bundle (.cxp)")?;
    app.press("label:Plugins >> label:Remove hop geph5 (1)")?;
    app.wait_for("No hops yet")?;
    app.press("label:Close")?;
    app.press("label:Power")?;
    app.wait_for("Error")?;
    assert!(
        app.screen()
            .texts()
            .iter()
            .any(|text| text.contains("add at least one hop")),
        "error text should name the fix: {:?}",
        app.screen().texts()
    );
    Ok(())
}

#[test]
fn persisted_settings_seed_the_theme() -> Result<(), String> {
    let settings = r#"{"theme_id":"dracula","appearance":"dark","radius":8.0,"listen_port":"0","lan_share":false,"lan_port":"0","netd_socket":"/run/corsax/netd.sock","tun_name":"","tun_cidr":"10.200.0.1/24","fwmark":"0xCA05","bypass_cidrs":"","dns_mode":"system","dns_servers":"","dns_endpoint":"","dns_enable_ipv6":true}"#;
    let mut config = EngineConfig::new(Root::of::<nsh_app_corsax::App>());
    config.storage = Some(MemoryStorage::new([(
        "corsax.settings.v1".to_owned(),
        settings.to_owned(),
    )]));
    let mut app = Headless::start(config).unwrap();
    app.wait_for("Dracula · Exit —")?;
    Ok(())
}

/// The persisted `corsax.settings.v1` JSON, once the app has written it.
fn stored_settings(storage: &MemoryStorage) -> Option<serde_json::Value> {
    storage
        .entries()
        .get("corsax.settings.v1")
        .and_then(|json| serde_json::from_str(json).ok())
}

#[test]
fn dns_edits_persist_and_seed_a_new_session() -> Result<(), String> {
    let storage = MemoryStorage::new([]);
    let mut config = EngineConfig::new(Root::of::<nsh_app_corsax::App>());
    config.storage = Some(storage.clone());
    let mut app = Headless::start(config).unwrap();
    app.wait_for("Disconnected")?;
    app.press("label:Settings")?;
    app.wait_for("DNS mode")?;

    app.press("label:DNS mode")?;
    app.press("DoH")?;
    app.type_text("text:1.1.1.1, 8.8.8.8", "9.9.9.9, 149.112.112.112")?;
    app.type_text(
        "text:https://dns.example/dns-query",
        "https://dns.quad9.net/dns-query",
    )?;
    app.press("label:Enable IPv6 resolvers")?;

    let stored = storage.clone();
    app.wait_until(
        "DNS edits persisted",
        std::time::Duration::from_secs(2),
        move |_screen| {
            stored_settings(&stored).is_some_and(|settings| {
                settings["dns_mode"] == "doh"
                    && settings["dns_servers"] == "9.9.9.9, 149.112.112.112"
                    && settings["dns_endpoint"] == "https://dns.quad9.net/dns-query"
                    && settings["dns_enable_ipv6"] == false
            })
        },
    )?;
    drop(app);

    // A fresh app over the same storage seeds every DNS field from disk.
    let mut config = EngineConfig::new(Root::of::<nsh_app_corsax::App>());
    config.storage = Some(storage);
    let mut app = Headless::start(config).unwrap();
    app.wait_for("Disconnected")?;
    app.press("label:Settings")?;
    app.wait_for("text:9.9.9.9, 149.112.112.112")?;
    app.wait_for("text:https://dns.quad9.net/dns-query")?;
    app.wait_for("DoH")?;
    assert_eq!(
        app.screen()
            .accessibility_state("label:Enable IPv6 resolvers")?
            .checked,
        Some(nsh_core::Checked::False),
        "IPv6 switch should restore its persisted off state"
    );
    Ok(())
}

#[test]
fn reset_dns_button_restores_defaults_and_persists() -> Result<(), String> {
    let settings = r#"{"theme_id":"dracula","appearance":"light","radius":10.0,"listen_port":"1081","lan_share":true,"lan_port":"1082","netd_socket":"/tmp/custom-netd.sock","tun_name":"utun9","tun_cidr":"10.201.0.1/24","fwmark":"0xCA06","bypass_cidrs":"203.0.113.0/24","dns_mode":"doh","dns_servers":"9.9.9.9","dns_endpoint":"https://dns.quad9.net/dns-query","dns_enable_ipv6":false}"#;
    let storage = MemoryStorage::new([("corsax.settings.v1".to_owned(), settings.to_owned())]);
    let mut config = EngineConfig::new(Root::of::<nsh_app_corsax::App>());
    config.storage = Some(storage.clone());
    let mut app = Headless::start(config).unwrap();
    app.wait_for("Dracula · Exit —")?;
    app.press("label:Settings")?;
    app.wait_for("text:9.9.9.9")?;
    app.press("Reset DNS")?;

    let stored = storage.clone();
    app.wait_until(
        "DNS defaults persisted",
        std::time::Duration::from_secs(2),
        move |_screen| {
            stored_settings(&stored).is_some_and(|settings| {
                settings["dns_mode"] == "system"
                    && settings["dns_servers"] == ""
                    && settings["dns_endpoint"] == ""
                    && settings["dns_enable_ipv6"] == true
            })
        },
    )?;
    let persisted = stored_settings(&storage).expect("settings persisted");
    assert_eq!(persisted["theme_id"], "dracula");
    assert_eq!(persisted["appearance"], "light");
    assert_eq!(persisted["listen_port"], "1081");
    assert_eq!(persisted["lan_share"], true);
    assert_eq!(persisted["tun_name"], "utun9");
    assert_eq!(persisted["bypass_cidrs"], "203.0.113.0/24");

    app.wait_for("System")?;
    app.wait_for("text:1.1.1.1, 8.8.8.8")?;
    assert_eq!(
        app.screen().input_text("text:1.1.1.1, 8.8.8.8"),
        Ok(Some("")),
        "DNS servers reset to the empty placeholder state"
    );
    assert_eq!(
        app.screen()
            .input_text("text:https://dns.example/dns-query"),
        Ok(Some("")),
        "DNS endpoint reset to the empty placeholder state"
    );
    assert_eq!(
        app.screen()
            .accessibility_state("label:Enable IPv6 resolvers")?
            .checked,
        Some(nsh_core::Checked::True),
        "IPv6 switch returns to its default on state"
    );
    Ok(())
}

#[test]
fn system_dns_row_is_unsupported_under_the_mock_backend() -> Result<(), String> {
    // Headless runs the mock backend, so the toggle must render its
    // unsupported note disabled — never reaching systemctl/pkexec.
    let mut app = start();
    app.press("label:Settings")?;
    app.wait_for("System DNS (Always-On)")?;
    app.wait_for("Unsupported")?;
    app.wait_for("text:/Available on Linux with the live backend/")?;
    assert_eq!(
        app.screen()
            .accessibility_state("label:System DNS (Always-On)")?
            .checked,
        Some(nsh_core::Checked::False),
        "unsupported toggle stays off"
    );
    assert!(
        app.screen()
            .accessibility_state("label:System DNS (Always-On)")?
            .disabled,
        "unsupported toggle is disabled"
    );
    Ok(())
}
