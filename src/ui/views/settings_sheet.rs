//! Settings sheet: theme preset, appearance, corner radius, listen/LAN
//! port, netd socket, TUN CIDR/fwmark/bypass CIDRs, the DNS config,
//! and the always-on System DNS service toggle.
//! Every field edits the store directly; the root effect persists and
//! applies them.

use corsax_domain::{DnsMode, TunnelMode};
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::app::settings::AppSettings;
use crate::app::store::{AppStore, SheetKind};
use crate::app::system_dns::SystemDnsState;
use crate::ui::controls::{
    BadgeVariant, badge, bound_field, field, icon_button, secondary_button, section_header,
    select_field, separator, sheet_panel, slider_field, switch_row,
};
use crate::ui::icons::IconKind;

/// One text setting row (label, hint, bound field).
fn text_setting(
    store: AppStore,
    label: &'static str,
    hint: &'static str,
    placeholder: &'static str,
    get: fn(&AppSettings) -> String,
    set: fn(&mut AppSettings, &str),
) -> View {
    field(
        SharedString::from(label),
        hint,
        bound_field(
            placeholder,
            move || store.settings.with(get),
            move |text: &str| store.edit_settings(|s| set(s, text)),
        ),
    )
}

/// The Appearance section: preset, light/dark, and corner radius.
fn appearance_section(store: AppStore) -> View {
    let theme_value = computed(move || {
        Some(SharedString::from(
            store.settings.with(|s| s.theme_id.clone()),
        ))
    });
    let theme_store = store;
    let theme_items = corsax_theme::ThemeRegistry::new()
        .themes()
        .iter()
        .map(|theme| nsh_base::SelectItem::new(theme.id.clone(), theme.name.clone()))
        .collect::<Vec<_>>();

    let appearance_value = computed(move || {
        Some(SharedString::from(
            store.settings.with(|s| s.appearance.clone()),
        ))
    });
    let appearance_store = store;

    let radius = computed(move || store.settings.with(|s| s.radius));
    let radius_store = store;
    let radius_down = store;
    let radius_up = store;

    view()
        .gap_2()
        .child(section_header("Appearance"))
        .child(select_field(
            "Theme preset",
            theme_items,
            theme_value,
            move |next: &Option<SharedString>| {
                if let Some(id) = next {
                    theme_store.set_theme(id.as_str());
                }
            },
        ))
        .child(select_field(
            "Appearance",
            vec![
                nsh_base::SelectItem::new("light", "Light"),
                nsh_base::SelectItem::new("dark", "Dark"),
            ],
            appearance_value,
            move |next: &Option<SharedString>| {
                if let Some(value) = next {
                    appearance_store.set_appearance(value.as_str());
                }
            },
        ))
        .child(slider_field(
            "Corner radius",
            radius,
            f64::from(corsax_theme::MIN_RADIUS),
            f64::from(corsax_theme::MAX_RADIUS),
            1.0,
            move |value| radius_store.set_radius(value),
        ))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    text(move || format!("{:.0} pt", radius_store.settings.with(|s| s.radius)))
                        .text_sm()
                        .tabular_nums()
                        .text_color(move || theme().muted_foreground),
                )
                .child(view().flex_1())
                .child(icon_button(
                    "Radius smaller",
                    IconKind::ChevronDown,
                    move || {
                        radius_down.adjust_radius(-2.0);
                    },
                ))
                .child(icon_button(
                    "Radius larger",
                    IconKind::ChevronUp,
                    move || {
                        radius_up.adjust_radius(2.0);
                    },
                )),
        )
}

/// The Network section: listen/LAN ports and the netd socket.
fn network_section(store: AppStore) -> View {
    let lan_store = store;
    view()
        .gap_2()
        .child(section_header("Network"))
        .child(text_setting(
            store,
            "Listen port",
            "0 asks the OS for an ephemeral loopback port.",
            "0",
            |s| s.listen_port.clone(),
            |s, text| text.clone_into(&mut s.listen_port),
        ))
        .child(
            view()
                .gap_1()
                .child(switch_row(
                    SharedString::from("Share on LAN"),
                    move || lan_store.settings.with(|s| s.lan_share),
                    || false,
                    move |on: bool| {
                        lan_store.edit_settings(|s| s.lan_share = on);
                    },
                ))
                .child(
                    text("Any LAN host can use this proxy without authentication.")
                        .text_sm()
                        .text_color(move || theme().muted_foreground),
                ),
        )
        .child(text_setting(
            store,
            "LAN port",
            "Used when LAN sharing is on.",
            "0",
            |s| s.lan_port.clone(),
            |s, text| text.clone_into(&mut s.lan_port),
        ))
        .child(text_setting(
            store,
            "netd socket",
            "corsax-netd Unix socket (TUN mode).",
            "/run/corsax/netd.sock",
            |s| s.netd_socket.clone(),
            |s, text| text.clone_into(&mut s.netd_socket),
        ))
}

/// The TUN section: interface, CIDR, fwmark, bypass routes.
fn tun_section(store: AppStore) -> View {
    view()
        .gap_2()
        .child(section_header("TUN"))
        .child(
            text("These fields apply in TUN mode.")
                .text_sm()
                .text_color(move || theme().muted_foreground),
        )
        .child(text_setting(
            store,
            "Interface name",
            "Empty keeps the daemon default.",
            "corsax-tun",
            |s| s.tun_name.clone(),
            |s, text| text.clone_into(&mut s.tun_name),
        ))
        .child(text_setting(
            store,
            "TUN CIDR",
            "IPv4 address and prefix, e.g. 10.200.0.1/24.",
            "10.200.0.1/24",
            |s| s.tun_cidr.clone(),
            |s, text| text.clone_into(&mut s.tun_cidr),
        ))
        .child(text_setting(
            store,
            "Fwmark",
            "Decimal or 0x hex; never 0.",
            "0xCA05",
            |s| s.fwmark.clone(),
            |s, text| text.clone_into(&mut s.fwmark),
        ))
        .child(text_setting(
            store,
            "Bypass CIDRs",
            "Comma-separated CIDRs that bypass the TUN.",
            "203.0.113.0/24",
            |s| s.bypass_cidrs.clone(),
            |s, text| text.clone_into(&mut s.bypass_cidrs),
        ))
}

/// The badge meaning for the System DNS state (text always carries the
/// word; color only supports it).
fn system_dns_badge_variant(state: &SystemDnsState) -> BadgeVariant {
    if !state.supported {
        BadgeVariant::Neutral
    } else if state.updating {
        BadgeVariant::Warning
    } else if state.active {
        BadgeVariant::Success
    } else {
        BadgeVariant::Neutral
    }
}

/// The always-on System DNS row: the toggle manages
/// `corsax-netd.service` (switching cleanly with `blocky.service`) and
/// stays disabled with an unsupported note off Linux / on the mock
/// backend. The switch shows the last confirmed state; the badge
/// reports `Updating...` while a query or `pkexec` prompt is in flight.
fn system_dns_row(store: AppStore) -> View {
    let toggle_store = store;
    let badge_store = store;
    let badge_label_store = store;
    let helper_store = store;
    view()
        .gap_1()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(switch_row(
                    SharedString::from("System DNS (Always-On)"),
                    move || toggle_store.system_dns.with(|s| s.active),
                    move || toggle_store.system_dns.with(|s| !s.supported || s.updating),
                    move |on: bool| toggle_store.set_system_dns(on),
                ))
                .child(view().flex_1())
                .child(badge(
                    move || {
                        SharedString::from(
                            badge_label_store
                                .system_dns
                                .with(|s| s.badge_label().to_owned()),
                        )
                    },
                    move || {
                        badge_store
                            .system_dns
                            .with(system_dns_badge_variant)
                    },
                )),
        )
        .child(
            text(move || {
                helper_store.system_dns.with(|s| {
                    if s.supported {
                        SharedString::from(
                            "Starts corsax-netd.service at boot and keeps always-on DNS on 127.0.0.1:53. Turning it on disables blocky.service if present; turning it off restores blocky.service if present.",
                        )
                    } else {
                        SharedString::from(
                            "Available on Linux with the live backend. Install corsax-netd (see the Arch package), then enable it here.",
                        )
                    }
                })
            })
            .text_sm()
            .text_color(move || theme().muted_foreground),
        )
        .child(system_dns_error_line(store))
}

/// The inline System DNS failure line (hidden while there is no error).
fn system_dns_error_line(store: AppStore) -> AnyElement {
    when(
        move || store.system_dns.with(|s| s.error.is_some()),
        move || {
            text(move || {
                SharedString::from(
                    store
                        .system_dns
                        .with(|s| s.error.clone().unwrap_or_default()),
                )
            })
            .text_sm()
            .text_color(move || theme().destructive)
        },
    )
    .into_element()
}

/// The DNS section: mode, servers, endpoint, IPv6.
fn dns_section(store: AppStore) -> View {
    let dns_value = computed(move || {
        Some(SharedString::from(
            store.settings.with(|s| s.dns_mode.clone()),
        ))
    });
    let dns_store = store;
    let ipv6_store = store;
    let reset_store = store;
    view()
        .gap_2()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(section_header("DNS"))
                .child(view().flex_1())
                .child(secondary_button("Reset DNS", move || {
                    reset_store.reset_dns();
                })),
        )
        .child(
            text("Applied by corsax-netd in TUN mode; in proxy modes it is not started by the UI.")
                .text_sm()
                .text_color(move || theme().muted_foreground),
        )
        .child(system_dns_row(store))
        .child(select_field(
            "DNS mode",
            vec![
                nsh_base::SelectItem::new("system", "System"),
                nsh_base::SelectItem::new("plain", "Plain"),
                nsh_base::SelectItem::new("doh", "DoH"),
                nsh_base::SelectItem::new("dot", "DoT"),
                nsh_base::SelectItem::new("doq", "DoQ"),
            ],
            dns_value,
            move |next: &Option<SharedString>| {
                if let Some(mode) = next {
                    dns_store.edit_settings(|s| {
                        let mode_str: &str = mode;
                        mode_str.clone_into(&mut s.dns_mode);
                    });
                }
            },
        ))
        .child(text_setting(
            store,
            "DNS servers",
            "Comma-separated resolver IP addresses.",
            "1.1.1.1, 8.8.8.8",
            |s| s.dns_servers.clone(),
            |s, text| text.clone_into(&mut s.dns_servers),
        ))
        .child(text_setting(
            store,
            "DNS endpoint",
            "DoH URL, or DoT/DoQ host name.",
            "https://dns.example/dns-query",
            |s| s.dns_endpoint.clone(),
            |s, text| text.clone_into(&mut s.dns_endpoint),
        ))
        .child(switch_row(
            SharedString::from("Enable IPv6 resolvers"),
            move || ipv6_store.settings.with(|s| s.dns_enable_ipv6),
            || false,
            move |on: bool| {
                ipv6_store.edit_settings(|s| s.dns_enable_ipv6 = on);
            },
        ))
}

/// The live validation summary line (hidden while everything parses).
fn validation_line(store: AppStore) -> AnyElement {
    let summary = computed(move || {
        let settings = store.settings.get();
        let mut errors = Vec::new();
        let tun_without_lan = matches!(store.mode.get(), TunnelMode::Tun) && !settings.lan_share;
        if !tun_without_lan && let Err(error) = settings.proxy_port() {
            errors.push(error);
        }
        match settings.dns_config() {
            Err(error) => errors.push(error),
            #[cfg(unix)]
            Ok(dns)
                if matches!(store.mode.get(), TunnelMode::Tun)
                    && matches!(dns.mode, DnsMode::DoQ) =>
            {
                errors
                    .push("DNS mode doq cannot be tunnelled through SOCKS5 in TUN mode".to_owned());
            }
            Ok(_) => {}
        }
        #[cfg(unix)]
        if matches!(store.mode.get(), TunnelMode::Tun)
            && let Err(error) = settings.tun_setup()
        {
            errors.push(error);
        }
        errors.join("; ")
    });
    when(
        move || !summary.get().is_empty(),
        move || {
            text(move || summary.get())
                .text_sm()
                .text_color(move || theme().destructive)
        },
    )
    .into_element()
}

/// The settings sheet.
pub fn settings_sheet(store: AppStore) -> impl IntoElement {
    // Opening Settings re-queries the always-on helper's real state
    // (a read-only `is-active`; a no-op off Linux / on the mock).
    let refresh_store = store;
    effect(move || {
        if refresh_store.open_sheet.get() == Some(SheetKind::Settings) {
            refresh_store.refresh_system_dns();
        }
    });
    let open = computed(move || store.open_sheet.get() == Some(SheetKind::Settings));
    let close_store = store;
    sheet_panel(
        "Settings",
        open,
        move || close_store.close_sheet(),
        view().flex_1().min_h(px(0.0)).child(
            scroll().flex_1().child(
                view()
                    .gap_5()
                    .pb_2()
                    .child(appearance_section(store))
                    .child(separator())
                    .child(network_section(store))
                    .child(tun_section(store))
                    .child(dns_section(store))
                    .child(validation_line(store)),
            ),
        ),
    )
}
