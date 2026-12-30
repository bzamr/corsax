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
