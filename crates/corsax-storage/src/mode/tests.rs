use super::*;

#[test]
fn default_mode_is_proxy_only() {
    assert_eq!(RouteMode::default(), RouteMode::ProxyOnly);
}

#[test]
fn parses_proxy_only_spellings() {
    for raw in ["proxy_only", "proxy-only"] {
        let mode = raw.parse::<RouteMode>().expect("valid proxy_only spelling");
        assert_eq!(mode, RouteMode::ProxyOnly, "input {raw:?}");
    }
}

#[test]
fn parses_tun_mode() {
    let mode = "tun".parse::<RouteMode>().expect("valid tun mode");
    assert_eq!(mode, RouteMode::Tun);
}

#[test]
fn rejects_unknown_mode() {
    let error = "system".parse::<RouteMode>().expect_err("unknown mode");
    assert!(error.contains("unknown mode"), "{error}");
    assert!(error.contains("proxy_only"), "{error}");
    assert!(error.contains("tun"), "{error}");
}

#[test]
fn displays_canonical_cli_spelling() {
    assert_eq!(RouteMode::ProxyOnly.to_string(), "proxy_only");
    assert_eq!(RouteMode::Tun.to_string(), "tun");
}
