use super::*;

#[test]
fn parses_plain_text_ipv4_and_ipv6_with_whitespace() {
    assert_eq!(
        parse_exit_ip(" 203.0.113.7\n").expect("plain IPv4"),
        "203.0.113.7".parse::<IpAddr>().expect("valid IPv4")
    );
    assert_eq!(
        parse_exit_ip("\t2001:db8::1 \r\n").expect("plain IPv6"),
        "2001:db8::1".parse::<IpAddr>().expect("valid IPv6")
    );
}

#[test]
fn parses_simple_json_ip_responses() {
    assert_eq!(
        parse_exit_ip(r#"{"ip":"198.51.100.42"}"#).expect("ip field"),
        "198.51.100.42".parse::<IpAddr>().expect("valid IPv4")
    );
    assert_eq!(
        parse_exit_ip(r#"{"origin":"192.0.2.10, 192.0.2.11"}"#).expect("origin field"),
        "192.0.2.10".parse::<IpAddr>().expect("valid IPv4")
    );
    assert_eq!(
        parse_exit_ip(r#"{"query":"2001:db8::abcd"}"#).expect("query field"),
        "2001:db8::abcd".parse::<IpAddr>().expect("valid IPv6")
    );
    assert_eq!(
        parse_exit_ip(r#""198.51.100.9""#).expect("JSON string"),
        "198.51.100.9".parse::<IpAddr>().expect("valid IPv4")
    );
}

#[test]
fn rejects_invalid_and_html_responses_cleanly() {
    let invalid = [
        "",
        "   ",
        "<html><body>502 Bad Gateway</body></html>",
        "<!doctype html><title>error</title>",
        "not an ip",
        "999.999.999.999",
        r#"{"error":"rate limited"}"#,
        r#"{"ip":12345}"#,
        "{}",
    ];
    for body in invalid {
        assert_eq!(
            parse_exit_ip(body),
            Err(ExitIpError::InvalidResponse),
            "body {body:?}"
        );
    }
}

#[test]
fn state_labels_are_clean_and_never_panic() {
    assert_eq!(ExitIpState::Unknown.label(), "Unknown");
    assert_eq!(ExitIpState::Loading.label(), "Checking…");
    assert_eq!(
        ExitIpState::Available("203.0.113.8".parse().expect("valid IP")).label(),
        "203.0.113.8"
    );
    assert_eq!(
        ExitIpState::Offline(ExitIpError::Timeout).label(),
        "Timeout"
    );
    assert_eq!(
        ExitIpState::Offline(ExitIpError::InvalidResponse).label(),
        "Offline"
    );
    assert_eq!(ExitIpError::Timeout.to_string(), "exit IP lookup timed out");
}

#[test]
fn invalid_endpoint_is_rejected_without_network_access() {
    assert_eq!(lookup_exit_ip("", None), Err(ExitIpError::InvalidEndpoint));
    assert_eq!(
        lookup_exit_ip("ftp://example.test", None),
        Err(ExitIpError::InvalidEndpoint)
    );
}
