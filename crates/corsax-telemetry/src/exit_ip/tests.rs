use super::*;

fn exit(ip: &str, country_code: Option<&str>) -> ExitIp {
    ExitIp {
        ip: ip.parse::<IpAddr>().expect("valid IP"),
        country_code: country_code.map(str::to_owned),
    }
}

#[test]
fn parses_plain_text_ipv4_and_ipv6_with_whitespace() {
    assert_eq!(
        parse_exit_ip(" 203.0.113.7\n").expect("plain IPv4"),
        exit("203.0.113.7", None)
    );
    assert_eq!(
        parse_exit_ip("\t2001:db8::1 \r\n").expect("plain IPv6"),
        exit("2001:db8::1", None)
    );
}

#[test]
fn parses_cloudflare_trace_ip_and_country() {
    let body = "\
fl=1422f50
h=www.cloudflare.com
ip=72.251.221.38
ts=1798746039.000
visit_scheme=https
uag=test
colo=EWR
sliver=none
http=http/1.1
loc=us
tls=TLSv1.3
sni=plaintext
warp=off
gateway=off
rbi=off
bext=off
kex=X25519MLKEM768
";
    assert_eq!(
        parse_exit_ip(body).expect("trace"),
        exit("72.251.221.38", Some("US"))
    );
    assert_eq!(
        parse_exit_ip("ip=198.51.100.7\nloc=XX\n").expect("unknown country"),
        exit("198.51.100.7", None)
    );
    assert_eq!(
        parse_exit_ip("ip=not-an-ip\nloc=US\n"),
        Err(ExitIpError::InvalidResponse)
    );
}

#[test]
fn parses_simple_json_ip_responses() {
    assert_eq!(
        parse_exit_ip(r#"{"ip":"198.51.100.42"}"#).expect("ip field"),
        exit("198.51.100.42", None)
    );
    assert_eq!(
        parse_exit_ip(r#"{"origin":"192.0.2.10, 192.0.2.11"}"#).expect("origin field"),
        exit("192.0.2.10", None)
    );
    assert_eq!(
        parse_exit_ip(r#"{"query":"2001:db8::abcd"}"#).expect("query field"),
        exit("2001:db8::abcd", None)
    );
    assert_eq!(
        parse_exit_ip(r#""198.51.100.9""#).expect("JSON string"),
        exit("198.51.100.9", None)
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
        ExitIpState::Available(exit("203.0.113.8", Some("US"))).label(),
        "203.0.113.8 US"
    );
    assert_eq!(
        ExitIpState::Available(exit("203.0.113.8", None)).label(),
        "203.0.113.8"
    );
    assert_eq!(
        ExitIpState::Available(exit("203.0.113.8", Some("US"))).ip(),
        Some("203.0.113.8".parse().expect("valid IP"))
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
