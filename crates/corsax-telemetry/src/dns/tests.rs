use super::*;

fn ip(text: &str) -> IpAddr {
    text.parse().expect("valid IP")
}

#[test]
fn parses_a_and_aaaa_answers_and_skips_other_records() {
    let body = r#"{
        "Status": 0,
        "Answer": [
            {"name": "example.com.", "type": 5, "TTL": 300, "data": "alias.example.com."},
            {"name": "alias.example.com.", "type": 1, "TTL": 60, "data": "93.184.216.34"},
            {"name": "alias.example.com.", "type": 28, "TTL": 60, "data": "2001:db8::1"}
        ]
    }"#;
    assert_eq!(
        parse_dns_answer(body).expect("valid answer"),
        vec![ip("93.184.216.34"), ip("2001:db8::1")]
    );
}

#[test]
fn rejects_status_errors_malformed_json_and_empty_answers() {
    assert_eq!(
        parse_dns_answer(r#"{"Status": 3, "Answer": []}"#),
        Err(DnsError::QueryStatus(3))
    );
    for body in [
        "",
        "not json",
        "{}",
        r#"{"Status": 0, "Answer": []}"#,
        r#"{"Status": 0, "Answer": [{"type": 1, "data": "not an ip"}]}"#,
    ] {
        assert_eq!(
            parse_dns_answer(body),
            Err(DnsError::InvalidResponse),
            "body {body:?}"
        );
    }
}

#[test]
fn hostname_validation_accepts_names_and_rejects_ips_and_garbage() {
    assert_eq!(
        validate_hostname("example.com").expect("valid host"),
        "example.com"
    );
    assert_eq!(
        validate_hostname(" Example.COM. ").expect("trailing dot"),
        "Example.COM"
    );
    for host in [
        "",
        "  ",
        "1.1.1.1",
        "2001:db8::1",
        "bad host",
        "-example.com",
        "example-.com",
        "a..b",
        "a/b",
    ] {
        assert_eq!(
            validate_hostname(host),
            Err(DnsError::InvalidTarget),
            "host {host:?}"
        );
    }
}

#[test]
fn resolve_host_rejects_invalid_targets_before_network_access() {
    let proxy = "127.0.0.1:1".parse().expect("valid socket address");
    assert_eq!(resolve_host("", proxy), Err(DnsError::InvalidTarget));
    assert_eq!(
        resolve_host("127.0.0.1", proxy),
        Err(DnsError::InvalidTarget)
    );
}

#[test]
fn errors_have_clean_messages() {
    assert_eq!(DnsError::Timeout.to_string(), "DNS lookup timed out");
    assert_eq!(DnsError::InvalidTarget.to_string(), "invalid DNS target");
    assert_eq!(
        DnsError::QueryStatus(3).to_string(),
        "DNS lookup returned status 3"
    );
    assert_eq!(
        DnsError::HttpStatus(502).to_string(),
        "DNS endpoint returned HTTP 502"
    );
    assert_eq!(
        DnsError::InvalidResponse.to_string(),
        "DNS response contained no address"
    );
}
