use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::thread;

use super::*;

#[test]
fn parses_bare_hosts_ips_ports_and_urls() {
    assert_eq!(
        parse_ping_target("1.1.1.1").expect("bare IP"),
        PingTarget {
            host: PingHost::Ip("1.1.1.1".parse().expect("valid IP")),
            port: 443,
        }
    );
    assert_eq!(
        parse_ping_target("1.1.1.1:80").expect("IP with port"),
        PingTarget {
            host: PingHost::Ip("1.1.1.1".parse().expect("valid IP")),
            port: 80,
        }
    );
    assert_eq!(
        parse_ping_target("[2001:db8::1]:8443").expect("IPv6 with port"),
        PingTarget {
            host: PingHost::Ip("2001:db8::1".parse().expect("valid IPv6")),
            port: 8443,
        }
    );
    assert_eq!(
        parse_ping_target("https://cloudflare.com/cdn-cgi/trace").expect("URL target"),
        PingTarget {
            host: PingHost::Domain("cloudflare.com".to_owned()),
            port: 443,
        }
    );
    assert_eq!(
        parse_ping_target("example.test:8080").expect("domain with port"),
        PingTarget {
            host: PingHost::Domain("example.test".to_owned()),
            port: 8080,
        }
    );
    assert!(parse_ping_target("").is_err());
    assert!(parse_ping_target("host:0").is_err());
    assert!(parse_ping_target("https://").is_err());
}

#[test]
fn scheduler_pauses_when_disconnected_or_hidden() {
    let now = Instant::now();
    let later = now + PING_INTERVAL;
    let mut scheduler = PingScheduler::new();

    // Disconnected / hidden combinations never probe.
    for (connected, visible) in [(false, false), (false, true), (true, false)] {
        scheduler.set_gating(connected, visible);
        assert!(!scheduler.is_active());
        assert!(!scheduler.should_probe(now));
        assert!(!scheduler.should_probe(later));
    }

    // Connected and visible: first probe immediately, then every interval.
    scheduler.set_gating(true, true);
    assert!(scheduler.is_active());
    assert!(scheduler.should_probe(now));
    scheduler.record_probe(now);
    assert!(!scheduler.should_probe(now + Duration::from_secs(4)));
    assert!(scheduler.should_probe(later));

    // Hiding pauses completely and resuming probes can run again.
    scheduler.set_visible(false);
    assert!(!scheduler.should_probe(later));
    scheduler.set_visible(true);
    assert!(scheduler.should_probe(later));

    // Disconnecting resets the schedule.
    scheduler.set_connected(false);
    scheduler.set_connected(true);
    assert!(scheduler.should_probe(later));
}

#[test]
fn measure_socks5_rtt_performs_handshake_through_local_proxy() {
    let listener =
        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind fake socks5");
    let proxy = listener.local_addr().expect("proxy address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept probe");
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).expect("read greeting");
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        stream.write_all(&[0x05, 0x00]).expect("write method");
        let mut header = [0_u8; 4];
        stream.read_exact(&mut header).expect("read request header");
        assert_eq!(header, [0x05, 0x01, 0x00, 0x03]);
        let mut length = [0_u8; 1];
        stream.read_exact(&mut length).expect("read domain length");
        let mut domain = vec![0_u8; usize::from(length[0])];
        stream.read_exact(&mut domain).expect("read domain");
        assert_eq!(domain, b"example.test");
        let mut port = [0_u8; 2];
        stream.read_exact(&mut port).expect("read port");
        assert_eq!(u16::from_be_bytes(port), 443);
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb])
            .expect("write reply");
    });

    let target = parse_ping_target("example.test").expect("valid target");
    let rtt = measure_socks5_rtt(proxy, &target, Duration::from_secs(2))
        .expect("ping through fake proxy");
    assert!(rtt < 2_000, "unexpectedly large RTT: {rtt} ms");
    server.join().expect("fake proxy thread");
}

#[test]
fn measure_socks5_rtt_reports_rejection_cleanly() {
    let listener =
        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind fake socks5");
    let proxy = listener.local_addr().expect("proxy address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept probe");
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).expect("read greeting");
        stream.write_all(&[0x05, 0x00]).expect("write method");
        let mut request = [0_u8; 10];
        stream.read_exact(&mut request).expect("read request");
        stream
            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .expect("write refusal");
    });

    let target = parse_ping_target("203.0.113.5:443").expect("valid target");
    assert_eq!(
        measure_socks5_rtt(proxy, &target, Duration::from_secs(2)),
        Err(PingError::Rejected(0x05))
    );
    server.join().expect("fake proxy thread");
}

#[test]
fn probe_times_out_without_hanging() {
    let listener =
        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bind fake socks5");
    let proxy = listener.local_addr().expect("proxy address");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept probe");
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).expect("read greeting");
        thread::sleep(Duration::from_millis(150));
    });

    let target = parse_ping_target("203.0.113.5:443").expect("valid target");
    let result = measure_socks5_rtt(proxy, &target, Duration::from_millis(30));
    assert_eq!(result, Err(PingError::Timeout));
    server.join().expect("fake proxy thread");
}
