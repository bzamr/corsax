//! Tunnel ping scheduler and lightweight SOCKS5 RTT probe.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// Default probe interval.
pub const PING_INTERVAL: Duration = Duration::from_secs(5);
/// Sensible default target used when `ping_target` is not configured.
pub const DEFAULT_PING_TARGET: &str = "1.1.1.1:443";
/// Default per-probe timeout.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Default port for a bare ping target.
const DEFAULT_TARGET_PORT: u16 = 443;

/// Target host carried in a SOCKS5 CONNECT request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PingHost {
    /// Literal IPv4 or IPv6 address.
    Ip(IpAddr),
    /// Domain name resolved by the local SOCKS5 endpoint.
    Domain(String),
}

/// Parsed ping destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PingTarget {
    /// Destination host.
    pub host: PingHost,
    /// Destination TCP port.
    pub port: u16,
}

impl fmt::Display for PingTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            PingHost::Ip(IpAddr::V6(ip)) => write!(formatter, "[{ip}]:{}", self.port),
            PingHost::Ip(ip) => write!(formatter, "{ip}:{}", self.port),
            PingHost::Domain(domain) => write!(formatter, "{domain}:{}", self.port),
        }
    }
}

/// Clean failure for a tunnel ping probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PingError {
    /// The configured target or active proxy address is invalid.
    InvalidTarget,
    /// The probe timed out.
    Timeout,
    /// A local or relayed socket operation failed.
    Io(String),
    /// The SOCKS5 endpoint rejected the request.
    Rejected(u8),
    /// The SOCKS5 endpoint returned a malformed response.
    Protocol(String),
}

impl fmt::Display for PingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTarget => formatter.write_str("invalid ping target"),
            Self::Timeout => formatter.write_str("ping timed out"),
            Self::Io(message) => write!(formatter, "ping I/O failed: {message}"),
            Self::Rejected(code) => write!(formatter, "SOCKS5 ping rejected with code {code:#04x}"),
            Self::Protocol(message) => write!(formatter, "invalid SOCKS5 ping response: {message}"),
        }
    }
}

impl std::error::Error for PingError {}

/// Scheduling gate for the periodic tunnel ping probe.
///
/// A probe is only eligible when both `is_connected` and `is_visible` are true.
/// Disconnected or hidden-tray states pause the scheduler completely.
#[derive(Debug, Clone)]
pub struct PingScheduler {
    interval: Duration,
    is_connected: bool,
    is_visible: bool,
    last_probe: Option<Instant>,
}

impl PingScheduler {
    /// Creates a scheduler with the default five-second interval.
    #[must_use]
    pub fn new() -> Self {
        Self::with_interval(PING_INTERVAL)
    }

    /// Creates a scheduler with an explicit interval.
    #[must_use]
    pub fn with_interval(interval: Duration) -> Self {
        Self {
            interval,
            is_connected: false,
            is_visible: true,
            last_probe: None,
        }
    }

    /// Updates both gating flags.
    pub fn set_gating(&mut self, is_connected: bool, is_visible: bool) {
        if !is_connected {
            self.last_probe = None;
        }
        self.is_connected = is_connected;
        self.is_visible = is_visible;
    }

    /// Updates the connection flag, resetting the schedule on disconnect.
    pub fn set_connected(&mut self, is_connected: bool) {
        self.set_gating(is_connected, self.is_visible);
    }

    /// Updates the window/tray visibility flag.
    pub fn set_visible(&mut self, is_visible: bool) {
        self.set_gating(self.is_connected, is_visible);
    }

    /// Returns whether both gates are open.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.is_connected && self.is_visible
    }

    /// Returns whether a probe should start at `now`.
    #[must_use]
    pub fn should_probe(&self, now: Instant) -> bool {
        if !self.is_active() {
            return false;
        }
        match self.last_probe {
            None => true,
            Some(last) => now.saturating_duration_since(last) >= self.interval,
        }
    }

    /// Records that a probe started at `now`.
    pub fn record_probe(&mut self, now: Instant) {
        self.last_probe = Some(now);
    }

    /// Clears the schedule so the next active tick probes immediately.
    pub fn reset(&mut self) {
        self.last_probe = None;
    }
}

impl Default for PingScheduler {
    fn default() -> Self {
        Self::new()
    }
}

/// Parses a `ping_target` setting into a host and TCP port.
///
/// Bare hosts and IP addresses use port 443. Explicit `host:port`,
/// `[ipv6]:port`, and simple `http(s)://` URLs are accepted.
///
/// # Errors
///
/// Returns [`PingError::InvalidTarget`] for empty, malformed, or out-of-range
/// targets.
pub fn parse_ping_target(input: &str) -> Result<PingTarget, PingError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(PingError::InvalidTarget);
    }
    if let Some((host, port)) = parse_url_target(trimmed)? {
        return validate_target(host, port);
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(PingTarget {
            host: PingHost::Ip(addr.ip()),
            port: addr.port(),
        });
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(PingTarget {
            host: PingHost::Ip(ip),
            port: DEFAULT_TARGET_PORT,
        });
    }
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && !host.is_empty()
        && !host.contains(':')
        && let Ok(port) = port.parse::<u16>()
    {
        return validate_target(PingHost::Domain(host.to_owned()), port);
    }
    if trimmed.contains(':') && trimmed.contains('[') {
        return Err(PingError::InvalidTarget);
    }
    validate_target(PingHost::Domain(trimmed.to_owned()), DEFAULT_TARGET_PORT)
}

fn parse_url_target(input: &str) -> Result<Option<(PingHost, u16)>, PingError> {
    let remainder = if let Some(rest) = input.strip_prefix("https://") {
        rest
    } else if let Some(rest) = input.strip_prefix("http://") {
        rest
    } else {
        return Ok(None);
    };
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or("");
    let default_port = if input.starts_with("https://") {
        443
    } else {
        80
    };
    if authority.is_empty() {
        return Err(PingError::InvalidTarget);
    }
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return Ok(Some((PingHost::Ip(addr.ip()), addr.port())));
    }
    if let Some((host, port)) = authority.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port.parse::<u16>()
    {
        return Ok(Some((PingHost::Domain(host.to_owned()), port)));
    }
    Ok(Some((PingHost::Domain(authority.to_owned()), default_port)))
}

fn validate_target(host: PingHost, port: u16) -> Result<PingTarget, PingError> {
    if port == 0 {
        return Err(PingError::InvalidTarget);
    }
    match &host {
        PingHost::Domain(domain) => {
            if domain.is_empty() || domain.len() > 255 || domain.chars().any(char::is_whitespace) {
                return Err(PingError::InvalidTarget);
            }
        }
        PingHost::Ip(_) => {}
    }
    Ok(PingTarget { host, port })
}

/// Measures the round-trip time of a SOCKS5 CONNECT through `proxy` to
/// `target`, returning milliseconds.
///
/// Only the SOCKS5 handshake is used, so the probe stays lightweight and does
/// not send application data.
///
/// # Errors
///
/// Returns a clean [`PingError`] for invalid targets, timeouts, socket errors,
/// or rejected/malformed SOCKS5 replies.
pub fn measure_socks5_rtt(
    proxy: SocketAddr,
    target: &PingTarget,
    timeout: Duration,
) -> Result<u64, PingError> {
    measure_socks5_rtt_at(proxy, target, timeout)
}

/// Measures RTT using the default two-second probe timeout.
///
/// # Errors
///
/// Returns the same clean errors as [`measure_socks5_rtt`].
pub fn measure_socks5_rtt_with_default_timeout(
    proxy: SocketAddr,
    target: &PingTarget,
) -> Result<u64, PingError> {
    measure_socks5_rtt(proxy, target, DEFAULT_PROBE_TIMEOUT)
}

fn measure_socks5_rtt_at(
    proxy: SocketAddr,
    target: &PingTarget,
    timeout: Duration,
) -> Result<u64, PingError> {
    if proxy.port() == 0 {
        return Err(PingError::InvalidTarget);
    }
    let deadline = Instant::now() + timeout;
    let started = Instant::now();
    let mut stream = TcpStream::connect_timeout(&proxy, remaining(deadline)?).map_err(map_io)?;
    stream.set_nodelay(true).map_err(map_io)?;

    write_all_deadline(&mut stream, &[0x05, 0x01, 0x00], deadline)?;
    let mut greeting = [0_u8; 2];
    read_exact_deadline(&mut stream, &mut greeting, deadline)?;
    if greeting[0] != 0x05 {
        return Err(PingError::Protocol(format!(
            "unsupported SOCKS version {:#04x}",
            greeting[0]
        )));
    }
    if greeting[1] != 0x00 {
        return Err(PingError::Protocol(format!(
            "no-auth method not selected ({:#04x})",
            greeting[1]
        )));
    }

    let request = encode_connect_request(target);
    write_all_deadline(&mut stream, &request, deadline)?;

    let mut header = [0_u8; 4];
    read_exact_deadline(&mut stream, &mut header, deadline)?;
    if header[0] != 0x05 {
        return Err(PingError::Protocol(format!(
            "unsupported SOCKS version {:#04x}",
            header[0]
        )));
    }
    if header[1] != 0x00 {
        return Err(PingError::Rejected(header[1]));
    }
    read_reply_address(&mut stream, header[3], deadline)?;
    let elapsed = started.elapsed().as_millis();
    Ok(u64::try_from(elapsed).unwrap_or(u64::MAX))
}

fn encode_connect_request(target: &PingTarget) -> Vec<u8> {
    let mut request = Vec::with_capacity(32);
    request.extend_from_slice(&[0x05, 0x01, 0x00]);
    match &target.host {
        PingHost::Ip(IpAddr::V4(ip)) => {
            request.push(0x01);
            request.extend_from_slice(&ip.octets());
        }
        PingHost::Ip(IpAddr::V6(ip)) => {
            request.push(0x04);
            request.extend_from_slice(&ip.octets());
        }
        PingHost::Domain(domain) => {
            let bytes = domain.as_bytes();
            request.push(0x03);
            request.push(bytes.len() as u8);
            request.extend_from_slice(bytes);
        }
    }
    request.extend_from_slice(&target.port.to_be_bytes());
    request
}

fn read_reply_address(
    stream: &mut TcpStream,
    atyp: u8,
    deadline: Instant,
) -> Result<(), PingError> {
    match atyp {
        0x01 => {
            let mut address = [0_u8; 6];
            read_exact_deadline(stream, &mut address, deadline)?;
            Ok(())
        }
        0x04 => {
            let mut address = [0_u8; 18];
            read_exact_deadline(stream, &mut address, deadline)?;
            Ok(())
        }
        0x03 => {
            let mut length = [0_u8; 1];
            read_exact_deadline(stream, &mut length, deadline)?;
            let mut rest = vec![0_u8; usize::from(length[0]) + 2];
            read_exact_deadline(stream, &mut rest, deadline)?;
            Ok(())
        }
        other => Err(PingError::Protocol(format!(
            "unsupported address type {other:#04x}"
        ))),
    }
}

fn remaining(deadline: Instant) -> Result<Duration, PingError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(PingError::Timeout);
    }
    Ok(deadline - now)
}

fn write_all_deadline(
    stream: &mut TcpStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> Result<(), PingError> {
    while !bytes.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(map_io)?;
        match stream.write(bytes) {
            Ok(0) => {
                return Err(PingError::Io("socket accepted zero bytes".to_owned()));
            }
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(map_io(error)),
        }
    }
    Ok(())
}

fn read_exact_deadline(
    stream: &mut TcpStream,
    mut buffer: &mut [u8],
    deadline: Instant,
) -> Result<(), PingError> {
    while !buffer.is_empty() {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(map_io)?;
        match stream.read(buffer) {
            Ok(0) => {
                return Err(PingError::Protocol(
                    "SOCKS5 response ended early".to_owned(),
                ));
            }
            Ok(read) => {
                let (_, rest) = buffer.split_at_mut(read);
                buffer = rest;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(map_io(error)),
        }
    }
    Ok(())
}

fn map_io(error: io::Error) -> PingError {
    if matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        PingError::Timeout
    } else {
        PingError::Io(error.to_string())
    }
}

/// Returns whether a probe with the default timeout should be allowed for a
/// given target string.
#[must_use]
pub fn is_valid_ping_target(target: &str) -> bool {
    parse_ping_target(target).is_ok()
}

#[cfg(test)]
mod tests {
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
}
