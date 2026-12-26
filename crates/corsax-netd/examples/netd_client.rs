//! Minimal client harness for `corsax-netd` standalone verification.
//!
//! Connects to the daemon, sends a strictly encoded `Request`, validates the
//! `Response` and `SCM_RIGHTS` TUN descriptor, prints one `READY` line, then
//! blocks on stdin until EOF or termination. Also supports negative test modes
//! for the standalone netns script.

use std::env;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

use corsax_netd::{
    BypassMark, BypassSelector, IfName, Ipv4Prefix, Priorities, Priority, Request, RequestCommand,
    Response, ResponseErrorCode, TableId, recv_fd,
};

const DEFAULT_SOCKET: &str = "/run/corsax-netd/netd.sock";

#[derive(Clone, Copy, PartialEq, Eq)]
enum SelectorArg {
    Fwmark,
    UidRange,
    CgroupV2,
}

struct ClientArgs {
    socket: String,
    table: u32,
    priority: u32,
    fwmark: u32,
    ifname: String,
    tun_addr: Ipv4Addr,
    tun_len: u8,
    selector: SelectorArg,
    uid_start: u32,
    uid_end: u32,
    plugin_pid: u32,
    expect_error: Option<ResponseErrorCode>,
    bad_request: bool,
    trailing: bool,
    stall_ms: Option<u64>,
}

impl ClientArgs {
    fn parse() -> Result<Self, String> {
        let mut args = env::args().skip(1);
        let mut cfg = Self {
            socket: DEFAULT_SOCKET.to_owned(),
            table: 520,
            priority: 1000,
            fwmark: 0x00c0_ffee,
            ifname: "corsax0".to_owned(),
            tun_addr: Ipv4Addr::new(10, 20, 30, 1),
            tun_len: 24,
            selector: SelectorArg::Fwmark,
            uid_start: 1000,
            uid_end: 1999,
            plugin_pid: 0,
            expect_error: None,
            bad_request: false,
            trailing: false,
            stall_ms: None,
        };
        while let Some(arg) = args.next() {
            let mut value = || -> Result<String, String> {
                args.next()
                    .ok_or_else(|| format!("missing value for {arg}"))
            };
            match arg.as_str() {
                "--socket" => cfg.socket = value()?,
                "--table" => cfg.table = parse_u32(&value()?)?,
                "--priority" => cfg.priority = parse_u32(&value()?)?,
                "--fwmark" => cfg.fwmark = parse_u32(&value()?)?,
                "--ifname" => cfg.ifname = value()?,
                "--selector" => {
                    cfg.selector = match value()?.as_str() {
                        "fwmark" => SelectorArg::Fwmark,
                        "uidrange" | "uid_range" | "uid-range" => SelectorArg::UidRange,
                        "cgroup_v2" | "cgroup-v2" | "cgroup" => SelectorArg::CgroupV2,
                        other => return Err(format!("unknown selector {other:?}")),
                    };
                }
                "--uid-start" => cfg.uid_start = parse_u32(&value()?)?,
                "--uid-end" => cfg.uid_end = parse_u32(&value()?)?,
                "--plugin-pid" => cfg.plugin_pid = parse_u32(&value()?)?,
                "--tun-prefix" => {
                    let raw = value()?;
                    let (addr, len) = raw
                        .split_once('/')
                        .ok_or_else(|| format!("invalid --tun-prefix {raw:?}"))?;
                    cfg.tun_addr = Ipv4Addr::from_str(addr)
                        .map_err(|_| format!("invalid IPv4 address {addr:?}"))?;
                    cfg.tun_len = len
                        .parse()
                        .map_err(|_| format!("invalid prefix length {len:?}"))?;
                }
                "--expect-error" => {
                    cfg.expect_error = Some(match value()?.as_str() {
                        "unauthorized" => ResponseErrorCode::Unauthorized,
                        "invalid_request" => ResponseErrorCode::InvalidRequest,
                        "unsupported_version" => ResponseErrorCode::UnsupportedVersion,
                        "busy" => ResponseErrorCode::Busy,
                        "system_failure" => ResponseErrorCode::SystemFailure,
                        other => return Err(format!("unknown error code {other:?}")),
                    });
                }
                "--bad-request" => cfg.bad_request = true,
                "--trailing" => cfg.trailing = true,
                "--stall-ms" => {
                    cfg.stall_ms = Some(
                        value()?
                            .parse()
                            .map_err(|_| "--stall-ms must be a u64".to_owned())?,
                    );
                }
                "--help" | "-h" => {
                    println!(
                        "usage: netd_client [--socket PATH] [--table ID] \
                         [--priority BASE] [--fwmark MARK] [--ifname NAME] \
                         [--tun-prefix ADDR/LEN] \
                         [--selector fwmark|uidrange|cgroup_v2] \
                         [--uid-start UID --uid-end UID] [--plugin-pid PID] \
                         [--expect-error CODE] [--bad-request] [--trailing] \
                         [--stall-ms MS]\n\
                         (--selector cgroup_v2 requires --plugin-pid; \
                         defaults: socket /run/corsax-netd/netd.sock, \
                         table 520, priority 1000, fwmark 0x00c0ffee, \
                         ifname corsax0, tun-prefix 10.20.30.1/24)"
                    );
                    return Err(String::new());
                }
                other => return Err(format!("unknown argument {other:?}")),
            }
        }
        if cfg.selector == SelectorArg::CgroupV2 && cfg.plugin_pid == 0 {
            return Err("--selector cgroup_v2 requires --plugin-pid".to_owned());
        }
        Ok(cfg)
    }
}

fn parse_u32(raw: &str) -> Result<u32, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex u32 {raw:?}"))
    } else {
        raw.parse().map_err(|_| format!("invalid u32 {raw:?}"))
    }
}

fn run() -> Result<(), String> {
    let cfg = ClientArgs::parse()?;
    let mut stream =
        UnixStream::connect(&cfg.socket).map_err(|err| format!("connect {}: {err}", cfg.socket))?;

    if let Some(ms) = cfg.stall_ms {
        // Deliberately send no request bytes so the daemon must bound its read.
        std::thread::sleep(Duration::from_millis(ms));
        return Ok(());
    }

    let mark = BypassMark::new(cfg.fwmark).map_err(|err| err.to_string())?;
    let bypass = match cfg.selector {
        SelectorArg::Fwmark => BypassSelector::Fwmark(mark),
        SelectorArg::UidRange => {
            BypassSelector::uid_range(cfg.uid_start, cfg.uid_end).map_err(|err| err.to_string())?
        }
        SelectorArg::CgroupV2 => {
            BypassSelector::cgroup_v2(cfg.plugin_pid).map_err(|err| err.to_string())?
        }
    };
    let request = Request {
        command: RequestCommand::CreateTun,
        table_id: TableId::new(cfg.table).map_err(|err| err.to_string())?,
        bypass_mark: mark,
        ifname: IfName::new(&cfg.ifname).map_err(|err| err.to_string())?,
        priorities: Priorities::from_base(
            Priority::new(cfg.priority).map_err(|err| err.to_string())?,
        )
        .map_err(|err| err.to_string())?,
        tun_prefix: Ipv4Prefix::new(cfg.tun_addr, cfg.tun_len).map_err(|err| err.to_string())?,
        bypass,
    };

    if cfg.bad_request {
        let mut frame = Vec::new();
        frame.extend_from_slice(&(corsax_netd::REQUEST_LEN as u32).to_le_bytes());
        let mut payload = request.encode();
        payload[29] = 0x01; // Nonzero reserved byte.
        frame.extend_from_slice(&payload);
        stream.write_all(&frame).map_err(|err| err.to_string())?;
    } else {
        let _ = request.write_to(&mut stream);
        if cfg.trailing {
            stream.write_all(b"X").map_err(|err| err.to_string())?;
        }
    }

    let response = Response::read_from(&mut stream).map_err(|err| err.to_string())?;
    if let Some(expected) = cfg.expect_error {
        if response != Response::Error(expected) {
            return Err(format!("expected error {expected:?}, got {response:?}"));
        }
        println!("ERROR_OK code={expected:?}");
        return Ok(());
    }
    if response != Response::Ok {
        return Err(format!("daemon returned {response:?}"));
    }

    let raw_fd = recv_fd(&stream).map_err(|err| format!("recv_fd: {err}"))?;
    // SAFETY: `recv_fd` returns a freshly installed descriptor owned by us.
    let tun_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    // SAFETY: `fcntl(F_GETFD)` only inspects descriptor flags on our owned fd.
    let fd_flags = unsafe { libc::fcntl(tun_fd.as_raw_fd(), libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(format!(
            "received invalid TUN fd {}: {}",
            tun_fd.as_raw_fd(),
            io::Error::last_os_error()
        ));
    }
    let p = request.priorities;
    println!(
        "READY ifname={} table={} priorities={}/{}/{} fwmark={} selector={} fd={} json={}",
        request.ifname,
        request.table_id,
        p.high,
        p.mid,
        p.low,
        request.bypass_mark,
        request.bypass,
        tun_fd.as_raw_fd(),
        serde_json::json!({
            "ifname": request.ifname.as_str(),
            "table": request.table_id.get(),
            "priorities": [p.high.get(), p.mid.get(), p.low.get()],
            "fwmark": request.bypass_mark.get(),
            "bypass": serde_json::to_value(request.bypass).expect("serialize selector"),
            "fd": tun_fd.as_raw_fd(),
        })
    );

    let mut byte = [0u8; 1];
    loop {
        match io::stdin().read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    drop(tun_fd);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) if err.is_empty() => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("netd_client: {err}");
            ExitCode::FAILURE
        }
    }
}
