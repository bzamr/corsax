//! `corsax-netd`: hardened Linux root helper for TUN mode.
//!
//! Owns the TUN device, direct-netlink policy routing, and optional cgroup v2
//! eBPF socket-mark setup for one client at a time, passing the raw TUN fd over
//! a `SO_PEERCRED`-authorized Unix stream socket via `SCM_RIGHTS`. Every
//! teardown path removes daemon-owned resources immediately.

use std::io;
use std::process::ExitCode;

use corsax_netd::{FdPassError, PeerCredError, ProtocolError, StateError, SystemError};

mod config;
mod daemon;
mod identity;
mod signals;
mod socket;

use config::{Config, ConfigAction};
use daemon::Daemon;
use socket::SocketGuard;

#[derive(Debug, thiserror::Error)]
pub(crate) enum DaemonError {
    #[error("i/o failed: {0}")]
    Io(#[from] io::Error),
    #[error("protocol failed: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("system operation failed: {0}")]
    System(#[from] SystemError),
    #[error("state operation failed: {0}")]
    State(#[from] StateError),
    #[error("fd passing failed: {0}")]
    Fd(#[from] FdPassError),
    #[error("peer credential error: {0}")]
    Peer(#[from] PeerCredError),
    #[error("{0}")]
    Message(String),
}

fn main() -> ExitCode {
    let config = match Config::parse() {
        Ok(ConfigAction::Run(config)) => config,
        Ok(ConfigAction::Help) => return ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("corsax-netd: {err}");
            return ExitCode::FAILURE;
        }
    };
    let daemon = match Daemon::new(&config) {
        Ok(daemon) => daemon,
        Err(err) => {
            eprintln!("corsax-netd: startup failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let _socket_guard = SocketGuard(config.socket_path);
    match daemon.run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("corsax-netd: daemon error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[path = "main/tests.rs"]
mod tests;
