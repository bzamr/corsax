//! Privileged Linux TUN helper (`corsax-netd`) library.
//!
//! The daemon in this crate is the only Corsax component that
//! creates TUN devices or installs routes, and it runs with the
//! privilege those operations need (`CAP_NET_ADMIN`, typically as
//! root) so the unprivileged Host never has to. It serves the
//! shared [`corsax_net`] Unix-socket IPC protocol to clients whose
//! uid it authorizes with `SO_PEERCRED`, hands TUN descriptors
//! back with `SCM_RIGHTS`, stamps `SO_MARK` on client sockets for
//! `fwmark` loop prevention, and rolls device and routes back on
//! close, disconnect, or shutdown. Optionally it also hosts the
//! always-on local DNS server (`--dns-listen`), hot-swapping its
//! config and Direct/SOCKS5 upstream path over the same IPC and
//! reverting to Direct whenever the TUN is successfully torn
//! down. See ADR-002
//! (`docs/adr/002-tun-privilege-separation.md`).

/// TUN creation and routing backends (production and mock).
pub mod backend;
/// Unix-socket daemon: peer authorization and request handling.
pub mod daemon;

pub use backend::{
    BackendError, LinuxBackend, MockBackend, MockEvent, TunBackend, TunSession, apply_socket_mark,
};
pub use daemon::{
    DEFAULT_SOCKET_MODE, NetdDaemon, NetdDaemonError, default_dns_config, load_dns_config_file,
};
