//! Hardened Linux privileged helper primitives for Corsax TUN mode.
//!
//! The crate provides the strictly validated UDS IPC protocol, peer credential
//! policy, strict `SCM_RIGHTS` fd passing, atomic state persistence, direct
//! netlink policy management, cgroup v2 eBPF socket marking, and a narrow
//! system seam.

#[cfg(target_os = "linux")]
pub mod bpf;
#[cfg(target_os = "linux")]
pub mod cgroup;
pub mod fdpass;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
pub mod netlink;
pub mod peercred;
pub mod protocol;
pub mod state;
pub mod system;

pub use fdpass::FdPassError;
#[cfg(target_os = "linux")]
pub use fdpass::{recv_fd, send_fd};
#[cfg(target_os = "linux")]
pub use linux::LinuxSystem;
#[cfg(target_os = "linux")]
pub use peercred::peer_cred;
pub use peercred::{AllowedPeers, PeerCred, PeerCredError, check_peer_cred};
#[cfg(target_os = "linux")]
pub use protocol::ensure_no_trailing_bytes;
pub use protocol::{
    BypassMark, BypassSelector, IfName, Ipv4Prefix, MAGIC, MIN_PRIORITY, POLICY_TIERS, PrefixLen,
    Priorities, Priority, ProtocolError, REQUEST_LEN, RESPONSE_LEN, Request, RequestCommand,
    Response, ResponseErrorCode, TableId, VERSION, ValidationError, read_frame, write_frame,
};
pub use state::{
    DEFAULT_STATE_PATH, StateError, StateRecord, TeardownPolicy, read_state, remove_state,
    write_atomic,
};
pub use system::{CleanupMode, SystemError, SystemOps};
