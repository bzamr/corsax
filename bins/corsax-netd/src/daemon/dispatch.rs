//! Per-connection serving and request dispatch: decoding one
//! request at a time and answering it against the backend and
//! the hosted DNS server.

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use corsax_dns::{DnsConfig, DnsError, DnsRoutingState};
use corsax_net::{
    DnsUpstreamPath as NetdDnsUpstreamPath, ERROR_CODE_ALREADY_ACTIVE, ERROR_CODE_BACKEND_ERROR,
    ERROR_CODE_DNS_IN_USE, ERROR_CODE_DNS_NOT_ENABLED, ERROR_CODE_INVALID_CONFIG,
    ERROR_CODE_INVALID_REQUEST, ERROR_CODE_NOT_ACTIVE, ERROR_CODE_SHUTTING_DOWN,
    ERROR_CODE_UNAUTHORIZED, NetdError, NetdRequest, NetdResponse, NetdStatus, TunSetupConfig,
    decode_frame, encode_frame, recv_message, send_message,
};
use tracing::{debug, warn};

use crate::backend::BackendError;

use super::NetdDaemon;
use super::auth::authorize_peer;
use super::dns_host::{backend_path_to_wire, wire_path_to_backend};
use super::rollback::{
    begin_teardown, clear_dns_fwmark, finish_opening, finish_teardown, revert_dns_for_socks_owner,
    revert_dns_to_direct, rollback_owned,
};
use super::state::{HandlerStreamGuard, TunState};

/// Builds an `Error` response with a stable code.
pub(super) fn error_response(code: &str, message: String) -> NetdResponse {
    NetdResponse::Error {
        code: code.to_owned(),
        message,
    }
}

/// Maps a backend failure to its wire error response.
fn backend_error_response(error: &BackendError) -> NetdResponse {
    match error {
        BackendError::InvalidConfig { .. } => {
            error_response(ERROR_CODE_INVALID_CONFIG, format!("{error}"))
        }
        _ => error_response(ERROR_CODE_BACKEND_ERROR, format!("{error}")),
    }
}

/// Sends one response frame, optionally with a descriptor.
///
/// Returns `false` when the send failed and the connection should
/// be closed after the usual rollback bookkeeping.
pub(super) fn send_response(
    stream: &UnixStream,
    response: &NetdResponse,
    fd: Option<std::os::fd::BorrowedFd<'_>>,
) -> bool {
    let frame = match encode_frame(response) {
        Ok(frame) => frame,
        Err(error) => {
            warn!(%error, "failed to encode netd response");
            return false;
        }
    };
    match send_message(stream, &frame, fd) {
        Ok(()) => true,
        Err(error) => {
            warn!(%error, "failed to send netd response");
            false
        }
    }
}

/// Serves one connection on a blocking thread until the peer
/// disconnects, is unauthorized, or breaks the protocol.
pub(super) fn handle_connection(daemon: &Arc<NetdDaemon>, stream: &UnixStream, owner: u64) {
    // Bound for the whole handler (named, not `let _`): unregisters
    // the shutdown-wake stream on every exit path, panic included.
    let _stream_guard = HandlerStreamGuard {
        shared: &daemon.shared,
        owner,
    };
    if !authorize_peer(daemon, stream, owner) {
        return;
    }

    loop {
        let (payload, fds) = match recv_message(stream) {
            Ok(message) => message,
            Err(error) => {
                warn!(%error, owner, "netd read failed; closing connection");
                break;
            }
        };
        if payload.is_empty() {
            debug!(owner, "netd client disconnected");
            break;
        }
        let request: NetdRequest = match decode_frame(&payload) {
            Ok(request) => request,
            Err(error) => {
                warn!(%error, owner, "netd request could not be decoded; closing connection");
                if !send_response(
                    stream,
                    &error_response(
                        ERROR_CODE_INVALID_REQUEST,
                        format!("malformed request: {error}"),
                    ),
                    None,
                ) {
                    debug!("failed to deliver netd malformed-request response");
                }
                break;
            }
        };
        // Descriptor contract: exactly one for ProtectSocket, none
        // for everything else. Offenders are answered and their
        // descriptors closed, but the connection stays in sync
        // because the whole frame was consumed.
        let fd_violation = match &request {
            NetdRequest::ProtectSocket { .. } if fds.len() != 1 => Some(format!(
                "protect_socket carried {} descriptor(s), expected exactly 1",
                fds.len()
            )),
            NetdRequest::ProtectSocket { .. } => None,
            _ if !fds.is_empty() => Some(format!(
                "request carried {} unexpected descriptor(s)",
                fds.len()
            )),
            _ => None,
        };
        if let Some(reason) = fd_violation {
            drop(fds);
            if !send_response(
                stream,
                &error_response(ERROR_CODE_INVALID_REQUEST, reason),
                None,
            ) {
                break;
            }
            continue;
        }

        let (response, response_fd) = dispatch(daemon, owner, &request, &fds);
        let keep_open = send_response(stream, &response, response_fd.as_ref().map(AsFd::as_fd));
        if !keep_open {
            break;
        }
    }

    // A disconnecting owner must not leak its TUN or routes.
    // `rollback_owned` already cleared the fwmark and reverted
    // DNS when it tore the TUN down (see `revert_dns_to_direct`).
    let was_tun_owner = rollback_owned(&daemon.shared, owner);
    if !was_tun_owner {
        // No TUN was ours to tear down, but this connection may
        // have been the one that pointed DNS at its SOCKS5 proxy:
        // going away may have taken that proxy down with it.
        revert_dns_for_socks_owner(&daemon.shared, owner);
    }
}

/// Executes one decoded request and builds its response.
///
/// `response_fd` carries a dup of the TUN descriptor for a
/// successful `OpenTun`; it is sent by the caller and then dropped.
fn dispatch(
    daemon: &NetdDaemon,
    owner: u64,
    request: &NetdRequest,
    fds: &[std::os::fd::OwnedFd],
) -> (NetdResponse, Option<std::os::fd::OwnedFd>) {
    match request {
        NetdRequest::OpenTun { config } => dispatch_open(daemon, owner, config),
        NetdRequest::CloseTun => dispatch_close(daemon, owner),
        NetdRequest::ProtectSocket { fwmark } => {
            let response = dispatch_protect(daemon, *fwmark, fds);
            (response, None)
        }
        NetdRequest::Status => {
            let status = {
                let state = daemon.shared.lock_state();
                match &state.tun {
                    TunState::Empty => NetdStatus::inactive(),
                    TunState::Opening { config, .. } | TunState::Closing { config, .. } => {
                        NetdStatus::from_config(config)
                    }
                    TunState::Active { session, .. } => NetdStatus::from_config(session.config()),
                }
            };
            let status = status.with_dns(daemon.dns_status_snapshot());
            (NetdResponse::Status { status }, None)
        }
        NetdRequest::SetDns {
            config,
            upstream_path,
        } => (
            dispatch_set_dns(daemon, owner, config, *upstream_path),
            None,
        ),
        _ => (
            error_response(
                ERROR_CODE_INVALID_REQUEST,
                "request kind is not supported by this daemon version".to_owned(),
            ),
            None,
        ),
    }
}

/// Arms the DNS socket hook for a TUN being published as active:
/// while the TUN captures the default route, its `fwmark` is what
/// the hook stamps on Direct upstream DNS sockets so they bypass
/// the tunnel. Called with the state lock held, in the same hold
/// that publishes the TUN, so a Direct query arriving right after
/// publish is already marked (never sent unmarked into the
/// just-installed tunnel) and a shutdown rollback intervening
/// afterwards clears it again. A TUN that does not capture the
/// default route installs no fwmark rule, so its mark is 0.
fn arm_dns_fwmark(daemon: &NetdDaemon, config: &TunSetupConfig) {
    daemon.shared.dns_fwmark.store(
        if config.install_default_route {
            config.fwmark
        } else {
            0
        },
        Ordering::SeqCst,
    );
}

/// Handles `OpenTun`: exclusive single active TUN, owned by the
/// requesting connection.
fn dispatch_open(
    daemon: &NetdDaemon,
    owner: u64,
    config: &TunSetupConfig,
) -> (NetdResponse, Option<std::os::fd::OwnedFd>) {
    if let Err(error) = config.validate() {
        let reason = match &error {
            NetdError::InvalidConfig { reason } => reason.clone(),
            other => format!("{other}"),
        };
        return (error_response(ERROR_CODE_INVALID_CONFIG, reason), None);
    }
    // Reserve the slot before any backend side effect. From here
    // the slot is `Opening` until this handler publishes, fails, or
    // rolls back, so concurrent openers are refused before they
    // can create a competing device whose rollback would delete
    // this session's identically-keyed routes.
    {
        let mut state = daemon.shared.lock_state();
        if state.shutting_down {
            return (
                error_response(
                    ERROR_CODE_SHUTTING_DOWN,
                    "daemon is shutting down".to_owned(),
                ),
                None,
            );
        }
        if !matches!(state.tun, TunState::Empty) {
            return (
                error_response(
                    ERROR_CODE_ALREADY_ACTIVE,
                    "a TUN is already active (or opening/closing); close it before opening another"
                        .to_owned(),
                ),
                None,
            );
        }
        state.tun = TunState::Opening {
            owner,
            config: config.clone(),
        };
    }
    let mut session = match daemon.backend.open_tun(config) {
        Ok(session) => session,
        Err(error) => {
            finish_opening(&daemon.shared, owner);
            return (backend_error_response(&error), None);
        }
    };
    // Dup the descriptor for the reply while the session is still
    // local, then publish it under the reservation.
    let reply_fd = match session.tun_fd().try_clone_to_owned() {
        Ok(fd) => fd,
        Err(source) => {
            let error = BackendError::Io { source };
            if let Err(rollback) = session.teardown() {
                warn!(%error, %rollback, "failed to dup TUN descriptor and roll back");
            }
            finish_opening(&daemon.shared, owner);
            return (backend_error_response(&error), None);
        }
    };
    let mut unpublished = Some(session);
    let publish_error = {
        let mut state = daemon.shared.lock_state();
        let reserved = matches!(&state.tun, TunState::Opening { owner: opening_owner, .. } if *opening_owner == owner);
        if reserved && !state.shutting_down {
            // `take` keeps the session available for rollback when
            // publishing is refused below.
            let published = unpublished
                .take()
                .expect("session is present until publish");
            state.tun = TunState::Active {
                owner,
                session: published,
            };
            // Arm the DNS socket hook in the same lock hold that
            // publishes the TUN (see `arm_dns_fwmark`).
            arm_dns_fwmark(daemon, config);
            None
        } else {
            if reserved {
                state.tun = TunState::Empty;
            }
            Some(if state.shutting_down {
                error_response(
                    ERROR_CODE_SHUTTING_DOWN,
                    "daemon is shutting down".to_owned(),
                )
            } else {
                error_response(
                    ERROR_CODE_ALREADY_ACTIVE,
                    "a TUN is already active; close it before opening another".to_owned(),
                )
            })
        }
    };
    if let Some(response) = publish_error {
        // Publishing was refused (shutdown raced the open), so the
        // session is still local: roll it back without ever
        // answering success.
        if let Some(mut session) = unpublished
            && let Err(error) = session.teardown()
        {
            warn!(%error, "failed to roll back unpublished TUN session");
        }
        return (response, None);
    }
    (
        NetdResponse::TunOpened {
            interface_name: config.interface_name.clone(),
        },
        Some(reply_fd),
    )
}

/// Handles `CloseTun`: only the owning connection may close.
///
/// The slot moves to `Closing` before teardown starts and back to
/// `Empty` only after it finishes, so an opener cannot install a
/// new TUN while the old teardown is still deleting routes.
fn dispatch_close(daemon: &NetdDaemon, owner: u64) -> (NetdResponse, Option<std::os::fd::OwnedFd>) {
    {
        let state = daemon.shared.lock_state();
        let refusal = match &state.tun {
            TunState::Empty | TunState::Opening { .. } => Some(error_response(
                ERROR_CODE_NOT_ACTIVE,
                "no TUN is active".to_owned(),
            )),
            TunState::Closing { .. } => Some(error_response(
                ERROR_CODE_ALREADY_ACTIVE,
                "the TUN is already closing".to_owned(),
            )),
            TunState::Active {
                owner: active_owner,
                ..
            } if *active_owner != owner => Some(error_response(
                ERROR_CODE_UNAUTHORIZED,
                "the active TUN is owned by another connection".to_owned(),
            )),
            TunState::Active { .. } => None,
        };
        if let Some(response) = refusal {
            return (response, None);
        }
    }
    let Some((_, mut session)) = begin_teardown(&daemon.shared, Some(owner)) else {
        return (
            error_response(ERROR_CODE_NOT_ACTIVE, "no TUN is active".to_owned()),
            None,
        );
    };
    let mut torn_down = false;
    let response = match session.teardown() {
        Ok(()) => {
            torn_down = true;
            NetdResponse::TunClosed
        }
        Err(error) => {
            warn!(%error, "TUN teardown reported an error on close_tun");
            backend_error_response(&error)
        }
    };
    if torn_down {
        // The tunnel (and usually the exit proxy behind it) is
        // gone: stop marking DNS sockets and point DNS back at
        // the direct path before answering, so a resolver query
        // racing this response never hits a dead SOCKS5 port.
        // This happens while the slot is still `Closing`, so a
        // new `OpenTun` cannot publish (and arm its own mark)
        // into the window and then be stomped by this handler.
        clear_dns_fwmark(&daemon.shared);
        revert_dns_to_direct(&daemon.shared);
    }
    finish_teardown(&daemon.shared, owner);
    (response, None)
}

/// Handles `ProtectSocket` with the one descriptor the caller
/// verified is attached.
fn dispatch_protect(
    daemon: &NetdDaemon,
    fwmark: u32,
    fds: &[std::os::fd::OwnedFd],
) -> NetdResponse {
    if fwmark == 0 {
        return error_response(
            ERROR_CODE_INVALID_CONFIG,
            "fwmark must not be zero".to_owned(),
        );
    }
    let Some(fd) = fds.first() else {
        return error_response(
            ERROR_CODE_INVALID_REQUEST,
            "protect_socket carried no descriptor".to_owned(),
        );
    };
    match daemon.backend.protect_socket(fd.as_fd(), fwmark) {
        Ok(()) => NetdResponse::SocketProtected { fwmark },
        Err(error) => backend_error_response(&error),
    }
}

/// Handles `SetDns`: atomically applies a resolver config and an
/// upstream path to the hosted DNS server, which was validated at
/// its peer-credential check before dispatch (the same
/// `SO_PEERCRED` authorization as `OpenTun`/`CloseTun`).
///
/// A rejected config (the DNS server's own validation: `System`
/// mode, no usable servers, a mode the path cannot carry) leaves
/// the running configuration untouched and answers
/// `invalid_config`. A `Socks5` path is owned by the client that
/// applied it: until that connection's TUN closes, another client's
/// `SetDns` is refused with `dns_in_use` — letting it through would
/// re-point the incumbent's hosted DNS (and the newcomer's rollback
/// would then leave the incumbent egressing directly past its
/// still-armed fwmark bypass). The applying connection is remembered
/// while the path is `Socks5` so its disconnect can revert the path
/// (see [`revert_dns_to_direct`]).
fn dispatch_set_dns(
    daemon: &NetdDaemon,
    owner: u64,
    config: &DnsConfig,
    upstream_path: NetdDnsUpstreamPath,
) -> NetdResponse {
    // The state guard is held across the update and the owner
    // bookkeeping: a concurrent TUN-teardown revert (which takes
    // the same lock in `revert_dns_to_direct_locked`) can then
    // neither be overwritten by this update nor leave a stale
    // owner record behind. Early returns drop the guard.
    let mut state = daemon.shared.lock_state();
    if state.shutting_down {
        return error_response(
            ERROR_CODE_SHUTTING_DOWN,
            "daemon is shutting down".to_owned(),
        );
    }
    let Some(handle) = daemon.shared.dns_handle() else {
        // Hosting asked for but no live handle: the DNS task
        // ended and was reaped (handlers only run after a
        // successful bind). Hosting never requested is the
        // operator-facing `dns_not_enabled`.
        return if daemon.dns_hosting.is_some() {
            error_response(
                ERROR_CODE_BACKEND_ERROR,
                "hosted DNS server is no longer running".to_owned(),
            )
        } else {
            error_response(
                ERROR_CODE_DNS_NOT_ENABLED,
                "DNS hosting is not enabled on this daemon (start it with --dns-listen)".to_owned(),
            )
        };
    };
    // Checked before `handle.update_state`, under the same state
    // lock that records the owner, so a concurrent `SetDns` cannot
    // interleave between the check and the assignment. Placed after
    // the handle check so a dead DNS server reports as such rather
    // than as contention.
    if matches!(upstream_path, NetdDnsUpstreamPath::Socks5(_))
        && let Some(current_owner) = state.dns_socks_owner
        && current_owner != owner
    {
        return error_response(
            ERROR_CODE_DNS_IN_USE,
            "hosted DNS is already tunnelled by another corsax-netd client; \
             close that TUN (and its up session) before re-pointing DNS"
                .to_owned(),
        );
    }
    let new_state = DnsRoutingState::new(config.clone(), wire_path_to_backend(upstream_path));
    if let Err(error) = handle.update_state(new_state) {
        return if matches!(error, DnsError::RoutingChannelClosed) {
            error_response(
                ERROR_CODE_BACKEND_ERROR,
                format!("hosted DNS server is no longer running: {error}"),
            )
        } else {
            error_response(
                ERROR_CODE_INVALID_CONFIG,
                format!("invalid DNS configuration: {error}"),
            )
        };
    }
    state.dns_socks_owner = match upstream_path {
        NetdDnsUpstreamPath::Socks5(_) => Some(owner),
        _ => None,
    };
    // One snapshot for the reply (see `dns_status_snapshot`): the
    // client strict-matches both fields against its request.
    let applied = handle.state();
    NetdResponse::DnsUpdated {
        config: applied.config,
        upstream_path: backend_path_to_wire(applied.upstream_path),
    }
}
