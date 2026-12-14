//! TUN teardown and rollback: moving the slot through
//! `Closing`, reverting hosted DNS to `Direct`, and rolling the
//! active session back on disconnect and shutdown.

use std::sync::atomic::Ordering;

use tracing::{info, warn};

use crate::backend::TunSession;

use super::state::{DaemonState, SharedState, TunState};

/// Moves an `Active` slot into `Closing` and returns its session
/// for teardown outside the lock.
///
/// When `owner` is `Some`, only that connection's session is taken.
/// Returns the previous owner token with the session.
pub(super) fn begin_teardown(
    shared: &SharedState,
    owner: Option<u64>,
) -> Option<(u64, Box<dyn TunSession>)> {
    let mut state = shared.lock_state();
    let active_owner = match &state.tun {
        TunState::Active {
            owner: active_owner,
            ..
        } => Some(*active_owner),
        _ => None,
    }?;
    if owner.is_some_and(|want| want != active_owner) {
        return None;
    }
    let TunState::Active { owner, session } = std::mem::replace(&mut state.tun, TunState::Empty)
    else {
        return None;
    };
    let config = session.config().clone();
    state.tun = TunState::Closing { owner, config };
    Some((owner, session))
}

/// Releases a `Closing` slot owned by `owner` back to `Empty` after
/// its teardown finished.
pub(super) fn finish_teardown(shared: &SharedState, owner: u64) {
    let mut state = shared.lock_state();
    if matches!(&state.tun, TunState::Closing { owner: closing_owner, .. } if *closing_owner == owner)
    {
        state.tun = TunState::Empty;
    }
}

/// Releases an `Opening` reservation owned by `owner` back to
/// `Empty` (used when opening fails before publishing).
pub(super) fn finish_opening(shared: &SharedState, owner: u64) {
    let mut state = shared.lock_state();
    if matches!(&state.tun, TunState::Opening { owner: opening_owner, .. } if *opening_owner == owner)
    {
        state.tun = TunState::Empty;
    }
}

/// Clears the fwmark cell the DNS socket hook reads, so upstream
/// DNS sockets stop being marked (no TUN captures traffic anymore).
pub(super) fn clear_dns_fwmark(shared: &SharedState) {
    shared.dns_fwmark.store(0, Ordering::SeqCst);
}

/// Reverts the hosted DNS server's upstream path to `Direct` and
/// forgets which connection applied a `Socks5` path.
///
/// This is the safety fallback that keeps system DNS from
/// deadlocking on a closed SOCKS5 port: it runs whenever the TUN
/// is torn down (close, owner disconnect), because the exit proxy
/// the path points at usually dies with the tunnel. The resolver
/// config is kept — only the path reverts. A failed revert (the
/// just-applied config somehow no longer validates over `Direct`)
/// is logged loudly rather than propagated: the previous path
/// stays in effect and `Status` keeps reporting it truthfully.
///
/// The caller must hold the state lock: clearing the Socks5-owner
/// record and publishing `Direct` are then atomic against
/// `SetDns` (which takes the same lock across its update), so a
/// `Socks5` applied concurrently with a teardown can neither land
/// after the revert (aiming DNS at a dead proxy) nor leave a stale
/// owner record against a `Direct` path. Lock order is state →
/// DNS update lock; no path takes them in reverse.
fn revert_dns_to_direct_locked(shared: &SharedState, state: &mut DaemonState) {
    state.dns_socks_owner = None;
    let Some(handle) = shared.dns_handle() else {
        return;
    };
    if matches!(handle.upstream_path(), corsax_dns::DnsUpstreamPath::Direct) {
        return;
    }
    match handle.set_upstream_path(corsax_dns::DnsUpstreamPath::Direct) {
        Ok(()) => info!("hosted DNS upstream reverted to Direct after TUN teardown"),
        Err(error) => {
            warn!(%error, "failed to revert hosted DNS upstream to Direct after TUN teardown");
        }
    }
}

/// Reverts the hosted path to `Direct`; see
/// [`revert_dns_to_direct_locked`].
pub(super) fn revert_dns_to_direct(shared: &SharedState) {
    let mut state = shared.lock_state();
    revert_dns_to_direct_locked(shared, &mut state);
}

/// Reverts the hosted path to `Direct` when `owner` was the
/// connection that applied the current `Socks5` path (its
/// disconnect may have taken the proxy down). The check and the
/// revert happen under one state-lock hold.
pub(super) fn revert_dns_for_socks_owner(shared: &SharedState, owner: u64) {
    let mut state = shared.lock_state();
    if state.dns_socks_owner == Some(owner) {
        revert_dns_to_direct_locked(shared, &mut state);
    }
}

/// Marks shutdown, then tears down the active session, if any, and
/// logs the outcome. A session still being opened is left to its
/// opener, which sees `shutting_down` at publish time and rolls
/// back itself.
pub(super) fn rollback_active(shared: &SharedState) {
    {
        let mut state = shared.lock_state();
        state.shutting_down = true;
    }
    match begin_teardown(shared, None) {
        Some((owner, mut session)) => {
            if let Err(error) = session.teardown() {
                warn!(%error, "failed to roll back active TUN during cleanup");
            }
            // Teardown first (routes stay live while they are
            // being removed), then stop marking and revert DNS,
            // and only then free the slot: an opener can never
            // publish into the window and have its mark stomped.
            clear_dns_fwmark(shared);
            revert_dns_to_direct(shared);
            finish_teardown(shared, owner);
        }
        None => clear_dns_fwmark(shared),
    }
}

/// Tears down the active session only when `owner` owns it,
/// returning whether a session was taken (torn down above).
pub(super) fn rollback_owned(shared: &SharedState, owner: u64) -> bool {
    let Some((_, mut session)) = begin_teardown(shared, Some(owner)) else {
        return false;
    };
    let torn_down = match session.teardown() {
        Ok(()) => true,
        Err(error) => {
            warn!(%error, "failed to roll back TUN after client disconnect");
            false
        }
    };
    if torn_down {
        // Still `Closing`, so no new TUN can publish yet: stop
        // marking and revert DNS before the slot is freed.
        clear_dns_fwmark(shared);
        revert_dns_to_direct(shared);
    }
    finish_teardown(shared, owner);
    true
}
