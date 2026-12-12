# ADR-002: TUN privilege separation via `corsax-netd`

- Status: Accepted
- Date: 2026-12-12
- Scope: `corsax-net` IPC client, `bins/corsax-netd`, all TUN-mode routing

## Context

Creating a TUN device and installing system routes need
`CAP_NET_ADMIN`. The Host (UI, chain orchestrator, `smoltcp` data
plane) must never hold that privilege: it parses plugin traffic and
renders a desktop UI, so a compromise or a plain bug there must not
be able to reconfigure host networking. At the same time, routing
the whole system through a TUN has a loop hazard — the sockets that
carry tunnel traffic would themselves be routed into the TUN unless
exempted.

## Decision

A small privileged helper, `corsax-netd` (Apache-2.0, root or
`CAP_NET_ADMIN`), is the only component that creates TUN devices or
installs routes. The unprivileged Host reaches it over a Unix
domain socket (`/run/corsax/netd.sock` by default) using the shared
protocol and client in `crates/corsax-net::netd`. Plugin backends
stay out of process per ADR-001; nothing here changes that.

**Authorization.** Every connection is verified with `SO_PEERCRED`
and served only when the peer uid equals the daemon's configured
`--allowed-uid` (its own effective uid by default, so a root-run
daemon serving a uid-`1000` desktop Host is started with
`--allowed-uid 1000`). The socket file is created mode `0660` with
its group set to `--allowed-gid` or the allowed uid's primary gid
from `/etc/passwd` — without that, a foreign-uid Host could not
connect at all — but the file mode is not the authorization
mechanism: group access lets the Host connect, `SO_PEERCRED`
decides. Unauthorized peers are rejected loudly (error response
plus a log line naming the peer) before any request is executed.
The daemon also refuses to start on a non-socket path or when a
live instance already owns the socket, and removes only provably
stale socket files (connection refused) while unlinking, on
shutdown, only the exact file identity it bound.

**Descriptor handoff.** Requests are length-prefixed JSON sent one
at a time per connection. For `OpenTun` the daemon creates the
device and returns its descriptor in the same `sendmsg` as
`SCM_RIGHTS` ancillary data; the client passes that `OwnedFd`
straight to `TunForwarder::from_owned_fd`. The daemon keeps its
own descriptor in the backend session until teardown, so the
interface lifetime is governed by the session, not merely by the
client's copy. At most one TUN is active at a time, and only the
connection that opened it may close it.

**Loop prevention.** `OpenTun` carries an `fwmark` and a routing
table. Before capturing traffic, the daemon preserves the existing
default route (plus any configured bypass CIDRs) in that table and
installs `ip rule add fwmark <mark> table <table>`, then replaces
the main default route with the TUN device. The client passes each
upstream socket descriptor with `ProtectSocket`; the daemon stamps
`SO_MARK` on it (which itself needs the daemon's privilege), so
those sockets follow the preserved table instead of looping into
the TUN. Loopback upstreams need neither mechanism (the local
table wins), but non-loopback upstreams must use one of them.

**Automatic rollback.** Routes and the device belong to the
backend session, whose teardown is reverse-order and idempotent:
restore the original default route, delete the `fwmark` rule and
backup routes, then destroy the device. Teardown runs on
`CloseTun`, when the owning client disconnects (the handler sees
EOF and rolls back), on daemon shutdown (`SIGINT`/`SIGTERM` via the
binary's signal handling), after a failed partial setup, and from
the session's `Drop` as a last resort. `SIGKILL` cannot run
teardown; a crashed daemon can therefore leave the `fwmark` rule
and backup-table routes behind for the next start or an operator to
clean up — the next daemon refuses to install against that stale
state (preflight detects the leftover rule/table default) instead
of silently compounding it, but does not restore routes itself.

**Backend isolation.** Device creation (`tun-rs`) and routing
(`iproute2`) sit behind a `TunBackend`/`TunSession` trait pair in
the daemon. The production backend invokes `ip` as an argv array —
never a shell — with arguments built only from validated config
fields (interface names are restricted to a safe character set on
both client and daemon; the daemon never trusts wire input). An
in-memory mock backend implements the same trait so the full
protocol (`SO_PEERCRED`, `SCM_RIGHTS` handoff, `SO_MARK` request,
rollback) is integration-tested without root or host changes.

## Consequences

- **Small trusted surface:** the only privileged code is one
  daemon binary with no UI, no plugin loading, and no parsing of
  untrusted traffic beyond bounded, validated IPC frames
  (16 KiB maximum message).
- **Crash containment:** a Host crash closes its connection, which
  the daemon treats as a request to roll the TUN back; a daemon
  restart fails loudly instead of hijacking a live socket.
- **Hosts keep no privilege:** `TunForwarder::from_owned_fd*`
  needs no `CAP_NET_ADMIN` in the Host, and the in-process `bind`
  path remains only a privileged-developer convenience.
- **Costs:** one extra process and socket round-trip per setup,
  mark, and teardown; the daemon must be installed and started
  with the right `--allowed-uid` (a systemd unit is the expected
  vehicle); and the `ip`-command backend inherits `iproute2`
  output-shape fragility, contained by parsing strictly and by
  the trait seam if a netlink backend replaces it later. Hosts
  with multipath or multiple default routes fail closed (the
  capture refuses rather than approximating them) until a
  multipath-aware capture exists.

## Alternatives considered

- **Run the whole Host with `CAP_NET_ADMIN` / setcap.** Rejected:
  the entire UI and data plane become network-privileged.
- **A one-shot `sudo`/`pkexec` helper per TUN.** Rejected: no
  session to own rollback on disconnect, repeated password/agent
  friction, and no clean `ProtectSocket` channel.
- **Have the Host set `SO_MARK` itself.** Rejected: setting
  `SO_MARK` requires the same `CAP_NET_ADMIN` the design exists
  to withhold.
- **Replace the default route without a preserved table.**
  Rejected: upstream sockets would loop into the TUN with no
  exempt path back to the physical network.
