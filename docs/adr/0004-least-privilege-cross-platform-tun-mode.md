# Least-Privilege Cross-Platform TUN Mode

**Status:** Accepted

**Date:** 2026-12-25

**Scope:** `corsax-netd` (Linux helper), unprivileged TUN → SOCKS5 data plane, and Android `VpnService` seam.

## Context

Full-device routing requires elevated OS privileges on Linux and careful loop-free routing, crash recovery, and IPv6 handling. Running proxy, TLS, or plugin code as root widens the attack surface, and touching OS DNS inside TUN caused conflicts in the previous project.

## Decision

Support only `proxy_only` (the default unprivileged fallback when `corsax-netd` is absent) and `tun` routing modes. System Proxy, Split Tunneling, and Kill Switch are out of scope for MVP.

Use `tun-rs` for cross-platform TUN device I/O, wrapping a raw file descriptor. A platform seam remains for future Windows support, which does not use `SCM_RIGHTS`.

On Linux, a small `corsax-netd` daemon creates the TUN device and passes its raw fd to the unprivileged Host over UDS via `SCM_RIGHTS`. Packet parsing, TLS, and plugins never run as root. On Android, `VpnService` provides the raw TUN fd to the same unprivileged TUN → SOCKS5 data plane.

For Linux IPC and daemon hardening:

- Never shell out to `ip` or other external CLI tools; use netlink directly and strictly validate every IPC parameter.
- Verify `SO_PEERCRED` on UDS connections and strictly validate `cmsg_len` when handling `SCM_RIGHTS`.

For loop-free egress, use Linux policy routing with a separate routing table, avoiding legacy cgroup v1 / `net_cls` and fragile /32 server-IP host routes. A bypass policy rule (`fwmark`, `uidrange`, or cgroup v2) points to `main`:

- High priority: bypassed plugin traffic looks up `main` (the untouched real default route).
- Mid priority: look up `main` with `suppress_prefixlength 0` (preserves LAN, Docker, and loopback).
- Low priority: look up `<corsax_table>`, containing `0.0.0.0/0` → `dev corsax0`, plus IPv6 routed or explicitly blocked in the same table to prevent IPv6 leaks.

On Android, use `addDisallowedApplication(ownPackage)` for MVP simplicity. System-wide “Block connections without VPN” lockdown mode requires per-socket `VpnService.protect()` later.

For crash recovery, a Host UDS disconnect (EOF, crash, or `kill -9`) causes `corsax-netd` to immediately remove the TUN device, rules, and custom routing table. On startup, `corsax-netd` reads `/run/corsax-netd/` state to clean up leftovers from a previous crash. Keep a clean-state flag seam so a future strict kill switch can intentionally preserve block rules.

DNS is out of scope for the MVP: neither the Linux TUN path nor the Android
`VpnService` integration changes `/etc/resolv.conf` or resolver settings.
ADR-0005 explicitly defers the DNS reference from this ADR; DNS remains deferred
to a future ADR (ADR-0006 now covers plugin storage, schema, and packaging, not DNS).

For daily use, `corsax-netd` runs via the supplied minimal systemd unit with a
group-writable UDS socket. The desktop app also implements a one-click
`pkexec`/polkit helper installer that stages `install-helper.sh`, the systemd
unit, and the `corsax-netd` binary and runs the script through `pkexec` (see
[`crates/corsax-netd/INSTALL.md`](../../crates/corsax-netd/INSTALL.md) and
`src/helper.rs`). Separate D-Bus/polkit packaging for system integration remains
deferred.

## Alternatives Considered

- Running proxy, UI, or plugins as root: rejected due to the expanded attack surface.
- Shelling out to `ip`: rejected due to command-injection and interface-name CVE risks.
- Split-default `0.0.0.0/1` + `128.0.0.0/1` in `main`: rejected in favor of a dedicated routing table, so bypassed plugin traffic cleanly hits `main` without matching TUN routes.
- Legacy cgroup v1 (`net_cls`) or /32 host-route bypasses: rejected due to real-world breakage with systemd, containers, and multi-IP reconnects.

## Consequences

The design minimizes the trusted computing base, avoids stray CLI-injection bugs, restores state cleanly on crash or exit, avoids DNS-vs-TUN coupling, and uses one shared unprivileged data plane across Linux and Android.

Trade-offs include more careful netlink and `SCM_RIGHTS` code in `corsax-netd`, IPv4-first focus with IPv6 blocked or deferred if full dual-stack is not ready, and Android lockdown mode deferred to per-socket `protect()`.

## Implementation notes (2026-12-26)

### Bypass selectors and cgroup v2 socket marking

`corsax-netd` protocol version 2 keeps the fixed 64-byte request layout and adds a
validated `BypassSelector` (`Fwmark`, `UidRange`, or `CgroupV2`). All three keep
the same three-tier policy layout; `Fwmark` is the default and the selector used
by the standalone netns script, `UidRange` installs a `from all uidrange`
high-priority rule, and `CgroupV2` installs the high-priority `fwmark` rule while
a scoped eBPF program marks unprivileged plugin sockets.

For `CgroupV2`, the daemon (running as root) creates and owns
`/sys/fs/cgroup/corsax-netd` on the unified cgroup v2 hierarchy, loads a
four-instruction `BPF_PROG_TYPE_CGROUP_SOCK` program at
`BPF_CGROUP_INET_SOCK_CREATE` through raw `SYS_bpf` (`BPF_PROG_LOAD`), and
attaches it with `BPF_LINK_CREATE`. The program sets `struct bpf_sock.mark` to
the session fwmark (the app default is `0x00c0ffee`), so rule `1000` matches
plugin sockets without `CAP_NET_ADMIN` or `SO_MARK` on the plugin. The plugin
PID from the request is moved into the cgroup before the plugin's VPN sockets are
created. The returned link fd is owned by `LinuxSystem` for the session: closing
it or crashing the daemon auto-detaches the program. Rollback and teardown move
PIDs back to the root cgroup and remove the daemon-owned directory; startup
stale-state recovery does the same for recorded `CgroupV2` state. BPF/verifier
failures map to `SystemFailure` (`SystemError::Cgroup`). Because real cgroup v2
and BPF attach require root capabilities, this runtime is covered by layout and
filesystem/rollback unit tests rather than the unprivileged `unshare -rn` script;
the `CgroupV2` path still needs manual privileged verification.

### App `--mode` workflow

The desktop window and CLI select routing mode with `proxy_only` or `tun` (the
`proxy-only` spelling is accepted for `proxy_only`); the default is
`proxy_only`, and it never contacts `corsax-netd` or creates a TUN device. Tun
mode is Linux-only and requires `corsax-netd` to be running at
`/run/corsax-netd/netd.sock` with peer authorization for the desktop user.

In tun mode the worker follows the ordering above: load and `launch()` the
plugin, read its PID, request `CreateTun` from netd with `CgroupV2 { plugin_pid }`
and the defaults (`corsax0`, table `520`, priority base `1000`, fwmark
`0x00c0ffee`, prefix `10.20.30.1/24`), call `host.start()` while the plugin is in
the marked cgroup, then start the unprivileged TUN → SOCKS5 forwarder against the
plugin's `socks5_addr`. The netd UDS stream stays open in the active session for
the tunnel lifetime. Disconnect, Quit, plugin monitor errors, and tun setup
failures stop the forwarder, close the netd stream (triggering netd teardown of
TUN, rules, table routes, cgroup/BPF link, and state), and then stop the plugin;
`kill -9` of the app closes the UDS stream automatically and produces the same
teardown. Tun mode reports `corsax-netd is not running` in the window when the
socket is unavailable. It never falls back silently: an explicit **Use Proxy**
action selects `proxy_only` and retries Connect, while an explicit `--mode`
CLI lock keeps the fallback disabled. Non-Linux builds report tun mode as
unsupported.

System Proxy, Split Tunneling, Kill Switch, and DNS changes remain out of scope
for this implementation.

### UDS socket ownership and peer authorization

The daemon publishes `/run/corsax-netd/netd.sock` with mode `0660` under the
root-owned `/run/corsax-netd` directory (`0755`), applying final ownership and
mode to a temporary socket inode before an atomic `RENAME_NOREPLACE`. The
`SO_PEERCRED` allowlist and the filesystem ownership are kept aligned:

- `--client-uid` authorizes that uid and chowns the socket owner to it, so the
  desktop user can connect to the `0660` socket in the single-user MVP.
- `--client-gid` accepts a numeric gid or group name, authorizes effective or
  supplementary group membership, and sets the socket group ownership.
- With neither flag the socket stays `root:root` and only root is authorized.

The root-owned parent directory prevents clients from unlinking or replacing
the socket. Chowning the socket owner follows the authorized uid, which is safe
for the single-user MVP but gives that uid ownership of the socket inode (it
can change its mode; `SO_PEERCRED` still rejects unauthorized peers) and does
not scale to multiple uids. The group-ownership path (`root:<dedicated-group>`
with `--client-gid`) remains the preferred policy for multi-user deployments.
A named-group chown failure aborts startup rather than leaving a root-owned
socket; numeric ids retain the user-namespace warning-and-continue behavior for
isolated tests. Supplementary group lookup is size-bounded and fails closed, so
a normal desktop user can use `usermod -aG corsax` after re-login without changing
their primary group.
