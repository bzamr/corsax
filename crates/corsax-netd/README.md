# corsax-netd

Hardened Linux privileged helper for Corsax TUN mode, implementing the Linux
half of [ADR-0004](../../docs/adr/0004-least-privilege-cross-platform-tun-mode.md).

> **App integration:** The Corsax desktop app talks to this daemon only in TUN
> mode, selected in the window or with explicit `--mode tun`. Proxy mode uses
> the plugin's local SOCKS5 endpoint and never contacts `corsax-netd` or creates
> a TUN device. If netd is unavailable, the window shows a non-fatal error and
> offers **Use Proxy** unless an explicit `--mode` CLI lock prevents the change.
> In tun mode the app connects to
> `/run/corsax-netd/netd.sock`, requests a `CreateTun` session with a `CgroupV2`
> selector carrying the plugin PID, keeps the UDS stream open for the tunnel
> lifetime, and relies on the daemon to tear everything down when the app
> disconnects, quits, or crashes. The app's default TUN settings are `corsax0`,
> table `520`, priority base `1000`, fwmark `0x00c0ffee`, and `10.20.30.1/24`.

## Purpose and scope

`corsax-netd` is a small root helper that owns only privileged network setup:

- Creates a TUN device (`corsax0` by default) with `tun-rs` and passes its raw
  file descriptor to the unprivileged Host over a Unix domain stream socket
  using `SCM_RIGHTS`.
- Installs a loop-free three-tier policy routing layout for IPv4 and mirrored
  IPv6 rules that prevent IPv6 leaks.
- For the `CgroupV2` bypass selector, creates a daemon-owned cgroup v2
  directory, loads and attaches a tiny eBPF `sock_create` program that marks new
  plugin sockets with the session fwmark, and moves the plugin PID into that
  cgroup.
- Removes its TUN, rules, custom-table routes, cgroup/BPF attachment, and state
  file immediately on client disconnect, error, or termination, and recovers
  leftovers from a previous crash on startup.

Out of scope for this crate and MVP (per ADR-0004): packet parsing, TLS,
plugins, DNS configuration (`/etc/resolv.conf`, `systemd-resolved`), legacy
cgroup v1 / `net_cls`, `/32` host-route bypasses, Windows support, and an
enabled strict kill switch. The future strict kill-switch seam exists as
`TeardownPolicy::PreserveBlockRules` but is not enabled; every MVP session
records and uses `TeardownPolicy::CleanAll`. A one-click `pkexec`/polkit helper
installer is implemented: the desktop app stages `install-helper.sh`, the
systemd unit, and the daemon binary, then runs the script through `pkexec` (see
[INSTALL.md](INSTALL.md)). D-Bus/polkit packaging as separate system
integration remains deferred.

## Crate layout

- `src/protocol.rs` — strict fixed-layout versioned IPC messages and typed
  validation (table id, fwmark, bypass selector, priorities, interface name,
  IPv4 prefix).
- `src/peercred.rs` — `SO_PEERCRED` lookup and uid/gid/group-membership policy.
- `src/fdpass.rs` — strict single-fd `SCM_RIGHTS` send/receive.
- `src/state.rs` — state record schema, atomic write, corrupt-state handling.
- `src/netlink.rs` — direct blocking `NETLINK_ROUTE` link/address/rule/route
  operations with exact-match cleanup and rollback.
- `src/bpf.rs` — raw `SYS_bpf` `BPF_PROG_LOAD`/`BPF_LINK_CREATE` wrappers for
  the four-instruction cgroup `sock_create` mark program, with
  `#[repr(C)]` attribute layouts matching `/usr/include/linux/bpf.h`.
- `src/cgroup.rs` — cgroup v2 directory create/attach/PID-move session,
  link-fd lifetime, rollback, teardown, and stale-directory recovery.
- `src/linux.rs` — `SystemOps` implementation using `tun-rs`
  (`default-features = false`), `netlink.rs`, and the cgroup/BPF runtime.
- `src/main.rs` — daemon CLI, group/socket setup, signalfd + poll loop, session
  lifecycle.
- `systemd/corsax-netd.service` — minimal system service for daily use.
- `INSTALL.md` — concise systemd installation and verification guide.
- `examples/netd_client.rs` — test client harness used by the netns script.
- `tests/standalone_netns.sh` — isolated `unshare -rn` verification script.

## CLI flags

```text
corsax-netd [--socket PATH] [--state PATH] [--client-uid UID] [--client-gid GID|GROUP]
```

| Flag | Default | Meaning |
|---|---|---|
| `--socket PATH` | `/run/corsax-netd/netd.sock` | UDS path to create. Socket mode is `0660`; missing parent directories are created. |
| `--state PATH` | `/run/corsax-netd/state.json` | Atomic session state file used for crash recovery. |
| `--client-uid UID` | unset | Authorize peers whose effective uid equals `UID`; also sets the socket's owner uid so that peer can connect to the `0660` socket. |
| `--client-gid GID/GROUP` | unset | Authorize peers whose effective gid or account group memberships include `GID`/`GROUP`; also sets the socket's group ownership for the `0660` socket. Names are resolved with the system group database. Numeric ids in a user namespace retain the warning-and-continue behavior. |
| `--help`, `-h` | — | Print usage and exit successfully. |

If neither `--client-uid` nor `--client-gid` is supplied, the daemon defaults
to **root-only** (`uid 0`). Peers are authorized when their uid, effective gid,
or account group memberships match the configured allowlist. Group membership
lookup is size-bounded and fails closed. The example client flags are documented in
`examples/netd_client.rs --help`; `--selector cgroup_v2` requires
`--plugin-pid`.

## systemd installation

See [INSTALL.md](INSTALL.md) for the concise one-time group/user and systemctl
instructions. The supplied [system unit](systemd/corsax-netd.service) runs as
root with `--client-gid corsax`, creating `/run/corsax-netd/netd.sock` as
`root:corsax` with mode `0660`. A named-group lookup or ownership failure stops
startup instead of silently leaving a root-owned socket.

### Socket ownership and access model (MVP)

The socket is published with mode `0660` inside the root-owned
`/run/corsax-netd` directory (`0755`). The directory ownership keeps clients
from unlinking, renaming, or replacing the socket; only the daemon start/stop
path in root-owned setup can do that.

- `--client-uid UID` authorizes that uid via `SO_PEERCRED` and chowns the
  socket owner to `UID` so the desktop user can traverse and connect to the
  `0660` socket.
- `--client-gid GID|GROUP` authorizes that gid or the named group's members
  (including supplementary groups) and sets the socket group ownership.
- With both flags, both sides are applied; with neither, the socket stays
  `root:root` and only root is authorized.

This single-UID ownership choice is intentional for the desktop MVP: the
allowlist and filesystem access agree on the same uid. The trade-off is that
socket ownership follows the uid, so that uid can `chmod` its own socket inode
(availability/self-DoS only; `SO_PEERCRED` still rejects unauthorized peers)
and does not scale to multiple authorized uids. For multi-user deployments or
stricter separation, prefer `root:<dedicated-group>` with `--client-gid` (for
example a `corsax` group) and mode `0660`; the daemon already supports this
without chowning the owner.

For a named group, a failed `chown` is a startup error: the daemon never
publishes a root-owned socket after failing to apply the requested group. For
numeric ids, an unmapped id in a user namespace still logs a warning and
continues for the standalone netns tests. On a normal host, watch for a
`chown ... failed` warning with numeric ids: the socket may remain root-owned
and an unprivileged client will get `EACCES`. The parent directory is created
by the daemon; keep it root-owned and `0755` (never world-writable).

## Wire protocol summary

The socket is an `AF_UNIX` `SOCK_STREAM`; every message is a 4-byte
little-endian payload length followed by an exact-size payload.

- **Magic:** `CORSXND\0` (8 bytes); **version:** `2`.
- **Request** (64-byte payload):
  - `magic[8]`, `version: u16`, `command: u8` (`1 = CreateTun`),
    `selector_kind: u8` (`1 = Fwmark`, `2 = UidRange`, `3 = CgroupV2`)
  - `table_id: u32`, `fwmark: u32`, `priority_base: u32`
  - `ipv4_addr[4]`, `prefix_len: u8`, `reserved[3]`
  - `ifname[16]` NUL-padded ASCII
  - `selector_data[16]`:
    - `Fwmark`: all 16 bytes reserved zero (uses the `fwmark` field)
    - `UidRange`: `uid_start: u32`, `uid_end: u32`, `reserved[8]`
    - `CgroupV2`: `plugin_pid: u32`, `reserved[12]` (uses the `fwmark` field)
- **Response** (16-byte payload):
  - `magic[8]`, `version: u16`, `status: u8` (`1 = Ok`, `2 = Error`),
    `error_code: u8`, `reserved[4]`
  - Error codes: `Unauthorized (1)`, `InvalidRequest (2)`,
    `UnsupportedVersion (3)`, `Busy (4)`, `SystemFailure (5)`.

Validation rejects wrong/oversized/truncated frame lengths, bad magic or
version, unknown command/status/error tags, unknown selector kinds, any nonzero
reserved byte, trailing bytes after a frame, and out-of-range typed fields.
`table_id` excludes kernel reserved tables `0`, `253`, `254`, `255`; `fwmark`
must be nonzero; priority base must be at least `1000` and allow three
consecutive tiers; `ifname` is `1..=15` bytes of `[A-Za-z0-9_.-@+]` and cannot
start with `.`; prefix length is `0..=32`. `UidRange` requires
`1 <= uid_start <= uid_end`; `CgroupV2` requires `plugin_pid > 0` and a nonzero
`fwmark`. A `Fwmark` selector must agree with the request's `fwmark` field.

On success the daemon writes `Response::Ok` and then sends exactly one TUN fd
over `SCM_RIGHTS` with a one-byte `0xA5` marker. Only one active session is
allowed at a time; another authorized client receives `Busy`.

## Security properties

- **`SO_PEERCRED` authorization and socket ownership:** every accepted
  connection reads kernel peer credentials via `getsockopt(SO_PEERCRED)` and
  checks the configured uid/gid allowlist. If that fails, the daemon resolves
  the peer account's supplementary groups with a size-bounded, fail-closed NSS
  lookup before deciding. Empty allowlists deny all; the daemon defaults to
  uid 0. The socket is mode `0660` and is chowned to the configured
  `--client-uid`/`--client-gid` so authorized peers can traverse and connect to
  `/run/corsax-netd/netd.sock`; if neither flag is set the socket stays
  root-owned and only root can connect.
- **Strict `SCM_RIGHTS` validation:** receive checks `MSG_CTRUNC`/`MSG_TRUNC`,
  exact `msg_controllen`, exactly one `SOL_SOCKET`/`SCM_RIGHTS` control message,
  exact `cmsg_len == CMSG_LEN(sizeof(RawFd))`, exactly one fd, and the marker
  byte. Any extra or stray received fd is closed via a drop guard on every
  rejection path.
- **No external CLI tools:** `src/netlink.rs` talks directly to `NETLINK_ROUTE`
  via `netlink-sys`/`netlink-packet-route`; `tun-rs` is compiled with
  `default-features = false` so its CLI-based address-management feature is not
  linked. The daemon source contains no `std::process::Command`/`Command::new`/
  `exec` usage (the standalone test script asserts this by grep).
- **Race-free socket publication:** Linux refuses `bind(2)` onto an existing
  path, and `fchmod`/`fchown` on a bound AF_UNIX fd affect the sockfs inode, not
  the filesystem inode. The daemon therefore binds a temporary socket in the
  same directory under umask `0077`, applies the final owner/group ownership
  and `0660` mode to that inode, and atomically renames it onto the public path
  with `RENAME_NOREPLACE`. The public path never appears with permissive mode
  or the wrong group. Existing stale paths are removed only when they are Unix
  sockets and a connect probe confirms no live listener; a live listener and
  any non-socket entry (regular file or symlink) are refused. A non-socket
  temporary path is likewise never unlinked.
- **Bounded request reads:** an authorized client's request read has a 5-second
  `SO_RCVTIMEO` bound. A peer that connects and sends nothing or a partial
  frame is rejected as `InvalidRequest` instead of blocking the single-threaded
  event loop or delaying `signalfd` termination handling indefinitely.
- **Minimal trusted computing base:** the daemon creates the TUN device and
  policy routing only; it does not parse packets, terminate TLS, load plugins,
  or modify DNS files.
- **Strict state handling:** only daemon-owned resources matching the recorded
  policy are removed; corrupt state never triggers blind deletion. The state
  file is removed only when this session wrote it and cleanup succeeded;
  cleanup failures keep it for recovery. Partial setup rolls back the exact
  rules and IPv4 route already installed, and cleanup resolves the TUN index
  from the recorded `ifname` rather than guessing from table routes.
- **Complete netlink dumps:** reply datagrams are received with
  `recv_from_full` (no fixed-size truncation) and replies carrying
  `NLM_F_DUMP_INTR` are rejected so conflict checks and cleanup never treat an
  interrupted or oversized dump as complete.
- **Scoped cgroup v2 bypass:** the BPF program is loaded from a fixed
  four-instruction byte sequence, attached only to the daemon-owned
  `/sys/fs/cgroup/corsax-netd` cgroup, and kept alive solely by the link fd.
  Cleanup moves only PIDs recorded in that cgroup to the root cgroup and never
  removes unrelated cgroups.

## Three-tier policy routing and IPv6 leak prevention

For both `AddressFamily::Inet` and `AddressFamily::Inet6`, the daemon installs
three rules from one validated priority base (`base >= 1000`):

1. **High (`base`, default `1000`):** the validated `BypassSelector` determines
   the match — `Fwmark` installs `from all fwmark <fwmark> lookup main`,
   `UidRange` installs `from all uidrange <start>-<end> lookup main`, and
   `CgroupV2` installs `from all fwmark <fwmark> lookup main` while its eBPF
   `sock_create` program applies that fwmark to plugin sockets. Bypassed traffic
   uses the untouched real default route.
2. **Mid (`base + 1`, default `1001`):**
   `from all lookup main suppress_prefixlength 0` — preserves connected/LAN,
   Docker, and loopback routes without catching the default route.
3. **Low (`base + 2`, default `1002`):** `from all lookup <table_id>` — sends
   unmarked default traffic to the custom table.

`UidRange` selects traffic by owner UID without requiring CAP_NET_ADMIN or
`SO_MARK` on the client.

`CgroupV2` selects unprivileged plugin traffic without requiring CAP_NET_ADMIN
or `SO_MARK` on the plugin:

- The daemon checks that the unified cgroup v2 hierarchy is mounted at
  `/sys/fs/cgroup` and creates `/sys/fs/cgroup/corsax-netd` (clearing a stale
  daemon-owned directory first if present).
- `src/bpf.rs` loads a four-instruction `BPF_PROG_TYPE_CGROUP_SOCK` program
  (`r2 = mark; *(u32 *)(r1 + 16) = r2; r0 = 1; exit`) with
  `expected_attach_type = BPF_CGROUP_INET_SOCK_CREATE`, then attaches it to the
  directory fd with `BPF_LINK_CREATE`.
- The plugin PID from the request is written to
  `/sys/fs/cgroup/corsax-netd/cgroup.procs`.
- The returned link fd is kept open by `LinuxSystem` for the session lifetime;
  closing it or crashing the daemon auto-detaches the program.
- Rollback on any setup failure drops the link and removes the directory.
  Teardown drops the link first, moves every PID in the cgroup back to the root
  cgroup, and removes the directory. Startup stale-state recovery performs the
  same stale-directory cleanup when the recorded selector is `CgroupV2`.
  BPF/verifier failures are reported as `SystemFailure` (`SystemError::Cgroup`).

The custom IPv4 table (`table_id`, default `520`) contains
`0.0.0.0/0 dev <ifname>` (installed via netlink with the TUN link/address).
The custom IPv6 table contains an explicit `::/0` **unreachable** route so
IPv6 traffic hitting the low-priority rule cannot bypass the tunnel and leak.

Before applying policy, the daemon dumps existing IPv4 and IPv6 rules and
refuses with `SystemFailure` if any requested priority is already occupied by
an unrelated rule. Partial application rolls back rules and custom routes;
session teardown deletes only exact-matching daemon rules and routes, in order
rules → table routes → TUN link → state file. Missing links/rules/routes are
ignored so cleanup is idempotent.

## State, recovery, and clean-state seam

`state.json` records `ifname`, `table_id`, `priorities`, `fwmark`, the optional
`bypass` selector, daemon `pid`, and `teardown_policy`. It is written
atomically after policy setup (same-directory temporary file, `sync_all`,
`rename`) and removed on clean teardown. Legacy state files without `bypass`
still parse and clean up using the recorded `fwmark` as a `Fwmark` selector.

Teardown is driven by client stream EOF/error (including `kill -9`), daemon
`SIGTERM`/`SIGINT` (blocked and delivered via signalfd), and setup failures
after partial resource creation. On startup, before accepting connections, the
daemon reads the state file:

- Valid stale state: removes only the recorded daemon-owned rules, custom
  routes, TUN link, and (for `CgroupV2` state) any leftover
  `/sys/fs/cgroup/corsax-netd` directory after moving its processes back to the
  root cgroup, then removes the stale state file.
- Corrupt state (invalid JSON, schema, or invariants): logs a warning and
  leaves system rules, TUN links, and the state file untouched; the daemon
  still starts and serves valid clients.
- Missing state: nothing to recover.

`TeardownPolicy` is the clean-state seam: `CleanAll` is the only MVP policy;
`PreserveBlockRules` exists for a future strict kill switch and is not exposed
as enabled behavior. `SystemOps` (with `LinuxSystem`) keeps this logic
testable and leaves room for a non-Linux platform seam later.

## Running with the desktop app (manual MVP verification)

This workflow is for a real privileged manual verification session; the
non-privileged test suite and the standalone netns script do not enable TUN
mode on the host.

1. For normal daily use, follow [INSTALL.md](INSTALL.md) to install the system
   unit and authorize the desktop user's `corsax` group membership. For a
   manual verification session, start the daemon as root with the same literal
   group name:

   ```bash
   sudo corsax-netd --client-gid corsax
   ```

   With neither credential flag the daemon accepts root only. Named-group
   lookup or ownership failures stop startup; numeric-id namespace warnings
   are documented above.

2. Launch the app with a plugin in tun mode:

   ```bash
   corsax --plugin /path/to/plugin --mode tun
   ```

   `--mode proxy_only` (the default) does not contact `corsax-netd`.

3. Connect in the app, then verify the daemon-owned state:

   ```bash
   ip link show corsax0
   ip rule show
   ip route show table 520
   cat /run/corsax-netd/state.json
   ```

   Expect the three policy tiers at priorities `1000/1001/1002` (IPv4 and
   IPv6), the custom table's IPv4 default route via `corsax0` and the IPv6
   unreachable route, and a `CgroupV2` selector recorded in `state.json`.
   Confirm the plugin PID is in `/sys/fs/cgroup/corsax-netd/cgroup.procs` while
   connected and that the plugin's unprivileged egress uses the real default
   route (the high-priority rule `1000`) instead of looping into `corsax0`
   without needing `CAP_NET_ADMIN` or `SO_MARK`.

4. Disconnect or quit the app and confirm `corsax0`, the rules, table `520`
   routes, the `/sys/fs/cgroup/corsax-netd` directory, and `state.json` are
   removed and normal internet routing is restored. Repeat with
   `kill -9 <app-pid>` while connected and confirm the same teardown happens
   immediately from the netd UDS EOF.

`corsax-netd` never touches `/etc/resolv.conf` or `systemd-resolved`, and this
MVP does not implement System Proxy, Split Tunneling, or Kill Switch.

## Standalone netns verification

Run from the repository root:

```bash
bash crates/corsax-netd/tests/standalone_netns.sh
```

The script builds the daemon and `netd_client` example, then runs all network
setup and assertions inside an isolated `unshare -rn` network namespace (the
host network is untouched). It needs `/dev/net/tun` access and `CAP_NET_ADMIN`
inside the user+net namespace (available on this host). The script itself uses
`ip`, `ping`, and `setpriv` only for test assertions; the daemon never invokes
them.

Coverage includes baseline routing, `0660` socket mode, refusal to unlink a
non-socket `--socket` path, `SO_PEERCRED` rejection, bad/trailing requests,
stalled-client timeout and SIGTERM during a stalled read, unmapped
`--client-gid` tolerance, priority conflicts at base 1000 with clean
refusal/rollback, pre-existing IPv4/IPv6 routes in the custom table surviving
failed partial setup, corrupt-state warning with unrelated rule/TUN
preservation and survival of a failing client, valid TUN fd passing, exact
three-tier IPv4 and IPv6 rules, custom table routes (including cleanup with a
pre-existing non-default route), busy rejection, `kill -9` client teardown,
stale-state daemon restart recovery, stdin EOF teardown, and SIGTERM teardown.

A second isolated run maps a second uid/gid (`newuidmap`/`newgidmap` plus
`/etc/subuid` and `/etc/subgid`) to verify socket group ownership/chown and
group-based authorization through a `0660` group-writable socket. If those
helpers or subid ranges are unavailable, that section is skipped with a note.

The standalone netns script exercises the default `Fwmark` path; the `CgroupV2`
BPF/cgroup runtime needs a real cgroup v2 mount and root capabilities outside
the `unshare -rn` sandbox and is covered by unit tests and layout/inspection
checks rather than that script.

Related workspace gates:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --no-deps -p corsax -p corsax-core -p corsax-netd
```
