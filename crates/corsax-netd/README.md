# corsax-netd

Hardened Linux privileged helper for Corsax TUN mode, implementing the Linux
half of [ADR-0004](../../docs/adr/0004-least-privilege-cross-platform-tun-mode.md).

> **Not wired in yet.** This crate is standalone: the Corsax UI, tray, and
> forwarder do not launch or talk to `corsax-netd` yet. It is built and tested
> independently so the privileged surface can be reviewed before integration.

## Purpose and scope

`corsax-netd` is a small root helper that owns only privileged network setup:

- Creates a TUN device (`corsax0` by default) with `tun-rs` and passes its raw
  file descriptor to the unprivileged Host over a Unix domain stream socket
  using `SCM_RIGHTS`.
- Installs a loop-free three-tier policy routing layout for IPv4 and mirrored
  IPv6 rules that prevent IPv6 leaks.
- Removes its TUN, rules, custom-table routes, and state file immediately on
  client disconnect, error, or termination, and recovers leftovers from a
  previous crash on startup.

Out of scope for this crate and MVP (per ADR-0004): packet parsing, TLS,
plugins, DNS configuration (`/etc/resolv.conf`, `systemd-resolved`), legacy
cgroup v1 / `net_cls`, `/32` host-route bypasses, D-Bus/polkit packaging,
Windows support, and an enabled strict kill switch. The future strict
kill-switch seam exists as `TeardownPolicy::PreserveBlockRules` but is not
enabled; every MVP session records and uses `TeardownPolicy::CleanAll`.

## Crate layout

- `src/protocol.rs` — strict fixed-layout versioned IPC messages and typed
  validation (table id, fwmark, priorities, interface name, IPv4 prefix).
- `src/peercred.rs` — `SO_PEERCRED` lookup and uid-or-gid allowlist policy.
- `src/fdpass.rs` — strict single-fd `SCM_RIGHTS` send/receive.
- `src/state.rs` — state record schema, atomic write, corrupt-state handling.
- `src/netlink.rs` — direct blocking `NETLINK_ROUTE` link/address/rule/route
  operations with exact-match cleanup and rollback.
- `src/linux.rs` — `SystemOps` implementation using `tun-rs`
  (`default-features = false`) and `netlink.rs`.
- `src/main.rs` — daemon CLI, socket setup, signalfd + poll loop, session
  lifecycle.
- `examples/netd_client.rs` — test client harness used by the netns script.
- `tests/standalone_netns.sh` — isolated `unshare -rn` verification script.

## CLI flags

```text
corsax-netd [--socket PATH] [--state PATH] [--client-uid UID] [--client-gid GID]
```

| Flag | Default | Meaning |
|---|---|---|
| `--socket PATH` | `/run/corsax-netd/netd.sock` | UDS path to create. Socket mode is `0660`; missing parent directories are created. |
| `--state PATH` | `/run/corsax-netd/state.json` | Atomic session state file used for crash recovery. |
| `--client-uid UID` | unset | Authorize peers whose effective uid equals `UID`. |
| `--client-gid GID` | unset | Authorize peers whose effective gid equals `GID`; also sets the socket's group ownership. Unmapped gids in a user namespace are tolerated with a warning. |
| `--help`, `-h` | — | Print usage and exit successfully. |

If neither `--client-uid` nor `--client-gid` is supplied, the daemon defaults
to **root-only** (`uid 0`). Peers are authorized when their uid **or** gid is
in the configured allowlist. The example client flags are documented in
`examples/netd_client.rs --help`.

## Wire protocol summary

The socket is an `AF_UNIX` `SOCK_STREAM`; every message is a 4-byte
little-endian payload length followed by an exact-size payload.

- **Magic:** `CORSXND\0` (8 bytes); **version:** `1`.
- **Request** (64-byte payload):
  - `magic[8]`, `version: u16`, `command: u8` (`1 = CreateTun`), `reserved: u8`
  - `table_id: u32`, `fwmark: u32`, `priority_base: u32`
  - `ipv4_addr[4]`, `prefix_len: u8`, `reserved[3]`
  - `ifname[16]` NUL-padded ASCII, `reserved[16]`
- **Response** (16-byte payload):
  - `magic[8]`, `version: u16`, `status: u8` (`1 = Ok`, `2 = Error`),
    `error_code: u8`, `reserved[4]`
  - Error codes: `Unauthorized (1)`, `InvalidRequest (2)`,
    `UnsupportedVersion (3)`, `Busy (4)`, `SystemFailure (5)`.

Validation rejects wrong/oversized/truncated frame lengths, bad magic or
version, unknown command/status/error tags, any nonzero reserved byte, trailing
bytes after a frame, and out-of-range typed fields. `table_id` excludes kernel
reserved tables `0`, `253`, `254`, `255`; `fwmark` must be nonzero; priority
base must be at least `1000` and allow three consecutive tiers; `ifname` is
`1..=15` bytes of `[A-Za-z0-9_.-@+]` and cannot start with `.`; prefix length
is `0..=32`.

On success the daemon writes `Response::Ok` and then sends exactly one TUN fd
over `SCM_RIGHTS` with a one-byte `0xA5` marker. Only one active session is
allowed at a time; another authorized client receives `Busy`.

## Security properties

- **`SO_PEERCRED` authorization:** every accepted connection reads kernel
  peer credentials via `getsockopt(SO_PEERCRED)` and checks the configured
  uid/gid allowlist. Empty allowlists deny all; the daemon defaults to uid 0.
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
  same directory under umask `0077`, applies the final group ownership and
  `0660` mode to that inode, and atomically renames it onto the public path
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

## Three-tier policy routing and IPv6 leak prevention

For both `AddressFamily::Inet` and `AddressFamily::Inet6`, the daemon installs
three rules from one validated priority base (`base >= 1000`):

1. **High (`base`, default `1000`):** `from all fwmark <fwmark> lookup main`
   — bypassed traffic uses the untouched real default route.
2. **Mid (`base + 1`, default `1001`):**
   `from all lookup main suppress_prefixlength 0` — preserves connected/LAN,
   Docker, and loopback routes without catching the default route.
3. **Low (`base + 2`, default `1002`):** `from all lookup <table_id>` — sends
   unmarked default traffic to the custom table.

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

`state.json` records `ifname`, `table_id`, `priorities`, `fwmark`, daemon
`pid`, and `teardown_policy`. It is written atomically after policy setup
(same-directory temporary file, `sync_all`, `rename`) and removed on clean
teardown.

Teardown is driven by client stream EOF/error (including `kill -9`), daemon
`SIGTERM`/`SIGINT` (blocked and delivered via signalfd), and setup failures
after partial resource creation. On startup, before accepting connections, the
daemon reads the state file:

- Valid stale state: removes only the recorded daemon-owned rules, custom
  routes, TUN link, then removes the stale state file.
- Corrupt state (invalid JSON, schema, or invariants): logs a warning and
  leaves system rules, TUN links, and the state file untouched; the daemon
  still starts and serves valid clients.
- Missing state: nothing to recover.

`TeardownPolicy` is the clean-state seam: `CleanAll` is the only MVP policy;
`PreserveBlockRules` exists for a future strict kill switch and is not exposed
as enabled behavior. `SystemOps` (with `LinuxSystem`) keeps this logic
testable and leaves room for a non-Linux platform seam later.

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

Related workspace gates:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --no-deps -p corsax-netd
```
