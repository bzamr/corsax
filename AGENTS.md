# Corsax

Pure Rust cross-platform VPN/proxy client on `nsh` (Linux desktop and Android).
Plugins run out of process: JSON-RPC 2.0 control plane, local SOCKS5 data plane. Linux `tun` uses `corsax-netd`; Android `tun` uses `VpnService`.

## Architecture (locked)

Hexagonal (Ports & Adapters) + Layered Cargo Workspace. Target crates: `corsax-plugin-sdk`, `corsax-core`, `corsax-storage`, `corsax-telemetry`, `corsax-ui` (dumb/presentational shadcn-style `nsh` components only), `corsax-netd` (Linux-only), and a thin `src/` app shell.

Patterns in use: Ports & Adapters, Bridge (connection control vs. OS backend), explicit Connection State Machine, Command + Snapshot (MVU), Strategy, Null Object, Facade.

Gate platform/optional modules behind Cargo features inside crates so Android never pulls in Linux-only dependencies. No OS `#[cfg(target_os = ...)]` mixed into core logic or UI views — push behind trait adapters.

## Rules

- Do not commit, push, or open a PR unless the user asks. Leave the worktree for them to verify.
- Do not run TUN, routing, or `corsax-netd` against the live host. `crates/corsax-netd/tests/standalone_netns.sh` is manual and isolated only.
- Small docs or code PRs stay single-agent. Do not spawn subagents for them.
- Branch from `main` with a short name and no phase numbers. Never commit on `main`.
- Prefer deleting or reusing a helper over adding another wrapper.
- Docs stay short. Do not paste ADR prose into new files.

### Anti-bloat rules (hard)

- File impl size: soft cap **300 lines**, hard cap **450 lines** (split before growing past it).
- No large inline `#[cfg(test)]` blocks (≤ ~30 lines inline; move larger suites to `tests.rs` / `tests/`).
- Delete legacy wrappers/helpers in the same PR that replaces them.

### Test layout (3-tier)

1. Sibling `tests.rs` — unit tests, white-box.
2. `crates/<crate>/tests/<topic>.rs` — integration.
3. `corsax-netd/tests/standalone_netns.sh` — OS harness (manual, isolated).

## Layout

- `src/lib.rs` — NSH module `corsax/native`; registers `Root`.
- `src/main.rs` — desktop binary only. Parses `--plugin`, `--config`, `--mode`. `nsh run` does not.
- `src/app/` — `Root` connection window and startup paths (`mod.rs`, `paths.rs`, `startup.rs`, `view.rs`).
- `src/ui.rs` — store-bound controls (plugin picker, mode selector, Exit IP card) over `crates/corsax-ui` presentational components.
- `src/platform.rs` — desktop tray and explicit quit. No Android tray.
- `src/store/` — UI state and the non-blocking worker channel (`mod.rs`, `selection.rs`, `telemetry.rs`, `events.rs`, `commands.rs`, `management.rs`, `getters.rs`).
- `src/connection.rs` — one background thread for plugin RPC and the TUN session.
- `src/cli.rs` — argv parsing for the desktop binary.
- `crates/corsax-storage/src/mode.rs` — `RouteMode`: `proxy_only` (default) or `tun`.
- `src/discovery.rs` — find installed plugin folders.
- `src/plugins.rs` — copy a plugin folder into `plugins/<id>/`.
- `src/cxp.rs` — install, update, and remove a `.cxp` zip.
- `src/config.rs` — JSON object for plugin `start`. Prefers `data/<id>/config.json`.
- `crates/corsax-storage/src/paths.rs` — `CorsaxPaths` under `~/.corsax/` or Android `filesDir`.
- `crates/corsax-storage/src/settings.rs` — `settings.json` plus non-destructive legacy migration.
- `crates/corsax-storage/src/state.rs` — legacy `state.json` (`PersistedState` only).
- `crates/corsax-storage/src/atomic_file.rs` — crash-safe JSON replace.
- `crates/corsax-storage/src/secret_store.rs` — secrets by plugin and field. Linux uses the Secret Service.
- `crates/corsax-storage/src/plugin_files.rs` — files under `data/<id>/files/`.
- `src/lifecycle.rs` — start-minimized, close, mode-switch, and reconnect decisions.
- `crates/corsax-storage/src/logging.rs` — redacting ring buffer; disk logs are opt-in.
- `crates/corsax-telemetry/` — host stats, interface, exit IP, SOCKS5 ping. Not plugin code.
- `src/plugin_rpc.rs` — Android JSON-RPC client (one envelope per message).
- `src/android/` — JNI, plugin-APK discovery, Messenger host, `VpnService` session.
- `src/forwarder/` — unprivileged TUN to SOCKS5 relay (Linux and Android).
- `src/tunnel/` — Linux `corsax-netd` client and tun-mode ordering.
- `src/netd.rs` — structured "netd is not running" errors for the worker and UI.
- `src/helper.rs` — Linux helper install via `pkexec` (Linux only).
- `crates/corsax-plugin-sdk` — manifest, wire types, method names. No host deps.
- `crates/corsax-core` — Unix plugin process, UDS JSON-RPC, config schema, UI schema.
- `crates/corsax-netd` — root helper: TUN fd, netlink policy, cgroup v2 / eBPF bypass.
- `android/java/src/` — `CorsaxAndroid` and `CorsaxVpnService`. `build.rs` jars them.
- `build.rs` — optional `CORSAX_NETD_BINARY` embed; Android jar when targeting Android.
- `nsh.json` — app id, icons, Android service and library hooks.
- `tests/` — app and worker tests. Not part of the library.

## Do not touch casually

- Plugin protocol v1 (`SDK_VERSION` in `crates/corsax-plugin-sdk`, `docs/plugin-protocol.md`). User traffic stays on local SOCKS5, never on the control socket.
- `corsax-netd` frames in `crates/corsax-netd/src/protocol.rs`: magic `CORSXND`, `VERSION` 2, 64-byte request, 16-byte response. Also `SO_PEERCRED` and single-fd `SCM_RIGHTS`.
- Linux tun order in `src/tunnel/`: launch plugin, request the TUN fd with that pid, start the plugin, then start `src/forwarder/`.
- Path names in `crates/corsax-storage/src/paths.rs` (`settings.json`, `plugins/`, `data/`, `logs/`, `cache/`).
- NSH seams: module `corsax/native`, component `Root`, and the `CorsaxVpnService` name in `nsh.json`.

## Verify

- Fast: `cargo test --workspace --locked --lib`
- Linux (CI): `cargo fmt --all -- --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked && nsh check`
- Android library (not the desktop bin): `cargo check -p corsax --lib --locked --target x86_64-linux-android` — use x86_64 only; it compiles faster, so do not check other Android architectures routinely. Needs `ANDROID_HOME` (`platforms/android-35`), a JDK, the rustup target, and NDK clang (`TARGET_CC` or `x86_64-linux-android-clang` on `PATH`). `src/main.rs` and `corsax-netd` are not Android binaries; `--workspace` fails there.
- Android package (not a host TUN test): `nsh package --target android --abi arm64-v8a`

## Read next

- `docs/architecture-map.md` — flow, storage, and file owners.
- `docs/plugin-protocol.md` — plugin manifest, launch, and JSON-RPC.
- `docs/adr/` — decisions. Do not copy them into task notes.
