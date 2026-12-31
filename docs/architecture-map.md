# Architecture map

Short locator. Contracts live in `docs/plugin-protocol.md` and `docs/adr/`.

## Architecture (locked)

Hexagonal (Ports & Adapters) + Layered Cargo Workspace. Target crates: `corsax-plugin-sdk`, `corsax-core`, `corsax-storage`, `corsax-telemetry`, `corsax-ui` (dumb/presentational shadcn-style `nsh` components only), `corsax-netd` (Linux-only), and a thin `src/` app shell.

Patterns: Ports & Adapters, Bridge (connection control vs. OS backend), explicit Connection State Machine, Command + Snapshot (MVU), Strategy, Null Object, Facade.

Gate platform/optional modules behind Cargo features inside crates so Android never pulls in Linux-only dependencies.

### Anti-bloat rules

- File impl size: soft cap **300 lines**, hard cap **450 lines** (split before growing past it).
- No large inline `#[cfg(test)]` blocks (≤ ~30 lines inline; move larger suites to `tests.rs` / `tests/`).
- No OS `#[cfg(target_os = ...)]` mixed into core logic or UI views (push behind trait adapters).
- Delete legacy wrappers/helpers in the same PR that replaces them.

### Test layout (3-tier)

1. Sibling `tests.rs` — unit tests, white-box.
2. `crates/<crate>/tests/<topic>.rs` — integration.
3. `corsax-netd/tests/standalone_netns.sh` — OS harness (manual, isolated).

## Flow

- UI is one NSH window: `Root` and `app_shell` in `src/app/` (`mod.rs`, `view.rs`, `navigation.rs`, `main.rs`, `drawer.rs`, `settings/`, `logs.rs`, `about.rs`), store-bound controls in `src/ui.rs`, presentational components/themes in `crates/corsax-ui`, tray in `src/platform.rs`.
- Tilings: On Hyprland, use `windowrulev2 = float,title:^(Corsax)$` and `windowrulev2 = size 390 884,title:^(Corsax)$`; NSH 0.12.0 exposes no runtime Hyprland floating hint.
- `AppStore` in `src/store/` (`mod.rs` + `selection`/`telemetry`/`events`/`commands`/`management`/`getters`) owns selection, mode, notices, and telemetry snapshots. It sends worker commands and polls events. It never opens a TUN device.
- `src/connection.rs` runs plugin and tunnel work on one thread named `corsax-plugin-worker`.
- `proxy_only` talks to the plugin only. The plugin binds SOCKS5 at `127.0.0.1:<port>`. This mode does not contact `corsax-netd` and does not create a TUN device.
- Linux `tun`: `src/tunnel/` is the `corsax-netd` client. The helper creates the TUN device and policy routes, then passes one fd. `src/forwarder/` relays that device to the plugin SOCKS5 port.
- Android `tun`: `src/android/vpn.rs` takes the fd from `CorsaxVpnService` and uses the same forwarder. Plugin control is `src/android/host.rs` over `src/android/transport.rs` and `src/plugin_rpc.rs` (Android `Messenger`, one JSON-RPC envelope per message).
- Desktop plugin control is `crates/corsax-core/src/host.rs`: spawn the plugin, newline-delimited JSON-RPC 2.0 on a user-only Unix socket.
- `corsax-netd` is a separate root process (`crates/corsax-netd`). The app is not that process.

## Storage

Desktop root is `~/.corsax/`; Android uses the same relative paths under the app private `filesDir`. Both come from `crates/corsax-storage/src/paths.rs`.

- `~/.corsax/settings.json` — host preferences (`crates/corsax-storage/src/settings.rs`): mode, close behavior, auto-connect, disk logging.
- `plugins/<id>/` — disposable runtime bundle (manifest and entrypoint).
- `data/<id>/config.json` — persistent non-secret plugin config.
- `data/<id>/files/` — imported files (`crates/corsax-storage/src/plugin_files.rs`). Names in config are relative to `files/`.
- OS keyring — secret field values (`crates/corsax-storage/src/secret_store.rs`). Linux Secret Service, service `corsax`. Never written into JSON or logs.
- `logs/` — opt-in rotating logs. Default is off; the in-memory ring still runs.
- `cache/` — reserved. Treat as disposable.
- Legacy files are still read, then left in place: `state.json` and `plugins/<id>/config.json`. `migrate_legacy_layout` copies them into the layout above.

## Owners

- Unix RPC host: `crates/corsax-core/src/host.rs`. Wire types and method names: `crates/corsax-plugin-sdk/src/messages.rs` and `manifest.rs`.
- Android RPC host: `src/plugin_rpc.rs`, `src/android/transport.rs`, `src/android/host.rs`, `src/android/jni.rs`.
- Settings and paths: `crates/corsax-storage/src/paths.rs`, `crates/corsax-storage/src/settings.rs`, `crates/corsax-storage/src/atomic_file.rs`. Legacy selection file: `crates/corsax-storage/src/state.rs`.
- Secret store: `src/secret_store.rs` (`SecretStore`, `MemorySecretStore`, Linux `KeyringSecretStore`).
- `.cxp` packages: `src/cxp.rs` (zip, one platform/arch, atomic swap). Plain folder install is still `src/plugins.rs`.
- Schema engine: `crates/corsax-core/src/schema.rs` (JSON Schema draft 2020-12, `x-corsax-secret`, `x-corsax-file`) and `crates/corsax-core/src/ui_schema.rs` (VerticalLayout, Group, Control, show/hide/enable/disable).
- Telemetry: `crates/corsax-telemetry/src/` (`stats.rs`, `interface.rs`, `exit_ip.rs`, `ping.rs`, `protocol.rs`). The store polls them.
- Lifecycle and logs: `src/lifecycle.rs`, `crates/corsax-storage/src/logging.rs`.
- UI: `src/app/` (`mod.rs`, `view.rs`), `src/ui.rs`, `src/platform.rs`. There are no TSX views.

## Platforms

- Linux desktop is the supported target (`proxy_only` and `tun`).
- Android code is in tree. CI does not run it. Release CI only builds APKs.
- macOS and Windows compile the window only. No TUN helper. Windows has no Unix plugin host.
