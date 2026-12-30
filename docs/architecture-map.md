# Architecture map

Short locator. Contracts live in `docs/plugin-protocol.md` and `docs/adr/`.

## Flow

- UI is one NSH window: `Root` and `connection_view` in `src/app.rs`, controls in `src/ui.rs`, tray in `src/platform.rs`.
- `AppStore` in `src/store.rs` owns selection, mode, notices, and telemetry snapshots. It sends worker commands and polls events. It never opens a TUN device.
- `src/connection.rs` runs plugin and tunnel work on one thread named `corsax-plugin-worker`.
- `proxy_only` talks to the plugin only. The plugin binds SOCKS5 at `127.0.0.1:<port>`. This mode does not contact `corsax-netd` and does not create a TUN device.
- Linux `tun`: `src/tunnel/` is the `corsax-netd` client. The helper creates the TUN device and policy routes, then passes one fd. `src/forwarder/` relays that device to the plugin SOCKS5 port.
- Android `tun`: `src/android/vpn.rs` takes the fd from `CorsaxVpnService` and uses the same forwarder. Plugin control is `src/android/host.rs` over `src/android/transport.rs` and `src/plugin_rpc.rs` (Android `Messenger`, one JSON-RPC envelope per message).
- Desktop plugin control is `crates/corsax-core/src/host.rs`: spawn the plugin, newline-delimited JSON-RPC 2.0 on a user-only Unix socket.
- `corsax-netd` is a separate root process (`crates/corsax-netd`). The app is not that process.

## Storage

Desktop root is `~/.corsax/`; Android uses the same relative paths under the app private `filesDir`. Both come from `src/paths.rs`.

- `~/.corsax/settings.json` — host preferences (`src/settings.rs`): mode, close behavior, auto-connect, disk logging.
- `plugins/<id>/` — disposable runtime bundle (manifest and entrypoint).
- `data/<id>/config.json` — persistent non-secret plugin config.
- `data/<id>/files/` — imported files (`src/plugin_files.rs`). Names in config are relative to `files/`.
- OS keyring — secret field values (`src/secret_store.rs`). Linux Secret Service, service `corsax`. Never written into JSON or logs.
- `logs/` — opt-in rotating logs. Default is off; the in-memory ring still runs.
- `cache/` — reserved. Treat as disposable.
- Legacy files are still read, then left in place: `state.json` and `plugins/<id>/config.json`. `migrate_legacy_layout` copies them into the layout above.

## Owners

- Unix RPC host: `crates/corsax-core/src/host.rs`. Wire types and method names: `crates/corsax-plugin-sdk/src/messages.rs` and `manifest.rs`.
- Android RPC host: `src/plugin_rpc.rs`, `src/android/transport.rs`, `src/android/host.rs`, `src/android/jni.rs`.
- Settings and paths: `src/paths.rs`, `src/settings.rs`, `src/atomic_file.rs`. Legacy selection file: `src/state.rs`.
- Secret store: `src/secret_store.rs` (`SecretStore`, `MemorySecretStore`, Linux `KeyringSecretStore`).
- `.cxp` packages: `src/cxp.rs` (zip, one platform/arch, atomic swap). Plain folder install is still `src/plugins.rs`.
- Schema engine: `crates/corsax-core/src/schema.rs` (JSON Schema draft 2020-12, `x-corsax-secret`, `x-corsax-file`) and `crates/corsax-core/src/ui_schema.rs` (VerticalLayout, Group, Control, show/hide/enable/disable).
- Telemetry: `src/telemetry/stats.rs`, `interface.rs`, `exit_ip.rs`, `ping.rs`, `protocol.rs`. The store polls them.
- Lifecycle and logs: `src/lifecycle.rs`, `src/logging.rs`.
- UI: `src/app.rs` (`connection_view`), `src/ui.rs`, `src/platform.rs`. There are no TSX views.

## Platforms

- Linux desktop is the supported target (`proxy_only` and `tun`).
- Android code is in tree. CI does not run it. Release CI only builds APKs.
- macOS and Windows compile the window only. No TUN helper. Windows has no Unix plugin host.
