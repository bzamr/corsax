# Corsax

Corsax is a cross-platform Rust/NSH VPN front end for Linux desktop and Android.
It launches third-party VPN backends as out-of-process plugins and exposes two
routing modes:

- `proxy_only` (default): uses only the plugin's local SOCKS5 endpoint and never
  contacts `corsax-netd` or creates a TUN device.
- `tun`: routes system traffic through an unprivileged TUN to SOCKS5 forwarder.
  On Linux this requires the hardened `corsax-netd` helper; on Android it uses
  `VpnService` and the same forwarder.

Plugins are isolated processes or services for crash and license separation. The
control plane is JSON-RPC 2.0 over Unix domain sockets on Linux desktop and
macOS, and over an Android `Messenger` (one envelope per message) on Android.
The data plane is always a local SOCKS5 endpoint at `127.0.0.1:<port>`; user
traffic never crosses the control channel.

## Crate and architecture map

| Path | Role |
| --- | --- |
| Root `corsax` crate (`src/`) | NSH application root, connection window and desktop tray, CLI entry point, plugin discovery/install/config import, persisted state, worker/store, Linux `corsax-netd` client and TUN session, TUN to SOCKS5 forwarder, Linux helper installer (`src/helper.rs`), Android Rust platform layer (`src/android/`). |
| `crates/corsax-plugin-sdk` | MIT OR Apache-2.0 wire types, manifest schema, and JSON-RPC constants for plugins. No host dependencies. |
| `crates/corsax-core` | Apache-2.0 host-side plugin loader and Unix domain socket JSON-RPC 2.0 client. |
| `crates/corsax-netd` | Apache-2.0 hardened Linux privileged helper: TUN device creation, fd passing via `SCM_RIGHTS`, netlink policy routing, cgroup v2/eBPF bypass marking, and crash recovery. |
| `android/java/src/` | Main-APK Java glue (`CorsaxAndroid`, `CorsaxVpnService`). When targeting Android, `build.rs` compiles it against the platform jar into `android/libs/corsax-android.jar` for NSH packaging. |
| NSH native module | `src/lib.rs` registers the `Root` component via `#[native_module("corsax/native")]`; `nsh.json` declares the app id, icons, Android service/library hooks, and Rust crate. |

On desktop, managed data lives under `~/.corsax/`: host preferences in
`settings.json`, disposable plugin bundles in `plugins/<id>/`, persistent
per-plugin data (`config.json` and `files/`) in `data/<id>/`, opt-in logs in
`logs/`, and caches in `cache/`. On Android the same layout lives under the
app's private files directory (`filesDir`). Startup non-destructively migrates
the earlier `state.json` and `plugins/<plugin_id>/config.json` layout, keeping
the legacy files as backups. OS keyring secrets, `.cxp` packaging, and schema
validation remain future work from ADR-0006.

## Platform support

| Platform | Status | Plugin control plane | `tun` data plane / helper |
| --- | --- | --- | --- |
| Linux desktop | Primary target | Out-of-process folder plugins over UDS (`corsax-core`) | `corsax-netd` creates the TUN device and policy routing; app uses the shared forwarder and ships a systemd unit plus one-click `pkexec`/polkit helper installer. |
| Android | In progress; code implemented, runtime untested in CI | Separate plugin APKs bound with explicit `ComponentName` and controlled through Android `Messenger` (ADR-0005) | `VpnService` supplies the TUN fd to the shared forwarder; no helper installer needed. |
| macOS | UI/build stub only; no CI coverage | Unix plugin host path exists in source but is not supported or tested | No TUN data plane or helper; TUN mode reports unsupported. |
| Windows | UI/build stub only; no CI coverage | Unavailable: the out-of-process plugin host requires a Unix platform | No TUN data plane or helper; TUN mode reports unsupported. |

## Quickstart

Prerequisites: Rust (workspace MSRV 1.100, edition 2024), and on Linux the NSH
desktop build dependencies used by CI: `libgtk-4-dev`, `libwebkitgtk-6.0-dev`,
`libasound2-dev`, `clang`, and `libxkbcommon-x11-dev`. The NSH toolchain
(`nsh` 0.12.0) is required for `nsh check`, `nsh test`, `nsh run`, and
`nsh package`.

```bash
# Direct desktop binary (supports CLI overrides)
cargo run -- --help
cargo run -- --plugin /path/to/plugin --mode proxy_only

# Workspace checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
nsh check
```

CI runs `nsh test` only when an `App.test.tsx` file exists; none is checked in
currently. Rust crate and integration tests run through
`cargo test --workspace --locked`.

### NSH development and packaging

```bash
# Development host with hot reload (defaults to the Linux GTK host)
nsh run

# Package Linux artifacts after building and embedding the helper daemon
cargo build --release --locked -p corsax-netd
CORSAX_NETD_BINARY="$PWD/target/release/corsax-netd" \
  nsh package --target linux --format deb
```

Release CI packages Linux formats (`deb`, `rpm`, `appimage`) the same way; it
sets `NSH_APPIMAGETOOL` for AppImage builds. The `CORSAX_NETD_BINARY` contract
is implemented in `build.rs`: when the variable points to a regular file, that
file is copied to `OUT_DIR/corsax-netd` and the app enables
`cfg(corsax_bundled_netd)` to embed the helper for **Install / Update Helper**.
Default builds do not require it. Without embedding, the installer searches
next to the executable, `target/release/corsax-netd`,
`target/debug/corsax-netd`, and `/usr/bin/corsax-netd`, and reports an error if
none is found.

### Android builds

Android builds require:

- `ANDROID_HOME` or `ANDROID_SDK_ROOT` pointing at an Android SDK with
  `platforms/android-35` (the build script falls back to the highest numeric
  platform directory if `android-35` is absent).
- A JDK 11 or newer for `javac` and `jar` (honoring `JAVA_HOME` when set).
- For NSH Android packaging, the NDK setup used in `.github/workflows/release.yml`
  (CI exports `ANDROID_NDK_HOME` from `ANDROID_NDK_LATEST_HOME`).

```bash
nsh run --target android --device <serial>
nsh package --target android --abi arm64-v8a
```

Linux TUN setup is documented in [`crates/corsax-netd/INSTALL.md`](crates/corsax-netd/INSTALL.md).
Proxy mode never contacts `corsax-netd`.

## Documentation

- [`DESIGN.md`](DESIGN.md) - tray UI design, interaction model, and motion inventory.
- Architecture Decision Records:
  - [`0001-use-nsh-for-cross-platform-ui.md`](docs/adr/0001-use-nsh-for-cross-platform-ui.md)
  - [`0002-use-cocogitto-for-versioning-and-commit-workflow.md`](docs/adr/0002-use-cocogitto-for-versioning-and-commit-workflow.md)
  - [`0003-out-of-process-plugin-host.md`](docs/adr/0003-out-of-process-plugin-host.md)
  - [`0004-least-privilege-cross-platform-tun-mode.md`](docs/adr/0004-least-privilege-cross-platform-tun-mode.md)
  - [`0005-android-vpn-service-and-plugin-apk.md`](docs/adr/0005-android-vpn-service-and-plugin-apk.md)
  - [`0006-plugin-storage-schema-packaging.md`](docs/adr/0006-plugin-storage-schema-packaging.md)
- [`docs/plugin-protocol.md`](docs/plugin-protocol.md) - plugin manifest, launch contract, JSON-RPC messages, and lifecycle.
- [`crates/corsax-netd/README.md`](crates/corsax-netd/README.md) - helper protocol, security properties, routing layout, and standalone netns verification.
- [`crates/corsax-netd/INSTALL.md`](crates/corsax-netd/INSTALL.md) - systemd installation and one-click helper setup.
- [`LICENSE`](LICENSE) - Apache License 2.0.

## Known limitations

- **CLI flags and the NSH runner:** `--plugin`, `--config`, and `--mode` are
  parsed by the direct `corsax` binary (`cargo run`). The NSH development host
  (`nsh run`) and packaged Linux runner construct the NSH root directly and do
  not parse those flags; use the in-window controls and persisted state there.
- **CI and platform coverage:** CI runs lint, clippy, tests, and `nsh check`
  only on Linux (`ubuntu-24.04`). There are no macOS, Windows, or Android runtime
  test jobs. Release workflows build Android APKs, but Android runtime behavior
  is not exercised in CI.
- **macOS and Windows:** these are build/UI stubs without a TUN data plane or
  helper; the Windows plugin host is unavailable. Only Linux desktop and Android
  are supported targets.
- **DNS is out of scope:** Corsax does not modify `/etc/resolv.conf`,
  `systemd-resolved`, or Android resolver settings. DNS remains deferred to a
  future ADR (ADR-0006 now covers plugin storage, schema, and packaging).
- **Out-of-scope routing features:** System Proxy, Split Tunneling, and Kill
  Switch are not implemented. The strict kill-switch seam
  (`TeardownPolicy::PreserveBlockRules`) exists but is disabled; MVP sessions use
  `TeardownPolicy::CleanAll`.
- **Manual privileged verification:** full Linux TUN mode, `CgroupV2` cgroup/eBPF
  bypass, and the `pkexec` helper installer require manual privileged
  verification. The test suite does not enable host TUN/routing. The isolated
  `crates/corsax-netd/tests/standalone_netns.sh` script covers the default
  `Fwmark` path inside `unshare -rn`; the `CgroupV2` path is covered by unit and
  layout tests only.
- **Plugin packaging and verification:** Linux plugins are plain folders with
  `manifest.json`. ADR-0006 defines the `.cxp` packaging contract, while `.cxp`
  implementation and Ed25519 manifest signature verification, plus Android APK
  signature pinning/plugin signing verification, remain deferred for follow-up
  work. iOS is not implemented.
