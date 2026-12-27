# Android VpnService and Separate-APK Plugin Binding

**Status:** Accepted

**Date:** 2026-12-27

**Scope:** Android plugin discovery and binding, `VpnService` TUN setup, main-APK Java glue, and Android private storage layout.

## Context

ADR-0003 deferred mobile plugin packaging to a future ADR, and ADR-0004 defined the Android
`VpnService` seam that hands a raw TUN file descriptor to the shared unprivileged TUN → SOCKS5 data
plane. This ADR records that Android plugin packaging decision and implements the Android seam.

Android apps cannot spawn arbitrary plugin executables from private app storage the way the Linux
Host spawns child processes over UDS. Android 11+ package visibility also hides other apps' services
unless the main APK declares `<queries>`. Plugin code and binaries must stay out of the main APK to
preserve license isolation and the separate crash domain from ADR-0003.

## Decision

### Plugin discovery and binding

Plugins ship as separate APKs. A plugin APK declares an exported service with intent action
`dev.corsax.PLUGIN_SERVICE`. The main APK declares that action in its manifest `<queries>` as an
`<intent>` with `<action android:name="dev.corsax.PLUGIN_SERVICE" />`, discovers candidates through
`PackageManager.queryIntentServices(new Intent("dev.corsax.PLUGIN_SERVICE"), 0)`, excludes its own
package, and returns sorted, deduplicated `"packageName|serviceClassName"` entries. The Host binds
each candidate with an explicit `ComponentName(packageName, serviceClassName)`.

### Control plane

The bound service exposes an Android `Messenger`. Every message carries one JSON-RPC 2.0 envelope
string in a `Bundle` under key `"json"`; `Message.what` is `0` and ignored. The Host sends requests
(`hello`, `start`, `stop`, `status`) with its client `Messenger` as `replyTo`; the plugin replies to
that `replyTo` with the matching `id` and sends `log` notifications (no `id`) there. The message
shapes are the same as `docs/plugin-protocol.md`; the UDS newline framing is replaced by one envelope
string per Messenger message.

`hello` must return `sdk_version == 1` and a safe plugin id; the Host rejects mismatched protocol or
identity values. `start` returns `{"socks5_addr":"127.0.0.1:<port>"}`. Stored plugin state lives at
`<app_files>/plugins/<plugin_id>/config.json` and Host state at `<app_files>/state.json`, where
`<app_files>` is `Context.getFilesDir().getAbsolutePath()`, matching the Linux layout.

### VpnService and TUN setup

The main APK declares `io.github.bzamr.corsax.android.CorsaxVpnService`, protected by
`android.permission.BIND_VPN_SERVICE`, not exported, with nested
`<intent-filter><action android:name="android.net.VpnService" /></intent-filter>`. The Host requires
prior `VpnService.prepare(Context)` consent (`RESULT_OK`).

On start, `VpnService.Builder` configures:

- `setSession("Corsax")`, `setMtu(1500)`.
- IPv4 address `10.20.30.1/24` and route `0.0.0.0/0`.
- IPv6 address `fd00::1/64` and route `::/0` so IPv6 traffic enters the TUN instead of leaking.
- `addDisallowedApplication(activePluginPackage)` and `addDisallowedApplication(ownPackage)` so
  plugin traffic and the main app bypass the TUN, matching ADR-0004's loop-free egress goal.

`establish()` yields a `ParcelFileDescriptor`; the service calls `detachFd()`, closes the
`ParcelFileDescriptor`, and hands the raw fd to the waiting Rust caller. Rust wraps that fd with the
existing `tun-rs` → SOCKS5 forwarder and owns its lifetime; Java never closes the detached fd after
transfer. The service is `START_NOT_STICKY`, stays alive between `establish()` and stop, and maps
errors to the establishment result and `lastError()` instead of crashing. `onRevoke()` and
`ACTION_STOP` call `stopSelf()`.

Teardown order is: send plugin `stop` → close the TUN fd and stop `CorsaxVpnService` → unbind the
plugin service. Pending waiters are released on errors, revoke, and service destruction.

### Out of scope

- DNS overrides or resolver changes (deferred to a future ADR; ADR-0006 now covers plugin storage,
  schema, and packaging instead; ADR-0004's Day 8 DNS reference is not part of this ADR).
- APK signature pinning or plugin signing verification.
- Day 6 foreground-service notification polish.
- Plugin code, dex, or binaries inside the main APK.
- Changes to the Linux `corsax-netd` helper or the JSON-RPC message shapes in
  `docs/plugin-protocol.md`.

## Alternatives Considered

- **Bundling plugin code in the main APK:** rejected due to license propagation and the shared crash
  domain.
- **Implicit service binding by action:** rejected in favor of explicit `ComponentName` bindings so
  discovery and binding are separate, auditable steps.
- **Custom Binder/Parcelable protocol:** rejected to reuse the JSON-RPC 2.0 envelopes and SDK types
  already shared with Linux plugins.
- **No IPv6 address or route:** rejected because unhandled IPv6 traffic could bypass the tunnel;
  routing `::/0` into the TUN avoids leaks for the MVP.
- **Closing the detached TUN fd in Java on service teardown:** rejected because Rust owns the fd
  after transfer; teardown closes it from Rust before stopping the service.

## Consequences

Plugins remain separate APKs with the same control-plane protocol as Linux plugins, while the main
APK contains only discovery, Messenger, and `VpnService` glue. Android's package visibility and VPN
consent rules are explicit in the manifest and sealed by explicit binds and `BIND_VPN_SERVICE`.
Trade-offs include a Messenger queue and HandlerThread per binding, an extra plugin APK installation
step, and deferred DNS, signature pinning, and foreground notification hardening.
