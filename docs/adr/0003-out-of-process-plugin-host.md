# Out-of-Process Plugin Host (JSON-RPC 2.0 over UDS + Local SOCKS5)

**Status:** Accepted

**Date:** 2026-12-24

**Scope:** Host plugin loader, `corsax-plugin-sdk`, and out-of-process VPN backends.

## Context

Corsax supports third-party VPN backends with incompatible or copyleft licenses. Compiling them into the Host risks license propagation and creates a single crash domain. Multi-hop chaining is out of scope, so the Host only needs to run one active backend cleanly at a time.

## Decision

Every VPN backend runs as a separate out-of-process executable. On Linux desktop, each plugin is a binary with a minimal `manifest.json`; a future `.cxp` bundle format may package these files.

The shared `corsax-plugin-sdk` crate is licensed MIT OR Apache-2.0 and defines only the manifest struct and JSON-RPC 2.0 wire types, with no Host dependencies.

The control plane uses full JSON-RPC 2.0 over Unix Domain Sockets (UDS) on Linux
desktop and macOS. Android uses an Android `Messenger` instead, carrying one
JSON-RPC 2.0 envelope per message as specified in [ADR-0005](0005-android-vpn-service-and-plugin-apk.md).
Windows will use Named Pipes behind the same transport abstraction later; iOS
is a future platform.

The data plane is separate: each active plugin exposes one local SOCKS5 endpoint at `127.0.0.1:<port>`. User traffic never flows over JSON-RPC.

The MVP contract consists of four requests (`hello`, `start`, `stop`, and `status`) and one notification (`log`, from plugin to Host). `start` accepts an opaque JSON config object and returns the SOCKS5 address. Plugins shut down cleanly on `stop` or when the Host disconnects.

The MVP uses simple hand-written forms for its VPN backends; a dynamic `config_schema` UI engine is out of scope. Ed25519 signature verification through `manifest.sig` is also deferred.

The folder-based child-process loader targets Linux desktop in the MVP. Android plugin packaging, separate-APK binding, and `VpnService` integration are covered by [ADR-0005](0005-android-vpn-service-and-plugin-apk.md); iOS plugin packaging remains a future item.

## Alternatives Considered

- **Static or dynamic linking into the Host:** Rejected due to license-isolation risk and a shared crash domain.
- **JSON-RPC over stdio:** Rejected because stray stdout from wrapped binaries can corrupt framing; UDS keeps stdout and stderr free for logs.
- **Loopback TCP for the control plane:** Rejected to avoid port collisions and extra per-session authentication-token boilerplate.
- **Multi-hop chaining, Ed25519 signing, and dynamic `config_schema` UI upfront:** Rejected as unnecessary complexity for the MVP.

## Consequences

The design provides crash and license isolation, strict separation between control and data planes, reliable logging, and one consistent IPC pattern reusable for Host-to-Daemon communication. It adds modest socket-file setup and cleanup, plus child-process supervision in the Host. MVP plugins have no cryptographic verification or third-party dynamic UI.
