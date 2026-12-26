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

DNS remains separate: Day 5 does not touch `/etc/resolv.conf` or `systemd-resolved`; Always-On DNS stays scoped to ADR-0005 (Day 8).

For MVP testing, run `corsax-netd` manually or via a minimal systemd unit with a group-writable UDS socket; defer D-Bus/polkit packaging.

## Alternatives Considered

- Running proxy, UI, or plugins as root: rejected due to the expanded attack surface.
- Shelling out to `ip`: rejected due to command-injection and interface-name CVE risks.
- Split-default `0.0.0.0/1` + `128.0.0.0/1` in `main`: rejected in favor of a dedicated routing table, so bypassed plugin traffic cleanly hits `main` without matching TUN routes.
- Legacy cgroup v1 (`net_cls`) or /32 host-route bypasses: rejected due to real-world breakage with systemd, containers, and multi-IP reconnects.

## Consequences

The design minimizes the trusted computing base, avoids stray CLI-injection bugs, restores state cleanly on crash or exit, avoids DNS-vs-TUN coupling, and uses one shared unprivileged data plane across Linux and Android.

Trade-offs include more careful netlink and `SCM_RIGHTS` code in `corsax-netd`, IPv4-first focus with IPv6 blocked or deferred if full dual-stack is not ready, and Android lockdown mode deferred to per-socket `protect()`.
