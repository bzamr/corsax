# Hexagonal Workspace Architecture

**Status:** Accepted

**Date:** 2026-12-30

**Scope:** Crate boundaries, dependency direction, design patterns, and anti-bloat rules for the Corsax workspace.

## Context

The codebase has grown from a single flat `src/` crate into a multi-crate workspace. Without explicit architectural boundaries, platform-specific code (Linux `corsax-netd`, Android JNI/VpnService) risks leaking into core logic, file sizes grow unbounded, and test organization becomes inconsistent. A locked architecture prevents regression as new crates (`corsax-storage`, `corsax-telemetry`, `corsax-ui`) are planned.

## Decision

Adopt **Hexagonal Architecture (Ports & Adapters)** arranged as a **Layered Cargo Workspace** instead of feature-based slicing (FSD) or a flat single-crate `src/`.

### Crate boundaries

| Crate | Responsibility |
| --- | --- |
| `corsax-plugin-sdk` | Contract: manifest, wire types, method names. No host deps. |
| `corsax-core` | RPC host, manifest, schema, `.cxp` packaging. |
| `corsax-storage` | Paths, atomic writes, settings, migration, `SecretStore`, logs. |
| `corsax-telemetry` | Stats, interface, Exit IP, ping. |
| `corsax-netd` | Linux-only root daemon (TUN fd, netlink policy, cgroup v2 / eBPF). |
| `corsax-ui` | Pure/dumb presentational `nsh` components only. |
| `src/` (root) | Thin app shell: wiring, lifecycle, platform adapters. |

Dependency direction: `src/` → `corsax-core` / `corsax-storage` / `corsax-telemetry` / `corsax-ui` → `corsax-plugin-sdk`. `corsax-netd` is a standalone Linux binary, not a library dependency.

### Design patterns

Ports & Adapters, Bridge (connection control vs. OS backend), explicit Connection State Machine, Command + Snapshot (MVU), Strategy, Null Object, Facade.

### Platform & modularity

Gate platform/optional modules behind Cargo features inside crates so Android never pulls in Linux-only dependencies. No OS `#[cfg(target_os = ...)]` mixed into core logic or UI views — push behind trait adapters. Primary Android compile gate: `cargo check -p corsax --lib --locked --target x86_64-linux-android`.

### Test layout & anti-bloat rules

3-tier tests:
1. Sibling `tests.rs` — unit tests, white-box.
2. `crates/<crate>/tests/<topic>.rs` — integration.
3. `corsax-netd/tests/standalone_netns.sh` — OS harness (manual, isolated).

Anti-bloat (hard rules):
- File impl size: soft cap **300 lines**, hard cap **450 lines** (split before growing past it).
- Inline `#[cfg(test)]` blocks ≤ ~30 lines; larger suites move to `tests.rs` / `tests/`.
- Delete legacy wrappers/helpers in the same PR that replaces them.

## Alternatives Considered

- **Feature-based slicing (FSD):** Rejected because it couples platform and domain concerns within the same module tree, making Android/Linux separation harder.
- **Flat single-crate `src/`:** Rejected because it cannot enforce dependency direction or isolate platform-specific code behind Cargo features.
- **Microservice-style separate repos:** Rejected because plugins already run out-of-process per ADR-0003; the workspace should stay monorepo for atomic refactors.

## Consequences

Crate boundaries enforce dependency direction at compile time; platform code stays behind Cargo features and trait adapters; anti-bloat rules keep files reviewable; the 3-tier test layout scales as crates are added. Trade-offs: more crates means more `Cargo.toml` and workspace boilerplate, and crate extraction (`corsax-storage`, `corsax-telemetry`, `corsax-ui`) is planned but not yet done.
