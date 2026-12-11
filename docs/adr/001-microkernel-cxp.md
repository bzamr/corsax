# ADR-001: Microkernel Host with signed out-of-process `.cxp` plugins

- Status: Accepted
- Date: 2026-12-10
- Scope: Host, plugin loader, and all VPN/proxy protocol backends

## Context

Corsax must support protocol backends with incompatible licenses (for example
a GPL-2.0/GPL-3.0 `gpl-plugin`). Linking such a backend into the Host would
expose the whole application to copyleft obligations and force a single license.
A bug or crash in one backend would also take down the user interface and every
other hop. Finally, users need to chain backends freely ("LEGO" hops), which a
fixed, compiled-in protocol set cannot provide.

## Decision

The Host (`Apache-2.0`) is a microkernel containing only the UI, the plugin
host/loader, a unified logger and EventBus, the chain orchestrator, the data
plane (`tun-rs` + `smoltcp`, LAN SOCKS5/HTTP share, speedometer), system DNS,
diagnostics, the privileged `corsax-netd` helper, and secret storage.

Every protocol core is an out-of-process `.cxp` bundle:

- It ships a `manifest.json` described by the declarative `config_schema`
  defined in `corsax-plugin-sdk`, plus an Ed25519 `manifest.sig`. The Host
  verifies the signature before loading any code.
- It speaks JSON-RPC 2.0 over stdio or a local socket, using only the
  MIT/Apache-2.0 `corsax-plugin-sdk` wire types. It never imports
  `corsax-domain` or any other Apache-2.0 Host crate.
- It exposes a local SOCKS5 endpoint. The Host chains hops by pointing each
  plugin's upstream at the previous hop's endpoint.

`corsax-plugin-sdk` is licensed `MIT OR Apache-2.0` precisely so GPL plugins
can depend on it without license conflict. No third-party or GPL VPN protocol
is ever compiled or statically linked into the Host.

## Consequences

- **Copyleft isolation:** GPL backends remain separate executables; their
  license does not propagate to the Host. The dual-licensed SDK is the only
  shared Rust surface.
- **Crash containment:** a plugin failure is a failed JSON-RPC call or a dead
  child process. The Host can restart or skip that hop without losing the UI
  or the rest of the chain.
- **Modular chaining:** signed bundles are independent, versioned units, so
  hops can be added, removed, or reordered at run time.
- **Costs:** process isolation adds IPC latency and a local SOCKS5 hop per
  backend; the Host must supervise child processes, time out calls, and
  manage the trust root for signatures. Plugin ABI drift must be handled by
  version negotiation over the SDK's wire types.

## Alternatives considered

- **Statically link all backends.** Rejected: copyleft contamination and a
  single crash domain.
- **Dynamic-link shared libraries.** Rejected: no crash containment, fragile
  ABI across compilers, and a loader that is nearly as privileged as the Host.
- **A single monolithic protocol process.** Rejected: one backend's bug or
  license would still affect every other backend.
