# AGENTS.md

Instructions for every agent session in this repository. Read before writing code.
`CLAUDE.md` is a symlink to this file — edit this file only.

## 1. Skills first

Load these globally installed skills before relevant work:

- `nsh` and `nsh-design-guides` for any UI, layout, or component work.
- `gpui-kit` for GPUI mechanics (NSH desktop rendering).
- `rust-best-practices` for every Rust change.

For NSH APIs or `nsh/base` components, check `https://nsh.dev/llms.txt`.
When adopting or configuring a CLI tool (`cog`, `lefthook`, `nsh`, `cargo`), ALWAYS run its
official `init`/`install` command first, then edit the generated config files.

## 2. Layout — what exists today

- Root package `nsh-app-corsax` (`publish = false`): the Rust UI only. `src/lib.rs` is the
  root `App` named in `nsh.json`; `src/main.rs` is the desktop launcher. It currently depends
  only on `nsh-core`/`nsh-base` — **not** on any workspace crate — and `App` is still the stock
  counter demo (tested by `App.test.tsx`). Wiring the UI to the core/CLI below is future work.
- `crates/corsax-domain` — pure domain models and validation, zero I/O. Everything depends on
  it; it depends on nothing internal. Never add I/O or platform code here.
- `crates/corsax-plugin-sdk` — `.cxp` wire types only (manifest, JSON-RPC 2.0 envelopes),
  no I/O. Licensed `MIT OR Apache-2.0`; all other crates are `Apache-2.0`.
- `crates/corsax-core` — EventBus, signed `.cxp` verification/trust store, chain orchestrator.
- `crates/corsax-net` — data plane: TUN forwarder (`tun-rs` + `smoltcp` into SOCKS5 CONNECT),
  local proxy listener, `Speedometer`, and the Unix-socket client for `corsax-netd`.
- `crates/corsax-dns` — local DNS server (plain/DoH/DoT/DoQ, Direct or via SOCKS5, hot-reloadable
  routing, TTL cache) plus exit-IP and DNS-leak diagnostics probes.
- `bins/corsax-cli` — the working entrypoint today: Ed25519 keygen, pack/sign/verify `.cxp`,
  `up` (default `local-proxy`, `system-proxy`, or Unix-only `tun`), and `diag`.
- `bins/corsax-netd` — privileged Linux helper (see §3). `contrib/systemd/` has its unit and
  an example DNS config.
- `docs/adr/001-microkernel-cxp.md` and `002-tun-privilege-separation.md` are the decisions
  behind §3 — read the relevant one before touching plugins or TUN/IPC.

Not yet implemented, despite older docs describing them as current: `keyring` secret storage,
and a `ThemeRegistry`/radius-slider UI. Grep before building on either.

## 3. Hard boundaries

- **Plugin isolation (ADR-001):** NEVER compile or statically link third-party or GPL VPN
  protocols into the Host. Every backend is an out-of-process `.cxp` bundle: `manifest.json`
  with a declarative `config_schema`, Ed25519-signed as `manifest.sig` (verified before load),
  JSON-RPC 2.0 over stdio/socket, exposing a local SOCKS5 endpoint. Plugin code may depend
  **only** on `corsax-plugin-sdk` — never on `corsax-domain` or any other Host crate.
- **Privilege separation (ADR-002):** the UI/Host never runs as root or holds `CAP_NET_ADMIN`.
  Only `corsax-netd` creates TUN devices or installs routes, reached over a Unix socket
  (default `/run/corsax/netd.sock`). Authorization is `SO_PEERCRED` against `--allowed-uid`
  (the socket's `0660` mode is not the auth mechanism); TUN fds arrive via `SCM_RIGHTS`;
  non-loopback upstreams need fwmark/`SO_MARK` protection stamped by the daemon.
  Preserve reverse-order, idempotent rollback on close/disconnect/shutdown, and fail-closed
  behavior on stale route state after a daemon crash. The daemon invokes `ip` as an argv
  array — never a shell — with validated arguments only; never trust wire input.
- **DNS hosting invariants:** `corsax-netd` hosts an always-on DNS listener whose routing
  hot-swaps Direct <-> SOCKS5 without rebinding, reverts to Direct when the TUN tears down,
  and invalidates the cache generation on any routing change (stale answers across a VPN path
  switch are a leak). DoQ cannot traverse SOCKS5.

## 4. Rust discipline (enforced, not aspirational)

Workspace lints in `Cargo.toml`: `unsafe_code = "forbid"` (no `unsafe` at all — there is no
document-and-allow exception), `missing_docs = "warn"` (document new public items), and
clippy `all` + `pedantic`, made fatal by `-D warnings` in CI.

- No `.unwrap()`/`.expect()` outside tests; no `dbg!()`, `todo!()`, or `unimplemented!()`.
- Handle every error explicitly — no silent `let _ =` on fallible work. Use `?` and
  explicit `thiserror` error types.
- Edition 2024, resolver 3. Crates/bins inherit version/edition/license via
  `*.workspace = true`; only `corsax-plugin-sdk` overrides the license.

## 5. Commands and verification gate

Before every commit, run and pass:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
nsh test        # only when UI is touched; NOT run by CI or lefthook
```

Focused runs: `cargo test -p corsax-dns --test dns_server`, `cargo test -p corsax-core`, etc.
The workspace suite needs no root: netd tests use the in-memory mock backend, TUN tests use a
virtual device, DNS/SOCKS5 tests bind ephemeral loopback ports with mock servers.

While iterating, scope clippy and test to the crate you are changing (`cargo clippy -p corsax-dns
--all-targets -- -D warnings`, `cargo test -p corsax-dns`): the root `nsh-app-corsax` package alone
reaches ~950 crates (the whole NSH/GPUI stack), while a non-UI crate needs 170–260. Keep the full
workspace gate for the commit.

`nsh` builds through its generated workspace (`.nsh/rust/Cargo.toml`), whose dev profile optimizes
dependencies (`opt-level = 3`), and it shares this repo's `target/`. Do not alternate `nsh check` /
`nsh test` with `cargo build` / `cargo test` in one work session: each switch recompiles the UI
stack under the other profile. Pick one per session.

For UI iteration, filter the NSH tests instead of running the whole suite:
`nsh test App.test.tsx --filter '<name>'` takes seconds, while the full `nsh test` takes minutes
(all tests of one file run sequentially).

Other commands:

```sh
cargo run       # Rust root in a GPUI Kit window (src/main.rs embeds it via nsh-platform-gpui)
nsh run         # Rust root; `nsh run App.tsx` runs a TSX entry on QuickJS instead
nsh check       # cargo check, then type-checks App.test.tsx
```

`lefthook.yml` wires fmt into `pre-commit`, clippy+test into `pre-push`, and `cog verify` into
`commit-msg`; on a fresh clone run `lefthook install` once. CI (`.github/workflows/ci.yml`)
repeats fmt/clippy/test plus commit verification on Ubuntu.

Toolchain gotchas:

- Linux builds need `libgtk-4-dev`, `clang`, and `libxkbcommon-x11-dev` (CI installs all three;
  the last provides `-lxkbcommon-x11` for GPUI's X11 keyboard handling and pulls in
  `libxkbcommon-dev`/`libxcb1-dev` for `-lxkbcommon`/`-lxcb`).
- `nsh` builds its runners from the `nsh-*` crate versions in the root `Cargo.toml`
  (currently `0.7.2`) — keep them in sync with the installed `nsh` CLI when upgrading `nsh`.
- `.nsh/` (generated) and `target/` are git-ignored; never commit them.
- Linux is the only CI/release target. The root binary also carries template macOS/Windows
  cfg deps — don't break them incidentally. Android/iOS run only via `nsh run --target ...`
  with a TSX entry, never `cargo run` (see the `compile_error!` in `src/main.rs`).

## 6. Versioning and workflow

- Conventional Commits are mandatory; `cog verify` (lefthook `commit-msg`, CI) enforces them.
- Every change goes on its own dedicated branch (existing convention: `feat/<slug>`), landed
  via PR into `main`. Never commit directly to `main`.
- NEVER edit `CHANGELOG.md` by hand: `cocogitto` (`cog.toml`) manages it.
- NEVER bump versions manually. `cog bump` runs `scripts/sync-version.sh`, which syncs the
  version in `Cargo.toml` and `nsh.json`; workspace crates inherit it.
- Releases are automated on `main` by `.github/workflows/release.yml`: it auto-bumps and tags
  (skipping `chore(version)` commits) and publishes a Linux x86_64 tarball of the root binary.
