# AGENTS.md

Instructions for every agent session in this repository. Read before writing code.

## 1. Mandatory skills and references

Apply these globally installed skills first:

- `nsh` and `nsh-design-guides` for any UI, layout, or component work.
- `gpui-kit` for GPUI mechanics (desktop rendering).
- `rust-best-practices` (`BeautifulRust`) for every Rust change.

Reference `https://nsh.dev/llms.txt` when working with NSH APIs or `nsh/base` components.

When adopting or configuring a CLI tool (`cog`, `lefthook`, `nsh`, `cargo`), ALWAYS run its
official `init`/`install` command first, then edit the generated config files.

## 2. Project identity and platform scope

- Name: `Corsax`.
- License: `Apache-2.0` for the Host; `MIT OR Apache-2.0` for the future `corsax-plugin-sdk`.
- Stack: pure Rust Cargo workspace plus `nsh.dev` (`--template rust`): GPUI on desktop,
  Native Views plus `nshm` on Android.
- Platform order: Linux first -> Android -> Windows. No macOS or iOS targets.

## 3. Microkernel + signed `.cxp` plugin architecture

The Host (`Corsax`) contains ONLY:

- UI: `nsh` with live shadcn-style `ThemeRegistry` tokens and a corner `radius` slider.
- Plugin Host/Loader, unified Logger and EventBus, Chain Orchestrator.
- Data Plane: `tun-rs` + `smoltcp`, LAN `SOCKS5`/`HTTP` share, real-time Speedometer.
- System DNS, Diagnostics (Cloudflare JSON IP + DNS leak check).
- `corsax-netd`: the Linux privileged helper reached over a Unix socket, so GPUI never runs as root.
- Secret storage via `keyring`.

NEVER compile or statically link third-party or GPL VPN protocols into the Host.
Every protocol backend (Geph 5, V2Ray/WG/AmneziaWG, WARP+, ProtonVPN, Bale-Proxy, Psiphon) is an
out-of-process `.cxp` plugin bundle:

- `manifest.json` with a declarative `config_schema`, signed as `manifest.sig` (`Ed25519`).
- JSON-RPC over stdio or socket.
- Exposes a local `SOCKS5` endpoint.

## 4. Rust quality

Follow `BeautifulRust` discipline:

- No `.unwrap()` outside tests. Use `?` and explicit error types.
- No `dbg!()`, `todo!()`, or `unimplemented!()` in committed code.
- Handle every error explicitly; no silent `let _ =` on fallible work.
- If `unsafe` is ever required, keep it minimal and document each block with a `// SAFETY:` comment.

## 5. Versioning

- Conventional Commits are mandatory; `cog verify` and `lefthook` enforce them.
- Every change MUST be developed on its own dedicated branch (one branch per change/PR)
  and landed via PR into `main`. Never commit directly to `main`.
- NEVER edit `CHANGELOG.md` by hand: `cocogitto` (`cog.toml`) manages it.
- Versions in `Cargo.toml` and `nsh.json` are synced by `scripts/sync-version.sh` during `cog bump`.
  Do not bump them manually.
- Releases are automated on `main` by `.github/workflows/release.yml`.

## 6. Verification gate

Before every commit, run and pass:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
nsh test        # when UI is touched (App.test.tsx + Rust root)
```

`lefthook.yml` wires these into `pre-commit` (fmt), `pre-push` (clippy, test), and
`commit-msg` (`cog verify`). CI (`.github/workflows/ci.yml`) repeats them on Ubuntu.

## 7. Toolchain notes

- `nsh` commands build runners from the `nsh-*` crate versions in `Cargo.toml`; keep them in sync
  with the installed `nsh` when upgrading.
- Linux builds need the GTK 4 dev libraries and `clang` (CI installs `libgtk-4-dev clang`).
- Generated NSH files live in `.nsh/` (git-ignored); Cargo output goes to `target/`.
