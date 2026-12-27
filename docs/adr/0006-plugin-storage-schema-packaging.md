# Plugin Storage, Schema, and Packaging

**Status:** Accepted

**Date:** 2026-12-27

**Scope:** Host storage layout, schema-driven plugin configuration, desktop `.cxp` packaging, and Android plugin APK parity.

## Context

ADR-0003 defines the out-of-process plugin host and its minimal manifest, and [ADR-0005](0005-android-vpn-service-and-plugin-apk.md) defines Android plugin APKs and a private storage layout. As plugins gain configurable settings, secrets, imported files, and dynamic UI, runtime artifacts must be separated from user data so installing or updating a plugin cannot lose configuration or overwrite secrets.

ADR-0003 deferred a dynamic `config_schema` UI. Plugins need a declarative way to describe configuration fields and layout without the Host learning provider-specific details or inventing a custom UI language. Desktop folder/`.cxp` plugins and Android plugin APKs also need equivalent capabilities.

This ADR extends the protocol in [ADR-0003](0003-out-of-process-plugin-host.md) and supersedes its deferral of a dynamic `config_schema` UI. It amends the Android storage layout in [ADR-0005](0005-android-vpn-service-and-plugin-apk.md) by replacing `state.json` with `settings.json` and moving plugin configuration from `plugins/<plugin_id>/config.json` to `data/<plugin_id>/config.json`. Related ADRs: [0001](0001-use-nsh-for-cross-platform-ui.md), [0002](0002-use-cocogitto-for-versioning-and-commit-workflow.md), and [ADR-0004](0004-least-privilege-cross-platform-tun-mode.md). Because this ADR occupies `0006`, the DNS work previously pencilled into `0006` is deferred to a future ADR.

## Decision

### Storage split

The Host owns one data root: `~/.corsax/` on Linux desktop and the app-private `filesDir` (`Context.getFilesDir()`) on Android. Paths below are relative to that root.

| Path | Contents | Lifetime |
| --- | --- | --- |
| `settings.json` | Host app preferences | Persistent; written atomically |
| Host-owned OS keyring | Secrets scoped by `plugin_id` + field key | Persistent; never written to JSON or SQLite |
| `plugins/<plugin_id>/` | Disposable runtime bundle: `manifest.json`, optional `config_schema.json`, optional `ui_schema.json`, binary, optional icon | Replaced on install/update |
| `data/<plugin_id>/` | `config.json` plus `files/` for copied imported files such as configs and certs | Preserved across plugin updates |
| `logs/corsax.log` | Opt-in rotating text log, 5 MB max with 1 backup | Rotated |
| `cache/` | Disposable caches and temporary data | Evictable |

- `settings.json` stores Host preferences only and is written atomically via a temporary file plus rename.
- Secrets are stored only in the Host-owned OS keyring under `plugin_id` + field key. They are never written to `settings.json`, `config.json`, logs, or SQLite, and are passed to plugins only in memory.
- `plugins/<plugin_id>/` is a disposable runtime bundle. Plugins that do not need schemas may omit `config_schema.json`, `ui_schema.json`, and the icon. On Android the installed plugin APK supplies the same manifest and schemas over IPC, and any Host-side copy under this directory remains disposable.
- `data/<plugin_id>/` holds non-secret user configuration in `config.json` and copied user files in `files/`. Both survive plugin updates. The plugin receives the `files/` directory path via `files_dir`.
- `logs/corsax.log` is disabled unless the user opts in to file logging.
- SQLite is deferred until location catalogs or history grow large enough to need relational queries.

### Schema protocol

Plugins publish optional schemas as files in the runtime bundle and return them through the optional `get_schemas` RPC in [`docs/plugin-protocol.md`](../plugin-protocol.md).

- `config_schema.json` is a JSON Schema Draft 2020-12 document. The Host recognizes two boolean annotation keywords on property schemas:
  - `x-corsax-secret: true` marks a field whose value is stored only in the OS keyring under `plugin_id` + field key and supplied to the plugin in memory (`secrets`). The Host never writes the value to `config.json` or logs.
  - `x-corsax-file: true` marks a field as a file reference. The Host presents a file picker, copies the chosen file into `data/<plugin_id>/files/`, and stores the file's name relative to that directory while also passing `files_dir` to the plugin.
- `ui_schema.json` is optional and follows the JSON Forms UI Schema specification. The Host supports `Group`, `VerticalLayout`, and `Control` elements with JSON pointers, plus `Rule` conditions with `SHOW`, `HIDE`, `ENABLE`, and `DISABLE` effects. When `ui_schema.json` is omitted, or when it contains unknown elements, the Host falls back to a default form generated from `config_schema.json`.
- The Host validates configuration values with an existing Rust JSON Schema crate and keeps only a thin `nsh` renderer. There is no custom UI language.

### Packaging and Android parity

- A desktop `.cxp` is a standard ZIP archive containing the plugin runtime bundle for a single `platform`/`arch` pair; fat multi-platform packages are not produced. Extraction must reject absolute paths, `..` components, symlink entries, and any entry that would resolve outside the extraction root (zip-slip protection), preserving the non-symlink checks from ADR-0003.
- Updating a plugin replaces `plugins/<plugin_id>/` while preserving `data/<plugin_id>/` and the plugin's keyring secrets. Removing a plugin defaults to `delete_data = false`, retaining `data/<plugin_id>/` and keyring secrets unless the user explicitly requests deletion.
- Android plugin APKs omit `CATEGORY_LAUNCHER`, so they add no app-drawer icon. They expose the same manifest and optional schemas over Android `Messenger` IPC as defined in ADR-0005, and are configured solely inside Corsax's `Settings → Plugins` dropdown.

## Alternatives Considered

- **Keeping configuration and state inside `plugins/<plugin_id>/`:** rejected because replacing the bundle on update would overwrite user data, and secrets would land in plaintext config.
- **Storing secrets in `settings.json`, `config.json`, or SQLite:** rejected; the OS keyring keeps secrets out of plaintext files and per-plugin scoping explicit.
- **A custom schema or UI DSL:** rejected in favor of published JSON Schema Draft 2020-12 and JSON Forms UI Schema so validation, rendering, and plugin authoring reuse established specifications; hand-written per-plugin forms were rejected for the same reason.
- **Adopting SQLite immediately:** rejected until location catalogs or history require relational queries; atomic JSON files and the keyring are sufficient now.
- **Fat `.cxp` bundles carrying multiple platforms/architectures or an embedded Android plugin:** rejected to keep extraction and updates simple, with Android delivered as separate plugin APKs per ADR-0005.

## Consequences

Runtime bundles are disposable and safe to replace, user data and keyring secrets survive updates, and secrets stay out of JSON, logs, and SQLite. Plugins publish declarative schemas, so the Host stays provider-agnostic and a thin `nsh` renderer can cover both desktop and Android. Existing v1 plugins without schemas continue to work through the optional protocol additions and generated defaults.

Trade-offs include more storage roots to manage, Host-side JSON Schema validation and JSON Forms rendering code, an OS keyring dependency, and migration from the earlier `state.json`/`plugins/<id>/config.json` layout described in ADR-0005. SQLite remains a future option once relational data justifies it.
