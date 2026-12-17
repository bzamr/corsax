# corsax-plugin-sdk

Wire protocol and manifest types for Corsax `.cxp` plugin bundles.

A `.cxp` plugin is an out-of-process backend that talks to the Corsax Host over
line-delimited JSON-RPC 2.0 on stdin/stdout. This crate is the only shared Rust
surface between the Host and a plugin: it defines the manifest, the
request/response/notification payloads, and the JSON-RPC envelopes. It performs
no I/O and depends only on data-format crates, so a plugin under any license
(including GPL) can link it.

## Dependency

From GitHub:

```toml
[dependencies]
corsax-plugin-sdk = { git = "https://github.com/bzamr/corsax" }
serde_json = "1"
```

Pin a release with `tag = "v0.16.0"` (or a `branch` / `rev`). The crate lives at
`crates/corsax-plugin-sdk` in the repository; Cargo finds it from the workspace
root.

## What is inside

- `PluginManifest` and `CURRENT_MANIFEST_VERSION`: the signed `manifest.json`
  format, including the declarative `config_schema`.
- `PluginRequest`, `PluginResponse`, `PluginNotification`: the payloads carried
  by the Host/plugin protocol.
- `JsonRpcRequest`, `JsonRpcResponse`, `JsonRpcNotification`, `JsonRpcError`:
  the JSON-RPC 2.0 envelopes, with strict version checking.

Wire payloads use `serde_json::Value` directly, so callers pin their own
`serde_json` version instead of relying on a re-export.

## License

Dual-licensed under either of

- Apache License, Version 2.0
- MIT License

at your option. This dual license is deliberate: it keeps the SDK compatible
with copyleft plugin backends.
