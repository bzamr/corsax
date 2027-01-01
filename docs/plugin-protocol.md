# Corsax Plugin Protocol

**Version:** 1

This document defines the contract between the Corsax Host and an out-of-process
VPN backend plugin. It is language-agnostic: a plugin may be written in Go, C++,
Rust, or any language that can connect to a Unix domain socket and speak JSON-RPC
2.0. See [ADR-0003](adr/0003-out-of-process-plugin-host.md) for the design rationale.

Protocol version remains `1`. The schema, action, location, and storage-related
additions below are optional and backwards-compatible: existing v1 plugins that omit or
ignore them continue to work. See
[ADR-0006](adr/0006-plugin-storage-schema-packaging.md) for the storage, schema,
and packaging rationale.

## 1. Plugin folder layout

A plugin is a folder containing `manifest.json` and a standalone executable, plus
optional schema and icon files:

```text
<plugin-dir>/
  manifest.json
  config_schema.json  # optional JSON Schema Draft 2020-12 (ADR-0006)
  ui_schema.json      # optional JSON Forms UI Schema (ADR-0006)
  icon.png            # optional plugin icon
  bin/plugin          # any relative path named by entrypoint
```

Optional files may be omitted; folders without them remain valid v1 plugins.
Android plugin APKs expose the same manifest and optional schemas over Android
`Messenger` IPC (see ADR-0005 and ADR-0006).

`manifest.json`:

```json
{
  "id": "io.example.vpn-plugin",
  "name": "Example VPN Plugin",
  "version": "0.1.0",
  "sdk_version": 1,
  "entrypoint": "bin/plugin"
}
```

- `id`: stable, unique plugin identifier; echoed by `hello` exactly as written.
  It must be one non-empty filename component, not `.` or `..`, with no leading
  or trailing whitespace or trailing `.`. Control characters and `<`, `>`, `:`,
  `"`, `/`, `\`, `|`, `?`, and `*` are invalid. Windows device names (`CON`,
  `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `COM1`–`COM9`, and
  `LPT1`–`LPT9`, including superscript variants), including case variants and
  names with extensions, are also invalid. The Host compares ids
  case-insensitively for discovery uniqueness and local selection, retaining one
  deterministic candidate for case variants; the wire value is not normalized.
- `name`: human-readable display name.
- `version`: plugin version string.
- `sdk_version`: integer wire-protocol version; this document defines version `1`.
- `entrypoint`: path to the plugin executable, relative to the plugin folder.

Unknown manifest fields must be ignored. `manifest.json` itself must be a regular,
non-symlink file inside the plugin folder; the Host rejects symlinked entries and
checks the resolved manifest location. The `entrypoint` is resolved relative to
the plugin folder and must not escape it; on Unix the file must be executable.

## 2. Launch contract

1. The Host creates an `AF_UNIX` / `SOCK_STREAM` socket, binds it, and restricts
   the socket file to the current user (`0600`) before calling `listen` (for example
   with `umask 0177`, or by `chmod`ing before `listen`), so no connection can be
   accepted under looser permissions. The Host removes the socket file when the
   plugin exits.
2. The Host spawns `<plugin-dir>/<entrypoint>` with the arguments
   `--socket <path>`, where `<path>` is the socket's filesystem path.
3. The plugin connects to `<path>` as a Unix domain socket client. The plugin does
   not create, bind, or unlink the socket.
4. The plugin stays in the foreground for its whole lifetime and does not daemonize.
   Its `stdout` and `stderr` are free for diagnostics and never carry protocol
   traffic.

On Windows, the same contract will use a Named Pipe instead of a UDS behind the
Host's transport abstraction; the messages below are unchanged.

## 3. Planes

- **Control plane:** the UDS connection, carrying JSON-RPC 2.0 messages.
- **Data plane:** one local SOCKS5 endpoint (RFC 1928, no authentication) at
  `127.0.0.1:<port>`. User traffic never crosses the control socket. The endpoint
  must bind to IPv4 loopback only and must be ready before `start` replies.

## 4. Framing and JSON-RPC 2.0

Messages are framed as newline-delimited JSON: one UTF-8 JSON object per line,
terminated by `\n`. JSON strings must escape embedded newlines so every message stays
on one line. Every envelope includes `"jsonrpc": "2.0"`.

- Request: `{"jsonrpc":"2.0","id":<id>,"method":"<name>","params":{...}}`
- Success: `{"jsonrpc":"2.0","id":<id>,"result":{...}}`
- Error: `{"jsonrpc":"2.0","id":<id>,"error":{"code":<int>,"message":"<string>"}}`
- Notification: `{"jsonrpc":"2.0","method":"log","params":{...}}` (no `id`)

The Host sends requests; the plugin replies with the same `id`. The plugin sends
`log` notifications to the Host and must not expect a reply. `id` is opaque to the
plugin (string or number) and must be echoed unchanged.

## 5. Lifecycle

Typical sequence: the Host connects, calls `hello`, optionally calls `get_schemas`,
starts the plugin with `start`, polls `status` if needed, may call `invoke_action`,
and finally calls `stop`. A plugin starts in state `stopped`.

- `start` is valid from `stopped` or `error` and moves through `starting` to
  `running` on success or `error` on failure.
- `stop` moves the plugin to `stopped`.
- Calling `start` while `starting` or `running` returns a JSON-RPC error.

## 6. Messages

Requests with no inputs use empty object params: `{}`. Field names are exact. In
this section, "Params" and "Result" show the `params` and `result` members of a
JSON-RPC envelope, not complete envelopes.

### `hello`

Host -> plugin request. Params: `{}`.

Result:

```json
{
  "id": "io.example.vpn-plugin",
  "version": "0.1.0",
  "sdk_version": 1,
  "protocol_name": "Example Backend",
  "has_config_schema": true,
  "has_ui_schema": true,
  "actions": [{"id": "refresh", "label": "Refresh session"}]
}
```

The required `id`, `version`, and `sdk_version` values must match `manifest.json`.
The Host rejects a plugin whose `id` or `sdk_version` disagrees, and may reject a
mismatched `version`.

Optional v1 fields (all may be omitted; the Host accepts results with none of them):

- `protocol_name`: human-readable name of the backend protocol implemented by the
  plugin, for display and diagnostics only. The Host does not use it for dispatch.
- `has_config_schema`: boolean advertising that `get_schemas` returns a non-null
  `config_schema`; omitted is treated as false.
- `has_ui_schema`: boolean advertising that `get_schemas` returns a non-null
  `ui_schema`; omitted is treated as false.
- `has_locations`: boolean advertising that `list_locations` returns a location
  list; omitted is treated as false. Plugins without it keep the single
  configured-profile behavior.
- `actions`: array of action descriptor objects supported by the plugin. Each
  descriptor has a required string `id` (used as `action_id` in `invoke_action`),
  an optional human-readable `label`, and an optional `confirm` prompt for a
  destructive action; unknown fields are ignored. Omitted means the plugin has
  no actions.

### `list_locations`

Host -> plugin request. Optional; a plugin that does not implement it returns
JSON-RPC error `-32601` (Method not found), which the Host treats as an empty
location list. Plugins should call it only when `hello.has_locations` is true.

Params:

```json
{
  "config": {"region": "eu"},
  "secrets": {"token": "in-memory-secret"},
  "files_dir": "/home/user/.corsax/data/io.example.vpn/files"
}
```

`config`, `secrets`, and `files_dir` have the same meanings as for `start`;
`config` defaults to `{}`, `secrets` defaults to `{}`, and `files_dir` is optional.
Secrets remain in memory only.

Result:

```json
{
  "locations": [
    {
      "id": "berlin",
      "label": "Berlin",
      "country_code": "DE",
      "country_name": "Germany",
      "city": "Berlin",
      "tags": ["city", "fast"]
    }
  ]
}
```

`id` and `label` are required strings. `country_code` is an optional ISO
3166-1 alpha-2 code; `country_name`, `city`, and `tags` are optional. `tags` is
an array of strings and may be omitted. Unknown fields are ignored. The Host
never needs to parse plugin-specific configuration files to display locations.

### `get_schemas`

Host -> plugin request. Optional; a plugin that does not implement it returns
JSON-RPC error `-32601` (Method not found), which the Host treats as no schemas.
Params: `{}`.

Result:

```json
{
  "config_schema": {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
      "region": {"type": "string"}
    }
  },
  "ui_schema": {
    "type": "VerticalLayout",
    "elements": [
      {"type": "Control", "scope": "#/properties/region"}
    ]
  }
}
```

- `config_schema`: a JSON Schema Draft 2020-12 document object, or `null` when
  absent. The Host recognizes the `x-corsax-secret` and `x-corsax-file` annotations
  described in ADR-0006.
- `ui_schema`: a JSON Forms UI Schema document object, or `null` when absent. If it
  is `null`, or contains unknown elements, the Host falls back to a default form
  generated from `config_schema`.

Each field is the schema object or `null`; an omitted field is treated as `null`.
Unknown fields are ignored. The schema files listed in section 1 and the
`get_schemas` result should agree.

### `start`

Host -> plugin request. Example request envelope:

```json
{"jsonrpc": "2.0", "id": 2, "method": "start", "params": {"config": {"region": "eu"}}}
```

Params fields:

- `config` (optional JSON object): non-secret configuration chosen by the Host/user;
  its contents are opaque and plugin-specific and default to `{}` when omitted. The
  Host continues to send `{}` when there is no configuration, so existing v1 plugins
  that require a `config` object keep working. Plugins must tolerate unknown keys.
- `secrets` (optional JSON object): secret field values keyed by field name, supplied
  in memory only and defaulting to `{}` when omitted. Secrets never touch disk or
  logs and are never written to `config.json` or `settings.json`.
- `files_dir` (optional string): path to the plugin's `data/<plugin_id>/files/`
  directory for copied imported files such as configs and certs. Plugins must handle
  its absence.
- `location_id` (optional string): identifier returned by `list_locations` for the
  selected location. Omit it for the plugin's default/configured profile. Unknown
  keys remain tolerated for forwards compatibility.

Existing v1 `start` requests containing only `config` remain valid. The plugin
establishes the tunnel and starts the SOCKS5 listener before replying.

Result:

```json
{"socks5_addr": "127.0.0.1:1080"}
```

On failure it returns a JSON-RPC error, sets state to `error`, and includes a
human-readable `message` in the error or subsequent `status` result.

### `stop`

Host -> plugin request. Params: `{}`.

Result:

```json
{"ok": true}
```

The plugin tears down the SOCKS5 listener and tunnel, flushes the response, closes
the control socket, and exits with status 0. Calling `stop` while already stopped
still returns `{"ok": true}` and exits cleanly.

### `status`

Host -> plugin request. Params: `{}`.

Result:

```json
{"state": "running", "message": "optional detail"}
```

`state` is one of `stopped`, `starting`, `running`, or `error`. `message` is
optional; when omitted or `null` there is no extra detail. A message is recommended
for `error`.

### `invoke_action`

Host -> plugin request. Optional; a plugin that does not implement it returns
JSON-RPC error `-32601` (Method not found), and the Host hides or disables its
`actions`. The plugin returns a JSON-RPC error if `action_id` is unknown or the
action cannot run in its current state.

Params:

```json
{
  "action_id": "refresh",
  "config": {"region": "eu"},
  "secrets": {"token": "in-memory-secret"},
  "input": "123456"
}
```

- `action_id` (required string): identifier from an action descriptor returned by
  `hello`.
- `config` (required JSON object): current non-secret configuration; `{}` when empty.
- `secrets` (required JSON object): current secret values keyed by field name; `{}`
  when empty. Supplied in memory only and never persisted or logged.
- `input` (optional JSON value): action-specific user input, such as a response to a
  previous `next_prompt`. Omitted when the action needs no input.

Result:

```json
{
  "ok": true,
  "message": "session refreshed",
  "updated_values": {"region": "us"},
  "next_prompt": "Enter the verification code"
}
```

- `ok` (required boolean): whether the action succeeded. `false` is a normal action
  failure; `message` should explain it. RPC-level errors may also be returned.
- `message` (optional string): human-readable result detail, recommended when `ok`
  is false.
- `updated_values` (optional JSON object): field updates to merge into stored state.
  The Host validates values against `config_schema.json`, stores fields marked
  `x-corsax-secret` only in the OS keyring, and writes non-secret values to
  `config.json`.
- `next_prompt` (optional string): follow-up prompt shown to the user. When present,
  the Host collects `input` and calls `invoke_action` again with the same `action_id`;
  when omitted, the action is complete.

All fields except `ok` are optional.

### `log`

Plugin -> Host notification. No `id`; never answered. Example notification envelope:

```json
{"jsonrpc":"2.0","method":"log","params":{"level":"info","message":"tunnel established"}}
```

`params.level` is one of `debug`, `info`, `warn`, or `error`; `params.message` is a
human-readable string. The Host records the message. Plugins must not include
credentials or other secrets in log messages.

## 7. Errors and shutdown

Standard JSON-RPC 2.0 error codes:

| Code | Meaning |
| --- | --- |
| `-32700` | Parse error (invalid JSON; `id` is `null`) |
| `-32600` | Invalid Request (malformed JSON-RPC envelope) |
| `-32601` | Method not found |
| `-32602` | Invalid params |
| `-32603` | Internal error |
| `-32000`..`-32099` | Implementation-defined server errors (e.g. tunnel setup failure) |

Plugins must shut down cleanly when they receive `stop` or when the Host disconnects
(EOF or any read/write error on the control socket): stop the SOCKS5 listener, tear
down the tunnel, and exit. Do not wait for another request after a disconnect. The
Host should send `stop` and allow a short grace period before terminating the child.

## 8. Reference SDK

The `corsax-plugin-sdk` Rust crate (MIT OR Apache-2.0) provides Serde types for
`manifest.json`, the core v1 payloads, and the optional schema, action, and location
payloads, plus method-name and error-code constants. It has no dependency on the Corsax Host
or an async runtime. Plugins in other languages only need to follow this document.
