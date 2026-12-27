# Corsax Plugin Protocol

**Version:** 1

This document defines the contract between the Corsax Host and an out-of-process
VPN backend plugin. It is language-agnostic: a plugin may be written in Go, C++,
Rust, or any language that can connect to a Unix domain socket and speak JSON-RPC
2.0. See [ADR-0003](adr/0003-out-of-process-plugin-host.md) for the design rationale.

## 1. Plugin folder layout

A plugin is a folder containing `manifest.json` and a standalone executable:

```text
<plugin-dir>/
  manifest.json
  bin/plugin          # any relative path named by entrypoint
```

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

Typical sequence: the Host connects, calls `hello`, starts the plugin with `start`,
polls `status` if needed, and finally calls `stop`. A plugin starts in state
`stopped`.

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
{"id": "io.example.vpn-plugin", "version": "0.1.0", "sdk_version": 1}
```

The result values must match `manifest.json`. The Host rejects a plugin whose `id`
or `sdk_version` disagrees, and may reject a mismatched `version`.

### `start`

Host -> plugin request. Example request envelope:

```json
{"jsonrpc": "2.0", "id": 2, "method": "start", "params": {"config": {"region": "eu"}}}
```

`config` is a required JSON object (`{}` when there is no configuration) chosen by
the Host/user; its contents are opaque and plugin-specific. Plugins must tolerate
unknown keys. The plugin establishes the tunnel and starts the SOCKS5 listener
before replying.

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
`manifest.json` and these payloads, plus method-name and error-code constants. It has
no dependency on the Corsax Host or an async runtime. Plugins in other languages
only need to follow this document.
