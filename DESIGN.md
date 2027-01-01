# Corsax tray UI design

## Primary task and targets

The user selects an installed plugin, chooses Proxy or TUN mode, connects or
disconnects it, sees the current connection state, and can leave the window
closed while the connection stays alive. The Linux desktop is the primary tray
target; the same NSH window shares the desktop interaction model on macOS and
Windows. Android uses the shared window model but has no tray adapter yet; its
future background equivalent is a foreground-service notification.

The screen remains a small utility window with one primary action, a compact
plugin picker, compact **Install Plugin** and **Import Config** actions, a mode
switch, a textual status, a compact recoverable-error row, an optional
**Install / Update Helper** action on Linux, and a one-line operation notice. It
deliberately has no log panel, settings dialog, config form, themes screen,
speedometer, or VPN data-plane controls.

Routing mode and the selected plugin are restored from `~/.corsax/state.json`
when the corresponding CLI override is omitted. Desktop paths derive from an
absolute HOME only: discovered plugins live in `~/.corsax/plugins`, and each
managed plugin folder contains its `manifest.json`, entrypoint binary, and
optional `config.json`. Connect sends the plugin folder's `config.json` as the
`start` config unless `--config` supplies an explicit override.
An explicit `--mode` takes precedence and locks the switch for that run; an
explicit `--plugin` or `--config` likewise locks the picker to the startup
plugin. These fixed controls are labeled `(CLI)` rather than silently ignoring
the override. Without overrides, changing either control immediately persists
only `selected_plugin_id` and `mode`; a successful Connect still persists the
actual manifest id and effective mode. `proxy_only` uses only the plugin's local
SOCKS5 endpoint and never contacts `corsax-netd`; `tun` requires `corsax-netd`
and the unprivileged TUN → SOCKS5 data plane to be available.

**Install Plugin** opens the native folder picker, validates and copies the
chosen plugin folder atomically into `~/.corsax/plugins/<id>` (preserving an
already-installed plugin's `config.json` on update), refreshes the picker from
that folder, selects the new plugin when nothing was selected and no `--plugin`
override is active, and shows a short non-error notice (`Installed plugin <id>`
or `Updated plugin <id>`). **Import Config** opens the native JSON file picker
for the selected installed plugin, validates that the file is a JSON object,
and atomically writes `<plugins_root>/<id>/config.json` with user-only
permissions; the next Connect loads it as the plugin's `start` config. Config
contents and passwords never appear in notices, errors, or tracing output.
Both actions run on blocking tasks so the window stays responsive, and they are
disabled while the plugin root is unavailable, while a connection is
busy/connected, under a CLI plugin/config override, or while another management
operation or file picker is active.

When a TUN connect cannot reach netd, the window shows the worker's detail,
including `corsax-netd is not running` and the socket path. A separate compact
**Use Proxy** action selects Proxy and retries Connect in order; it is never an
automatic fallback. If `--mode` explicitly locked the run, that action is
disabled and the existing `(CLI)` mode label remains visible. On Linux, a compact
**Install / Update Helper** action is shown whenever TUN is selected and the
netd socket path is missing/unavailable (proactively, or alongside **Use
Proxy** in the recoverable-error row). It stages the bundled installer and
`corsax-netd` binary in a private temporary directory and runs the installer
through `pkexec`; the native OS authentication dialog is the only password UI
and no passwords are prompted for, stored, or logged. A successful install
shows a short notice (including the log-out/log-back-in hint when the `corsax`
group was just added), clears a stale unavailable-netd connection error back to
Disconnected, and leaves Connect available without auto-connecting. Helper
installation stays available even when `--mode` is locked `(CLI)`. Tray Connect
and Disconnect keep their existing behavior.

## Ownership and interaction

- `AppStore` owns discovered plugins, the selected plugin id, routing mode,
  connection status and error detail, operation notices, management/helper busy
  flags, netd socket availability, pending operations, window visibility, and
  the worker channel. The root owns the store for the whole app lifetime.
- Initial discovery is a bounded, one-shot scan of direct children of the local
  discovery directory before the first frame. The picker is refreshed by
  re-running that scan only after a successful **Install Plugin**; there is no
  recurring scan, watcher, or background discovery loading state. A successful
  install or import runs filesystem work on a blocking task and updates the
  signals on the engine thread.
- The plugin worker owns `PluginHost` and the effective connection settings;
  only that thread calls blocking host operations. Selection and mode commands
  update the settings used by the next Connect without changing a live
  connection. NSH signals are updated by draining worker events on the engine
  thread.
- The helper installation uses the same store pattern: netd socket availability
  is refreshed from path metadata on startup, after mode changes, after helper
  completion, and on the existing poll tick without connecting to netd; the
  helper script and binary are staged on a blocking task and run through
  `pkexec` (with test/dev overrides for the executable, binary, and user).
- The window buttons and tray menu call the same store commands. The window's
  close press hides the native window without sending a disconnect or quit
  command. Tray **Open window** shows and focuses it; tray **Quit** requests
  worker cleanup and only then quits NSH.
- The primary button, secondary **Use Proxy**, **Install Plugin**, **Import
  Config**, and **Install / Update Helper** buttons, plugin picker, and mode
  switch are semantic `nsh/base` controls wrapped by the app's `ui` module.
  They are keyboard focusable, named for screen readers, and have hover,
  pressed, focus-visible, selected/checked, and disabled states. The status,
  error detail, and one-line operation notice are text, never color alone.

## Motion inventory

| Change | Tool and tokens | Reduced motion |
| --- | --- | --- |
| Button hover / press | Semantic color or opacity transition, `fast` (180 ms) | Instant state change |
| Connect / Disconnect label and disabled state | Native label/state update; button opacity transition, `fast` (180 ms) | Instant state change |
| Plugin picker trigger hover / press | Semantic color or opacity transition, `fast` (180 ms) | Instant state change |
| Plugin popup row focus / selection | Native row state update; no custom row animation | Instant state change |
| Plugin picker popup open / close | Native `Select` popup presentation; no app-drawn animation | Platform behavior |
| Plugin selection label | Text update with semantic color transition, `fast` (180 ms) | Instant text and color |
| Plugin picker refresh after Install | Native item list update; no custom animation | Instant item update |
| **Install Plugin** / **Import Config** buttons | Semantic color/opacity transition, `fast` (180 ms); native OS file picker presentation | Instant state change; platform dialog behavior |
| **Install / Update Helper** button | Semantic color/opacity transition, `fast` (180 ms); native `pkexec` OS authentication dialog | Instant state change; platform dialog behavior |
| Operation notice | Conditional native text region; semantic text color transition, `fast` (180 ms) | Instant region and text |
| Mode switch track and thumb | Native checked-state color and transform transition, `fast` (180 ms) | Instant track and thumb |
| Mode label | Text update with semantic color transition, `fast` (180 ms) | Instant text and color |
| Disconnected / Connecting / Connected / Error text | Text updates immediately; semantic text color transition, `fast` (180 ms) | Instant text and color |
| Error detail, **Use Proxy**, and helper row | Conditional native region; secondary button color/opacity transition, `fast` (180 ms) | Instant region and text |
| Drawer appears at 26% of the content height on startup (≈21% of the window) | Non-modal `SlideInUp` panel; connection controls remain in the upper half | Instant with reduced motion |
| Drawer dragged between 26% and 100% of the content height (≈21%–90% of the window) | Native pan follows the handle/header; release uses the `spring` layout animation; fixed summary remains in place and the separate body scrolls | Drag follows the finger; detent layout updates instantly |
| Window close / Open window | Native window hide/show/focus; no custom animation | Same native behavior |
| Tray menu | Native StatusNotifier/menu presentation; no app-drawn overlay | Platform behavior |
| Connecting wait | No spinner or continuous animation; the textual state is the progress indicator | Same textual state |

No sound, shader, custom list animation, or continuous live animation is
introduced.

## Plugin settings motion inventory

| Change | Tool and tokens | Reduced motion |
| --- | --- | --- |
| Save, Reset, Clear, Reconnect, and plugin action buttons | Existing semantic button hover/press treatment, `fast` (180 ms) | Instant state change |
| Draft field edits and live Rule visibility/enabled state | Controlled native input/state update; no custom animation | Same immediate update |
| Unsaved-changes and Reconnect to apply hints | Conditional native text region, semantic color transition, `fast` | Instant region and text |
| OTP/2FA prompt dialog | Native modal presentation and focus handling | Platform behavior |
| Action success/error feedback and updated values | Inline native text region, semantic color transition, `fast` | Instant region and text |
| Native file picker | Platform picker presentation | Platform behavior |

No sound or continuous animation is added. Visual verification is left to the
user; automated checks cover behavior only.

## Location selector motion inventory

| Change | Tool and tokens | Reduced motion |
| --- | --- | --- |
| All / Per-plugin switcher and plugin filter | Native tabs/select selection with the existing `fast` semantic color transition | Instant selection |
| Search query and filtered location rows | Native controlled input and item-list update; no custom row animation | Instant update |
| Location selection and Detected badge | Native radio/badge state update; `fast` color transition only | Instant state and text |
| Country override editor | Conditional native input region; no custom animation | Instant region |
| Location refresh / discovery results | Existing worker event and native list update; no background probing or continuous animation | Instant update |
| Empty state | Conditional native text region | Instant region |

No sound, shader, custom list animation, screenshots, or live TUN verification
is introduced. Visual inspection is left to the user.
