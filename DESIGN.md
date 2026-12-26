# Corsax tray UI design

## Primary task and targets

The user connects or disconnects the configured dummy plugin, sees the current
connection state, and can leave the window closed while the connection stays
alive. The Linux desktop is the primary tray target; the same NSH window shares
the desktop interaction model on macOS and Windows. Android keeps the window and
connection code compilable, but has no tray adapter in this PR. Android's later
background equivalent is a foreground-service notification.

The screen is a small utility window with one primary action and a textual
status. It deliberately has no plugin selector, log panel, settings, themes
screen, speedometer, or VPN data-plane controls.

Routing mode is chosen at launch with `--mode` (`proxy_only` by default, or
`tun`) rather than in the window or tray. `proxy_only` uses only the plugin's
local SOCKS5 endpoint and never contacts `corsax-netd`; `tun` requires
`corsax-netd` and the unprivileged TUN → SOCKS5 data plane to be available.

## Ownership and interaction

- `AppStore` owns connection status, pending operations, window visibility, and
  the worker channel. The root owns the store for the whole app lifetime.
- The plugin worker owns `PluginHost`; only that thread calls blocking host
  operations. NSH signals are updated by draining worker events on the engine
  thread.
- The window button and tray menu call the same store commands. The window's
  close press hides the native window without sending a disconnect or quit
  command. Tray **Open window** shows and focuses it; tray **Quit** requests
  worker cleanup and only then quits NSH.
- The button is a semantic `nsh/base` button wrapped by the app's `ui` module.
  It is keyboard focusable, named by its visible label, and has hover, pressed,
  focus-visible, and disabled states. The status is text, never color alone.

## Motion inventory

| Change | Tool and tokens | Reduced motion |
| --- | --- | --- |
| Button hover / press | Semantic color or opacity transition, `fast` (180 ms) | Instant state change |
| Connect / Disconnect label and disabled state | Native label/state update; button opacity transition, `fast` (180 ms) | Instant state change |
| Disconnected / Connecting / Connected / Error text | Text updates immediately; semantic text color transition, `fast` (180 ms) | Instant text and color |
| Window close / Open window | Native window hide/show/focus; no custom animation | Same native behavior |
| Tray menu | Native StatusNotifier/menu presentation; no app-drawn overlay | Platform behavior |
| Connecting wait | No spinner or continuous animation; the textual state is the progress indicator | Same textual state |

No sound, shader, gesture, list, selection, or continuous live animation is
introduced.
