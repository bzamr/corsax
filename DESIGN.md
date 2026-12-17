# Corsax UI shell — design standards

Desktop utility window (~420×600, resizable, minimum 360×520). No map.
One primary task: connect/disconnect through the configured hop chain,
with speed, hops, logs, settings, plugins and diagnostics one press away.

## Foundations

- Tokens come from `corsax-theme` (`ThemeRegistry`, default Twilight).
  `src/ui/theme.rs` maps each preset's light/dark `SemanticTokens` pair onto
  nsh `AdaptiveColor` tokens (`background`, `card`, `primary`, …) plus
  Corsax custom tokens (`success`, `warning`, `info`, `selection`, …) and
  the `radius` number. Presentation code reads `theme()` tokens only; raw
  colors live in `corsax-theme` presets.
- Appearance (Light/Dark) is applied with nsh `set_color_scheme`; preset
  and radius changes are applied with nsh `set_tokens`. All five presets
  and every radius in `MIN_RADIUS..=MAX_RADIUS` are live-switchable.
- Density: compact desktop (32pt controls, 18pt icons, 4pt spacing
  scale). Type: platform sans; tabular numerals for speeds; monospace
  only for log lines and paths.
- Icons: one hand-drawn stroke SVG family (`src/ui/icons.rs`, Lucide-style
  24pt grid, `currentColor`) through the `ui::icon` wrapper. Every
  icon-only button carries an accessibility label.
- Controls: `src/ui/controls.rs` wraps each `nsh/base` element once
  (Button, Input, Select, Tabs segmented control, Slider, Switch, Sheet).
  Views compose `ui` controls and layout only; they never style base
  controls or name colors.

## Motion inventory

Tokens (`src/ui/motion.rs`): fast 120ms, standard 200ms, sheet uses the
native sheet spring; all color/transform transitions ease-in-out and
respect the platform reduced-motion setting (nsh transitions do).

| Change | Tool | Token |
|---|---|---|
| Power button press | `active:` opacity on the power button | standard |
| Power button state color (disconnected → connected → error) | `transition_colors` on the power button fill/border | slow |
| Connection badge text/color | `transition_colors` | standard |
| Mode segmented selection (Local proxy / System proxy / TUN) | `Tabs` native indicator spring | native |
| Theme preset / appearance / radius switch | token bindings recolor surfaces | standard (`transition_colors` on shell surfaces) |
| Sheets (Logs, Settings, Plugins, Diag) open/close | `nsh/base` `Sheet` slide + backdrop fade | native sheet spring |
| Select popups (theme, DNS mode) | `nsh/base` Select popup | native |
| Hop chips add/remove/reorder | `each` keyed rows; colors transition | fast |
| Speed numbers ticking | text bindings only (no layout animation; values are tabular) | — |
| Diag running → results | button busy/disabled state + result rows appear | fast |
| System DNS toggle (Settings → DNS) | switch track/thumb transition (confirmed state only) + badge text/color | fast switches, standard badge |

## States

Connection: Disconnected / Connecting / Connected / Disconnecting /
Error(message). Power is disabled during Connecting/Disconnecting.
System DNS (always-on `corsax-netd.service`, Linux + live backend
only): Active / Inactive / Updating... / Unsupported. The switch
shows the last confirmed state and is disabled while updating or
unsupported; failures (including a cancelled `pkexec` prompt) appear
as inline text under the row and never flip the switch.
Empty hops, invalid JSON config, invalid ports/CIDRs/fwmark and DNS
problems surface as inline error text next to the field or sheet header,
never as modal dialogs.

## Accessibility

Every action is reachable by keyboard (buttons, Select, Tabs, Slider,
Switch and inputs are `nsh/base` controls with focus rings). Icon-only
buttons have accessibility labels ("Logs", "Settings", "Cycle theme",
"Power", "Add hop", …). State is never color alone: badges carry text,
the power button carries a text state under it. Every hop's remove
button — ghost trash icon on its Hop Strip chip (the filled danger
treatment is reserved for the sheet) and trash + "Remove" in the
Plugins sheet header — carries a per-hop accessible name with its
1-based chain position ("Remove hop geph5 (1)", "Remove hop (2)"), so
repeated remove buttons stay distinguishable and targetable by name,
even when two hops share a label.

## Finishing checklist (verified at the end of the change, except where noted)

- [x] Radius: one `radius` token governs controls, surfaces, sheets.
- [x] Typography/spacing: 4pt scale, compact desktop density.
- [ ] Color/visual pass in the running app: DEFERRED by request —
      screenshots are forbidden for this session, so light/dark
      contrast, strip overflow at minimum width, and focus behavior
      after a removal were not eyeballed or driven on GPUI (the strip
      row scrolls horizontally in code to bound the overflow risk).
      Tokens-only construction and the light/dark test paths are
      covered headlessly; the visual groups remain unverified.
- [x] Hover/pressed/focus-visible/selected/disabled on every control
      (styled in `ui/controls.rs`; disabled power during transitions).
- [x] Motion inventory wired: sheet native spring, tabs indicator,
      color transitions on shell/power/badges, reduced motion left to
      nsh's native handling.
- [x] Headless tests cover connect/disconnect, theme+radius+appearance,
      mode switch, hop add/remove/verify on both the Hop Strip and the
      Plugins sheet plus removal persistence to storage (+ reorder and
      remove-by-id logic unit-tested), logs clear/filter, settings
      edits, and diagnostics.
