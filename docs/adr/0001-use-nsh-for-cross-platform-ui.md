# Use nsh for the Cross-Platform UI

**Status:** Accepted

## Context

Corsax needs a single codebase that targets Linux desktop and Android, with room for future platforms, without introducing a second programming language or webview overhead.

## Decision

Build the UI with nsh in pure Rust.

## Alternatives Considered

- **Tauri:** Rejected because it relies on webviews.
- **Expo / JS-based frameworks:** Rejected because they introduce a different language outside Rust.
- **gpui-kit / gpui-mobile directly:** Rejected because cross-platform maturity is not sufficient yet.

## Consequences

Everything stays in pure Rust with one codebase; we accept a smaller ecosystem than webview/JS stacks.
