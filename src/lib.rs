//! Corsax's desktop UI shell: a compact, icon-first utility window over
//! `corsax-domain`, `corsax-core`, `corsax-net`, and `corsax-dns`,
//! themed by `corsax-theme` through nsh tokens.

mod app;
mod ui;

use std::sync::Arc;

use corsax_domain::LogLevel;
use nsh_base::theme;
use nsh_core::prelude::*;

use app::backend::{BackendController, LiveBackend, MockBackend};
use app::store::AppStore;
use ui::motion::STANDARD_MS;
use ui::views::{
    bottom_dock, diag_sheet, hero, logs_sheet, plugins_sheet, settings_sheet, top_bar,
};

/// The app's UI set (`nsh.json` `"rust"`): what a TSX entry may import
/// from `corsax/native`.
#[native_module("corsax/native")]
fn native(registry: &mut Registry) {
    registry.register::<App>();
    registry.register::<CorsaxShell>();
}

/// Props of [`CorsaxShell`]: which backend to drive.
#[derive(Debug, Clone, PartialEq, Eq, Props)]
pub struct ShellProps {
    /// `"live"` or `"mock"`; `None` picks by environment (see the root).
    pub backend: Option<String>,
}

/// The shell with an explicit backend choice — the form headless and
/// TSX tests mount to force the deterministic mock backend.
#[component]
pub fn CorsaxShell(props: ShellProps) -> impl IntoElement {
    shell_root(props.backend)
}

/// The application's root component: the shell's content as a plain
/// surface. The host window owns the window itself — its title, size
/// and resizability — so an `AppView` can inline this root in the
/// window it fills instead of opening a second one for a declared
/// `<Window>`. Only the GPUI launcher declares the window (420×600,
/// min 360×520, resizable); the `nsh run` OS-native runners mount this
/// plain root in their own default window.
#[component]
pub fn App() -> impl IntoElement {
    shell_root(None)
}

/// Builds the store, picks the backend, and returns the shell.
///
/// Backend selection: an explicit name wins; else the
/// `CORSAX_UI_BACKEND` environment variable (`mock`/`live`); else the
/// live backend on desktop operating systems (the only place this
/// binary runs, per `src/main.rs`), and the mock everywhere else —
/// headless test surfaces behave as iOS and cannot host plugin
/// processes or `corsax-netd`, so deterministic state is the honest
/// behavior there.
fn shell_root(requested: Option<String>) -> impl IntoElement {
    let kind = requested
        .or_else(|| match std::env::var("CORSAX_UI_BACKEND") {
            Ok(value) if value == "mock" || value == "live" => Some(value),
            _ => None,
        })
        .unwrap_or_else(|| {
            if os().is_desktop() {
                "live".to_owned()
            } else {
                "mock".to_owned()
            }
        });

    // The store exists before the live backend (its pump writes into
    // the store); a placeholder mock fills the slot until the real
    // backend replaces it below, still inside this first body turn.
    let placeholder: Arc<dyn BackendController> = Arc::new(MockBackend::new());
    let store = AppStore::new(placeholder);
    let backend: Arc<dyn BackendController> = if kind == "mock" {
        Arc::new(MockBackend::new())
    } else {
        Arc::new(LiveBackend::new(&store))
    };
    store.set_backend(Arc::clone(&backend));

    // Theme: re-apply whenever settings change (also runs once now).
    effect(move || {
        let settings = store.settings.get();
        AppStore::apply_theme(&settings);
    });
    // Persistence: settings and hops are the only state that outlives a run.
    effect(move || {
        let _settings = store.settings.get();
        let _hops = store.hops.get();
        store.persist();
    });

    if kind != "live" && kind != "mock" {
        store.append_log(
            LogLevel::Warn,
            "ui",
            format!("unknown backend {kind:?}; using live"),
        );
    }
    store.append_log(
        LogLevel::Info,
        "ui",
        format!("Corsax shell ready ({})", backend.kind().label()),
    );

    view()
        .flex_1()
        .bg(move || theme().background)
        .text_color(move || theme().foreground)
        .transition_colors()
        .duration(STANDARD_MS)
        .child(
            view()
                .flex_1()
                .child(top_bar(store))
                .child(hero(store))
                .child(bottom_dock(store)),
        )
        .child(logs_sheet(store))
        .child(settings_sheet(store))
        .child(plugins_sheet(store))
        .child(diag_sheet(store))
}
