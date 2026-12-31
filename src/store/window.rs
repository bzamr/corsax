use super::AppStore;

impl AppStore {
    pub(crate) fn set_window_visible(self, visible: bool) {
        if self.window_visible.get_untracked() != visible {
            self.window_visible.set(visible);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    pub(crate) fn set_window_ref(self, window: nsh_core::element::desktop::WindowRef) {
        self.window_ref.replace(Some(window));
    }

    pub(crate) fn mark_window_closed(self) {
        self.window_open.set(false);
        self.window_visible.set(false);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        self.window_ref.replace(None);
    }

    pub(crate) fn show_window(self) {
        self.window_open.set(true);
        self.set_window_visible(true);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(window) = self.window_ref.with(|window| window.clone()) {
            window.show();
            window.focus();
        }
    }

    pub(crate) fn hide_window(self) {
        self.set_window_visible(false);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(window) = self.window_ref.with(|window| window.clone()) {
            window.hide();
        }
    }

    pub(crate) fn execute_window_close(self) {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            if self.close_should_quit() {
                if self.request_quit() {
                    crate::platform::quit();
                }
            } else {
                self.hide_window();
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let _ = self;
    }
}
