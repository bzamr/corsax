use super::controller::PluginSettingsController;

impl PluginSettingsController {
    pub(crate) fn clear_reconnect_hint(&self) {
        let changed = self.runtime.with(|runtime| {
            let changed = runtime.reconnect_needed;
            runtime.reconnect_needed = false;
            changed
        });
        if changed {
            self.refresh();
        }
    }

    pub(crate) fn reconnect(&self) {
        self.clear_reconnect_hint();
        self.store.request_reconnect();
    }
}
