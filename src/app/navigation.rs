use corsax_ui::NavItem;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Main,
    Logs,
    Settings,
    About,
}

impl Route {
    pub(crate) fn tab(self) -> NavItem {
        match self {
            Route::Main => NavItem::Main,
            Route::Logs => NavItem::Logs,
            Route::Settings | Route::About => NavItem::Settings,
        }
    }
}

pub(crate) fn tab_route(tab: NavItem) -> Route {
    match tab {
        NavItem::Main => Route::Main,
        NavItem::Logs => Route::Logs,
        NavItem::Settings => Route::Settings,
    }
}
