use nsh_core::element::ImageAsset;
use nsh_core::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconName {
    Power,
    X,
    Home,
    Terminal,
    Settings,
    ChevronUp,
    ChevronDown,
    Plug,
    Check,
    Copy,
    Trash,
    Tail,
    Refresh,
    ExternalLink,
    ArrowLeft,
    ArrowUp,
    ArrowRight,
    Ping,
    Dns,
    Cpu,
    Package,
    Network,
    Github,
    Book,
    Bug,
    Sun,
    Moon,
}

impl IconName {
    /// The icon's SVG file, shipped from this crate's `assets/icons/`.
    fn asset(self) -> ImageAsset {
        match self {
            Self::Power => asset!("icons/power.svg"),
            Self::X => asset!("icons/x.svg"),
            Self::Home => asset!("icons/home.svg"),
            Self::Terminal => asset!("icons/terminal.svg"),
            Self::Settings => asset!("icons/settings.svg"),
            Self::ChevronUp => asset!("icons/chevron-up.svg"),
            Self::ChevronDown => asset!("icons/chevron-down.svg"),
            Self::Plug => asset!("icons/plug.svg"),
            Self::Check => asset!("icons/check.svg"),
            Self::Copy => asset!("icons/copy.svg"),
            Self::Trash => asset!("icons/trash.svg"),
            Self::Tail => asset!("icons/tail.svg"),
            Self::Refresh => asset!("icons/refresh.svg"),
            Self::ExternalLink => asset!("icons/external-link.svg"),
            Self::ArrowLeft => asset!("icons/arrow-left.svg"),
            Self::ArrowUp => asset!("icons/arrow-up.svg"),
            Self::ArrowRight => asset!("icons/arrow-right.svg"),
            Self::Ping => asset!("icons/ping.svg"),
            Self::Dns => asset!("icons/dns.svg"),
            Self::Cpu => asset!("icons/cpu.svg"),
            Self::Package => asset!("icons/package.svg"),
            Self::Network => asset!("icons/network.svg"),
            Self::Github => asset!("icons/github.svg"),
            Self::Book => asset!("icons/book.svg"),
            Self::Bug => asset!("icons/bug.svg"),
            Self::Sun => asset!("icons/sun.svg"),
            Self::Moon => asset!("icons/moon.svg"),
        }
    }
}

pub fn icon(name: IconName, size_pt: f32) -> impl IntoElement {
    svg(name.asset()).size(px(size_pt))
}
