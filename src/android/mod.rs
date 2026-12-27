//! Android platform layer for plugin discovery, JNI glue, and the `VpnService`
//! tunnel session.
//!
//! The pure storage layout and candidate-selection helpers are compiled for
//! host tests; JNI, discovery, host, and VPN pieces are Android-only.

#[cfg(any(target_os = "android", test))]
pub(crate) mod selection;
#[cfg(any(target_os = "android", test))]
pub(crate) mod storage;

#[cfg(target_os = "android")]
mod discovery;
#[cfg(target_os = "android")]
mod host;
#[cfg(target_os = "android")]
pub(crate) mod jni;
#[cfg(target_os = "android")]
mod transport;
#[cfg(target_os = "android")]
mod vpn;

#[cfg(target_os = "android")]
pub(crate) use discovery::discover_plugins;
#[cfg(target_os = "android")]
pub(crate) use host::AndroidPluginHost;
#[cfg(target_os = "android")]
pub(crate) use vpn::AndroidVpnSession;
