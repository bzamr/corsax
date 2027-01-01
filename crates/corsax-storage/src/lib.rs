//! Host storage for Corsax: filesystem layout, crash-safe atomic writes,
//! settings and legacy migration, secret storage, and privacy-safe logging.
//!
//! The Linux Secret Service backend (`secret_store::KeyringSecretStore`) is
//! gated behind the `linux-keyring` Cargo feature so Android builds never
//! pull in Linux keyring dependencies.

pub mod atomic_file;
pub mod locations;
pub mod logging;
pub mod mode;
pub mod paths;
pub mod plugin_files;
pub mod secret_store;
pub mod settings;
pub mod state;
pub mod theme;
