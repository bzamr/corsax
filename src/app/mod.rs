//! Application state: persisted settings and hop drafts, the shell
//! store, and the backend seam (live worker plus deterministic mock).

pub mod backend;
pub mod format;
pub mod settings;
pub mod store;
pub mod system_dns;
