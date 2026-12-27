//! Optionally embeds the Linux `corsax-netd` helper binary at build time.
//!
//! When `CORSAX_NETD_BINARY` points to a built executable, the binary is copied
//! into `OUT_DIR` and `cfg(corsax_bundled_netd)` is enabled for the app crate.
//! Default builds do not require the environment variable.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo::rerun-if-env-changed=CORSAX_NETD_BINARY");
    println!("cargo::rustc-check-cfg=cfg(corsax_bundled_netd)");

    let Some(raw) = env::var_os("CORSAX_NETD_BINARY") else {
        return;
    };
    let source = PathBuf::from(&raw);
    println!("cargo::rerun-if-changed={}", source.display());
    if !source.is_file() {
        panic!(
            "CORSAX_NETD_BINARY is set to {:?}, which is not a regular file",
            source
        );
    }
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"));
    let destination = out_dir.join("corsax-netd");
    fs::copy(&source, &destination).unwrap_or_else(|error| {
        panic!(
            "failed to copy CORSAX_NETD_BINARY {:?} to {:?}: {error}",
            source, destination
        )
    });
    println!("cargo::rustc-cfg=corsax_bundled_netd");
}
