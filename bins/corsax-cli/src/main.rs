//! Corsax command-line tool for signing, verifying, and running `.cxp` plugins.
//!
//! The binary manages the local development side of the signed plugin
//! workflow: it generates Ed25519 keypairs, packs and signs `.cxp` bundles,
//! verifies bundles against a publisher key, and starts verified bundles
//! through the Host's chain orchestrator. Key files hold raw key bytes
//! (32 bytes each) so they can be inspected and copied with ordinary tools:
//! `signing.key` is the secret seed, `verifying.pub` is the public key.
//!
//! The `up` subcommand runs the verified chain in one of three modes:
//! `local-proxy` (the default) and `system-proxy` bind a local proxy
//! listener forwarding to the exit hop, while `tun` (Unix only) asks the
//! privileged `corsax-netd` helper over `--netd-socket` for a TUN device
//! and runs a [`corsax_net::Speedometer`]-metered TUN forwarder pointed at the
//! exit hop instead. See the `up` documentation for the TUN lifecycle.

mod chain;
mod cli;
mod config;
mod diag;
mod keys;
mod output;
mod plugin_new;
#[cfg(unix)]
mod tun_mode;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, CliError, Command, DiagRequest, PluginCommand, UpRequest};

/// Parses arguments and runs the selected subcommand.
///
/// # Errors
///
/// Returns the [`CliError`] describing the failed operation.
async fn run() -> Result<(), CliError> {
    match Cli::parse().command {
        Command::Keygen { out_dir } => crate::keys::keygen(&out_dir),
        Command::Pack {
            manifest,
            bin,
            key,
            out,
        } => crate::keys::pack(&manifest, &bin, &key, &out),
        Command::Verify { bundle, pubkey } => crate::keys::verify(&bundle, &pubkey),
        Command::Plugin { command } => match command {
            PluginCommand::New(args) => crate::plugin_new::scaffold(&args).map_err(CliError::from),
        },
        Command::Up {
            plugin,
            pubkey,
            config,
            hop_config,
            mode,
            listen,
            lan_port,
            netd_socket,
            tun_name,
            tun_cidr,
            fwmark,
            bypass_cidr,
            dns_config,
        } => {
            crate::chain::up(UpRequest {
                plugin,
                pubkey,
                config,
                hop_config,
                listen,
                lan_port,
                mode,
                netd_socket,
                tun_name,
                tun_cidr,
                fwmark,
                bypass_cidr,
                dns_config,
            })
            .await
        }
        Command::Diag {
            socks,
            exit_ip_url,
            dns_server,
            baseline_server,
            probe_domain,
            json,
        } => {
            crate::diag::diag(DiagRequest {
                socks,
                exit_ip_url,
                dns_server,
                baseline_server,
                probe_domain,
                json,
            })
            .await
        }
    }
}

/// Entry point: reports errors on stderr and exits non-zero on failure.
#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
