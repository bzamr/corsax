//! Execution of the `diag` command.

use corsax_dns::{
    DiagnosticsError, DnsLeakReport, DnsProbeOptions, DnsProbeResult, ExitIpOptions, ProbePath,
    check_dns_leak, probe_dns, probe_exit_ip,
};

use crate::cli::{CliError, DiagRequest};
use crate::output::{
    diag_leak_failure, print_diag_json, print_dns_human, print_dns_leak_human, print_exit_ip_human,
};

/// Default IP-echo endpoint for `diag`, from `corsax-dns`.
pub(crate) const DEFAULT_EXIT_IP_URL: &str = corsax_dns::DEFAULT_EXIT_IP_URL;
/// Default DNS probe domain for `diag`, from `corsax-dns`.
pub(crate) const DEFAULT_PROBE_DOMAIN: &str = corsax_dns::DEFAULT_PROBE_DOMAIN;

/// Outcome of the `diag` DNS check: a bare probe, or a leak verdict
/// against a baseline.
#[derive(Debug)]
pub(crate) enum DnsDiagOutcome {
    /// One probe against the target server.
    Probe(Result<DnsProbeResult, DiagnosticsError>),
    /// Target-versus-baseline leak check.
    Leak(DnsLeakReport),
}

/// Implements `diag`: runs the exit-IP probe always and the DNS
/// check when `--dns-server` is given, printing each result.
///
/// Both probes take the same path: direct, or tunnelled through
/// `--socks` when given (the DNS query then rides `SOCKS5` TCP to the
/// DNS server, the tunnelled shape a leak check cares about); a
/// `--baseline-server` is always queried directly and turns the DNS
/// check into a [`check_dns_leak`] verdict. A bare probe success is
/// reported as `ok` — it proves reachability, not the absence of a
/// leak; only the baseline comparison earns `pass`. Results print
/// before the outcome is decided, so `--json` output stays
/// machine-readable even when a probe fails; the failure itself is
/// then reported as [`CliError::DiagnosticsFailed`] so scripts see a
/// non-zero exit.
///
/// # Errors
///
/// Returns [`CliError::DiagnosticsFailed`] when any probe that ran
/// failed or a leak verdict was not `pass`.
pub(crate) async fn diag(request: DiagRequest) -> Result<(), CliError> {
    let path = request.socks.map_or_default(ProbePath::Socks5);
    let exit_result = probe_exit_ip(&request.exit_ip_url, path, &ExitIpOptions::default()).await;
    let dns_outcome = match (request.dns_server, request.baseline_server) {
        (Some(server), Some(baseline)) => Some(DnsDiagOutcome::Leak(
            check_dns_leak(
                server,
                &request.probe_domain,
                path,
                Some(baseline),
                &DnsProbeOptions::default(),
            )
            .await,
        )),
        (Some(server), None) => Some(DnsDiagOutcome::Probe(
            probe_dns(
                server,
                &request.probe_domain,
                path,
                &DnsProbeOptions::default(),
            )
            .await,
        )),
        // Clap requires `--dns-server` for `--baseline-server`, so a
        // baseline without a target cannot reach here.
        (None, _) => None,
    };

    if request.json {
        print_diag_json(&exit_result, dns_outcome.as_ref());
    } else {
        print_exit_ip_human(&exit_result, path);
        match &dns_outcome {
            Some(DnsDiagOutcome::Probe(result)) => print_dns_human(result),
            Some(DnsDiagOutcome::Leak(report)) => print_dns_leak_human(report),
            None => {}
        }
    }

    let mut failures: Vec<String> = Vec::new();
    if let Err(error) = &exit_result {
        failures.push(format!("exit IP probe failed: {error}"));
    }
    match &dns_outcome {
        Some(DnsDiagOutcome::Probe(Err(error))) => {
            failures.push(format!("DNS probe failed: {error}"));
        }
        Some(DnsDiagOutcome::Leak(report)) if !report.is_pass() => {
            failures.push(diag_leak_failure(report));
        }
        _ => {}
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(CliError::DiagnosticsFailed {
            summary: failures.join("; "),
        })
    }
}
