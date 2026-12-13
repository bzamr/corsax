//! Leak classifications built from two DNS probes.
//!
//! A target resolver is compared against an optional direct baseline,
//! yielding a pass, an address-set mismatch, or an error report.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use super::dns_probe::probe_dns;
use super::types::{DnsLeakReport, DnsLeakStatus, DnsProbeOptions, DnsProbeResult, ProbePath};

/// Probes `server` and optionally compares it against a baseline.
///
/// The target is queried over `path` (direct UDP, or `SOCKS5`-tunnelled
/// TCP). When `baseline` is given, that resolver is additionally
/// queried directly over UDP with the same domain, record type, and
/// timeout, and the two address *sets* are compared (answer order does
/// not matter; equality is strict, so CDN answers that legitimately
/// rotate between the two queries report as a mismatch rather than
/// silently passing). Without a baseline, any successful target answer
/// passes. This function never fails: a failed probe is reported as
/// [`DnsLeakStatus::Error`] with the failing side's message in
/// `error`, and a failed target skips the baseline probe entirely.
pub async fn check_dns_leak(
    server: SocketAddr,
    domain: &str,
    path: ProbePath,
    baseline: Option<SocketAddr>,
    options: &DnsProbeOptions,
) -> DnsLeakReport {
    let report_domain = domain.trim().trim_end_matches('.').to_owned();
    let failed = |error: String, target: Option<DnsProbeResult>| DnsLeakReport {
        server,
        domain: report_domain.clone(),
        record_type: options.record_type,
        status: DnsLeakStatus::Error,
        target,
        baseline: None,
        error: Some(error),
    };
    let target = match probe_dns(server, domain, path, options).await {
        Ok(result) => result,
        Err(error) => return failed(error.to_string(), None),
    };
    let Some(baseline_addr) = baseline else {
        return DnsLeakReport {
            server,
            domain: target.domain.clone(),
            record_type: target.record_type,
            status: DnsLeakStatus::Pass,
            target: Some(target),
            baseline: None,
            error: None,
        };
    };
    match probe_dns(baseline_addr, domain, ProbePath::Direct, options).await {
        Ok(baseline_result) => {
            let target_set: BTreeSet<IpAddr> = target.ips.iter().copied().collect();
            let baseline_set: BTreeSet<IpAddr> = baseline_result.ips.iter().copied().collect();
            let status = if target_set == baseline_set {
                DnsLeakStatus::Pass
            } else {
                DnsLeakStatus::Mismatch
            };
            DnsLeakReport {
                server,
                domain: target.domain.clone(),
                record_type: target.record_type,
                status,
                target: Some(target),
                baseline: Some(baseline_result),
                error: None,
            }
        }
        Err(error) => failed(format!("baseline DNS probe failed: {error}"), Some(target)),
    }
}
