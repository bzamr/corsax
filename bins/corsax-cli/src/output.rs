//! Human-readable, JSON, telemetry, and event output formatting.

use std::net::IpAddr;

use corsax_core::CorsaxEvent;
use corsax_dns::{
    DiagnosticsError, DnsLeakReport, DnsLeakStatus, DnsProbeResult, ExitIpProbe, ProbePath,
};
use corsax_domain::{ConnectionState, LogEvent, TelemetrySnapshot};

use crate::diag::DnsDiagOutcome;

/// Prints one exit-IP result as a human-readable line.
pub(crate) fn print_exit_ip_human(result: &Result<ExitIpProbe, DiagnosticsError>, path: ProbePath) {
    match result {
        Ok(probe) => {
            println!(
                "exit-ip: ip={} latency_ms={} path={path} status=ok",
                probe.ip, probe.latency_ms
            );
        }
        Err(error) => println!("exit-ip: status=error error={error}"),
    }
}

/// Prints one DNS probe result as a human-readable line. A bare
/// probe that answered is `ok`: it proves the resolver replied, not
/// that nothing leaked (only a baseline comparison can say that).
pub(crate) fn print_dns_human(result: &Result<DnsProbeResult, DiagnosticsError>) {
    match result {
        Ok(probe) => println!(
            "dns: server={} domain={} type={} ips=[{}] latency_ms={} status=ok",
            probe.server,
            probe.domain,
            probe.record_type,
            format_ips(&probe.ips),
            probe.latency_ms
        ),
        Err(error) => println!("dns: status=error error={error}"),
    }
}

/// Prints one DNS leak-check verdict as a human-readable line.
pub(crate) fn print_dns_leak_human(report: &DnsLeakReport) {
    if report.status == DnsLeakStatus::Error {
        println!(
            "dns: server={} domain={} status=error error={}",
            report.server,
            report.domain,
            report.error.as_deref().unwrap_or("DNS leak check failed")
        );
        return;
    }
    println!(
        "dns: server={} domain={} type={} target_ips=[{}] baseline_ips=[{}] status={}",
        report.server,
        report.domain,
        report.record_type,
        format_ips(&report_ips(report.target.as_ref())),
        format_ips(&report_ips(report.baseline.as_ref())),
        report.status
    );
}

/// Summarizes a non-pass leak verdict for the failure message.
pub(crate) fn diag_leak_failure(report: &DnsLeakReport) -> String {
    if report.status == DnsLeakStatus::Error {
        format!(
            "DNS leak check failed: {}",
            report.error.as_deref().unwrap_or("probe failed")
        )
    } else {
        format!(
            "DNS leak check mismatch for {}: target {:?} != baseline {:?}",
            report.domain,
            report_ips(report.target.as_ref()),
            report_ips(report.baseline.as_ref())
        )
    }
}

/// Returns the addresses of one leak-report side, empty when absent.
fn report_ips(side: Option<&DnsProbeResult>) -> Vec<IpAddr> {
    side.map_or_else(Vec::new, |probe| probe.ips.clone())
}

/// Formats addresses comma-separated for one-line output.
fn format_ips(ips: &[IpAddr]) -> String {
    ips.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Prints the diag results as one JSON object.
///
/// `exit_ip` is always present; `dns` is `null` when no DNS server
/// was given. Bare probes carry `status: "ok"` on success (they
/// proved reachability only); a baseline comparison instead carries
/// the leak verdict (`pass`/`mismatch`/`error`) with `target` and
/// `baseline` measurements side by side.
pub(crate) fn print_diag_json(
    exit_result: &Result<ExitIpProbe, DiagnosticsError>,
    dns_outcome: Option<&DnsDiagOutcome>,
) {
    let exit_ip = match exit_result {
        Ok(probe) => serde_json::json!({
            "ip": probe.ip.to_string(),
            "latency_ms": probe.latency_ms,
            "status": "ok",
        }),
        Err(error) => serde_json::json!({
            "status": "error",
            "error": error.to_string(),
        }),
    };
    let dns = match dns_outcome {
        None => serde_json::Value::Null,
        Some(DnsDiagOutcome::Probe(Ok(probe))) => serde_json::json!({
            "server": probe.server.to_string(),
            "domain": probe.domain,
            "record_type": probe.record_type.as_str(),
            "ips": probe.ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "latency_ms": probe.latency_ms,
            "status": "ok",
        }),
        Some(DnsDiagOutcome::Probe(Err(error))) => serde_json::json!({
            "status": "error",
            "error": error.to_string(),
        }),
        Some(DnsDiagOutcome::Leak(report)) => dns_leak_json(report),
    };
    println!(
        "{}",
        serde_json::json!({
            "exit_ip": exit_ip,
            "dns": dns,
        })
    );
}

/// Renders one leak-check report as the `dns` member of the JSON
/// output: the verdict, whichever side answered, and the error
/// text on failure.
fn dns_leak_json(report: &DnsLeakReport) -> serde_json::Value {
    let side = |result: &Option<DnsProbeResult>| match result {
        Some(probe) => serde_json::json!({
            "server": probe.server.to_string(),
            "ips": probe.ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "latency_ms": probe.latency_ms,
        }),
        None => serde_json::Value::Null,
    };
    serde_json::json!({
        "server": report.server.to_string(),
        "domain": report.domain,
        "record_type": report.record_type.as_str(),
        "status": report.status.as_str(),
        "target": side(&report.target),
        "baseline": side(&report.baseline),
        "error": report.error,
    })
}

/// Formats one event-bus event as a single stdout line.
#[must_use]
pub(crate) fn format_event(event: &CorsaxEvent) -> String {
    match event {
        CorsaxEvent::StateChanged(state) => format_state(state),
        CorsaxEvent::Telemetry(snapshot) => format_telemetry(snapshot),
        CorsaxEvent::Log(log) => format_log(log),
        _ => format!("event: {event:?}"),
    }
}

/// Formats a connection-state change as one line.
#[must_use]
fn format_state(state: &ConnectionState) -> String {
    match state {
        ConnectionState::Disconnected => "state: disconnected".to_owned(),
        ConnectionState::Connecting => "state: connecting".to_owned(),
        ConnectionState::Connected {
            exit_ip,
            country,
            started_at_unix,
        } => format!(
            "state: connected exit_ip={exit_ip} country={country} started_at_unix={started_at_unix}"
        ),
        ConnectionState::Disconnecting => "state: disconnecting".to_owned(),
        ConnectionState::Error(message) => format!("state: error {message}"),
        _ => format!("state: {state:?}"),
    }
}

/// Formats a telemetry snapshot as one line.
#[must_use]
pub(crate) fn format_telemetry(snapshot: &TelemetrySnapshot) -> String {
    format!(
        "telemetry: rx={} B/s tx={} B/s total_rx={} total_tx={} uptime={}s",
        snapshot.rx_bytes_per_sec,
        snapshot.tx_bytes_per_sec,
        snapshot.total_rx_bytes,
        snapshot.total_tx_bytes,
        snapshot.uptime_secs
    )
}

/// Formats a log event as one line.
#[must_use]
fn format_log(log: &LogEvent) -> String {
    format!(
        "log [{level:?}] {target}: {message}",
        level = log.level,
        target = log.target,
        message = log.message
    )
}
