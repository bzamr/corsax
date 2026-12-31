//! Manual Logs-page diagnostics: one-shot ping and DNS probes.
//!
//! Both probes run on detached threads through the active local SOCKS5
//! endpoint and report their results as Host log entries when they finish.

use std::net::SocketAddr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use corsax_storage::logging::LogLevel;
use corsax_telemetry::{
    DEFAULT_DNS_TARGET, DEFAULT_PROBE_TIMEOUT, DnsAnswer, DnsError, PingError, measure_socks5_rtt,
    parse_ping_target, resolve_host,
};

use super::AppStore;
use crate::connection::ConnectionStatus;

/// Completed manual ping probe posted back to the UI thread.
struct PingDiagnostic {
    target: String,
    result: Result<u64, PingError>,
}

/// Completed manual DNS probe posted back to the UI thread.
struct DnsDiagnostic {
    host: String,
    result: Result<DnsAnswer, DnsError>,
}

/// Channels for manual diagnostic completions drained by the UI event loop.
pub(crate) struct DiagnosticsRuntime {
    ping_tx: Sender<PingDiagnostic>,
    ping_rx: Receiver<PingDiagnostic>,
    dns_tx: Sender<DnsDiagnostic>,
    dns_rx: Receiver<DnsDiagnostic>,
}

impl DiagnosticsRuntime {
    pub(crate) fn new() -> Self {
        let (ping_tx, ping_rx) = mpsc::channel();
        let (dns_tx, dns_rx) = mpsc::channel();
        Self {
            ping_tx,
            ping_rx,
            dns_tx,
            dns_rx,
        }
    }
}

impl AppStore {
    /// Diagnostics require an active connection because both probes run
    /// through the plugin's local SOCKS5 endpoint.
    pub(crate) fn diagnostics_disabled(self) -> bool {
        self.status.get() != ConnectionStatus::Connected
    }

    /// Runs a one-shot latency probe against the configured ping target.
    pub(crate) fn run_ping(self) {
        if !self.is_connected() {
            return;
        }
        let Some(proxy) = self.proxy_endpoint() else {
            return;
        };
        let target_text = self.telemetry_runtime.with(|runtime| runtime.ping_target());
        let target = match parse_ping_target(&target_text) {
            Ok(target) => target,
            Err(error) => {
                self.log_diagnostic(
                    LogLevel::Warn,
                    format!("ping {target_text} failed: {error}"),
                );
                return;
            }
        };
        let label = target.to_string();
        let tx = self.diagnostics.with(|runtime| runtime.ping_tx.clone());
        let spawned = thread::Builder::new()
            .name("corsax-diagnostics-ping".to_owned())
            .spawn(move || {
                let result = measure_socks5_rtt(proxy, &target, DEFAULT_PROBE_TIMEOUT);
                let _ = tx.send(PingDiagnostic {
                    target: label,
                    result,
                });
            });
        if spawned.is_err() {
            self.log_diagnostic(
                LogLevel::Warn,
                format!("ping {target_text} failed: could not start probe thread"),
            );
        }
    }

    /// Resolves the diagnostic hostname through the active proxy.
    pub(crate) fn run_dns(self) {
        if !self.is_connected() {
            return;
        }
        let Some(proxy) = self.proxy_endpoint() else {
            return;
        };
        let host = DEFAULT_DNS_TARGET.to_owned();
        let label = host.clone();
        let tx = self.diagnostics.with(|runtime| runtime.dns_tx.clone());
        let spawned = thread::Builder::new()
            .name("corsax-diagnostics-dns".to_owned())
            .spawn(move || {
                let result = resolve_host(&host, proxy);
                let _ = tx.send(DnsDiagnostic {
                    host: label,
                    result,
                });
            });
        if spawned.is_err() {
            self.log_diagnostic(
                LogLevel::Warn,
                format!("dns {DEFAULT_DNS_TARGET} failed: could not start probe thread"),
            );
        }
    }

    /// Drains finished probes and writes their outcomes to the Host log.
    pub(crate) fn apply_diagnostic_completions(self) {
        let pings = self.diagnostics.with(|runtime| {
            let mut results = Vec::new();
            while let Ok(completion) = runtime.ping_rx.try_recv() {
                results.push(completion);
            }
            results
        });
        for completion in pings {
            match completion.result {
                Ok(ms) => {
                    self.log_diagnostic(
                        LogLevel::Info,
                        format!("ping {}: {ms} ms", completion.target),
                    );
                    if self.status.get_untracked() == ConnectionStatus::Connected {
                        self.telemetry_ping_ms.set(Some(ms));
                    }
                }
                Err(error) => self.log_diagnostic(
                    LogLevel::Warn,
                    format!("ping {} failed: {error}", completion.target),
                ),
            }
        }
        let dns = self.diagnostics.with(|runtime| {
            let mut results = Vec::new();
            while let Ok(completion) = runtime.dns_rx.try_recv() {
                results.push(completion);
            }
            results
        });
        for completion in dns {
            match completion.result {
                Ok(answer) => {
                    let addresses = answer
                        .addresses
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    self.log_diagnostic(
                        LogLevel::Info,
                        format!(
                            "dns {}: {addresses} ({} ms)",
                            completion.host, answer.elapsed_ms
                        ),
                    );
                }
                Err(error) => self.log_diagnostic(
                    LogLevel::Warn,
                    format!("dns {} failed: {error}", completion.host),
                ),
            }
        }
    }

    fn is_connected(self) -> bool {
        self.status.get_untracked() == ConnectionStatus::Connected
    }

    fn proxy_endpoint(self) -> Option<SocketAddr> {
        self.worker
            .with(|worker| worker.telemetry().snapshot().socks5_addr)
    }

    fn log_diagnostic(self, level: LogLevel, message: String) {
        self.logs().log_host(level, message);
        self.refresh_logs();
    }
}
