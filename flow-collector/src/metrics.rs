//! Counters, Prometheus text rendering, and a minimal /metrics + /health
//! HTTP endpoint (std only; the control API comes later).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::decode::PacketStats;

#[derive(Default, Clone, Copy)]
pub struct ExporterCounters {
    pub packets: u64,
    pub bytes: u64,
    pub records: u64,
    pub templates: u64,
    pub missing_template_sets: u64,
    pub decode_errors: u64,
    pub nat_events: u64,
    pub last_seen_unix: i64,
    pub version: u16,
}

/// Counters for one Parquet archive (flows, or NAT events).
#[derive(Default)]
pub struct ArchiveCounters {
    /// Records not archived (e.g. no src/dst address).
    pub rows_skipped: AtomicU64,
    pub rows_written: AtomicU64,
    /// Rows lost after repeated write failures.
    pub rows_dropped: AtomicU64,
    pub batches_written: AtomicU64,
    pub write_errors: AtomicU64,
    pub batches_dropped: AtomicU64,
    pub last_flush_unix: AtomicI64,
    /// Rows waiting in the in-memory batch.
    pub batch_rows: AtomicU64,
}

impl ArchiveCounters {
    fn render(&self, s: &mut String, prefix: &str, what: &str) {
        let mut g = |name: &str, help: &str, kind: &str, v: i64| {
            let _ = writeln!(s, "# HELP {prefix}_{name} {help}\n# TYPE {prefix}_{name} {kind}\n{prefix}_{name} {v}");
        };
        let ld = |a: &AtomicU64| a.load(Ordering::Relaxed) as i64;
        g("rows_written_total", &format!("{what} written to Parquet"), "counter", ld(&self.rows_written));
        g("rows_skipped_total", &format!("{what} not archived (no address)"), "counter", ld(&self.rows_skipped));
        g("rows_dropped_total", &format!("{what} lost after repeated write failures"), "counter", ld(&self.rows_dropped));
        g("batches_written_total", "Parquet files written", "counter", ld(&self.batches_written));
        g("write_errors_total", "Failed Parquet write attempts", "counter", ld(&self.write_errors));
        g("batches_dropped_total", "Batches given up on", "counter", ld(&self.batches_dropped));
        g("batch_rows", "Rows in the batch being built", "gauge", ld(&self.batch_rows));
        g("last_flush_unixtime", "Time of the last successful Parquet write", "gauge", self.last_flush_unix.load(Ordering::Relaxed));
    }
}

#[derive(Default)]
pub struct Metrics {
    exporters: Mutex<HashMap<IpAddr, ExporterCounters>>,
    /// The flow archive.
    pub flows: Arc<ArchiveCounters>,
    /// The NAT event archive.
    pub nat: Arc<ArchiveCounters>,
    // Detector and alerting.
    pub detector_records: AtomicU64,
    pub detector_dropped_chunks: AtomicU64,
    pub detector_lag_ms: AtomicI64,
    pub alerts_generated: AtomicU64,
    pub shadow_matches: AtomicU64,
    pub alerts_sent: AtomicU64,
    pub alerts_failed: AtomicU64,
    pub alerts_dropped: AtomicU64,
    pub alerts_pending: AtomicU64,
}

impl Metrics {
    pub fn packet(&self, exporter: IpAddr, len: usize, now_unix: i64, result: Result<&PacketStats, ()>) {
        let mut map = self.exporters.lock().unwrap();
        let c = map.entry(exporter).or_default();
        c.packets += 1;
        c.bytes += len as u64;
        c.last_seen_unix = now_unix;
        match result {
            Ok(s) => {
                c.records += s.records;
                c.templates += s.templates;
                c.missing_template_sets += s.missing_template_sets;
                c.nat_events += s.nat_events;
                c.version = s.version;
                if s.malformed {
                    c.decode_errors += 1;
                }
            }
            Err(()) => c.decode_errors += 1,
        }
    }

    pub fn exporters(&self) -> Vec<(IpAddr, ExporterCounters)> {
        let mut v: Vec<_> = self.exporters.lock().unwrap().iter().map(|(k, v)| (*k, *v)).collect();
        v.sort_by_key(|(k, _)| *k);
        v
    }

    pub fn render_prometheus(&self) -> String {
        let mut s = String::new();
        let ex = self.exporters();
        let per = |s: &mut String, name: &str, help: &str, kind: &str, f: &dyn Fn(&ExporterCounters) -> i64| {
            let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} {kind}");
            for (ip, c) in &ex {
                let _ = writeln!(s, "{name}{{exporter=\"{ip}\"}} {}", f(c));
            }
        };
        per(&mut s, "flowcollector_packets_total", "UDP export packets received", "counter", &|c| c.packets as i64);
        per(&mut s, "flowcollector_bytes_total", "UDP payload bytes received", "counter", &|c| c.bytes as i64);
        per(&mut s, "flowcollector_records_total", "Flow records decoded", "counter", &|c| c.records as i64);
        per(&mut s, "flowcollector_templates_total", "Template records learned or refreshed", "counter", &|c| c.templates as i64);
        per(
            &mut s,
            "flowcollector_missing_template_sets_total",
            "Data sets dropped because their template was unknown",
            "counter",
            &|c| c.missing_template_sets as i64,
        );
        per(
            &mut s,
            "flowcollector_decode_errors_total",
            "Packets that failed to decode or were partly malformed",
            "counter",
            &|c| c.decode_errors as i64,
        );
        per(
            &mut s,
            "flowcollector_nat_events_total",
            "NAT event records received (archived separately, never as flows)",
            "counter",
            &|c| c.nat_events as i64,
        );
        per(&mut s, "flowcollector_last_packet_unixtime", "Time of the last packet", "gauge", &|c| c.last_seen_unix);
        per(&mut s, "flowcollector_export_version", "NetFlow version last seen (9 or 10)", "gauge", &|c| c.version as i64);

        let g = |s: &mut String, name: &str, help: &str, kind: &str, v: i64| {
            let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {v}");
        };
        let ld = |a: &AtomicU64| a.load(Ordering::Relaxed) as i64;
        self.flows.render(&mut s, "flowcollector_archive", "Flow records");
        self.nat.render(&mut s, "flowcollector_nat_archive", "NAT events");
        g(&mut s, "flowcollector_detector_records_total", "Records evaluated by the detector", "counter", ld(&self.detector_records));
        g(
            &mut s,
            "flowcollector_detector_dropped_chunks_total",
            "Packets' records not evaluated because the detector queue was full",
            "counter",
            ld(&self.detector_dropped_chunks),
        );
        g(
            &mut s,
            "flowcollector_detector_lag_ms",
            "Max delay between receive and evaluation in the last interval",
            "gauge",
            self.detector_lag_ms.load(Ordering::Relaxed),
        );
        g(&mut s, "flowcollector_alerts_generated_total", "Alert-mode rule crossings", "counter", ld(&self.alerts_generated));
        g(&mut s, "flowcollector_shadow_matches_total", "Shadow-mode rule crossings", "counter", ld(&self.shadow_matches));
        g(&mut s, "flowcollector_alerts_sent_total", "Alerts delivered to the webhook", "counter", ld(&self.alerts_sent));
        g(&mut s, "flowcollector_alerts_failed_total", "Alerts rejected or undeliverable", "counter", ld(&self.alerts_failed));
        g(&mut s, "flowcollector_alerts_dropped_total", "Alerts dropped because the send queue was full", "counter", ld(&self.alerts_dropped));
        g(&mut s, "flowcollector_alerts_pending", "Alerts waiting for delivery or retry", "gauge", ld(&self.alerts_pending));
        s
    }
}

/// Serve GET /metrics and GET /health on `addr` from a background thread.
pub fn serve(addr: SocketAddr, metrics: Arc<Metrics>) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    std::thread::Builder::new().name("metrics-http".into()).spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut line = String::new();
            if BufReader::new(&stream).read_line(&mut line).is_err() {
                continue;
            }
            let path = line.split_whitespace().nth(1).unwrap_or("");
            let (status, body) = match path {
                "/metrics" => ("200 OK", metrics.render_prometheus()),
                "/health" => ("200 OK", "ok\n".to_string()),
                _ => ("404 Not Found", "not found\n".to_string()),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    })?;
    Ok(())
}
