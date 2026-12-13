//! flow-collector daemon.
//!
//! rx threads (SO_REUSEPORT UDP sockets) decode exports and hand record
//! chunks to the archive thread over a bounded channel. The archive thread
//! batches for `--flush-interval-secs` and passes full batches to the writer
//! thread, which sorts and writes Parquet and retries failed writes.
//!
//! The archive path is lossless by design: if it backs up, rx threads block
//! and the kernel socket buffer absorbs the burst (size it with
//! --rcvbuf-bytes / net.core.rmem_max). The detector and the raw forwarders
//! are fed with try_send and drop (and count) on overflow, so they can never
//! slow the archive. Alerts go to the webhook from their own thread.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use crossbeam_channel::{bounded, Receiver, RecvTimeoutError, Sender, TrySendError};
use socket2::{Domain, Protocol, Socket, Type};

use flow_collector::alert;
use flow_collector::archive::{self, now_ns, Batch};
use flow_collector::control;
use flow_collector::decode::Decoder;
use flow_collector::detect::{self, Alert, Detector, Mode, RuleSet};
use flow_collector::forward::Forwarder;
use flow_collector::metrics::{self, Metrics};
use flow_collector::record::FlowRecord;
use flow_collector::state::{Shared, State};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// UDP address to receive NetFlow v9 / IPFIX on
    #[arg(long, default_value = "0.0.0.0:2055")]
    listen: SocketAddr,

    /// Receive threads (one SO_REUSEPORT socket each; the kernel keeps each
    /// exporter on one socket, so template caches stay per thread)
    #[arg(long, default_value_t = 4)]
    rx_threads: usize,

    /// Requested SO_RCVBUF per socket; the kernel caps it at net.core.rmem_max
    #[arg(long, default_value_t = 32 * 1024 * 1024)]
    rcvbuf_bytes: usize,

    /// Root of the Hive-partitioned Parquet archive
    #[arg(long)]
    output_dir: PathBuf,

    /// Write a Parquet file every N seconds
    #[arg(long, default_value_t = 300)]
    flush_interval_secs: u64,

    /// Zstd level (3 is the measured sweet spot; see parquet-datalake)
    #[arg(long, default_value_t = 3)]
    zstd_level: i32,

    /// Failed batches kept in memory for retry before the oldest is dropped
    #[arg(long, default_value_t = 2)]
    max_pending_batches: usize,

    /// Seconds between retries of a failed Parquet write
    #[arg(long, default_value_t = 30)]
    retry_secs: u64,

    /// Forget templates not refreshed for this long (RouterOS default
    /// v9-template-timeout is 30 min)
    #[arg(long, default_value_t = 1800)]
    template_max_age_secs: u64,

    /// Capacity of the rx -> archive channel, in per-packet record chunks
    #[arg(long, default_value_t = 65536)]
    archive_queue: usize,

    /// Address for GET /metrics and /health
    #[arg(long, default_value = "0.0.0.0:9655")]
    metrics_listen: SocketAddr,

    /// JSON file holding rules, webhook and forward targets pushed through
    /// the control API (created/updated by the collector, mode 0600)
    #[arg(long)]
    state_file: Option<PathBuf>,

    /// Address for the control API (rules, webhook, forward targets, stats)
    #[arg(long)]
    control_listen: Option<SocketAddr>,

    /// File containing the control API's bearer token
    #[arg(long)]
    control_token_file: Option<PathBuf>,

    /// Capacity of the rx -> detector channel, in per-packet record chunks
    #[arg(long, default_value_t = 16384)]
    detector_queue: usize,

    /// Most keys (addresses) each rule tracks at once
    #[arg(long, default_value_t = 2_000_000)]
    detector_max_keys: usize,

    /// Alerts held for delivery before the oldest is dropped
    #[arg(long, default_value_t = 10_000)]
    alert_queue: usize,

    /// Give up delivering an alert after this many seconds of retries
    #[arg(long, default_value_t = 600)]
    alert_give_up_secs: u64,

    /// Datagrams queued per forward target before dropping
    #[arg(long, default_value_t = 10_000)]
    forward_queue: usize,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args = Cli::parse();

    let shutdown = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, shutdown.clone())?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, shutdown.clone())?;

    let metrics = Arc::new(Metrics::default());
    metrics::serve(args.metrics_listen, metrics.clone())?;
    tracing::info!("metrics on http://{}/metrics", args.metrics_listen);

    let mut state = match &args.state_file {
        Some(p) => State::load(p).map_err(|e| format!("state file {}: {e}", p.display()))?,
        None => State::default(),
    };
    if let Err(e) = detect::validate(&state.rules) {
        tracing::error!("saved rule set is invalid ({e}); starting with no rules");
        state.rules = RuleSet::default();
    }
    let mut forwarders = Vec::new();
    for t in &state.forward_targets {
        match Forwarder::start(t.clone(), args.forward_queue) {
            Ok(f) => forwarders.push(f),
            Err(e) => tracing::error!("forward target {}: {e}; skipped", t.addr),
        }
    }
    tracing::info!(
        "state: rule set version {} ({} rules), webhook {}, {} forward targets",
        state.rules.version,
        state.rules.rules.len(),
        if state.webhook.is_some() { "set" } else { "not set" },
        forwarders.len()
    );
    let shared = Arc::new(Shared::new(state, args.state_file.clone(), forwarders, metrics.clone()));

    let (alert_tx, alert_rx) = bounded::<Alert>(args.alert_queue);
    {
        let (sh, maxp, give_up) = (shared.clone(), args.alert_queue, Duration::from_secs(args.alert_give_up_secs));
        std::thread::Builder::new()
            .name("alert-sender".into())
            .spawn(move || alert::sender_loop(alert_rx, sh, maxp, give_up))?;
    }

    let (det_tx, det_rx) = bounded::<Vec<FlowRecord>>(args.detector_queue);
    let detector = {
        let (sh, atx, keys) = (shared.clone(), alert_tx.clone(), args.detector_max_keys);
        std::thread::Builder::new()
            .name("detector".into())
            .spawn(move || detector_loop(det_rx, sh, atx, keys))?
    };

    if let Some(addr) = args.control_listen {
        let token_file = args.control_token_file.as_ref().ok_or("--control-listen needs --control-token-file")?;
        let token = std::fs::read_to_string(token_file)
            .map_err(|e| format!("token file {}: {e}", token_file.display()))?
            .trim()
            .to_string();
        if token.len() < 16 {
            return Err("control token must be at least 16 characters".into());
        }
        control::serve(addr, token, shared.clone(), alert_tx.clone(), args.forward_queue)?;
        tracing::info!("control API on http://{addr}");
    }
    drop(alert_tx);

    let (writer_tx, writer_rx) = bounded::<Batch>(4);
    let writer = {
        let (dir, lvl, maxp, retry, m) = (
            args.output_dir.clone(),
            args.zstd_level,
            args.max_pending_batches,
            Duration::from_secs(args.retry_secs),
            metrics.clone(),
        );
        std::thread::Builder::new()
            .name("parquet-writer".into())
            .spawn(move || archive::writer_loop(writer_rx, dir, lvl, maxp, retry, m))?
    };

    let (archive_tx, archive_rx) = bounded::<Vec<FlowRecord>>(args.archive_queue);
    let archiver = {
        let (m, interval) = (metrics.clone(), Duration::from_secs(args.flush_interval_secs));
        std::thread::Builder::new()
            .name("archive".into())
            .spawn(move || archive_loop(archive_rx, writer_tx, interval, m))?
    };

    let mut rx_handles = Vec::new();
    for i in 0..args.rx_threads.max(1) {
        let sock = udp_socket(args.listen, args.rcvbuf_bytes)?;
        let (tx, dtx, sh, sd, age) =
            (archive_tx.clone(), det_tx.clone(), shared.clone(), shutdown.clone(), args.template_max_age_secs);
        rx_handles.push(
            std::thread::Builder::new()
                .name(format!("rx-{i}"))
                .spawn(move || rx_loop(sock, tx, dtx, sh, sd, age))?,
        );
    }
    drop(archive_tx);
    drop(det_tx);
    tracing::info!("receiving on udp://{} with {} threads", args.listen, rx_handles.len());

    for h in rx_handles {
        let _ = h.join();
    }
    tracing::info!("receivers stopped; flushing");
    let _ = detector.join();
    let _ = archiver.join();
    let _ = writer.join();
    tracing::info!("shut down cleanly");
    Ok(())
}

fn udp_socket(addr: SocketAddr, rcvbuf: usize) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_port(true)?;
    sock.set_recv_buffer_size(rcvbuf)?;
    let got = sock.recv_buffer_size()?;
    // Linux reports double the usable size it granted.
    if got < rcvbuf {
        tracing::warn!(
            "SO_RCVBUF is {got} bytes, below the requested {rcvbuf}: raise net.core.rmem_max (see README)"
        );
    }
    sock.bind(&addr.into())?;
    let sock: UdpSocket = sock.into();
    sock.set_read_timeout(Some(Duration::from_millis(500)))?;
    Ok(sock)
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

fn rx_loop(
    sock: UdpSocket,
    tx: Sender<Vec<FlowRecord>>,
    det_tx: Sender<Vec<FlowRecord>>,
    shared: Arc<Shared>,
    shutdown: Arc<AtomicBool>,
    template_age: u64,
) {
    let metrics = shared.metrics.clone();
    let mut decoder = Decoder::new(template_age);
    let mut buf = vec![0u8; 65535];
    let mut last_expire = Instant::now();
    while !shutdown.load(Ordering::Relaxed) {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
            Err(e) => {
                tracing::warn!("recv_from failed: {e}");
                continue;
            }
        };
        let recv_ns = now_ns();
        let forwarders = shared.forwarders.load();
        if !forwarders.is_empty() {
            let data: Arc<[u8]> = Arc::from(&buf[..n]);
            for f in forwarders.iter() {
                f.offer(src, &data);
            }
        }
        let exporter = canonical(src.ip());
        let mut out = Vec::with_capacity(16);
        match decoder.decode(&buf[..n], exporter, recv_ns, &mut out) {
            Ok(stats) => metrics.packet(exporter, n, recv_ns / 1_000_000_000, Ok(&stats)),
            Err(e) => {
                tracing::debug!("decode error from {exporter}: {e}");
                metrics.packet(exporter, n, recv_ns / 1_000_000_000, Err(()));
            }
        }
        if out.is_empty() {
            continue;
        }
        if shared.rules.load().rules.iter().any(|r| r.enabled) {
            if let Err(TrySendError::Full(_)) = det_tx.try_send(out.clone()) {
                metrics.detector_dropped_chunks.fetch_add(1, Ordering::Relaxed);
            }
        }
        if tx.send(out).is_err() {
            break;
        }
        if last_expire.elapsed() >= Duration::from_secs(60) {
            decoder.expire(recv_ns);
            last_expire = Instant::now();
        }
    }
}

fn archive_loop(rx: Receiver<Vec<FlowRecord>>, writer_tx: Sender<Batch>, interval: Duration, metrics: Arc<Metrics>) {
    let mut batch = Batch::new();
    let mut last_flush = Instant::now();
    loop {
        let closed = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(chunk) => {
                for r in &chunk {
                    if !batch.append(r) {
                        metrics.rows_skipped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                metrics.archive_batch_rows.store(batch.rows as u64, Ordering::Relaxed);
                false
            }
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => true,
        };
        if (closed || last_flush.elapsed() >= interval) && batch.rows > 0 {
            let full = std::mem::take(&mut batch);
            metrics.archive_batch_rows.store(0, Ordering::Relaxed);
            if writer_tx.send(full).is_err() {
                tracing::error!("failed to write batch: writer thread gone");
            }
            last_flush = Instant::now();
        }
        if closed {
            return;
        }
    }
}

fn detector_loop(rx: Receiver<Vec<FlowRecord>>, shared: Arc<Shared>, alert_tx: Sender<Alert>, max_keys: usize) {
    let m = shared.metrics.clone();
    let mut det = Detector::new(max_keys);
    let mut current = shared.rules.load_full();
    if let Err(e) = det.load(&current) {
        tracing::error!("rule set {}: {e}", current.version);
    }
    let mut alerts = Vec::new();
    let mut last_publish = Instant::now();
    let mut max_lag_ms = 0i64;
    loop {
        let latest = shared.rules.load_full();
        if !Arc::ptr_eq(&latest, &current) {
            match det.load(&latest) {
                Ok(()) => tracing::info!("detector using rule set version {}", latest.version),
                Err(e) => tracing::error!("rule set {} not loaded: {e}", latest.version),
            }
            current = latest;
        }
        let closed = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(chunk) => {
                for r in &chunk {
                    det.process(r, &mut alerts);
                }
                m.detector_records.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                if let Some(first) = chunk.first() {
                    max_lag_ms = max_lag_ms.max((now_ns() - first.time_received_ns) / 1_000_000);
                }
                false
            }
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => true,
        };
        for a in alerts.drain(..) {
            shared.remember(&a);
            match a.mode {
                Mode::Alert => {
                    tracing::info!("alert {} {} {} {:.0} {} (threshold {})", a.alert_id, a.severity, a.key_ip, a.value, a.unit, a.threshold);
                    m.alerts_generated.fetch_add(1, Ordering::Relaxed);
                    if alert_tx.try_send(a).is_err() {
                        m.alerts_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Mode::Shadow => {
                    m.shadow_matches.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        det.sweep(now_ns());
        if last_publish.elapsed() >= Duration::from_secs(2) {
            *shared.rule_counters.lock().unwrap() = det.counters();
            m.detector_lag_ms.store(max_lag_ms, Ordering::Relaxed);
            max_lag_ms = 0;
            last_publish = Instant::now();
        }
        if closed {
            return;
        }
    }
}
