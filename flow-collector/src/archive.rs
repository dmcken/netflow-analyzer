//! Parquet archive output. Ported from parquet-datalake's pq-consumer: the
//! schema, sort order, compression, partition paths and file names are
//! unchanged, so flow-api, Polars and archive_flow_days.sh keep working.
//!
//! One change: a batch whose write fails is kept and retried (up to
//! `max_pending` batches) instead of being dropped.
//!
//! The same batching and writer also serve the NAT event archive
//! (`NatBatch`): any type implementing `Batchable` can be archived.

use std::collections::VecDeque;
use std::error::Error;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arrow::array::{ArrayRef, BinaryBuilder, Int64Builder, UInt16Builder, UInt32Builder, UInt8Builder};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use parquet::arrow::ArrowWriter;
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;

use crate::metrics::ArchiveCounters;
use crate::record::{FlowRecord, NatEvent};

type BoxError = Box<dyn Error + Send + Sync>;

/// An in-memory batch of rows that can be sorted into a `SortedBatch`.
pub trait Batchable: Default + Send + 'static {
    type Item: Send + 'static;
    /// Append one item; false if it was skipped.
    fn push(&mut self, item: &Self::Item) -> bool;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Build the sorted Arrow batch (CPU only, no I/O).
    fn into_sorted(self) -> Result<Option<SortedBatch>, BoxError>;
}

fn sort_by(batch: RecordBatch, column: &str) -> Result<RecordBatch, BoxError> {
    let sort_col = arrow::compute::SortColumn { values: batch.column_by_name(column).unwrap().clone(), options: None };
    let indices = arrow::compute::lexsort_to_indices(&[sort_col], None)?;
    let sorted: Vec<ArrayRef> =
        batch.columns().iter().map(|c| arrow::compute::take(c, &indices, None)).collect::<Result<_, _>>()?;
    Ok(RecordBatch::try_new(batch.schema(), sorted)?)
}

pub struct Batch {
    time_received_ns: Int64Builder,
    time_flow_start_ns: Int64Builder,
    time_flow_end_ns: Int64Builder,
    sampler_address: BinaryBuilder,
    src_addr: BinaryBuilder,
    dst_addr: BinaryBuilder,
    bytes: Int64Builder,
    packets: Int64Builder,
    proto: UInt8Builder,
    src_port: UInt16Builder,
    dst_port: UInt16Builder,
    in_if: UInt32Builder,
    out_if: UInt32Builder,
    tcp_flags: UInt8Builder,
    post_nat_src_ipv4_address: BinaryBuilder,
    post_nat_dst_ipv4_address: BinaryBuilder,
    post_napt_src_transport_port: UInt16Builder,
    post_napt_dst_transport_port: UInt16Builder,
    pub rows: usize,
    window_start_ns: i64,
    window_end_ns: i64,
}

impl Default for Batch {
    fn default() -> Self {
        Self::new()
    }
}

fn nonzero(v: u16) -> Option<u16> {
    (v != 0).then_some(v)
}

impl Batch {
    pub fn new() -> Self {
        Self {
            time_received_ns: Int64Builder::new(),
            time_flow_start_ns: Int64Builder::new(),
            time_flow_end_ns: Int64Builder::new(),
            sampler_address: BinaryBuilder::new(),
            src_addr: BinaryBuilder::new(),
            dst_addr: BinaryBuilder::new(),
            bytes: Int64Builder::new(),
            packets: Int64Builder::new(),
            proto: UInt8Builder::new(),
            src_port: UInt16Builder::new(),
            dst_port: UInt16Builder::new(),
            in_if: UInt32Builder::new(),
            out_if: UInt32Builder::new(),
            tcp_flags: UInt8Builder::new(),
            post_nat_src_ipv4_address: BinaryBuilder::new(),
            post_nat_dst_ipv4_address: BinaryBuilder::new(),
            post_napt_src_transport_port: UInt16Builder::new(),
            post_napt_dst_transport_port: UInt16Builder::new(),
            rows: 0,
            window_start_ns: i64::MAX,
            window_end_ns: i64::MIN,
        }
    }

    /// Append one record. Returns false (record skipped) if either address
    /// is missing, as pq-consumer did.
    pub fn append(&mut self, f: &FlowRecord) -> bool {
        if !f.src_addr.is_set() || !f.dst_addr.is_set() {
            return false;
        }
        self.time_received_ns.append_value(f.time_received_ns);
        self.time_flow_start_ns.append_value(f.time_flow_start_ns);
        self.time_flow_end_ns.append_value(f.time_flow_end_ns);
        self.sampler_address.append_value(f.sampler_address.as_slice());
        self.src_addr.append_value(f.src_addr.as_slice());
        self.dst_addr.append_value(f.dst_addr.as_slice());
        self.bytes.append_value(f.bytes);
        self.packets.append_value(f.packets);
        self.proto.append_value(f.proto);
        self.src_port.append_option(nonzero(f.src_port));
        self.dst_port.append_option(nonzero(f.dst_port));
        self.in_if.append_value(f.in_if);
        self.out_if.append_value(f.out_if);
        // tcp_flags only means something for TCP; NULL otherwise.
        self.tcp_flags.append_option((f.proto == 6).then_some(f.tcp_flags));
        match f.post_nat_src_ipv4_address {
            Some(a) => self.post_nat_src_ipv4_address.append_value(a),
            None => self.post_nat_src_ipv4_address.append_null(),
        }
        match f.post_nat_dst_ipv4_address {
            Some(a) => self.post_nat_dst_ipv4_address.append_value(a),
            None => self.post_nat_dst_ipv4_address.append_null(),
        }
        self.post_napt_src_transport_port.append_option(nonzero(f.post_napt_src_transport_port));
        self.post_napt_dst_transport_port.append_option(nonzero(f.post_napt_dst_transport_port));

        self.rows += 1;
        self.window_start_ns = self.window_start_ns.min(f.time_flow_start_ns);
        self.window_end_ns = self.window_end_ns.max(f.time_flow_start_ns);
        true
    }

    pub fn schema() -> Schema {
        Schema::new(vec![
            Field::new("time_received_ns", DataType::Int64, false),
            Field::new("time_flow_start_ns", DataType::Int64, false),
            Field::new("time_flow_end_ns", DataType::Int64, false),
            Field::new("sampler_address", DataType::Binary, false),
            Field::new("src_addr", DataType::Binary, false),
            Field::new("dst_addr", DataType::Binary, false),
            Field::new("bytes", DataType::Int64, false),
            Field::new("packets", DataType::Int64, false),
            Field::new("proto", DataType::UInt8, false),
            Field::new("src_port", DataType::UInt16, true),
            Field::new("dst_port", DataType::UInt16, true),
            Field::new("in_if", DataType::UInt32, false),
            Field::new("out_if", DataType::UInt32, false),
            Field::new("tcp_flags", DataType::UInt8, true),
            Field::new("post_nat_src_ipv4_address", DataType::Binary, true),
            Field::new("post_nat_dst_ipv4_address", DataType::Binary, true),
            Field::new("post_napt_src_transport_port", DataType::UInt16, true),
            Field::new("post_napt_dst_transport_port", DataType::UInt16, true),
        ])
    }

    /// Build the Arrow batch, sorted by time_flow_start_ns (so row-group
    /// min/max statistics prune time-bounded queries). CPU only, no I/O.
    pub fn finish(mut self) -> Result<Option<SortedBatch>, BoxError> {
        if self.rows == 0 {
            return Ok(None);
        }
        let schema = Arc::new(Self::schema());
        let columns: Vec<ArrayRef> = vec![
            Arc::new(self.time_received_ns.finish()),
            Arc::new(self.time_flow_start_ns.finish()),
            Arc::new(self.time_flow_end_ns.finish()),
            Arc::new(self.sampler_address.finish()),
            Arc::new(self.src_addr.finish()),
            Arc::new(self.dst_addr.finish()),
            Arc::new(self.bytes.finish()),
            Arc::new(self.packets.finish()),
            Arc::new(self.proto.finish()),
            Arc::new(self.src_port.finish()),
            Arc::new(self.dst_port.finish()),
            Arc::new(self.in_if.finish()),
            Arc::new(self.out_if.finish()),
            Arc::new(self.tcp_flags.finish()),
            Arc::new(self.post_nat_src_ipv4_address.finish()),
            Arc::new(self.post_nat_dst_ipv4_address.finish()),
            Arc::new(self.post_napt_src_transport_port.finish()),
            Arc::new(self.post_napt_dst_transport_port.finish()),
        ];
        let batch = RecordBatch::try_new(schema, columns)?;
        Ok(Some(SortedBatch {
            batch: sort_by(batch, "time_flow_start_ns")?,
            window_start_ns: self.window_start_ns,
            window_end_ns: self.window_end_ns,
            prefix: "goflow2",
        }))
    }
}

impl Batchable for Batch {
    type Item = FlowRecord;
    fn push(&mut self, item: &FlowRecord) -> bool {
        self.append(item)
    }
    fn len(&self) -> usize {
        self.rows
    }
    fn into_sorted(self) -> Result<Option<SortedBatch>, BoxError> {
        self.finish()
    }
}

/// NAT event archive batch. One row per natEvent record; sorted by
/// event_time_ns, files named nat_<min event µs>_<max event µs>.parquet
/// under year=/month=/day= of the earliest event.
pub struct NatBatch {
    time_received_ns: Int64Builder,
    event_time_ns: Int64Builder,
    sampler_address: BinaryBuilder,
    nat_event: UInt8Builder,
    proto: UInt8Builder,
    src_addr: BinaryBuilder,
    dst_addr: BinaryBuilder,
    src_port: UInt16Builder,
    dst_port: UInt16Builder,
    post_nat_src_ipv4_address: BinaryBuilder,
    post_nat_dst_ipv4_address: BinaryBuilder,
    post_napt_src_transport_port: UInt16Builder,
    post_napt_dst_transport_port: UInt16Builder,
    rows: usize,
    window_start_ns: i64,
    window_end_ns: i64,
}

impl Default for NatBatch {
    fn default() -> Self {
        NatBatch {
            time_received_ns: Int64Builder::new(),
            event_time_ns: Int64Builder::new(),
            sampler_address: BinaryBuilder::new(),
            nat_event: UInt8Builder::new(),
            proto: UInt8Builder::new(),
            src_addr: BinaryBuilder::new(),
            dst_addr: BinaryBuilder::new(),
            src_port: UInt16Builder::new(),
            dst_port: UInt16Builder::new(),
            post_nat_src_ipv4_address: BinaryBuilder::new(),
            post_nat_dst_ipv4_address: BinaryBuilder::new(),
            post_napt_src_transport_port: UInt16Builder::new(),
            post_napt_dst_transport_port: UInt16Builder::new(),
            rows: 0,
            window_start_ns: i64::MAX,
            window_end_ns: i64::MIN,
        }
    }
}

impl NatBatch {
    pub fn schema() -> Schema {
        Schema::new(vec![
            Field::new("time_received_ns", DataType::Int64, false),
            Field::new("event_time_ns", DataType::Int64, false),
            Field::new("sampler_address", DataType::Binary, false),
            Field::new("nat_event", DataType::UInt8, false),
            Field::new("proto", DataType::UInt8, false),
            Field::new("src_addr", DataType::Binary, false),
            Field::new("dst_addr", DataType::Binary, false),
            Field::new("src_port", DataType::UInt16, true),
            Field::new("dst_port", DataType::UInt16, true),
            Field::new("post_nat_src_ipv4_address", DataType::Binary, true),
            Field::new("post_nat_dst_ipv4_address", DataType::Binary, true),
            Field::new("post_napt_src_transport_port", DataType::UInt16, true),
            Field::new("post_napt_dst_transport_port", DataType::UInt16, true),
        ])
    }
}

impl Batchable for NatBatch {
    type Item = NatEvent;

    fn push(&mut self, e: &NatEvent) -> bool {
        if !e.src_addr.is_set() || !e.dst_addr.is_set() {
            return false;
        }
        self.time_received_ns.append_value(e.time_received_ns);
        self.event_time_ns.append_value(e.event_time_ns);
        self.sampler_address.append_value(e.sampler_address.as_slice());
        self.nat_event.append_value(e.nat_event);
        self.proto.append_value(e.proto);
        self.src_addr.append_value(e.src_addr.as_slice());
        self.dst_addr.append_value(e.dst_addr.as_slice());
        self.src_port.append_option(nonzero(e.src_port));
        self.dst_port.append_option(nonzero(e.dst_port));
        match e.post_nat_src_ipv4_address {
            Some(a) => self.post_nat_src_ipv4_address.append_value(a),
            None => self.post_nat_src_ipv4_address.append_null(),
        }
        match e.post_nat_dst_ipv4_address {
            Some(a) => self.post_nat_dst_ipv4_address.append_value(a),
            None => self.post_nat_dst_ipv4_address.append_null(),
        }
        self.post_napt_src_transport_port.append_option(nonzero(e.post_napt_src_transport_port));
        self.post_napt_dst_transport_port.append_option(nonzero(e.post_napt_dst_transport_port));
        self.rows += 1;
        self.window_start_ns = self.window_start_ns.min(e.event_time_ns);
        self.window_end_ns = self.window_end_ns.max(e.event_time_ns);
        true
    }

    fn len(&self) -> usize {
        self.rows
    }

    fn into_sorted(mut self) -> Result<Option<SortedBatch>, BoxError> {
        if self.rows == 0 {
            return Ok(None);
        }
        let columns: Vec<ArrayRef> = vec![
            Arc::new(self.time_received_ns.finish()),
            Arc::new(self.event_time_ns.finish()),
            Arc::new(self.sampler_address.finish()),
            Arc::new(self.nat_event.finish()),
            Arc::new(self.proto.finish()),
            Arc::new(self.src_addr.finish()),
            Arc::new(self.dst_addr.finish()),
            Arc::new(self.src_port.finish()),
            Arc::new(self.dst_port.finish()),
            Arc::new(self.post_nat_src_ipv4_address.finish()),
            Arc::new(self.post_nat_dst_ipv4_address.finish()),
            Arc::new(self.post_napt_src_transport_port.finish()),
            Arc::new(self.post_napt_dst_transport_port.finish()),
        ];
        let batch = RecordBatch::try_new(Arc::new(Self::schema()), columns)?;
        Ok(Some(SortedBatch {
            batch: sort_by(batch, "event_time_ns")?,
            window_start_ns: self.window_start_ns,
            window_end_ns: self.window_end_ns,
            prefix: "nat",
        }))
    }
}

/// A finished, sorted batch; writing it can be retried.
pub struct SortedBatch {
    pub batch: RecordBatch,
    pub window_start_ns: i64,
    pub window_end_ns: i64,
    /// File name prefix: "goflow2" for flows (as pq-consumer), "nat" for NAT events.
    pub prefix: &'static str,
}

impl SortedBatch {
    pub fn rows(&self) -> usize {
        self.batch.num_rows()
    }

    /// The Hive-partitioned path pq-consumer used:
    /// year=/month=/day= of the batch's earliest flow start, and
    /// goflow2_<min start µs>_<max start µs>.parquet.
    pub fn partition_path(&self, output_dir: &Path) -> PathBuf {
        partition_path_with_prefix(output_dir, self.prefix, self.window_start_ns, self.window_end_ns)
    }

    /// Write to `path` via a temp file and rename (atomic on one filesystem).
    pub fn write_to(&self, path: &Path, zstd_level: i32) -> Result<(), BoxError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_path = path.with_extension("parquet.tmp");
        let result = (|| -> Result<(), BoxError> {
            let props = WriterProperties::builder()
                .set_compression(Compression::ZSTD(parquet::basic::ZstdLevel::try_new(zstd_level)?))
                .build();
            let file = File::create(&tmp_path)?;
            let mut writer = ArrowWriter::try_new(file, self.batch.schema(), Some(props))?;
            writer.write(&self.batch)?;
            writer.close()?;
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        result
    }
}

pub fn now_ns() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as i64
}

pub fn partition_path(output_dir: &Path, window_start_ns: i64, window_end_ns: i64) -> PathBuf {
    partition_path_with_prefix(output_dir, "goflow2", window_start_ns, window_end_ns)
}

pub fn partition_path_with_prefix(output_dir: &Path, prefix: &str, window_start_ns: i64, window_end_ns: i64) -> PathBuf {
    let secs = window_start_ns.div_euclid(1_000_000_000);
    let (year, month, day) = civil_from_days(secs.div_euclid(86_400));
    output_dir
        .join(format!("year={year:04}"))
        .join(format!("month={month:02}"))
        .join(format!("day={day:02}"))
        .join(format!("{prefix}_{}_{}.parquet", window_start_ns / 1000, window_end_ns / 1000))
}

// Howard Hinnant's civil_from_days: proleptic Gregorian date, UTC.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The writer thread: finishes (sorts) each batch, writes it, and keeps
/// up to `max_pending` failed batches for retry every `retry_every`.
/// Log lines keep pq-consumer's wording ("flushed N rows", "failed to
/// write batch") so the existing Zabbix log triggers still match.
pub fn writer_loop<B: Batchable>(
    rx: crossbeam_channel::Receiver<B>,
    output_dir: PathBuf,
    zstd_level: i32,
    max_pending: usize,
    retry_every: Duration,
    metrics: Arc<ArchiveCounters>,
) {
    let mut pending: VecDeque<SortedBatch> = VecDeque::new();
    let mut closed = false;
    loop {
        let timeout = if pending.is_empty() { Duration::from_secs(3600) } else { retry_every };
        match rx.recv_timeout(timeout) {
            Ok(batch) => match batch.into_sorted() {
                Ok(Some(sorted)) => pending.push_back(sorted),
                Ok(None) => {}
                Err(e) => {
                    tracing::error!("failed to write batch: could not build it: {e}");
                    metrics.write_errors.fetch_add(1, Ordering::Relaxed);
                }
            },
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => closed = true,
        }

        while pending.len() > max_pending {
            let dropped = pending.pop_front().unwrap();
            tracing::error!(
                "failed to write batch: dropping {} rows after repeated failures (more than {max_pending} batches pending)",
                dropped.rows()
            );
            metrics.batches_dropped.fetch_add(1, Ordering::Relaxed);
            metrics.rows_dropped.fetch_add(dropped.rows() as u64, Ordering::Relaxed);
        }

        while let Some(front) = pending.front() {
            let path = front.partition_path(&output_dir);
            match front.write_to(&path, zstd_level) {
                Ok(()) => {
                    tracing::info!("flushed {} rows to {}", front.rows(), path.display());
                    metrics.batches_written.fetch_add(1, Ordering::Relaxed);
                    metrics.rows_written.fetch_add(front.rows() as u64, Ordering::Relaxed);
                    metrics.last_flush_unix.store(now_ns() / 1_000_000_000, Ordering::Relaxed);
                    pending.pop_front();
                }
                Err(e) => {
                    tracing::error!(
                        "failed to write batch: {e} ({} rows kept for retry, {} pending)",
                        front.rows(),
                        pending.len()
                    );
                    metrics.write_errors.fetch_add(1, Ordering::Relaxed);
                    break;
                }
            }
        }

        if closed {
            if !pending.is_empty() {
                let rows: usize = pending.iter().map(|b| b.rows()).sum();
                tracing::error!("failed to write batch: shutting down with {} batches ({rows} rows) unwritten", pending.len());
            }
            return;
        }
    }
}

/// The batching thread: appends incoming chunks and hands a full batch to
/// the writer every `interval` (and once more when the input closes).
pub fn archive_loop<B: Batchable>(
    rx: crossbeam_channel::Receiver<Vec<B::Item>>,
    writer_tx: crossbeam_channel::Sender<B>,
    interval: Duration,
    metrics: Arc<ArchiveCounters>,
) {
    let mut batch = B::default();
    let mut last_flush = std::time::Instant::now();
    loop {
        let closed = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(chunk) => {
                for r in &chunk {
                    if !batch.push(r) {
                        metrics.rows_skipped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                metrics.batch_rows.store(batch.len() as u64, Ordering::Relaxed);
                false
            }
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => false,
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => true,
        };
        if (closed || last_flush.elapsed() >= interval) && !batch.is_empty() {
            let full = std::mem::take(&mut batch);
            metrics.batch_rows.store(0, Ordering::Relaxed);
            if writer_tx.send(full).is_err() {
                tracing::error!("failed to write batch: writer thread gone");
            }
            last_flush = std::time::Instant::now();
        }
        if closed {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::Addr;

    #[test]
    fn partition_path_matches_pq_consumer() {
        // 2026-12-12T23:59:59.5Z .. 2026-12-13T00:00:10Z: lands in day=12.
        let start = 1_797_119_999_500_000_000i64;
        let p = partition_path(Path::new("/d"), start, start + 10_500_000_000);
        assert_eq!(
            p,
            PathBuf::from("/d/year=2026/month=12/day=12/goflow2_1797119999500000_1797120010000000.parquet")
        );
    }

    #[test]
    fn nat_batch_sorts_by_event_time_and_names_files() {
        let mut b = NatBatch::default();
        let mut e = NatEvent {
            src_addr: Addr::from_slice(&[10, 0, 0, 1]),
            dst_addr: Addr::from_slice(&[198, 51, 100, 7]),
            sampler_address: Addr::from_slice(&[10, 0, 255, 1]),
            nat_event: 1,
            proto: 6,
            event_time_ns: 1_797_119_999_500_000_000,
            post_nat_src_ipv4_address: Some([203, 0, 113, 1]),
            post_napt_src_transport_port: 40000,
            ..Default::default()
        };
        assert!(b.push(&e));
        e.event_time_ns -= 1_000_000_000;
        e.nat_event = 2;
        assert!(b.push(&e));
        assert!(!b.push(&NatEvent::default()));
        let s = b.into_sorted().unwrap().unwrap();
        assert_eq!(s.rows(), 2);
        let p = s.partition_path(Path::new("/n"));
        assert_eq!(p, PathBuf::from("/n/year=2026/month=12/day=12/nat_1797119998500000_1797119999500000.parquet"));
        let ev = s.batch.column_by_name("nat_event").unwrap().clone();
        let ev = ev.as_any().downcast_ref::<arrow::array::UInt8Array>().unwrap();
        assert_eq!(ev.values(), &[2, 1]);
        let dir = std::env::temp_dir().join(format!("nat-test-{}", std::process::id()));
        let path = s.partition_path(&dir);
        s.write_to(&path, 3).unwrap();
        assert!(path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_finish_sorts_and_nulls() {
        let mut b = Batch::new();
        let mut r = FlowRecord {
            src_addr: Addr::from_slice(&[10, 0, 0, 1]),
            dst_addr: Addr::from_slice(&[10, 0, 0, 2]),
            sampler_address: Addr::from_slice(&[10, 0, 0, 3]),
            proto: 17,
            time_flow_start_ns: 20,
            ..Default::default()
        };
        assert!(b.append(&r));
        r.time_flow_start_ns = 10;
        r.proto = 6;
        r.tcp_flags = 2;
        r.src_port = 80;
        r.post_nat_src_ipv4_address = Some([1, 2, 3, 4]);
        assert!(b.append(&r));
        assert!(!b.append(&FlowRecord::default()));
        let s = b.finish().unwrap().unwrap();
        assert_eq!(s.rows(), 2);
        assert_eq!((s.window_start_ns, s.window_end_ns), (10, 20));
        let col = |n: &str| s.batch.column_by_name(n).unwrap().clone();
        let start = col("time_flow_start_ns");
        let start = start.as_any().downcast_ref::<arrow::array::Int64Array>().unwrap();
        assert_eq!(start.values(), &[10, 20]);
        // Row 0 is the TCP one after sorting.
        assert!(col("tcp_flags").is_valid(0) && col("tcp_flags").is_null(1));
        assert!(col("src_port").is_valid(0) && col("src_port").is_null(1));
        assert!(col("post_nat_src_ipv4_address").is_valid(0) && col("post_nat_src_ipv4_address").is_null(1));
    }
}
