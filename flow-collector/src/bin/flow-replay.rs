//! Replay archived Parquet files through the detector, offline, to test a
//! rule set against history ("would this have alerted?") and to measure
//! detector throughput.
//!
//! Each archive file holds the records received during one flush window, so
//! sorting each file by time_received_ns and reading files in name order
//! replays records in receive order.

use std::fs::File;
use std::path::PathBuf;
use std::time::Instant;

use arrow::array::{Array, AsArray};
use arrow::datatypes::{Int64Type, UInt16Type, UInt32Type, UInt8Type};
use clap::Parser;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

use flow_collector::detect::{Detector, RuleSet};
use flow_collector::record::{Addr, FlowRecord};

#[derive(Parser)]
struct Cli {
    /// Rule set JSON ({"version":..,"rules":[..]})
    #[arg(long)]
    rules: PathBuf,
    /// Only records received at or after this Unix time (seconds)
    #[arg(long)]
    from: Option<i64>,
    /// Only records received before this Unix time (seconds)
    #[arg(long)]
    to: Option<i64>,
    /// Print at most this many alerts in full
    #[arg(long, default_value_t = 50)]
    show: usize,
    /// Archive files (goflow2_*.parquet)
    files: Vec<PathBuf>,
}

fn read_file(path: &PathBuf, from_ns: i64, to_ns: i64) -> Result<Vec<FlowRecord>, Box<dyn std::error::Error>> {
    let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(path)?)?.with_batch_size(65536).build()?;
    let mut out = Vec::new();
    for batch in reader {
        let b = batch?;
        let i64c = |n: &str| b.column_by_name(n).unwrap().as_primitive::<Int64Type>().clone();
        let u16c = |n: &str| b.column_by_name(n).unwrap().as_primitive::<UInt16Type>().clone();
        let u32c = |n: &str| b.column_by_name(n).unwrap().as_primitive::<UInt32Type>().clone();
        let u8c = |n: &str| b.column_by_name(n).unwrap().as_primitive::<UInt8Type>().clone();
        let binc = |n: &str| b.column_by_name(n).unwrap().as_binary::<i32>().clone();
        let (recv, start, end, bytes, packets) =
            (i64c("time_received_ns"), i64c("time_flow_start_ns"), i64c("time_flow_end_ns"), i64c("bytes"), i64c("packets"));
        let (sampler, src, dst, nat_s, nat_d) =
            (binc("sampler_address"), binc("src_addr"), binc("dst_addr"), binc("post_nat_src_ipv4_address"), binc("post_nat_dst_ipv4_address"));
        let (sport, dport, napt_s, napt_d) =
            (u16c("src_port"), u16c("dst_port"), u16c("post_napt_src_transport_port"), u16c("post_napt_dst_transport_port"));
        let (proto, flags, in_if, out_if) = (u8c("proto"), u8c("tcp_flags"), u32c("in_if"), u32c("out_if"));
        let opt16 = |a: &arrow::array::PrimitiveArray<UInt16Type>, i: usize| if a.is_null(i) { 0 } else { a.value(i) };
        let nat = |a: &arrow::array::BinaryArray, i: usize| if a.is_null(i) { None } else { a.value(i).try_into().ok() };
        for i in 0..b.num_rows() {
            let t = recv.value(i);
            if t < from_ns || t >= to_ns {
                continue;
            }
            out.push(FlowRecord {
                time_received_ns: t,
                time_flow_start_ns: start.value(i),
                time_flow_end_ns: end.value(i),
                sampler_address: Addr::from_slice(sampler.value(i)),
                src_addr: Addr::from_slice(src.value(i)),
                dst_addr: Addr::from_slice(dst.value(i)),
                bytes: bytes.value(i),
                packets: packets.value(i),
                proto: proto.value(i),
                src_port: opt16(&sport, i),
                dst_port: opt16(&dport, i),
                in_if: in_if.value(i),
                out_if: out_if.value(i),
                tcp_flags: if flags.is_null(i) { 0 } else { flags.value(i) },
                post_nat_src_ipv4_address: nat(&nat_s, i),
                post_nat_dst_ipv4_address: nat(&nat_d, i),
                post_napt_src_transport_port: opt16(&napt_s, i),
                post_napt_dst_transport_port: opt16(&napt_d, i),
            });
        }
    }
    out.sort_by_key(|r| r.time_received_ns);
    Ok(out)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Cli::parse();
    let rules: RuleSet = serde_json::from_slice(&std::fs::read(&args.rules)?)?;
    let mut det = Detector::new(2_000_000);
    det.load(&rules)?;
    let from_ns = args.from.map(|s| s * 1_000_000_000).unwrap_or(i64::MIN);
    let to_ns = args.to.map(|s| s * 1_000_000_000).unwrap_or(i64::MAX);

    let mut files = args.files.clone();
    files.sort();
    let (mut records, mut detect_secs, mut alerts, mut shown) = (0u64, 0f64, Vec::new(), 0usize);
    let mut by_rule: std::collections::BTreeMap<String, u64> = Default::default();
    for f in &files {
        let recs = read_file(f, from_ns, to_ns)?;
        if recs.is_empty() {
            continue;
        }
        let t = Instant::now();
        for r in &recs {
            det.process(r, &mut alerts);
            det.sweep(r.time_received_ns);
        }
        detect_secs += t.elapsed().as_secs_f64();
        records += recs.len() as u64;
        for a in alerts.drain(..) {
            *by_rule.entry(a.rule_id.clone()).or_default() += 1;
            if shown < args.show {
                shown += 1;
                println!(
                    "{} {:?} {} key={} nat={} value={:.0} {} threshold={} records={} bytes={} first_sample={}",
                    a.window_start_ns / 1_000_000_000,
                    a.mode,
                    a.rule_id,
                    a.key_ip,
                    a.nat_ip.as_deref().unwrap_or("-"),
                    a.value,
                    a.unit,
                    a.threshold,
                    a.records,
                    a.bytes,
                    a.samples.first().map(|s| format!("{}:{}->{}:{} p{}", s.src, s.src_port, s.dst, s.dst_port, s.proto)).unwrap_or_default()
                );
            }
        }
    }
    println!("--");
    println!("alerts per rule: {by_rule:?}");
    for (id, c) in det.counters() {
        println!(
            "{id}: matched {} crossings {} cooldown-suppressed {} keys-rejected {}",
            c.records_matched, c.crossings, c.suppressed_by_cooldown, c.keys_rejected
        );
    }
    println!(
        "{records} records from {} files; detector {:.2} s = {:.0} records/s",
        files.len(),
        detect_secs,
        records as f64 / detect_secs.max(1e-9)
    );
    Ok(())
}
