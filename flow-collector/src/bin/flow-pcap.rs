//! Decode a pcap of NetFlow/IPFIX exports with flow-collector's decoder and
//! write the records to one Parquet file (archive schema), using each
//! packet's capture time as time_received_ns. Used for parity checks
//! against the production archive and for decoder benchmarks.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Instant;

use clap::Parser;

use flow_collector::archive::Batch;
use flow_collector::decode::Decoder;
use flow_collector::pcap::PcapReader;

#[derive(Parser)]
struct Cli {
    /// Classic pcap file (tcpdump -w)
    pcap: PathBuf,
    /// Only datagrams to this UDP port
    #[arg(long, default_value_t = 2055)]
    port: u16,
    /// Write decoded records here (omit to only decode and count)
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long, default_value_t = 3)]
    zstd_level: i32,
}

#[derive(Default)]
struct Count {
    packets: u64,
    records: u64,
    templates: u64,
    missing: u64,
    errors: u64,
}

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Cli::parse();
    let mut reader = PcapReader::new(BufReader::with_capacity(1 << 20, File::open(&args.pcap)?))?;
    let mut decoder = Decoder::new(10 * 365 * 86_400);
    let mut batch = Batch::new();
    let mut per: BTreeMap<IpAddr, Count> = BTreeMap::new();
    let mut out = Vec::new();
    let mut skipped_rows = 0u64;
    let t0 = Instant::now();

    while let Some(d) = reader.next_udp()? {
        if d.dst_port != args.port {
            continue;
        }
        out.clear();
        let c = per.entry(d.src).or_default();
        c.packets += 1;
        match decoder.decode(&d.payload, d.src, d.ts_ns, &mut out) {
            Ok(s) => {
                c.records += s.records;
                c.templates += s.templates;
                c.missing += s.missing_template_sets;
                c.errors += s.malformed as u64;
            }
            Err(_) => c.errors += 1,
        }
        if args.out.is_some() {
            for r in &out {
                if !batch.append(r) {
                    skipped_rows += 1;
                }
            }
        }
    }
    let decode_secs = t0.elapsed().as_secs_f64();

    let mut total = Count::default();
    println!("{:<40} {:>9} {:>11} {:>9} {:>9} {:>7}", "exporter", "packets", "records", "templates", "no-tmpl", "errors");
    for (ip, c) in &per {
        println!("{:<40} {:>9} {:>11} {:>9} {:>9} {:>7}", ip, c.packets, c.records, c.templates, c.missing, c.errors);
        total.packets += c.packets;
        total.records += c.records;
        total.errors += c.errors;
        total.missing += c.missing;
    }
    println!(
        "total: {} packets, {} records, {} missing-template sets, {} errors; {:.2} s ({:.0} records/s); non-UDP/other frames skipped {}",
        total.packets,
        total.records,
        total.missing,
        total.errors,
        decode_secs,
        total.records as f64 / decode_secs,
        reader.skipped
    );

    if let Some(path) = args.out {
        let t1 = Instant::now();
        let rows = batch.rows;
        if let Some(sorted) = batch.finish()? {
            sorted.write_to(&path, args.zstd_level)?;
        }
        println!("wrote {rows} rows ({skipped_rows} skipped) to {} in {:.2} s", path.display(), t1.elapsed().as_secs_f64());
    }
    Ok(())
}
