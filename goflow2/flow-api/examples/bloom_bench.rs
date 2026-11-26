//! Bloom-filter experiment for the flow archive - NOT part of flow-api.
//!
//!   bloom_bench rewrite <src_day_dir> <dst_day_dir> <max_files> <ndv> <fpp>
//!       Copies the first <max_files> parquet files (by name) of a day with
//!       bloom filters on the address columns, keeping zstd(3) and the
//!       source's row-group size so the only difference is the filters.
//!   bloom_bench pick <root>
//!       Prints busy internal / post-NAT addresses to use as query targets.
//!   bloom_bench bench <plain_root> <bloom_root> <hex_internal> <hex_public> <port>
//!       Runs flow-api's query shapes against both copies: results must
//!       match; prints timings and bloom/bytes metrics from EXPLAIN ANALYZE.

use std::{fs, path::Path, sync::{atomic::{AtomicUsize, Ordering}, Arc}, time::Instant};

use datafusion::arrow::datatypes::DataType;
use datafusion::arrow::util::pretty::pretty_format_batches;
use datafusion::datasource::file_format::parquet::ParquetFormat;
use datafusion::datasource::listing::{ListingOptions, ListingTable, ListingTableConfig, ListingTableUrl};
use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use datafusion::parquet::arrow::ArrowWriter;
use datafusion::parquet::basic::{Compression, ZstdLevel};
use datafusion::parquet::file::properties::WriterProperties;
use datafusion::parquet::schema::types::ColumnPath;
use datafusion::prelude::*;

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const BLOOM_COLS: [&str; 4] = ["src_addr", "dst_addr", "post_nat_src_ipv4_address", "post_nat_dst_ipv4_address"];

fn rewrite_file(src: &Path, dst: &Path, ndv: u64, fpp: f64) -> Res<()> {
    let builder = ParquetRecordBatchReaderBuilder::try_new(fs::File::open(src)?)?;
    let schema = builder.schema().clone();
    let rg_rows = builder.metadata().row_groups().first().map(|r| r.num_rows() as usize).unwrap_or(1 << 20);
    let reader = builder.with_batch_size(65536).build()?;
    let mut props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::try_new(3)?))
        .set_max_row_group_size(rg_rows.max(1));
    for c in BLOOM_COLS {
        let p = ColumnPath::from(c);
        props = props
            .set_column_bloom_filter_enabled(p.clone(), true)
            .set_column_bloom_filter_fpp(p.clone(), fpp)
            .set_column_bloom_filter_ndv(p, ndv);
    }
    let tmp = dst.with_extension("parquet.tmp");
    let mut w = ArrowWriter::try_new(fs::File::create(&tmp)?, schema, Some(props.build()))?;
    for b in reader {
        w.write(&b?)?;
    }
    w.close()?;
    fs::rename(tmp, dst)?;
    Ok(())
}

fn rewrite(src_dir: &str, dst_dir: &str, max_files: usize, ndv: u64, fpp: f64) -> Res<()> {
    let mut files: Vec<_> = fs::read_dir(src_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|x| x == "parquet").unwrap_or(false))
        .collect();
    files.sort();
    files.truncate(max_files);
    fs::create_dir_all(dst_dir)?;
    let next = AtomicUsize::new(0);
    let t = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(src) = files.get(i) else { break };
                let dst = Path::new(dst_dir).join(src.file_name().unwrap());
                if let Err(e) = rewrite_file(src, &dst, ndv, fpp) {
                    eprintln!("rewrite {} failed: {e}", src.display());
                }
            });
        }
    });
    let size = |d: &Path| -> u64 {
        fs::read_dir(d).map(|r| r.filter_map(|e| e.ok()).filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum()).unwrap_or(0)
    };
    let src_bytes: u64 = files.iter().filter_map(|p| fs::metadata(p).ok()).map(|m| m.len()).sum();
    let dst_bytes = size(Path::new(dst_dir));
    println!(
        "rewrote {} files in {:.1}s: {:.2} GB -> {:.2} GB ({:+.2}%)",
        files.len(), t.elapsed().as_secs_f64(), src_bytes as f64 / 1e9, dst_bytes as f64 / 1e9,
        (dst_bytes as f64 / src_bytes as f64 - 1.0) * 100.0
    );
    Ok(())
}

async fn ctx_with(name: &str, root: &str) -> Res<SessionContext> {
    let ctx = SessionContext::new();
    let opts = ListingOptions::new(Arc::new(ParquetFormat::default()))
        .with_table_partition_cols(vec![
            ("year".into(), DataType::Utf8),
            ("month".into(), DataType::Utf8),
            ("day".into(), DataType::Utf8),
        ])
        .with_file_extension(".parquet");
    let cfg = ListingTableConfig::new(ListingTableUrl::parse(root)?)
        .with_listing_options(opts)
        .infer_schema(&ctx.state())
        .await?;
    ctx.register_table(name, Arc::new(ListingTable::try_new(cfg)?))?;
    Ok(ctx)
}

async fn pick(root: &str) -> Res<()> {
    let ctx = ctx_with("flows", root).await?;
    for sql in [
        "SELECT encode(src_addr,'hex') AS internal, COUNT(*) AS n FROM flows WHERE substr(encode(src_addr,'hex'),1,2)='0a' GROUP BY 1 ORDER BY n DESC LIMIT 3",
        "SELECT encode(post_nat_src_ipv4_address,'hex') AS public, post_napt_src_transport_port AS port, COUNT(*) AS n FROM flows WHERE post_nat_src_ipv4_address IS NOT NULL GROUP BY 1,2 ORDER BY n DESC LIMIT 3",
        "SELECT COUNT(*) AS rows, COUNT(DISTINCT src_addr) AS d_src, COUNT(DISTINCT dst_addr) AS d_dst, COUNT(DISTINCT post_nat_src_ipv4_address) AS d_nat FROM flows",
    ] {
        println!("{}", pretty_format_batches(&ctx.sql(sql).await?.collect().await?)?);
    }
    Ok(())
}

fn metrics(plan: &str) -> String {
    let keys = ["row_groups_pruned_bloom_filter", "row_groups_matched_bloom_filter", "row_groups_pruned_statistics", "bytes_scanned"];
    let mut sums = vec![0u64; keys.len()];
    for line in plan.split(|c| c == ',' || c == '[' || c == ']' || c == '\n' || c == '|') {
        let line = line.trim();
        for (i, k) in keys.iter().enumerate() {
            if let Some(v) = line.strip_prefix(&format!("{k}=")) {
                let num: String = v.chars().take_while(|c| c.is_ascii_digit()).collect();
                let mul = if v.contains("GB") { 1_000_000_000 } else if v.contains("MB") { 1_000_000 } else if v.contains("KB") { 1_000 } else { 1 };
                sums[i] += num.parse::<u64>().unwrap_or(0) * mul;
            }
        }
    }
    format!(
        "rg pruned by bloom={} matched bloom={} pruned stats={} scanned~{:.2} GB",
        sums[0], sums[1], sums[2], sums[3] as f64 / 1e9
    )
}

async fn run(ctx: &SessionContext, sql: &str) -> Res<(f64, usize, String)> {
    let t = Instant::now();
    let rows: usize = ctx.sql(sql).await?.collect().await?.iter().map(|b| b.num_rows()).sum();
    let secs = t.elapsed().as_secs_f64();
    let plan = ctx.sql(&format!("EXPLAIN ANALYZE {sql}")).await?.collect().await?;
    Ok((secs, rows, metrics(&pretty_format_batches(&plan)?.to_string())))
}

async fn bench(plain: &str, bloom: &str, internal: &str, public: &str, port: &str) -> Res<()> {
    let p = ctx_with("flows", plain).await?;
    let b = ctx_with("flows", bloom).await?;
    let absent = "0a636363"; // 10.99.99.99 - not a real customer
    let queries = vec![
        ("nat-lookup (post_nat_src = public AND port)",
         format!("SELECT src_addr FROM flows WHERE post_nat_src_ipv4_address = X'{public}' AND post_napt_src_transport_port = {port}")),
        ("flows OR (src = ip OR dst = ip)",
         format!("SELECT src_addr, dst_addr FROM flows WHERE src_addr = X'{internal}' OR dst_addr = X'{internal}'")),
        ("flows UNION ALL rewrite",
         format!("SELECT src_addr, dst_addr FROM flows WHERE src_addr = X'{internal}' UNION ALL SELECT src_addr, dst_addr FROM flows WHERE dst_addr = X'{internal}' AND src_addr <> X'{internal}'")),
        ("absent IP, src only",
         format!("SELECT src_addr FROM flows WHERE src_addr = X'{absent}'")),
        ("absent IP, OR",
         format!("SELECT src_addr FROM flows WHERE src_addr = X'{absent}' OR dst_addr = X'{absent}'")),
    ];
    for (label, sql) in queries {
        // warm-up pass on each, so page cache doesn't favour whichever runs second
        run(&p, &sql).await?;
        run(&b, &sql).await?;
        let (tp, np, mp) = run(&p, &sql).await?;
        let (tb, nb, mb) = run(&b, &sql).await?;
        println!("== {label}");
        println!("   plain: {tp:6.2}s rows={np} | {mp}");
        println!("   bloom: {tb:6.2}s rows={nb} | {mb}");
        if np != nb {
            println!("   !! ROW COUNT MISMATCH");
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Res<()> {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("rewrite") => rewrite(&a[2], &a[3], a[4].parse()?, a[5].parse()?, a[6].parse()?),
        Some("pick") => pick(&a[2]).await,
        Some("bench") => bench(&a[2], &a[3], &a[4], &a[5], &a[6]).await,
        _ => {
            eprintln!("usage: see the doc comment at the top of examples/bloom_bench.rs");
            Ok(())
        }
    }
}
