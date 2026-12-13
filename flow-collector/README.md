# flow-collector

One process that receives NetFlow v9 / IPFIX over UDP and fans the records out to isolated outputs:

```
routers ─UDP─► rx threads (SO_REUSEPORT) ─┬─► raw forwarders (optional, per target, drop on overflow)
                                          ├─► decoder (v9 + IPFIX templates per exporter)
                                          │      ├─► archive: 5-min batches → sorted Parquet (lossless path)
                                          │      └─► detector (drop on overflow) ─► alert sender ─► webhook (HMAC)
                                          └─► /metrics :9655      control API :8095 (rules, webhook, targets, stats)
```

It replaces goflow2 + named pipe + pq-consumer. The Parquet schema, sort order, compression, partition paths and file names are identical to pq-consumer's, so flow-api, Polars and `archive_flow_days.sh` need no change. This was verified against production: 1,134,163 of 1,134,163 flows from a one-minute capture matched on every column.

## Binaries

| Binary | Purpose |
|---|---|
| `flow-collector` | the daemon |
| `flow-pcap` | decode a pcap (`tcpdump -w`) into one Parquet file; prints per-exporter counts and decode speed |
| `flow-replay` | run archived Parquet files through a rule set offline: "would this have alerted?", plus detector speed |

## Archive

- Records are batched in memory and flushed every `--flush-interval-secs` (300). Each file is sorted by `time_flow_start_ns` and named `year=/month=/day=/goflow2_<min start µs>_<max start µs>.parquet`, partitioned by the batch's earliest flow start.
- **Failed writes are retried** every `--retry-secs`, keeping up to `--max-pending-batches` batches in memory. pq-consumer lost them.
- Conventions kept from goflow2/pq-consumer:
  - ports of 0 → NULL;
  - `tcp_flags` NULL unless TCP;
  - NAT columns NULL when the template has no NAT fields (IPv6 here);
  - v9 times = `unix_secs − (sysUptime − FIRST/LAST_SWITCHED)`.
  - Unlike goflow2, a wrapped 32-bit uptime is handled. IPFIX uptime-relative times use `systemInitTimeMilliseconds` (160).
- Log lines keep pq-consumer's wording (`flushed N rows to …`, `failed to write batch: …`), so log-based alerts still match.

### NAT events (optional)

IPFIX NAT event records (templates containing `natEvent`, IE 230; RouterOS "Log NAT Events") are never written to the flow archive. With `--nat-output-dir DIR` they go to a separate archive with the same batching, retry and partitioning, sorted by event time and named `year=/month=/day=/nat_<min event µs>_<max event µs>.parquet`. Without it they are counted (`flowcollector_nat_events_total`) and discarded.

| Column | Type | Notes |
|---|---|---|
| `time_received_ns` | int64 | collector receive time |
| `event_time_ns` | int64 | `observationTime*` (322–325), else the record's flow start, else the packet header time |
| `sampler_address` | binary | exporter |
| `nat_event` | uint8 | IANA natEvent code (1 = create, 2 = delete, …) |
| `proto` | uint8 | |
| `src_addr`, `dst_addr` | binary | pre-NAT |
| `src_port`, `dst_port` | uint16, NULL if 0 | |
| `post_nat_src_ipv4_address`, `post_nat_dst_ipv4_address` | binary, NULL if absent | 225/226 |
| `post_napt_src_transport_port`, `post_napt_dst_transport_port` | uint16, NULL if 0 | 227/228 |

Metrics for this archive use the `flowcollector_nat_archive_` prefix instead of `flowcollector_archive_`.

## Detector

Rules are evaluated per record in tumbling windows keyed on **receive time**, because records arrive up to the routers' active timeout after the flow started.

| `kind` | Keyed on | Value compared to `threshold` |
|---|---|---|
| `port_scan` | source | distinct destination ports to one destination |
| `host_scan` | source | distinct destinations on one destination port |
| `volume_out` | source | rate (`metric`: `bps` or `pps`) |
| `volume_in` | destination | rate |
| `fan_in` | destination | distinct sources |

- **Scans** count TCP records with SYN but no ACK. They count UDP (or another protocol) only if the rule lists it in `protocols`, and then only from client ports (≥ 1024), so service replies aren't mistaken for scans.
- **Volume** rate is the larger of two figures:
  - the window's total, with each record pro-rated to the part of its duration that fits in the window;
  - the fastest single record (bytes ÷ max(duration, 1 s)), which catches bursts shorter than the window.
- **Filters:**
  - `protocols`, `dst_ports`, `exclude_dst_ports`;
  - `scope_cidrs` / `exclude_cidrs`, applied to the keyed address;
  - `exclude_peer_cidrs`, applied to the other end;
  - `exporters`.
- **`mode`:**
  - `shadow` (the default) only records matches, visible in `/v1/stats`;
  - `alert` sends them to the webhook.
- **`cooldown_secs`:** one alert per rule and key per cooldown.
- **`alert_id`** is `<rule>:<key ip>:<window start>`, so retries and repeats de-duplicate on the receiving side.
- **Memory is bounded:**
  - distinct sets stop at the threshold;
  - stale windows are swept;
  - each rule holds at most `--detector-max-keys` keys.

See `examples/starter-rules.json`. Test a rule set against history before enabling it:

```
flow-replay --rules rules.json --from <unix s> --to <unix s> /mnt/netflow/airlink-logs/parquet/year=…/day=…/*.parquet
```

## Control API

Every route except `GET /health` needs `Authorization: Bearer <token>`. The token is read from `--control-token-file`, minimum 16 characters.

| | |
|---|---|
| `GET/PUT /v1/rules` | the rule set `{"version": n, "rules": [...]}`; validated, saved, then applied |
| `GET/PUT/DELETE /v1/webhook` | `{"url", "secret"}`; GET never returns the secret |
| `GET/PUT /v1/forward-targets` | `[{"addr": "ip:port", "mode": "relay"\|"spoof", "exporters": [...]}]` |
| `GET /v1/stats?limit=N` | counters per rule, detector lag and drops, webhook counters, the latest alerts and shadow matches |
| `POST /v1/test-alert` | sends a synthetic alert through the webhook |

Everything pushed is saved to `--state-file` (mode 0600, written atomically). The collector restarts with the last configuration even if the SOC is down.

## Webhook

`POST <url>`, with the alert as the JSON body and these headers:
- `X-Flow-Signature: sha256=<hex HMAC-SHA256(secret, raw body)>`
- `X-Flow-Alert-Id: <alert_id>`

Responses:
- **2xx:** delivered.
- **4xx except 408/429:** rejected and not retried.
- **Anything else:** retried with backoff from 5 s, doubling to 2 min, for `--alert-give-up-secs` (600).

## Forwarding

Each datagram is copied to the targets *before* decoding. Each target has its own bounded queue, and when it's full, datagrams are dropped and counted.

The mode matters because NetFlow v9 receivers usually key templates on the sender's IP:
- `relay` sends from the collector's own address, so all exporters appear as one IP.
- `spoof` sends raw IPv4 packets with each router's source address. It needs `CAP_NET_RAW` and anti-spoofing exceptions on the path.

## Metrics (`GET /metrics`, Prometheus text)

- **Per exporter:** `flowcollector_{packets,bytes,records,templates,missing_template_sets,decode_errors}_total`, `flowcollector_last_packet_unixtime`, `flowcollector_export_version`.
- **Archive:** `flowcollector_archive_{rows_written,rows_skipped,rows_dropped,batches_written,write_errors,batches_dropped}_total`, `…_batch_rows`, `…_last_flush_unixtime`.
- **Detector and alerts:** `flowcollector_detector_{records,dropped_chunks}_total`, `flowcollector_detector_lag_ms`, `flowcollector_{alerts_generated,shadow_matches,alerts_sent,alerts_failed,alerts_dropped}_total`, `flowcollector_alerts_pending`.

## Install

```
cargo build --release
mkdir -p ~/flow-collector && cp target/release/{flow-collector,flow-pcap,flow-replay} ~/flow-collector/
head -c 32 /dev/urandom | base64 > ~/flow-collector/control.token && chmod 600 ~/flow-collector/control.token
sudo cp 90-flow-collector.conf /etc/sysctl.d/ && sudo sysctl --system
sudo cp flow-collector.service /etc/systemd/system/ && sudo systemctl daemon-reload
```

**Parallel run before cutover.** goflow2 keeps :2055, and one router gets a second export target on :2056:

```
~/flow-collector/flow-collector --listen 0.0.0.0:2056 --output-dir /mnt/netflow/flow-collector-test \
    --metrics-listen 0.0.0.0:9656 --state-file ~/flow-collector/state.json \
    --control-listen 0.0.0.0:8095 --control-token-file ~/flow-collector/control.token
```

**Cutover:**
1. Stop goflow2 and pq-consumer.
2. Run `systemctl enable --now flow-collector`.
3. Move the Zabbix items from goflow2's `:8080/metrics` to `:9655/metrics`.

Rollback is the reverse.

## Tests

`cargo test`. The decoder fixtures are synthetic: no captured traffic is committed, because captures contain customer addresses.
