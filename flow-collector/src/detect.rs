//! Real-time rule evaluation over the decoded record stream.
//!
//! Rules come from the SOC (via the control API) as a versioned set. Each
//! rule keeps per-key state in tumbling windows aligned to `window_secs` and
//! keyed on the time the collector *received* the record: records arrive up
//! to the routers' active timeout after their flow started, so flow start
//! times are unusable for "now".
//!
//! Memory is bounded: distinct-count sets stop growing at the threshold,
//! stale windows are swept, and each rule holds at most `max_keys` keys (new
//! keys beyond that are counted and ignored until the next sweep).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::record::{Addr, FlowRecord};

// ---------------------------------------------------------------- rules --

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// One source, many destination ports on one destination (TCP: SYN without ACK).
    PortScan,
    /// One source, many destination hosts on one destination port (TCP: SYN without ACK).
    HostScan,
    /// One source sending at or above a rate.
    VolumeOut,
    /// One destination receiving at or above a rate.
    VolumeIn,
    /// One destination contacted by many distinct sources.
    FanIn,
}

impl Kind {
    /// Rules keyed on the destination address (scope applies to dst).
    fn keyed_on_dst(self) -> bool {
        matches!(self, Kind::VolumeIn | Kind::FanIn)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Send alerts to the webhook.
    Alert,
    /// Record matches for tuning only; nothing is sent.
    #[default]
    Shadow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    #[default]
    Bps,
    Pps,
}

fn default_true() -> bool {
    true
}
fn default_cooldown() -> u32 {
    300
}
fn default_severity() -> String {
    "medium".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub mode: Mode,
    pub kind: Kind,
    pub window_secs: u32,
    /// Distinct count (scans, fan_in) or a rate in bits/s or packets/s (volume).
    pub threshold: f64,
    #[serde(default)]
    pub metric: Metric,
    /// IP protocol numbers to consider (empty = all).
    #[serde(default)]
    pub protocols: Vec<u8>,
    /// Destination ports to consider (empty = all).
    #[serde(default)]
    pub dst_ports: Vec<u16>,
    /// Destination ports to ignore (e.g. 443 for QUIC in a UDP volume rule).
    #[serde(default)]
    pub exclude_dst_ports: Vec<u16>,
    /// The keyed address (src, or dst for volume_in/fan_in) must be in one
    /// of these (empty = any) ...
    #[serde(default)]
    pub scope_cidrs: Vec<String>,
    /// ... and in none of these.
    #[serde(default)]
    pub exclude_cidrs: Vec<String>,
    /// The other end of the flow must not be in any of these (e.g. CDNs).
    #[serde(default)]
    pub exclude_peer_cidrs: Vec<String>,
    /// Only records from these exporters (empty = all).
    #[serde(default)]
    pub exporters: Vec<IpAddr>,
    #[serde(default = "default_severity")]
    pub severity: String,
    /// Re-alert the same rule + key at most once per cooldown.
    #[serde(default = "default_cooldown")]
    pub cooldown_secs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RuleSet {
    pub version: u64,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Copy)]
struct Cidr {
    v6: bool,
    net: u128,
    mask: u128,
}

impl FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (ip, len) = match s.split_once('/') {
            Some((ip, len)) => (ip, Some(len)),
            None => (s, None),
        };
        let ip = IpAddr::from_str(ip.trim()).map_err(|e| format!("{s}: {e}"))?;
        let (v6, bits, val) = match ip {
            IpAddr::V4(a) => (false, 32u32, u32::from(a) as u128),
            IpAddr::V6(a) => (true, 128u32, u128::from(a)),
        };
        let len: u32 = match len {
            Some(l) => l.trim().parse().map_err(|_| format!("{s}: bad prefix length"))?,
            None => bits,
        };
        if len > bits {
            return Err(format!("{s}: prefix length over {bits}"));
        }
        let mask = if len == 0 { 0 } else { (!0u128 << (bits - len)) & (if v6 { !0u128 } else { 0xffff_ffff }) };
        if val & !mask != 0 {
            return Err(format!("{s}: host bits set"));
        }
        Ok(Cidr { v6, net: val, mask })
    }
}

fn addr_key(a: &Addr) -> Option<(bool, u128)> {
    match a.len {
        4 => Some((false, u32::from_be_bytes(a.bytes[..4].try_into().ok()?) as u128)),
        16 => Some((true, u128::from_be_bytes(a.bytes))),
        _ => None,
    }
}

fn in_any(list: &[Cidr], a: &Addr) -> bool {
    let Some((v6, val)) = addr_key(a) else { return false };
    list.iter().any(|c| c.v6 == v6 && val & c.mask == c.net)
}

struct Compiled {
    rule: Rule,
    scope: Vec<Cidr>,
    exclude: Vec<Cidr>,
    exclude_peer: Vec<Cidr>,
    protocols: HashSet<u8>,
    dst_ports: HashSet<u16>,
    exclude_dst_ports: HashSet<u16>,
    exporters: HashSet<Addr>,
    window_ns: i64,
}

fn parse_cidrs(rule: &str, list: &[String]) -> Result<Vec<Cidr>, String> {
    list.iter().map(|s| s.parse::<Cidr>().map_err(|e| format!("rule {rule}: {e}"))).collect()
}

const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];

/// Validate and compile a rule set. Errors name the offending rule.
fn compile(set: &RuleSet) -> Result<Vec<Compiled>, String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for r in &set.rules {
        if r.id.is_empty() || r.id.len() > 64 || !r.id.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
            return Err(format!("rule id {:?}: use 1-64 of [A-Za-z0-9-_.]", r.id));
        }
        if !seen.insert(r.id.clone()) {
            return Err(format!("duplicate rule id {}", r.id));
        }
        if !(1..=3600).contains(&r.window_secs) {
            return Err(format!("rule {}: window_secs must be 1-3600", r.id));
        }
        if !(r.threshold.is_finite() && r.threshold > 0.0) {
            return Err(format!("rule {}: threshold must be > 0", r.id));
        }
        if matches!(r.kind, Kind::PortScan | Kind::HostScan | Kind::FanIn) && r.threshold > 1_000_000.0 {
            return Err(format!("rule {}: distinct-count threshold over 1,000,000", r.id));
        }
        if !SEVERITIES.contains(&r.severity.as_str()) {
            return Err(format!("rule {}: severity must be one of {SEVERITIES:?}", r.id));
        }
        out.push(Compiled {
            scope: parse_cidrs(&r.id, &r.scope_cidrs)?,
            exclude: parse_cidrs(&r.id, &r.exclude_cidrs)?,
            exclude_peer: parse_cidrs(&r.id, &r.exclude_peer_cidrs)?,
            protocols: r.protocols.iter().copied().collect(),
            dst_ports: r.dst_ports.iter().copied().collect(),
            exclude_dst_ports: r.exclude_dst_ports.iter().copied().collect(),
            exporters: r.exporters.iter().map(|ip| Addr::from_ip(*ip)).collect(),
            window_ns: r.window_secs as i64 * 1_000_000_000,
            rule: r.clone(),
        });
    }
    Ok(out)
}

/// Check a rule set without installing it (used by the control API).
pub fn validate(set: &RuleSet) -> Result<(), String> {
    compile(set).map(|_| ())
}

// ---------------------------------------------------------------- state --

const MAX_SAMPLES: usize = 5;

#[derive(Debug, Clone, Serialize)]
pub struct SampleFlow {
    pub exporter: String,
    pub src: String,
    pub dst: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub bytes: i64,
    pub packets: i64,
    pub tcp_flags: u8,
    pub start_ns: i64,
    pub end_ns: i64,
    pub nat_src: Option<String>,
    pub nat_src_port: u16,
    pub nat_dst: Option<String>,
    pub nat_dst_port: u16,
}

fn fmt_addr(a: &Addr) -> String {
    a.to_ip().map(|ip| ip.to_string()).unwrap_or_default()
}

impl From<&FlowRecord> for SampleFlow {
    fn from(r: &FlowRecord) -> Self {
        SampleFlow {
            exporter: fmt_addr(&r.sampler_address),
            src: fmt_addr(&r.src_addr),
            dst: fmt_addr(&r.dst_addr),
            src_port: r.src_port,
            dst_port: r.dst_port,
            proto: r.proto,
            bytes: r.bytes,
            packets: r.packets,
            tcp_flags: r.tcp_flags,
            start_ns: r.time_flow_start_ns,
            end_ns: r.time_flow_end_ns,
            nat_src: r.post_nat_src_ipv4_address.map(|a| IpAddr::from(a).to_string()),
            nat_src_port: r.post_napt_src_transport_port,
            nat_dst: r.post_nat_dst_ipv4_address.map(|a| IpAddr::from(a).to_string()),
            nat_dst_port: r.post_napt_dst_transport_port,
        }
    }
}

/// An alert (or, for shadow rules, a would-be alert).
#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    /// Deterministic: rule, key and window. A retried delivery, or the same
    /// crossing seen again, has the same id, so the SOC can de-duplicate.
    pub alert_id: String,
    pub rule_id: String,
    pub ruleset_version: u64,
    pub kind: Kind,
    pub mode: Mode,
    pub severity: String,
    pub description: String,
    /// The keyed address: the source (customer side) for scans and
    /// volume_out, the destination for volume_in and fan_in.
    pub key_ip: String,
    /// The public address the key was translated to, if the exporter saw NAT.
    pub nat_ip: Option<String>,
    pub window_start_ns: i64,
    pub window_end_ns: i64,
    pub value: f64,
    pub threshold: f64,
    pub unit: &'static str,
    pub first_received_ns: i64,
    pub last_received_ns: i64,
    pub records: u64,
    pub bytes: i64,
    pub packets: i64,
    pub samples: Vec<SampleFlow>,
}

#[derive(Default)]
struct KeyState {
    window_start_ns: i64,
    first_received_ns: i64,
    last_received_ns: i64,
    records: u64,
    bytes: i64,
    packets: i64,
    /// volume: max single-record rate in the window.
    max_rate: f64,
    /// volume: bits or packets in the window, each record pro-rated to the
    /// part of its duration the window can hold.
    scaled_amount: f64,
    /// port_scan: dst -> ports; host_scan: dst port -> hosts; fan_in: sources.
    distinct: HashMap<u128, HashSet<u128>>,
    best_distinct: usize,
    nat_ip: Option<[u8; 4]>,
    samples: Vec<SampleFlow>,
    fired: bool,
}

#[derive(Default, Clone, Copy, Serialize)]
pub struct RuleCounters {
    pub records_matched: u64,
    pub crossings: u64,
    pub suppressed_by_cooldown: u64,
    pub keys: u64,
    pub keys_rejected: u64,
}

struct RuleState {
    keys: HashMap<(bool, u128), KeyState>,
    last_alert_ns: HashMap<(bool, u128), i64>,
    counters: RuleCounters,
}

pub struct Detector {
    version: u64,
    rules: Vec<Compiled>,
    states: Vec<RuleState>,
    max_keys: usize,
    last_sweep_ns: i64,
}

/// Does this record count as a probe for the scan rules?
/// - TCP: SYN set, ACK not set (a connection attempt that never completed).
/// - other protocols (UDP): only if the rule lists the protocol explicitly,
///   and only from a client port (>= 1024), so service replies (SNMP from
///   161, DNS from 53) aren't mistaken for scans.
fn is_probe(r: &FlowRecord, explicit_protocols: &HashSet<u8>) -> bool {
    if r.proto == 6 {
        r.tcp_flags & 0x02 != 0 && r.tcp_flags & 0x10 == 0
    } else {
        explicit_protocols.contains(&r.proto) && r.src_port >= 1024
    }
}

impl Detector {
    pub fn new(max_keys: usize) -> Self {
        Detector { version: 0, rules: Vec::new(), states: Vec::new(), max_keys, last_sweep_ns: 0 }
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn has_rules(&self) -> bool {
        self.rules.iter().any(|c| c.rule.enabled)
    }

    /// Install a new rule set (state is reset).
    pub fn load(&mut self, set: &RuleSet) -> Result<(), String> {
        let rules = compile(set)?;
        self.states = rules
            .iter()
            .map(|_| RuleState { keys: HashMap::new(), last_alert_ns: HashMap::new(), counters: RuleCounters::default() })
            .collect();
        self.rules = rules;
        self.version = set.version;
        Ok(())
    }

    pub fn counters(&self) -> Vec<(String, RuleCounters)> {
        self.rules
            .iter()
            .zip(&self.states)
            .map(|(c, s)| {
                let mut k = s.counters;
                k.keys = s.keys.len() as u64;
                (c.rule.id.clone(), k)
            })
            .collect()
    }

    /// Process one record; threshold crossings are pushed to `alerts`.
    pub fn process(&mut self, r: &FlowRecord, alerts: &mut Vec<Alert>) {
        let now = r.time_received_ns;
        for (c, st) in self.rules.iter().zip(self.states.iter_mut()) {
            if !c.rule.enabled {
                continue;
            }
            if !c.protocols.is_empty() && !c.protocols.contains(&r.proto) {
                continue;
            }
            if (!c.dst_ports.is_empty() && !c.dst_ports.contains(&r.dst_port)) || c.exclude_dst_ports.contains(&r.dst_port) {
                continue;
            }
            if !c.exporters.is_empty() && !c.exporters.contains(&r.sampler_address) {
                continue;
            }
            let (key_addr, peer_addr) =
                if c.rule.kind.keyed_on_dst() { (&r.dst_addr, &r.src_addr) } else { (&r.src_addr, &r.dst_addr) };
            if (!c.scope.is_empty() && !in_any(&c.scope, key_addr))
                || in_any(&c.exclude, key_addr)
                || in_any(&c.exclude_peer, peer_addr)
            {
                continue;
            }
            if matches!(c.rule.kind, Kind::PortScan | Kind::HostScan) && !is_probe(r, &c.protocols) {
                continue;
            }
            let Some(key) = addr_key(key_addr) else { continue };
            let Some((_, peer)) = addr_key(peer_addr) else { continue };
            st.counters.records_matched += 1;

            let window_start = now - now.rem_euclid(c.window_ns);
            if !st.keys.contains_key(&key) && st.keys.len() >= self.max_keys {
                st.counters.keys_rejected += 1;
                continue;
            }
            let ks = st.keys.entry(key).or_default();
            if ks.window_start_ns != window_start {
                *ks = KeyState { window_start_ns: window_start, first_received_ns: now, ..Default::default() };
            }
            ks.last_received_ns = now;
            ks.records += 1;
            ks.bytes += r.bytes;
            ks.packets += r.packets;
            if ks.nat_ip.is_none() {
                ks.nat_ip = if c.rule.kind.keyed_on_dst() { r.post_nat_dst_ipv4_address } else { r.post_nat_src_ipv4_address };
            }
            if !ks.fired {
                // Keep the largest flows of the window as samples.
                if ks.samples.len() < MAX_SAMPLES {
                    ks.samples.push(SampleFlow::from(r));
                } else if let Some((i, min)) = ks.samples.iter().enumerate().min_by_key(|(_, s)| s.bytes) {
                    if r.bytes > min.bytes {
                        ks.samples[i] = SampleFlow::from(r);
                    }
                }
            }
            if ks.fired {
                continue; // already crossed in this window
            }

            let threshold = c.rule.threshold;
            let (value, unit) = match c.rule.kind {
                Kind::PortScan | Kind::HostScan | Kind::FanIn => {
                    let (group, member) = match c.rule.kind {
                        Kind::PortScan => (peer, r.dst_port as u128),
                        Kind::HostScan => (r.dst_port as u128, peer),
                        _ => (0, peer),
                    };
                    let set = ks.distinct.entry(group).or_default();
                    if (set.len() as f64) < threshold {
                        set.insert(member);
                    }
                    ks.best_distinct = ks.best_distinct.max(set.len());
                    let unit = match c.rule.kind {
                        Kind::PortScan => "distinct_ports",
                        Kind::HostScan => "distinct_hosts",
                        _ => "distinct_sources",
                    };
                    (ks.best_distinct as f64, unit)
                }
                Kind::VolumeOut | Kind::VolumeIn => {
                    let secs = ((r.time_flow_end_ns - r.time_flow_start_ns) as f64 / 1e9).max(1.0);
                    let (amount, unit) = match c.rule.metric {
                        Metric::Bps => (r.bytes as f64 * 8.0, "bps"),
                        Metric::Pps => (r.packets as f64, "pps"),
                    };
                    let window_s = c.window_ns as f64 / 1e9;
                    ks.max_rate = ks.max_rate.max(amount / secs);
                    // A record longer than the window only counts for the
                    // share of its duration that fits in the window.
                    ks.scaled_amount += amount * (window_s / secs).min(1.0);
                    // The larger of: the window's average rate, and the
                    // fastest single record (a burst shorter than the window).
                    (ks.max_rate.max(ks.scaled_amount / window_s), unit)
                }
            };
            if value < threshold {
                continue;
            }
            ks.fired = true;
            st.counters.crossings += 1;
            let cooldown_ns = c.rule.cooldown_secs as i64 * 1_000_000_000;
            if let Some(&last) = st.last_alert_ns.get(&key) {
                if now - last < cooldown_ns {
                    st.counters.suppressed_by_cooldown += 1;
                    continue;
                }
            }
            st.last_alert_ns.insert(key, now);
            let key_ip = fmt_addr(key_addr);
            alerts.push(Alert {
                alert_id: format!("{}:{}:{}", c.rule.id, key_ip, window_start / 1_000_000_000),
                rule_id: c.rule.id.clone(),
                ruleset_version: self.version,
                kind: c.rule.kind,
                mode: c.rule.mode,
                severity: c.rule.severity.clone(),
                description: c.rule.description.clone(),
                key_ip,
                nat_ip: ks.nat_ip.map(|a| IpAddr::from(a).to_string()),
                window_start_ns: window_start,
                window_end_ns: window_start + c.window_ns,
                value,
                threshold,
                unit,
                first_received_ns: ks.first_received_ns,
                last_received_ns: ks.last_received_ns,
                records: ks.records,
                bytes: ks.bytes,
                packets: ks.packets,
                samples: ks.samples.clone(),
            });
            // Distinct sets are no longer needed once fired.
            ks.distinct.clear();
            if let Some(a) = alerts.last_mut() {
                a.samples.sort_by_key(|s| std::cmp::Reverse(s.bytes));
            }
        }
    }

    /// Drop keys whose window has ended and cooldowns that have expired.
    /// Call every few seconds with the current time.
    pub fn sweep(&mut self, now_ns: i64) {
        if now_ns - self.last_sweep_ns < 5_000_000_000 {
            return;
        }
        self.last_sweep_ns = now_ns;
        for (c, st) in self.rules.iter().zip(self.states.iter_mut()) {
            let current = now_ns - now_ns.rem_euclid(c.window_ns);
            st.keys.retain(|_, k| k.window_start_ns >= current);
            let cooldown_ns = c.rule.cooldown_secs as i64 * 1_000_000_000;
            st.last_alert_ns.retain(|_, t| now_ns - *t < cooldown_ns);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: i64 = 1_000_000_000;

    fn rec(src: [u8; 4], dst: [u8; 4], proto: u8, dport: u16, flags: u8, recv_s: i64) -> FlowRecord {
        FlowRecord {
            time_received_ns: recv_s * S,
            time_flow_start_ns: recv_s * S - 15 * S,
            time_flow_end_ns: recv_s * S - 15 * S,
            sampler_address: Addr::from_slice(&[10, 0, 255, 1]),
            src_addr: Addr::from_slice(&src),
            dst_addr: Addr::from_slice(&dst),
            proto,
            src_port: 40000,
            dst_port: dport,
            tcp_flags: flags,
            bytes: 60,
            packets: 1,
            post_nat_src_ipv4_address: Some([203, 0, 113, 198]),
            ..Default::default()
        }
    }

    fn rule(json: &str) -> RuleSet {
        let r: Rule = serde_json::from_str(json).unwrap();
        RuleSet { version: 7, rules: vec![r] }
    }

    #[test]
    fn port_scan_fires_once_per_window_and_respects_cooldown() {
        let mut d = Detector::new(1000);
        d.load(&rule(
            r#"{"id":"ps","mode":"alert","kind":"port_scan","window_secs":60,"threshold":50,"scope_cidrs":["10.0.0.0/8"],"cooldown_secs":120}"#,
        ))
        .unwrap();
        let mut alerts = Vec::new();
        let t = 1_797_000_000; // multiple of 60
        for p in 1..=49 {
            d.process(&rec([10, 1, 2, 3], [8, 8, 8, 8], 6, p, 0x02, t + 1), &mut alerts);
        }
        // An established connection (SYN+ACK) doesn't count.
        d.process(&rec([10, 1, 2, 3], [8, 8, 8, 8], 6, 999, 0x12, t + 1), &mut alerts);
        assert!(alerts.is_empty());
        d.process(&rec([10, 1, 2, 3], [8, 8, 8, 8], 6, 50, 0x02, t + 2), &mut alerts);
        assert_eq!(alerts.len(), 1);
        let a = &alerts[0];
        assert_eq!((a.key_ip.as_str(), a.value, a.unit), ("10.1.2.3", 50.0, "distinct_ports"));
        assert_eq!(a.nat_ip.as_deref(), Some("203.0.113.198"));
        assert_eq!(a.alert_id, format!("ps:10.1.2.3:{t}"));
        assert_eq!(a.samples.len(), MAX_SAMPLES);
        // More ports in the same window: no second alert.
        d.process(&rec([10, 1, 2, 3], [8, 8, 8, 8], 6, 51, 0x02, t + 3), &mut alerts);
        assert_eq!(alerts.len(), 1);
        // Next window crosses again but is inside the 120 s cooldown.
        for p in 1..=50 {
            d.process(&rec([10, 1, 2, 3], [8, 8, 8, 8], 6, p, 0x02, t + 61), &mut alerts);
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(d.counters()[0].1.suppressed_by_cooldown, 1);
        // Third window, after the cooldown: alerts again.
        for p in 1..=50 {
            d.process(&rec([10, 1, 2, 3], [8, 8, 8, 8], 6, p, 0x02, t + 130), &mut alerts);
        }
        assert_eq!(alerts.len(), 2);
    }

    #[test]
    fn udp_counts_only_when_listed_and_from_client_ports() {
        let mut alerts = Vec::new();
        // SNMP replies (src port 161) to many ports: never a scan.
        let mut d = Detector::new(1000);
        d.load(&rule(r#"{"id":"ps","kind":"port_scan","window_secs":60,"threshold":10,"protocols":[6,17]}"#)).unwrap();
        for p in 0..20 {
            let mut r = rec([10, 0, 80, 7], [192, 168, 1, 10], 17, 40000 + p, 0, 1_797_000_001);
            r.src_port = 161;
            d.process(&r, &mut alerts);
        }
        assert!(alerts.is_empty());
        // UDP from a client port to many ports: a scan, but only when UDP is listed.
        for p in 0..20 {
            d.process(&rec([10, 2, 0, 9], [1, 1, 1, 1], 17, 1000 + p, 0, 1_797_000_001), &mut alerts);
        }
        assert_eq!(alerts.len(), 1);
        let mut d = Detector::new(1000);
        d.load(&rule(r#"{"id":"ps","kind":"port_scan","window_secs":60,"threshold":10}"#)).unwrap();
        alerts.clear();
        for p in 0..20 {
            d.process(&rec([10, 2, 0, 9], [1, 1, 1, 1], 17, 1000 + p, 0, 1_797_000_001), &mut alerts);
        }
        assert!(alerts.is_empty(), "UDP not listed");
    }

    #[test]
    fn exclude_dst_ports_and_samples_are_the_largest_flows() {
        let mut d = Detector::new(1000);
        d.load(&rule(
            r#"{"id":"vo","kind":"volume_out","window_secs":10,"threshold":25000,"protocols":[17],"exclude_dst_ports":[443]}"#,
        ))
        .unwrap();
        let mut alerts = Vec::new();
        let mut big = rec([10, 0, 0, 1], [9, 9, 9, 9], 17, 443, 0, 1_797_000_001);
        big.bytes = 10_000_000;
        d.process(&big, &mut alerts);
        assert!(alerts.is_empty(), "443 excluded");
        for i in 0..8u8 {
            let mut r = rec([10, 0, 0, 1], [9, 9, 9, i], 17, 27015, 0, 1_797_000_001);
            r.bytes = 1000 * (i as i64 + 1);
            r.time_flow_start_ns = r.time_received_ns - 20 * S;
            r.time_flow_end_ns = r.time_received_ns - 15 * S;
            d.process(&r, &mut alerts);
        }
        assert_eq!(alerts.len(), 1);
        let bytes: Vec<i64> = alerts[0].samples.iter().map(|s| s.bytes).collect();
        assert_eq!(bytes, vec![8000, 7000, 6000, 5000, 4000][..bytes.len()].to_vec());
    }

    #[test]
    fn ports_spread_over_many_hosts_is_not_a_port_scan() {
        let mut d = Detector::new(1000);
        d.load(&rule(r#"{"id":"ps","kind":"port_scan","window_secs":60,"threshold":10}"#)).unwrap();
        let mut alerts = Vec::new();
        for i in 0..20u8 {
            d.process(&rec([10, 0, 0, 1], [8, 8, 8, i], 6, 1000 + i as u16, 0x02, 1_797_000_001), &mut alerts);
        }
        assert!(alerts.is_empty());
    }

    #[test]
    fn host_scan_counts_hosts_per_port_and_scope_excludes() {
        let mut d = Detector::new(1000);
        d.load(&rule(
            r#"{"id":"hs","kind":"host_scan","window_secs":60,"threshold":20,"dst_ports":[23],"exclude_cidrs":["10.9.0.0/16"]}"#,
        ))
        .unwrap();
        let mut alerts = Vec::new();
        for i in 0..20u8 {
            d.process(&rec([10, 9, 0, 1], [1, 2, 3, i], 6, 23, 0x02, 1_797_000_001), &mut alerts);
        }
        assert!(alerts.is_empty(), "excluded source");
        for i in 0..19u8 {
            d.process(&rec([10, 1, 0, 1], [1, 2, 3, i], 6, 23, 0x02, 1_797_000_001), &mut alerts);
            d.process(&rec([10, 1, 0, 1], [1, 2, 3, i], 6, 22, 0x02, 1_797_000_001), &mut alerts);
        }
        assert!(alerts.is_empty());
        d.process(&rec([10, 1, 0, 1], [1, 2, 3, 200], 6, 23, 0x02, 1_797_000_001), &mut alerts);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].mode, Mode::Shadow);
        assert_eq!(alerts[0].unit, "distinct_hosts");
    }

    #[test]
    fn volume_out_catches_a_short_burst() {
        // A real-world DDoS pattern: ~900 MB in one ~30 s UDP flow.
        let mut d = Detector::new(1000);
        d.load(&rule(
            r#"{"id":"vo","mode":"alert","kind":"volume_out","window_secs":10,"threshold":50000000,"protocols":[17]}"#,
        ))
        .unwrap();
        let mut r = rec([10, 1, 2, 3], [198, 51, 100, 157], 17, 27015, 0, 1_797_000_045);
        r.time_flow_start_ns = 1_797_000_000 * S;
        r.time_flow_end_ns = 1_797_000_030 * S;
        r.bytes = 900_000_000;
        let mut alerts = Vec::new();
        d.process(&r, &mut alerts);
        assert_eq!(alerts.len(), 1);
        assert!((alerts[0].value - 900_000_000.0 * 8.0 / 30.0).abs() < 1.0);
        assert_eq!(alerts[0].unit, "bps");
    }

    #[test]
    fn volume_sums_many_flows_over_the_window() {
        let mut d = Detector::new(1000);
        d.load(&rule(r#"{"id":"vi","kind":"volume_in","window_secs":10,"threshold":1000,"metric":"pps"}"#)).unwrap();
        let mut alerts = Vec::new();
        for i in 0..100u8 {
            let mut r = rec([1, 1, 1, i], [10, 0, 0, 5], 17, 53, 0, 1_797_000_001);
            r.packets = 100; // 100 x 100 packets / 10 s = 1000 pps
            r.time_flow_start_ns = r.time_received_ns - 20 * S; // 5 s flows
            r.time_flow_end_ns = r.time_received_ns - 15 * S;
            d.process(&r, &mut alerts);
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].key_ip, "10.0.0.5");
    }

    #[test]
    fn fan_in_and_key_cap_and_sweep() {
        let mut d = Detector::new(3);
        d.load(&rule(r#"{"id":"fi","kind":"fan_in","window_secs":10,"threshold":5}"#)).unwrap();
        let mut alerts = Vec::new();
        for i in 0..5u8 {
            d.process(&rec([1, 1, 1, i], [10, 0, 0, i], 17, 53, 0, 1_797_000_001), &mut alerts);
        }
        assert_eq!(d.counters()[0].1.keys, 3);
        assert_eq!(d.counters()[0].1.keys_rejected, 2);
        d.sweep(1_797_000_011 * S);
        assert_eq!(d.counters()[0].1.keys, 0);
        for i in 0..5u8 {
            d.process(&rec([1, 1, 1, i], [10, 0, 0, 9], 17, 53, 0, 1_797_000_012), &mut alerts);
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].value, 5.0);
    }

    #[test]
    fn validation_rejects_bad_rules() {
        let bad = [
            r#"{"id":"","kind":"fan_in","window_secs":10,"threshold":5}"#,
            r#"{"id":"a","kind":"fan_in","window_secs":0,"threshold":5}"#,
            r#"{"id":"a","kind":"fan_in","window_secs":10,"threshold":0}"#,
            r#"{"id":"a","kind":"fan_in","window_secs":10,"threshold":5,"scope_cidrs":["10.0.0.1/8"]}"#,
            r#"{"id":"a","kind":"fan_in","window_secs":10,"threshold":5,"severity":"urgent"}"#,
        ];
        for b in bad {
            assert!(validate(&rule(b)).is_err(), "{b}");
        }
        assert!(serde_json::from_str::<Rule>(r#"{"id":"a","kind":"nope","window_secs":1,"threshold":1}"#).is_err());
        assert!(serde_json::from_str::<Rule>(r#"{"id":"a","kind":"fan_in","window_secs":1,"threshold":1,"typo":1}"#).is_err());
        let one = rule(r#"{"id":"a","kind":"fan_in","window_secs":10,"threshold":5}"#).rules[0].clone();
        assert!(validate(&RuleSet { version: 1, rules: vec![one.clone()] }).is_ok());
        assert!(validate(&RuleSet { version: 1, rules: vec![one.clone(), one] }).is_err(), "duplicate id");
        assert!(validate(&rule(r#"{"id":"ok","kind":"fan_in","window_secs":10,"threshold":5,"scope_cidrs":["2001:db8::/32","10.0.0.0/8"]}"#)).is_ok());
    }

    #[test]
    fn cidr_matching_v4_v6() {
        let c: Cidr = "10.1.0.0/16".parse().unwrap();
        assert!(in_any(&[c], &Addr::from_slice(&[10, 1, 2, 3])));
        assert!(!in_any(&[c], &Addr::from_slice(&[10, 3, 0, 1])));
        let c6: Cidr = "2001:db8::/32".parse().unwrap();
        let ip: std::net::Ipv6Addr = "2001:db8:0:1::5".parse().unwrap();
        assert!(in_any(&[c6], &Addr::from_slice(&ip.octets())));
        assert!(!in_any(&[c6], &Addr::from_slice(&[10, 1, 2, 3])));
        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(in_any(&[all], &Addr::from_slice(&[1, 2, 3, 4])));
    }
}
