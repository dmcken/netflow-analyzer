//! NetFlow v9 (RFC 3954) and IPFIX (RFC 7011) decoder.
//!
//! Only the fields the archive and detector use are extracted; everything
//! else is skipped by length. Templates are cached per (exporter, version,
//! source ID / observation domain, template ID) and expire if not refreshed.
//!
//! Timestamps follow goflow2's conventions so archived data is comparable
//! across the cutover:
//! - v9: `start = unix_secs*1e9 - (sysUptime - FIRST_SWITCHED)*1e6`, likewise
//!   for end with LAST_SWITCHED. Unlike goflow2, the uptime difference is
//!   taken modulo 2^32, so a router whose 32-bit millisecond uptime has
//!   wrapped (every ~49.7 days) still gets correct times.
//! - IPFIX: absolute start/end fields (150-157) and delta fields (158/159)
//!   are used when present. Uptime-relative fields (21/22) are resolved with
//!   systemInitTimeMilliseconds (160) from the same record; goflow2 had no
//!   uptime for IPFIX and produced wrong times for those.
//! - Absent times default to the packet's export time, as goflow2 did.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::record::{Addr, FlowRecord, NatEvent};

const NTP_UNIX_OFFSET_SECS: i64 = 2_208_988_800;
const VARIABLE_LENGTH: u16 = 65535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Shorter than the version's header.
    Truncated,
    /// Not NetFlow v9 (9) or IPFIX (10).
    UnsupportedVersion(u16),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Truncated => write!(f, "packet shorter than its header"),
            DecodeError::UnsupportedVersion(v) => write!(f, "unsupported version {v}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// What one packet contained, for per-exporter metrics.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PacketStats {
    pub version: u16,
    pub records: u64,
    /// Template (and options template) records learned or refreshed.
    pub templates: u64,
    /// Data sets dropped because their template hasn't been seen yet
    /// (normal for a few seconds after a collector or router restart).
    pub missing_template_sets: u64,
    /// A set header or template record was inconsistent; the rest of the
    /// packet was skipped (records decoded before that point are kept).
    pub malformed: bool,
    /// NAT event records (templates carrying natEvent, IE 230, e.g.
    /// RouterOS "Log NAT Events"). They describe NAT bindings, not traffic,
    /// so they are never emitted as flow records; `decode_with_nat` returns
    /// them separately.
    pub nat_events: u64,
}

#[derive(Debug, Clone, Copy)]
enum Target {
    Bytes,
    Packets,
    Proto,
    TcpFlags,
    SrcPort,
    DstPort,
    SrcAddr,
    DstAddr,
    InIf,
    OutIf,
    LastSwitched,
    FirstSwitched,
    NatSrc,
    NatDst,
    NaptSrcPort,
    NaptDstPort,
    StartSeconds,
    EndSeconds,
    StartMillis,
    EndMillis,
    StartNtp,
    EndNtp,
    StartDeltaMicros,
    EndDeltaMicros,
    SysInitMillis,
    ObsSeconds,
    ObsMillis,
    ObsNtp,
    NatEventCode,
}

fn target_for(version: u16, ty: u16, enterprise: bool) -> Option<Target> {
    if enterprise {
        return None;
    }
    let t = match ty {
        1 => Target::Bytes,
        2 => Target::Packets,
        4 => Target::Proto,
        6 => Target::TcpFlags,
        7 => Target::SrcPort,
        8 | 27 => Target::SrcAddr,
        10 => Target::InIf,
        11 => Target::DstPort,
        12 | 28 => Target::DstAddr,
        14 => Target::OutIf,
        21 => Target::LastSwitched,
        22 => Target::FirstSwitched,
        225 => Target::NatSrc,
        226 => Target::NatDst,
        227 => Target::NaptSrcPort,
        228 => Target::NaptDstPort,
        _ if version != 10 => return None,
        150 => Target::StartSeconds,
        151 => Target::EndSeconds,
        152 => Target::StartMillis,
        153 => Target::EndMillis,
        154 | 156 => Target::StartNtp,
        155 | 157 => Target::EndNtp,
        158 => Target::StartDeltaMicros,
        159 => Target::EndDeltaMicros,
        160 => Target::SysInitMillis,
        230 => Target::NatEventCode,
        322 => Target::ObsSeconds,
        323 => Target::ObsMillis,
        324 | 325 => Target::ObsNtp,
        _ => return None,
    };
    Some(t)
}

#[derive(Debug, Clone, Copy)]
struct FieldSpec {
    ty: u16,
    len: u16,
    enterprise: bool,
}

#[derive(Debug)]
struct Template {
    fields: Vec<FieldSpec>,
    /// Record length, or None if any field is variable-length (IPFIX only).
    fixed_len: Option<usize>,
    /// For fixed-length templates: (target, offset, length) of each field
    /// we extract, so decoding a record never walks the other fields.
    plan: Vec<(Target, usize, usize)>,
    options: bool,
    /// Carries natEvent (IE 230): a NAT event log record, not a flow.
    nat_event: bool,
    learned_ns: i64,
}

impl Template {
    fn new(version: u16, fields: Vec<FieldSpec>, options: bool, now_ns: i64) -> Self {
        let mut plan = Vec::new();
        let mut offset = 0usize;
        let mut fixed = true;
        for f in &fields {
            if f.len == VARIABLE_LENGTH {
                fixed = false;
                break;
            }
            if let Some(t) = target_for(version, f.ty, f.enterprise) {
                plan.push((t, offset, f.len as usize));
            }
            offset += f.len as usize;
        }
        let nat_event = fields.iter().any(|f| f.ty == 230 && !f.enterprise);
        Template {
            nat_event,
            fixed_len: fixed.then_some(offset),
            plan: if fixed { plan } else { Vec::new() },
            fields,
            options,
            learned_ns: now_ns,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TemplateKey {
    exporter: IpAddr,
    version: u16,
    domain: u32,
    template_id: u16,
}

/// Per-packet time context.
#[derive(Clone, Copy)]
struct PacketTime {
    version: u16,
    /// v9: unix_secs; IPFIX: export time. Seconds.
    base_secs: u32,
    /// v9 only: sysUptime in ms.
    uptime_ms: u32,
}

/// Per-record values that only become times once the whole record is read.
#[derive(Default)]
struct RecordTimes {
    first: Option<u32>,
    last: Option<u32>,
    sys_init_ms: Option<u64>,
    start: Option<i64>,
    end: Option<i64>,
    observed: Option<i64>,
    nat_event: Option<u8>,
}

/// Where decoded records go.
struct Sink<'a> {
    flows: &'a mut Vec<FlowRecord>,
    nat: Option<&'a mut Vec<NatEvent>>,
}

pub struct Decoder {
    templates: HashMap<TemplateKey, Template>,
    template_max_age_ns: i64,
}

impl Decoder {
    pub fn new(template_max_age_secs: u64) -> Self {
        Decoder {
            templates: HashMap::new(),
            template_max_age_ns: template_max_age_secs as i64 * 1_000_000_000,
        }
    }

    pub fn template_count(&self) -> usize {
        self.templates.len()
    }

    /// Drop templates not refreshed within the max age.
    pub fn expire(&mut self, now_ns: i64) {
        let cutoff = now_ns - self.template_max_age_ns;
        self.templates.retain(|_, t| t.learned_ns >= cutoff);
    }

    /// Decode one UDP payload from `exporter`, appending flow records to
    /// `out`. NAT event records are counted in the stats but discarded.
    pub fn decode(
        &mut self,
        pkt: &[u8],
        exporter: IpAddr,
        recv_ns: i64,
        out: &mut Vec<FlowRecord>,
    ) -> Result<PacketStats, DecodeError> {
        self.decode_with_nat(pkt, exporter, recv_ns, out, None)
    }

    /// As `decode`, also appending NAT event records to `nat` if given.
    pub fn decode_with_nat(
        &mut self,
        pkt: &[u8],
        exporter: IpAddr,
        recv_ns: i64,
        out: &mut Vec<FlowRecord>,
        nat: Option<&mut Vec<NatEvent>>,
    ) -> Result<PacketStats, DecodeError> {
        if pkt.len() < 2 {
            return Err(DecodeError::Truncated);
        }
        let mut sink = Sink { flows: out, nat };
        match be16(pkt, 0) {
            9 => self.decode_v9(pkt, exporter, recv_ns, &mut sink),
            10 => self.decode_ipfix(pkt, exporter, recv_ns, &mut sink),
            v => Err(DecodeError::UnsupportedVersion(v)),
        }
    }

    fn decode_v9(
        &mut self,
        pkt: &[u8],
        exporter: IpAddr,
        recv_ns: i64,
        out: &mut Sink,
    ) -> Result<PacketStats, DecodeError> {
        if pkt.len() < 20 {
            return Err(DecodeError::Truncated);
        }
        let mut stats = PacketStats { version: 9, ..Default::default() };
        let time = PacketTime {
            version: 9,
            uptime_ms: be32(pkt, 4),
            base_secs: be32(pkt, 8),
        };
        let domain = be32(pkt, 16);
        let mut off = 20;
        while off + 4 <= pkt.len() {
            let set_id = be16(pkt, off);
            let set_len = be16(pkt, off + 2) as usize;
            if set_len < 4 || off + set_len > pkt.len() {
                stats.malformed = true;
                break;
            }
            let body = &pkt[off + 4..off + set_len];
            match set_id {
                0 => self.v9_templates(body, exporter, domain, recv_ns, &mut stats),
                1 => self.v9_options_templates(body, exporter, domain, recv_ns, &mut stats),
                2..=255 => {}
                tid => self.data_set(body, exporter, 9, domain, tid, time, recv_ns, &mut stats, out),
            }
            off += set_len;
        }
        Ok(stats)
    }

    fn v9_templates(&mut self, body: &[u8], exporter: IpAddr, domain: u32, now: i64, stats: &mut PacketStats) {
        let mut o = 0;
        while o + 4 <= body.len() {
            let tid = be16(body, o);
            let count = be16(body, o + 2) as usize;
            o += 4;
            if tid < 256 || o + count * 4 > body.len() {
                stats.malformed = true;
                return;
            }
            let fields = (0..count)
                .map(|i| FieldSpec {
                    ty: be16(body, o + i * 4),
                    len: be16(body, o + i * 4 + 2),
                    enterprise: false,
                })
                .collect();
            o += count * 4;
            self.insert(exporter, 9, domain, tid, Template::new(9, fields, false, now));
            stats.templates += 1;
        }
    }

    fn v9_options_templates(&mut self, body: &[u8], exporter: IpAddr, domain: u32, now: i64, stats: &mut PacketStats) {
        let mut o = 0;
        while o + 6 <= body.len() {
            let tid = be16(body, o);
            let scope_len = be16(body, o + 2) as usize;
            let option_len = be16(body, o + 4) as usize;
            o += 6;
            let n = (scope_len + option_len) / 4;
            if tid < 256 || o + n * 4 > body.len() {
                stats.malformed = true;
                return;
            }
            let fields = (0..n)
                .map(|i| FieldSpec {
                    ty: be16(body, o + i * 4),
                    len: be16(body, o + i * 4 + 2),
                    enterprise: false,
                })
                .collect();
            o += n * 4;
            self.insert(exporter, 9, domain, tid, Template::new(9, fields, true, now));
            stats.templates += 1;
        }
    }

    fn decode_ipfix(
        &mut self,
        pkt: &[u8],
        exporter: IpAddr,
        recv_ns: i64,
        out: &mut Sink,
    ) -> Result<PacketStats, DecodeError> {
        if pkt.len() < 16 {
            return Err(DecodeError::Truncated);
        }
        let mut stats = PacketStats { version: 10, ..Default::default() };
        let msg_len = (be16(pkt, 2) as usize).min(pkt.len());
        let time = PacketTime {
            version: 10,
            base_secs: be32(pkt, 4),
            uptime_ms: 0,
        };
        let domain = be32(pkt, 12);
        let mut off = 16;
        while off + 4 <= msg_len {
            let set_id = be16(pkt, off);
            let set_len = be16(pkt, off + 2) as usize;
            if set_len < 4 || off + set_len > msg_len {
                stats.malformed = true;
                break;
            }
            let body = &pkt[off + 4..off + set_len];
            match set_id {
                2 => self.ipfix_templates(body, exporter, domain, recv_ns, false, &mut stats),
                3 => self.ipfix_templates(body, exporter, domain, recv_ns, true, &mut stats),
                0..=255 => {}
                tid => self.data_set(body, exporter, 10, domain, tid, time, recv_ns, &mut stats, out),
            }
            off += set_len;
        }
        Ok(stats)
    }

    fn ipfix_templates(
        &mut self,
        body: &[u8],
        exporter: IpAddr,
        domain: u32,
        now: i64,
        options: bool,
        stats: &mut PacketStats,
    ) {
        let header = if options { 6 } else { 4 };
        let mut o = 0;
        while o + header <= body.len() {
            let tid = be16(body, o);
            let count = be16(body, o + 2) as usize;
            o += header;
            if count == 0 {
                // Template withdrawal (RFC 7011 8.1). The set ID as a
                // template ID withdraws every template of that kind.
                if tid == 2 || tid == 3 {
                    self.templates.retain(|k, t| {
                        !(k.exporter == exporter && k.version == 10 && k.domain == domain && t.options == options)
                    });
                } else {
                    self.templates.remove(&TemplateKey { exporter, version: 10, domain, template_id: tid });
                }
                continue;
            }
            if tid < 256 {
                stats.malformed = true;
                return;
            }
            let mut fields = Vec::with_capacity(count);
            for _ in 0..count {
                if o + 4 > body.len() {
                    stats.malformed = true;
                    return;
                }
                let raw = be16(body, o);
                let len = be16(body, o + 2);
                o += 4;
                let enterprise = raw & 0x8000 != 0;
                if enterprise {
                    if o + 4 > body.len() {
                        stats.malformed = true;
                        return;
                    }
                    o += 4;
                }
                fields.push(FieldSpec { ty: raw & 0x7fff, len, enterprise });
            }
            self.insert(exporter, 10, domain, tid, Template::new(10, fields, options, now));
            stats.templates += 1;
        }
    }

    fn insert(&mut self, exporter: IpAddr, version: u16, domain: u32, template_id: u16, t: Template) {
        self.templates.insert(TemplateKey { exporter, version, domain, template_id }, t);
    }

    #[allow(clippy::too_many_arguments)]
    fn data_set(
        &self,
        body: &[u8],
        exporter: IpAddr,
        version: u16,
        domain: u32,
        template_id: u16,
        time: PacketTime,
        recv_ns: i64,
        stats: &mut PacketStats,
        out: &mut Sink,
    ) {
        let Some(t) = self.templates.get(&TemplateKey { exporter, version, domain, template_id }) else {
            stats.missing_template_sets += 1;
            return;
        };
        if t.options {
            return;
        }
        let sampler = Addr::from_ip(exporter);
        let nat_template = t.nat_event;
        let mut emit = |mut r: FlowRecord, rt: &RecordTimes, stats: &mut PacketStats| {
            if nat_template {
                stats.nat_events += 1;
                if let Some(nat) = out.nat.as_deref_mut() {
                    nat.push(NatEvent {
                        time_received_ns: r.time_received_ns,
                        event_time_ns: rt.observed.or(rt.start).unwrap_or(time.base_secs as i64 * 1_000_000_000),
                        sampler_address: r.sampler_address,
                        nat_event: rt.nat_event.unwrap_or(0),
                        proto: r.proto,
                        src_addr: r.src_addr,
                        dst_addr: r.dst_addr,
                        src_port: r.src_port,
                        dst_port: r.dst_port,
                        post_nat_src_ipv4_address: r.post_nat_src_ipv4_address,
                        post_nat_dst_ipv4_address: r.post_nat_dst_ipv4_address,
                        post_napt_src_transport_port: r.post_napt_src_transport_port,
                        post_napt_dst_transport_port: r.post_napt_dst_transport_port,
                    });
                }
            } else {
                finish_times(&mut r, rt, time);
                out.flows.push(r);
                stats.records += 1;
            }
        };
        match t.fixed_len {
            Some(0) => {}
            Some(len) => {
                for rec in body.chunks_exact(len) {
                    let mut r = FlowRecord { time_received_ns: recv_ns, sampler_address: sampler, ..Default::default() };
                    let mut rt = RecordTimes::default();
                    for &(target, o, l) in &t.plan {
                        apply(&mut r, &mut rt, target, &rec[o..o + l]);
                    }
                    emit(r, &rt, stats);
                }
            }
            None => {
                let mut o = 0;
                'records: while o < body.len() {
                    let mut r = FlowRecord { time_received_ns: recv_ns, sampler_address: sampler, ..Default::default() };
                    let mut rt = RecordTimes::default();
                    for f in &t.fields {
                        let len = if f.len == VARIABLE_LENGTH {
                            let Some(&l) = body.get(o) else { break 'records };
                            o += 1;
                            if l == 255 {
                                if o + 2 > body.len() {
                                    break 'records;
                                }
                                let l = be16(body, o) as usize;
                                o += 2;
                                l
                            } else {
                                l as usize
                            }
                        } else {
                            f.len as usize
                        };
                        if o + len > body.len() {
                            break 'records; // padding or a truncated record
                        }
                        if let Some(target) = target_for(version, f.ty, f.enterprise) {
                            apply(&mut r, &mut rt, target, &body[o..o + len]);
                        }
                        o += len;
                    }
                    emit(r, &rt, stats);
                }
            }
        }
    }
}

fn apply(r: &mut FlowRecord, rt: &mut RecordTimes, target: Target, v: &[u8]) {
    match target {
        Target::Bytes => r.bytes = uint(v).min(i64::MAX as u64) as i64,
        Target::Packets => r.packets = uint(v).min(i64::MAX as u64) as i64,
        Target::Proto => r.proto = uint(v) as u8,
        // IPFIX tcpControlBits may be 2 bytes; the classic flags are the low 8.
        Target::TcpFlags => r.tcp_flags = (uint(v) & 0xff) as u8,
        Target::SrcPort => r.src_port = uint(v) as u16,
        Target::DstPort => r.dst_port = uint(v) as u16,
        Target::SrcAddr => r.src_addr = Addr::from_slice(v),
        Target::DstAddr => r.dst_addr = Addr::from_slice(v),
        Target::InIf => r.in_if = uint(v) as u32,
        Target::OutIf => r.out_if = uint(v) as u32,
        Target::LastSwitched => rt.last = Some(uint(v) as u32),
        Target::FirstSwitched => rt.first = Some(uint(v) as u32),
        Target::NatSrc => r.post_nat_src_ipv4_address = v.try_into().ok(),
        Target::NatDst => r.post_nat_dst_ipv4_address = v.try_into().ok(),
        Target::NaptSrcPort => r.post_napt_src_transport_port = uint(v) as u16,
        Target::NaptDstPort => r.post_napt_dst_transport_port = uint(v) as u16,
        Target::StartSeconds => rt.start = Some(uint(v) as i64 * 1_000_000_000),
        Target::EndSeconds => rt.end = Some(uint(v) as i64 * 1_000_000_000),
        Target::StartMillis => rt.start = Some(uint(v) as i64 * 1_000_000),
        Target::EndMillis => rt.end = Some(uint(v) as i64 * 1_000_000),
        Target::StartNtp => rt.start = ntp_to_ns(v),
        Target::EndNtp => rt.end = ntp_to_ns(v),
        // Deltas are relative to export time; resolved in finish_times.
        Target::StartDeltaMicros => rt.start = Some(-(uint(v) as i64) * 1_000 - 1),
        Target::EndDeltaMicros => rt.end = Some(-(uint(v) as i64) * 1_000 - 1),
        Target::SysInitMillis => rt.sys_init_ms = Some(uint(v)),
        Target::ObsSeconds => rt.observed = Some(uint(v) as i64 * 1_000_000_000),
        Target::ObsMillis => rt.observed = Some(uint(v) as i64 * 1_000_000),
        Target::ObsNtp => rt.observed = ntp_to_ns(v),
        Target::NatEventCode => rt.nat_event = Some(uint(v) as u8),
    }
}

fn finish_times(r: &mut FlowRecord, rt: &RecordTimes, time: PacketTime) {
    let base_ns = time.base_secs as i64 * 1_000_000_000;
    let resolve = |explicit: Option<i64>, uptime_rel: Option<u32>| -> i64 {
        if let Some(v) = explicit {
            // Negative values encode a delta (see apply): base - delta.
            return if v < 0 { base_ns + v + 1 } else { v };
        }
        match (time.version, uptime_rel) {
            (9, Some(ms)) => base_ns + (ms.wrapping_sub(time.uptime_ms) as i32 as i64) * 1_000_000,
            (10, Some(ms)) => match rt.sys_init_ms {
                Some(init) => (init as i64 + ms as i64) * 1_000_000,
                None => base_ns,
            },
            _ => base_ns,
        }
    };
    r.time_flow_start_ns = resolve(rt.start, rt.first);
    r.time_flow_end_ns = resolve(rt.end, rt.last);
}

fn ntp_to_ns(v: &[u8]) -> Option<i64> {
    if v.len() != 8 {
        return None;
    }
    let secs = be32(v, 0) as i64 - NTP_UNIX_OFFSET_SECS;
    let frac = be32(v, 4) as i64;
    Some(secs * 1_000_000_000 + ((frac * 1_000_000_000) >> 32))
}

/// Big-endian unsigned integer of 1-8 bytes (longer values keep the low 8).
fn uint(v: &[u8]) -> u64 {
    let v = if v.len() > 8 { &v[v.len() - 8..] } else { v };
    v.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64)
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const EXPORTER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    fn push16(v: &mut Vec<u8>, x: u16) {
        v.extend_from_slice(&x.to_be_bytes());
    }
    fn push32(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_be_bytes());
    }

    /// The IPv4 template MikroTik RouterOS 7 sends (as captured from a production exporter).
    const MT_V4: [(u16, u16); 26] = [
        (21, 4), (22, 4), (2, 8), (1, 8), (10, 4), (14, 4), (8, 4), (12, 4), (4, 1), (5, 1),
        (7, 2), (11, 2), (15, 4), (13, 1), (9, 1), (6, 1), (34, 4), (35, 1), (80, 6), (56, 6),
        (57, 6), (81, 6), (225, 4), (226, 4), (227, 2), (228, 2),
    ];

    fn v9_packet(uptime: u32, unix_secs: u32, sets: &[Vec<u8>]) -> Vec<u8> {
        let mut p = Vec::new();
        push16(&mut p, 9);
        push16(&mut p, sets.len() as u16);
        push32(&mut p, uptime);
        push32(&mut p, unix_secs);
        push32(&mut p, 1);
        push32(&mut p, 0);
        for s in sets {
            p.extend_from_slice(s);
        }
        p
    }

    fn set(id: u16, body: &[u8]) -> Vec<u8> {
        let mut s = Vec::new();
        push16(&mut s, id);
        push16(&mut s, (body.len() + 4) as u16);
        s.extend_from_slice(body);
        s
    }

    fn v9_template(tid: u16, fields: &[(u16, u16)]) -> Vec<u8> {
        let mut b = Vec::new();
        push16(&mut b, tid);
        push16(&mut b, fields.len() as u16);
        for &(t, l) in fields {
            push16(&mut b, t);
            push16(&mut b, l);
        }
        set(0, &b)
    }

    /// One MikroTik-style IPv4 record.
    fn mt_v4_record(first: u32, last: u32, bytes: u64, packets: u64, sport: u16, dport: u16) -> Vec<u8> {
        let mut r = Vec::new();
        push32(&mut r, last);
        push32(&mut r, first);
        r.extend_from_slice(&packets.to_be_bytes());
        r.extend_from_slice(&bytes.to_be_bytes());
        push32(&mut r, 7); // in_if
        push32(&mut r, 9); // out_if
        r.extend_from_slice(&[10, 1, 2, 3]); // src
        r.extend_from_slice(&[198, 51, 100, 157]); // dst
        r.push(17); // proto
        r.push(0); // tos
        push16(&mut r, sport);
        push16(&mut r, dport);
        r.extend_from_slice(&[0; 4]); // next hop
        r.push(0);
        r.push(0);
        r.push(0x12); // tcp flags (ignored for UDP downstream, kept here)
        r.extend_from_slice(&[0; 4]);
        r.push(0);
        r.extend_from_slice(&[0; 24]); // 4 MACs
        r.extend_from_slice(&[203, 0, 113, 198]); // nat src
        r.extend_from_slice(&[198, 51, 100, 157]); // nat dst
        push16(&mut r, 40000);
        push16(&mut r, 27015);
        assert_eq!(r.len(), 94);
        r
    }

    #[test]
    fn mikrotik_v9_ipv4_record() {
        let uptime = 1_000_000; // ms
        let unix = 1_797_000_000;
        let mut data = mt_v4_record(990_000, 999_500, 900_000_000, 1_500_000, 51234, 27015);
        data.extend_from_slice(&[0, 0]); // padding
        let pkt = v9_packet(uptime, unix, &[v9_template(256, &MT_V4), set(256, &data)]);

        let mut d = Decoder::new(1800);
        let mut out = Vec::new();
        let st = d.decode(&pkt, EXPORTER, 42, &mut out).unwrap();
        assert_eq!(st.records, 1);
        assert_eq!(st.templates, 1);
        assert!(!st.malformed);
        let r = out[0];
        assert_eq!(r.time_received_ns, 42);
        assert_eq!(r.time_flow_start_ns, unix as i64 * 1_000_000_000 - 10_000 * 1_000_000);
        assert_eq!(r.time_flow_end_ns, unix as i64 * 1_000_000_000 - 500 * 1_000_000);
        assert_eq!(r.bytes, 900_000_000);
        assert_eq!(r.packets, 1_500_000);
        assert_eq!(r.src_addr.as_slice(), &[10, 1, 2, 3]);
        assert_eq!(r.dst_addr.as_slice(), &[198, 51, 100, 157]);
        assert_eq!(r.sampler_address.as_slice(), &[192, 0, 2, 1]);
        assert_eq!((r.proto, r.src_port, r.dst_port), (17, 51234, 27015));
        assert_eq!((r.in_if, r.out_if, r.tcp_flags), (7, 9, 0x12));
        assert_eq!(r.post_nat_src_ipv4_address, Some([203, 0, 113, 198]));
        assert_eq!(r.post_nat_dst_ipv4_address, Some([198, 51, 100, 157]));
        assert_eq!((r.post_napt_src_transport_port, r.post_napt_dst_transport_port), (40000, 27015));
    }

    #[test]
    fn uptime_wrap_is_handled() {
        // Flow started 1 s before the router's 32-bit ms uptime wrapped.
        let first = u32::MAX - 999;
        let uptime = 500;
        let pkt = v9_packet(uptime, 1_797_000_000, &[
            v9_template(256, &MT_V4),
            set(256, &mt_v4_record(first, uptime, 1, 1, 1, 1)),
        ]);
        let mut d = Decoder::new(1800);
        let mut out = Vec::new();
        d.decode(&pkt, EXPORTER, 0, &mut out).unwrap();
        assert_eq!(out[0].time_flow_start_ns, 1_797_000_000i64 * 1_000_000_000 - 1_500 * 1_000_000);
    }

    #[test]
    fn data_before_template_is_counted_not_decoded() {
        let pkt = v9_packet(1, 1, &[set(256, &mt_v4_record(0, 0, 1, 1, 1, 1))]);
        let mut d = Decoder::new(1800);
        let mut out = Vec::new();
        let st = d.decode(&pkt, EXPORTER, 0, &mut out).unwrap();
        assert_eq!((st.records, st.missing_template_sets), (0, 1));
        assert!(out.is_empty());
    }

    #[test]
    fn templates_are_per_exporter() {
        let mut d = Decoder::new(1800);
        let mut out = Vec::new();
        d.decode(&v9_packet(1, 1, &[v9_template(256, &MT_V4)]), EXPORTER, 0, &mut out).unwrap();
        let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let st = d
            .decode(&v9_packet(1, 1, &[set(256, &mt_v4_record(0, 0, 1, 1, 1, 1))]), other, 0, &mut out)
            .unwrap();
        assert_eq!(st.missing_template_sets, 1);
    }

    #[test]
    fn template_expiry() {
        let mut d = Decoder::new(60);
        let mut out = Vec::new();
        d.decode(&v9_packet(1, 1, &[v9_template(256, &MT_V4)]), EXPORTER, 0, &mut out).unwrap();
        d.expire(59 * 1_000_000_000);
        assert_eq!(d.template_count(), 1);
        d.expire(61 * 1_000_000_000);
        assert_eq!(d.template_count(), 0);
    }

    #[test]
    fn options_template_data_is_skipped() {
        let mut ot = Vec::new();
        push16(&mut ot, 300);
        push16(&mut ot, 4); // scope: one field
        push16(&mut ot, 4); // options: one field
        push16(&mut ot, 1);
        push16(&mut ot, 4);
        push16(&mut ot, 34);
        push16(&mut ot, 4);
        let pkt = v9_packet(1, 1, &[set(1, &ot), set(300, &[0, 0, 0, 1, 0, 0, 0, 1])]);
        let mut d = Decoder::new(1800);
        let mut out = Vec::new();
        let st = d.decode(&pkt, EXPORTER, 0, &mut out).unwrap();
        assert_eq!((st.records, st.templates, st.missing_template_sets), (0, 1, 0));
        assert!(!st.malformed);
    }

    #[test]
    fn malformed_set_length_stops_packet() {
        let mut pkt = v9_packet(1, 1, &[v9_template(256, &MT_V4)]);
        pkt.extend_from_slice(&[1, 0, 0xff, 0xff]); // set claiming 65535 bytes
        let mut d = Decoder::new(1800);
        let st = d.decode(&pkt, EXPORTER, 0, &mut Vec::new()).unwrap();
        assert!(st.malformed);
        assert_eq!(st.templates, 1);
    }

    #[test]
    fn rejects_other_versions() {
        let mut d = Decoder::new(1800);
        assert_eq!(d.decode(&[0, 5, 0, 0], EXPORTER, 0, &mut Vec::new()), Err(DecodeError::UnsupportedVersion(5)));
        assert_eq!(d.decode(&[0, 9, 0, 0], EXPORTER, 0, &mut Vec::new()), Err(DecodeError::Truncated));
    }

    fn ipfix_packet(export: u32, sets: &[Vec<u8>]) -> Vec<u8> {
        let body: usize = sets.iter().map(|s| s.len()).sum();
        let mut p = Vec::new();
        push16(&mut p, 10);
        push16(&mut p, (16 + body) as u16);
        push32(&mut p, export);
        push32(&mut p, 1);
        push32(&mut p, 0);
        for s in sets {
            p.extend_from_slice(s);
        }
        p
    }

    #[test]
    fn ipfix_ipv6_with_sysinit_and_variable_field() {
        // src6, dst6, proto, sport, dport, bytes, packets, first(22), last(21),
        // systemInitTimeMilliseconds(160), an enterprise field, and a
        // variable-length field (applicationName, 96).
        let mut t = Vec::new();
        push16(&mut t, 400);
        push16(&mut t, 12);
        for &(ty, len) in &[(27u16, 16u16), (28, 16), (4, 1), (7, 2), (11, 2), (1, 8), (2, 8), (22, 4), (21, 4), (160, 8)] {
            push16(&mut t, ty);
            push16(&mut t, len);
        }
        push16(&mut t, 0x8000 | 5);
        push16(&mut t, 2);
        push32(&mut t, 14988); // MikroTik PEN
        push16(&mut t, 96);
        push16(&mut t, 65535);

        let mut r = Vec::new();
        let src: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        r.extend_from_slice(&src);
        r.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        r.push(6);
        push16(&mut r, 443);
        push16(&mut r, 55555);
        r.extend_from_slice(&1500u64.to_be_bytes());
        r.extend_from_slice(&3u64.to_be_bytes());
        push32(&mut r, 1_000); // first, ms since init
        push32(&mut r, 3_000); // last
        r.extend_from_slice(&1_797_000_000_000u64.to_be_bytes()); // init, ms since epoch
        push16(&mut r, 0xbeef); // enterprise field
        r.push(3);
        r.extend_from_slice(b"dns");
        let mut data = r.clone();
        data.extend_from_slice(&r);
        data.extend_from_slice(&[0, 0, 0]); // padding

        let pkt = ipfix_packet(1_797_000_100, &[set(2, &t), set(400, &data)]);
        let mut d = Decoder::new(1800);
        let mut out = Vec::new();
        let st = d.decode(&pkt, EXPORTER, 0, &mut out).unwrap();
        assert_eq!((st.version, st.records, st.templates), (10, 2, 1));
        let r = out[0];
        assert_eq!(r.src_addr.as_slice(), &src);
        assert_eq!((r.proto, r.src_port, r.dst_port, r.bytes, r.packets), (6, 443, 55555, 1500, 3));
        assert_eq!(r.time_flow_start_ns, (1_797_000_000_000i64 + 1_000) * 1_000_000);
        assert_eq!(r.time_flow_end_ns, (1_797_000_000_000i64 + 3_000) * 1_000_000);
        assert_eq!(r.post_nat_src_ipv4_address, None);
    }

    #[test]
    fn ipfix_absolute_and_delta_times_and_withdrawal() {
        let mut t = Vec::new();
        push16(&mut t, 500);
        push16(&mut t, 4);
        for &(ty, len) in &[(8u16, 4u16), (12, 4), (152, 8), (159, 4)] {
            push16(&mut t, ty);
            push16(&mut t, len);
        }
        let mut r = Vec::new();
        r.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        r.extend_from_slice(&1_797_000_000_123u64.to_be_bytes());
        push32(&mut r, 2_000_000); // end = export - 2 s
        let pkt = ipfix_packet(1_797_000_010, &[set(2, &t), set(500, &r)]);
        let mut d = Decoder::new(1800);
        let mut out = Vec::new();
        d.decode(&pkt, EXPORTER, 0, &mut out).unwrap();
        assert_eq!(out[0].time_flow_start_ns, 1_797_000_000_123 * 1_000_000);
        assert_eq!(out[0].time_flow_end_ns, 1_797_000_008 * 1_000_000_000);

        // Withdraw all templates, then the same data is unknown.
        let mut w = Vec::new();
        push16(&mut w, 2);
        push16(&mut w, 0);
        d.decode(&ipfix_packet(1, &[set(2, &w)]), EXPORTER, 0, &mut out).unwrap();
        let st = d.decode(&ipfix_packet(1, &[set(500, &r)]), EXPORTER, 0, &mut out).unwrap();
        assert_eq!(st.missing_template_sets, 1);
    }

    #[test]
    fn nat_event_records_are_counted_not_emitted() {
        // The RouterOS 7 "Log NAT Events" template.
        let mut t = Vec::new();
        push16(&mut t, 260);
        push16(&mut t, 11);
        for &(ty, len) in &[(323u16, 8u16), (4, 1), (8, 4), (12, 4), (7, 2), (11, 2), (225, 4), (226, 4), (227, 2), (228, 2), (230, 1)] {
            push16(&mut t, ty);
            push16(&mut t, len);
        }
        let mut rec = Vec::new();
        rec.extend_from_slice(&1_797_000_000_123u64.to_be_bytes()); // observation ms
        rec.push(6);
        rec.extend_from_slice(&[10, 1, 2, 3, 198, 51, 100, 7]);
        push16(&mut rec, 51515);
        push16(&mut rec, 443);
        rec.extend_from_slice(&[203, 0, 113, 198, 198, 51, 100, 7]);
        push16(&mut rec, 40000);
        push16(&mut rec, 443);
        rec.push(1); // NAT44 session create
        assert_eq!(rec.len(), 34);
        let mut data = Vec::new();
        for _ in 0..3 {
            data.extend_from_slice(&rec);
        }
        data.extend_from_slice(&[0, 0]);
        let pkt = ipfix_packet(1_797_000_001, &[set(2, &t), set(260, &data)]);
        let mut d = Decoder::new(1800);
        let mut out = Vec::new();
        let st = d.decode(&pkt, EXPORTER, 0, &mut out).unwrap();
        assert_eq!((st.records, st.nat_events, st.templates), (0, 3, 1));
        assert!(out.is_empty());

        let mut nat = Vec::new();
        let st = d.decode_with_nat(&pkt, EXPORTER, 5, &mut out, Some(&mut nat)).unwrap();
        assert_eq!((st.records, st.nat_events), (0, 3));
        assert!(out.is_empty());
        assert_eq!(nat.len(), 3);
        let e = nat[0];
        assert_eq!((e.time_received_ns, e.event_time_ns, e.nat_event, e.proto), (5, 1_797_000_000_123 * 1_000_000, 1, 6));
        assert_eq!((e.src_addr.as_slice(), e.src_port, e.dst_port), (&[10u8, 1, 2, 3][..], 51515, 443));
        assert_eq!((e.post_nat_src_ipv4_address, e.post_napt_src_transport_port), (Some([203, 0, 113, 198]), 40000));
    }

    #[test]
    fn ntp_conversion() {
        let mut v = Vec::new();
        push32(&mut v, (1_797_000_000 + NTP_UNIX_OFFSET_SECS) as u32);
        push32(&mut v, 1 << 31); // .5 s
        assert_eq!(ntp_to_ns(&v), Some(1_797_000_000_500_000_000));
    }
}
