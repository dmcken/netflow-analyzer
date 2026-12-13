//! The decoded, owned flow record every output consumes.

use std::net::IpAddr;

/// An IPv4 (4 bytes) or IPv6 (16 bytes) address stored inline, so a record
/// needs no heap allocation. `len == 0` means "absent".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Addr {
    pub len: u8,
    pub bytes: [u8; 16],
}

impl Addr {
    pub fn from_slice(s: &[u8]) -> Self {
        let mut a = Addr::default();
        if s.len() == 4 || s.len() == 16 {
            a.len = s.len() as u8;
            a.bytes[..s.len()].copy_from_slice(s);
        }
        a
    }

    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::from_slice(&v4.octets()),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::from_slice(&v4.octets()),
                None => Self::from_slice(&v6.octets()),
            },
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    pub fn is_set(&self) -> bool {
        self.len != 0
    }

    pub fn to_ip(&self) -> Option<IpAddr> {
        match self.len {
            4 => Some(IpAddr::from(<[u8; 4]>::try_from(&self.bytes[..4]).ok()?)),
            16 => Some(IpAddr::from(self.bytes)),
            _ => None,
        }
    }
}

/// One flow record, in the shape of the Parquet archive's schema.
///
/// Conventions match what goflow2 + pq-consumer produced, so archived data
/// stays comparable across the cutover:
/// - times are Unix epoch nanoseconds (start/end at millisecond precision);
/// - a port of 0 means "absent" and is archived as NULL;
/// - the NAT fields are `None` when the template doesn't carry them (on this
///   network: every IPv6 flow), and the exported value otherwise.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowRecord {
    pub time_received_ns: i64,
    pub time_flow_start_ns: i64,
    pub time_flow_end_ns: i64,
    pub sampler_address: Addr,
    pub src_addr: Addr,
    pub dst_addr: Addr,
    pub bytes: i64,
    pub packets: i64,
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub in_if: u32,
    pub out_if: u32,
    pub tcp_flags: u8,
    pub post_nat_src_ipv4_address: Option<[u8; 4]>,
    pub post_nat_dst_ipv4_address: Option<[u8; 4]>,
    pub post_napt_src_transport_port: u16,
    pub post_napt_dst_transport_port: u16,
}

/// One NAT event (IPFIX natEvent, IE 230), e.g. a CGNAT session being
/// created or deleted. RouterOS "Log NAT Events" sends these to IPFIX
/// targets only. Together they record exactly which private address and
/// port held a public address and port, and when.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NatEvent {
    pub time_received_ns: i64,
    /// observationTime* from the record; the export time if absent.
    pub event_time_ns: i64,
    pub sampler_address: Addr,
    /// natEvent code as sent (RFC 8158: 1 = NAT44 session create,
    /// 2 = NAT44 session delete; other codes are stored as-is).
    pub nat_event: u8,
    pub proto: u8,
    pub src_addr: Addr,
    pub dst_addr: Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub post_nat_src_ipv4_address: Option<[u8; 4]>,
    pub post_nat_dst_ipv4_address: Option<[u8; 4]>,
    pub post_napt_src_transport_port: u16,
    pub post_napt_dst_transport_port: u16,
}
