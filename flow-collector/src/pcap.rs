//! Minimal pcap reader for replaying captured NetFlow exports (tests,
//! parity checks). Classic pcap only (not pcapng); link types Ethernet
//! (incl. 802.1Q), Linux cooked v1/v2 and raw IP. IP fragments are skipped.

use std::io::{self, Read};
use std::net::IpAddr;

pub struct UdpDatagram {
    pub ts_ns: i64,
    pub src: IpAddr,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

pub struct PcapReader<R: Read> {
    r: R,
    big_endian: bool,
    nanos: bool,
    linktype: u32,
    pub skipped: u64,
}

impl<R: Read> PcapReader<R> {
    pub fn new(mut r: R) -> io::Result<Self> {
        let mut h = [0u8; 24];
        r.read_exact(&mut h)?;
        let (big_endian, nanos) = match h[..4] {
            [0xd4, 0xc3, 0xb2, 0xa1] => (false, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (false, true),
            [0xa1, 0xb2, 0xc3, 0xd4] => (true, false),
            [0xa1, 0xb2, 0x3c, 0x4d] => (true, true),
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "not a classic pcap file")),
        };
        let mut s = PcapReader { r, big_endian, nanos, linktype: 0, skipped: 0 };
        s.linktype = s.u32(&h[20..24]);
        Ok(s)
    }

    fn u32(&self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.big_endian { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) }
    }

    /// Next UDP datagram, skipping anything else. None at end of file.
    pub fn next_udp(&mut self) -> io::Result<Option<UdpDatagram>> {
        loop {
            let mut h = [0u8; 16];
            match self.r.read_exact(&mut h) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            }
            let secs = self.u32(&h[0..4]) as i64;
            let frac = self.u32(&h[4..8]) as i64;
            let incl = self.u32(&h[8..12]) as usize;
            let mut data = vec![0u8; incl];
            self.r.read_exact(&mut data)?;
            let ts_ns = secs * 1_000_000_000 + if self.nanos { frac } else { frac * 1000 };
            match parse_udp(self.linktype, &data) {
                Some((src, dst_port, payload)) => {
                    return Ok(Some(UdpDatagram { ts_ns, src, dst_port, payload: payload.to_vec() }))
                }
                None => self.skipped += 1,
            }
        }
    }
}

fn parse_udp(linktype: u32, d: &[u8]) -> Option<(IpAddr, u16, &[u8])> {
    let (mut ethertype, mut off) = match linktype {
        1 => (u16::from_be_bytes([*d.get(12)?, *d.get(13)?]), 14),
        113 => (u16::from_be_bytes([*d.get(14)?, *d.get(15)?]), 16),
        276 => (u16::from_be_bytes([*d.first()?, *d.get(1)?]), 20),
        12 | 101 => (if d.first()? >> 4 == 6 { 0x86dd } else { 0x0800 }, 0),
        _ => return None,
    };
    while ethertype == 0x8100 || ethertype == 0x88a8 {
        ethertype = u16::from_be_bytes([*d.get(off + 2)?, *d.get(off + 3)?]);
        off += 4;
    }
    let ip = d.get(off..)?;
    let (src, l4) = match ethertype {
        0x0800 => {
            let ihl = (*ip.first()? & 0x0f) as usize * 4;
            let frag = u16::from_be_bytes([*ip.get(6)?, *ip.get(7)?]);
            if *ip.get(9)? != 17 || frag & 0x3fff != 0 {
                return None;
            }
            (IpAddr::from(<[u8; 4]>::try_from(ip.get(12..16)?).ok()?), ip.get(ihl..)?)
        }
        0x86dd => {
            if *ip.get(6)? != 17 {
                return None;
            }
            (IpAddr::from(<[u8; 16]>::try_from(ip.get(8..24)?).ok()?), ip.get(40..)?)
        }
        _ => return None,
    };
    let dst_port = u16::from_be_bytes([*l4.get(2)?, *l4.get(3)?]);
    let udp_len = u16::from_be_bytes([*l4.get(4)?, *l4.get(5)?]) as usize;
    let payload = l4.get(8..udp_len.max(8).min(l4.len()))?;
    Some((src, dst_port, payload))
}
