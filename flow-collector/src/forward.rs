//! Raw-datagram forwarding to other collectors, before decoding, so their
//! feed doesn't depend on this collector's decoder. One thread and bounded
//! queue per target; a full queue drops (and counts) rather than blocking.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crossbeam_channel::{bounded, Sender, TrySendError};
use socket2::{Domain, Protocol, Socket, Type};

use crate::state::{ForwardMode, ForwardTarget};

pub struct Forwarder {
    pub target: ForwardTarget,
    tx: Sender<(SocketAddr, Arc<[u8]>)>,
    pub sent: Arc<AtomicU64>,
    pub dropped: Arc<AtomicU64>,
    pub errors: Arc<AtomicU64>,
}

enum Out {
    Relay(UdpSocket),
    Spoof(Socket),
}

impl Forwarder {
    pub fn start(target: ForwardTarget, queue: usize) -> std::io::Result<Forwarder> {
        let out = match target.mode {
            ForwardMode::Relay => {
                let bind: SocketAddr = if target.addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().unwrap();
                Out::Relay(UdpSocket::bind(bind)?)
            }
            ForwardMode::Spoof => {
                if !target.addr.is_ipv4() {
                    return Err(std::io::Error::other("spoof mode supports IPv4 targets only"));
                }
                // IPPROTO_RAW implies IP_HDRINCL; the kernel fills in the
                // IP checksum, ID and total length.
                Out::Spoof(Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(255)))?)
            }
        };
        let (tx, rx) = bounded::<(SocketAddr, Arc<[u8]>)>(queue);
        let (sent, dropped, errors) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let (s, e, dst) = (sent.clone(), errors.clone(), target.addr);
        std::thread::Builder::new().name(format!("fwd-{dst}")).spawn(move || {
            let mut buf = Vec::with_capacity(65535);
            for (src, data) in rx {
                let ok = match &out {
                    Out::Relay(sock) => sock.send_to(&data, dst).is_ok(),
                    Out::Spoof(sock) => match (src, dst) {
                        (SocketAddr::V4(s4), SocketAddr::V4(d4)) => {
                            build_ipv4_udp(&mut buf, *s4.ip(), s4.port(), *d4.ip(), d4.port(), &data);
                            sock.send_to(&buf, &SocketAddr::V4(d4).into()).is_ok()
                        }
                        _ => false,
                    },
                };
                if ok { &s } else { &e }.fetch_add(1, Ordering::Relaxed);
            }
        })?;
        Ok(Forwarder { target, tx, sent, dropped, errors })
    }

    /// Queue a datagram from `src` for this target, if the target wants it.
    pub fn offer(&self, src: SocketAddr, data: &Arc<[u8]>) {
        if !self.target.exporters.is_empty() && !self.target.exporters.contains(&canonical(src.ip())) {
            return;
        }
        if let Err(TrySendError::Full(_)) = self.tx.try_send((src, data.clone())) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// IPv4 + UDP header (UDP checksum 0 = none, allowed for IPv4) + payload.
fn build_ipv4_udp(buf: &mut Vec<u8>, src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, payload: &[u8]) {
    let total = 20 + 8 + payload.len();
    buf.clear();
    buf.extend_from_slice(&[0x45, 0]);
    buf.extend_from_slice(&(total as u16).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]); // id, DF, ttl 64, UDP, checksum
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    let csum = checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&csum.to_be_bytes());
    buf.extend_from_slice(&sport.to_be_bytes());
    buf.extend_from_slice(&dport.to_be_bytes());
    buf.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    buf.extend_from_slice(&[0, 0]);
    buf.extend_from_slice(payload);
}

fn checksum(h: &[u8]) -> u16 {
    let mut sum: u32 = h.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_header_checksum_verifies() {
        let mut buf = Vec::new();
        build_ipv4_udp(&mut buf, Ipv4Addr::new(192, 0, 2, 249), 2055, Ipv4Addr::new(192, 0, 2, 10), 8894, b"abc");
        assert_eq!(buf.len(), 31);
        assert_eq!(checksum(&buf[..20]), 0);
        assert_eq!(&buf[12..16], &[192, 0, 2, 249]);
        assert_eq!(u16::from_be_bytes([buf[24], buf[25]]), 11);
    }

    #[test]
    fn relay_delivers_and_filters_by_exporter() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let target = ForwardTarget {
            addr: rx.local_addr().unwrap(),
            mode: ForwardMode::Relay,
            exporters: vec!["10.0.255.1".parse().unwrap()],
        };
        let f = Forwarder::start(target, 16).unwrap();
        let data: Arc<[u8]> = Arc::from(&b"netflow"[..]);
        f.offer("10.0.255.2:2055".parse().unwrap(), &data); // filtered out
        f.offer("10.0.255.1:2055".parse().unwrap(), &data);
        let mut buf = [0u8; 64];
        let (n, _) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"netflow");
        assert!(rx.recv_from(&mut buf).is_err(), "only one datagram expected");
    }
}
