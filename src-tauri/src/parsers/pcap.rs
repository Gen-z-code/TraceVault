//! Offline PCAP / PCAPNG analysis of imported capture files only.
//!
//! A small, fully bounds-checked parser: every length field is validated
//! before use, records over `MAX_PACKET_LEN` stop parsing, and the packet
//! count is capped. No live capture, decryption or credential extraction.

use crate::error::{AppError, AppResult};
use crate::security::limits;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Serialize, Default)]
pub struct Conversation {
    pub protocol: String,
    pub a_ip: String,
    pub a_port: Option<u16>,
    pub b_ip: String,
    pub b_port: Option<u16>,
    pub packets: u64,
    pub bytes: u64,
    pub first_ts: Option<String>,
    pub last_ts: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsObservation {
    pub ts: Option<String>,
    pub src_ip: String,
    pub dst_ip: String,
    pub kind: String, // query | answer
    pub name: String,
    pub qtype: String,
    pub answer: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CaptureSummary {
    pub format: String,
    pub version: String,
    pub link_types: Vec<String>,
    pub snaplen: u32,
    pub packet_count: u64,
    pub total_bytes: u64,
    pub captured_bytes: u64,
    pub first_ts: Option<String>,
    pub last_ts: Option<String>,
    pub duration_seconds: f64,
    pub truncated: bool,
    pub malformed: u64,
    pub undecoded: u64,
    pub protocols: BTreeMap<String, u64>,
    pub top_src: Vec<(String, u64, u64)>,
    pub top_dst: Vec<(String, u64, u64)>,
    pub top_dst_ports: Vec<(String, u64)>,
    pub size_histogram: Vec<(String, u64)>,
    pub size_min: u64,
    pub size_max: u64,
    pub size_avg: f64,
    pub per_minute: Vec<(String, u64)>,
    pub conversations: Vec<Conversation>,
    pub conversation_count: usize,
    pub dns: Vec<DnsObservation>,
    pub dns_truncated: bool,
    pub notes: Vec<String>,
}

const SIZE_BUCKETS: &[(u64, &str)] = &[(64, "0-64"), (128, "65-128"), (256, "129-256"), (512, "257-512"), (1024, "513-1024"), (1518, "1025-1518"), (u64::MAX, "1519+")];
/// Conversation key: (protocol, address A, port A, address B, port B), endpoints ordered so the key is direction-independent.
type ConvKey = (String, String, Option<u16>, String, Option<u16>);
const MAX_DNS: usize = 20_000;
const MAX_CONV_STORED: usize = 5_000;

struct Agg {
    s: CaptureSummary,
    src: HashMap<String, (u64, u64)>,
    dst: HashMap<String, (u64, u64)>,
    ports: HashMap<String, u64>,
    sizes: [u64; 7],
    minutes: BTreeMap<String, u64>,
    convs: HashMap<ConvKey, Conversation>,
    size_sum: u64,
}

fn ts_string(secs: i64, nanos: u32) -> Option<String> {
    chrono::DateTime::from_timestamp(secs, nanos).map(|d| crate::forensics::timefmt::to_rfc3339(&d))
}

fn be16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|x| u16::from_be_bytes([x[0], x[1]]))
}

impl Agg {
    fn new() -> Self {
        Agg { s: CaptureSummary { size_min: u64::MAX, ..Default::default() }, src: HashMap::new(), dst: HashMap::new(), ports: HashMap::new(), sizes: [0; 7], minutes: BTreeMap::new(), convs: HashMap::new(), size_sum: 0 }
    }

    fn proto(&mut self, p: &str) {
        *self.s.protocols.entry(p.into()).or_default() += 1;
    }

    fn packet(&mut self, link: u16, data: &[u8], orig_len: u32, ts: Option<String>) {
        self.s.packet_count += 1;
        self.s.total_bytes += orig_len as u64;
        self.s.captured_bytes += data.len() as u64;
        let len = orig_len as u64;
        self.size_sum += len;
        self.s.size_min = self.s.size_min.min(len);
        self.s.size_max = self.s.size_max.max(len);
        let bi = SIZE_BUCKETS.iter().position(|(m, _)| len <= *m).unwrap_or(6);
        self.sizes[bi] += 1;
        if let Some(t) = &ts {
            if self.s.first_ts.as_ref().is_none_or(|f| t < f) {
                self.s.first_ts = Some(t.clone());
            }
            if self.s.last_ts.as_ref().is_none_or(|l| t > l) {
                self.s.last_ts = Some(t.clone());
            }
            if self.minutes.len() < 10_000 || self.minutes.contains_key(&t[..16]) {
                *self.minutes.entry(t[..16].to_string()).or_default() += 1;
            }
        }
        // Link layer → network layer
        let (ethertype, payload): (u16, &[u8]) = match link {
            1 => {
                // Ethernet, with up to two VLAN tags.
                let Some(mut et) = be16(data, 12) else { return self.bad() };
                let mut off = 14;
                for _ in 0..2 {
                    if et == 0x8100 || et == 0x88a8 {
                        let Some(n) = be16(data, off + 2) else { return self.bad() };
                        et = n;
                        off += 4;
                    }
                }
                self.proto("Ethernet");
                (et, data.get(off..).unwrap_or(&[]))
            }
            101 | 12 | 14 | 228 | 229 => match data.first().map(|b| b >> 4) {
                Some(4) => (0x0800, data),
                Some(6) => (0x86dd, data),
                _ => return self.undecoded(),
            },
            113 => match be16(data, 14) {
                Some(et) => (et, data.get(16..).unwrap_or(&[])),
                None => return self.bad(),
            },
            276 => match be16(data, 0) {
                Some(et) => (et, data.get(20..).unwrap_or(&[])),
                None => return self.bad(),
            },
            0 => {
                // BSD loopback: 4-byte address family in host order.
                let Some(f) = data.get(0..4) else { return self.bad() };
                let fam = u32::from_le_bytes([f[0], f[1], f[2], f[3]]).min(u32::from_be_bytes([f[0], f[1], f[2], f[3]]));
                match fam {
                    2 => (0x0800, &data[4..]),
                    24 | 28 | 30 => (0x86dd, &data[4..]),
                    _ => return self.undecoded(),
                }
            }
            _ => return self.undecoded(),
        };
        match ethertype {
            0x0800 => self.ipv4(payload, len, ts),
            0x86dd => self.ipv6(payload, len, ts),
            0x0806 => self.proto("ARP"),
            _ => {
                self.proto("Other L2");
            }
        }
    }

    fn bad(&mut self) {
        self.s.malformed += 1;
    }
    fn undecoded(&mut self) {
        self.s.undecoded += 1;
    }

    fn ipv4(&mut self, p: &[u8], len: u64, ts: Option<String>) {
        if p.len() < 20 || p[0] >> 4 != 4 {
            return self.bad();
        }
        let ihl = ((p[0] & 0x0f) as usize) * 4;
        if ihl < 20 || p.len() < ihl {
            return self.bad();
        }
        self.proto("IPv4");
        let proto = p[9];
        let src = IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15])).to_string();
        let dst = IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19])).to_string();
        let frag_off = be16(p, 6).unwrap_or(0) & 0x1fff;
        let total = be16(p, 2).unwrap_or(0) as usize;
        let end = if total >= ihl && total <= p.len() { total } else { p.len() };
        let l4 = if frag_off == 0 { &p[ihl..end] } else { &[][..] };
        self.l4(proto, &src, &dst, l4, len, ts, frag_off != 0);
    }

    fn ipv6(&mut self, p: &[u8], len: u64, ts: Option<String>) {
        if p.len() < 40 || p[0] >> 4 != 6 {
            return self.bad();
        }
        self.proto("IPv6");
        let mut a = [0u8; 16];
        a.copy_from_slice(&p[8..24]);
        let src = Ipv6Addr::from(a).to_string();
        a.copy_from_slice(&p[24..40]);
        let dst = Ipv6Addr::from(a).to_string();
        let mut next = p[6];
        let mut off = 40;
        let mut fragmented = false;
        // Walk a bounded number of extension headers.
        for _ in 0..8 {
            match next {
                0 | 43 | 60 => {
                    let (Some(nh), Some(l)) = (p.get(off), p.get(off + 1)) else { return self.bad() };
                    next = *nh;
                    off += (*l as usize + 1) * 8;
                }
                44 => {
                    let Some(nh) = p.get(off) else { return self.bad() };
                    let fo = be16(p, off + 2).unwrap_or(0) >> 3;
                    fragmented = fo != 0;
                    next = *nh;
                    off += 8;
                }
                _ => break,
            }
        }
        let l4 = if fragmented { &[][..] } else { p.get(off..).unwrap_or(&[]) };
        self.l4(next, &src, &dst, l4, len, ts, fragmented);
    }

    #[allow(clippy::too_many_arguments)]
    fn l4(&mut self, proto: u8, src: &str, dst: &str, p: &[u8], len: u64, ts: Option<String>, fragment: bool) {
        let e = self.src.entry(src.to_string()).or_default();
        e.0 += 1;
        e.1 += len;
        let e = self.dst.entry(dst.to_string()).or_default();
        e.0 += 1;
        e.1 += len;
        let (name, sport, dport) = match proto {
            6 => ("TCP", be16(p, 0), be16(p, 2)),
            17 => ("UDP", be16(p, 0), be16(p, 2)),
            1 => ("ICMP", None, None),
            58 => ("ICMPv6", None, None),
            2 => ("IGMP", None, None),
            47 => ("GRE", None, None),
            50 => ("ESP", None, None),
            _ => ("Other IP", None, None),
        };
        self.proto(name);
        if fragment {
            self.proto("IP fragment");
        }
        if (proto == 6 && p.len() < 20 && !fragment) || (proto == 17 && p.len() < 8 && !fragment) {
            self.bad();
        }
        if let Some(dp) = dport {
            *self.ports.entry(format!("{name}/{dp}")).or_default() += 1;
        }
        // Conversation key is direction-independent.
        let (a, b) = ((src.to_string(), sport), (dst.to_string(), dport));
        let ((ai, ap), (bi, bp)) = if a <= b { (a, b) } else { (b, a) };
        if self.convs.len() < 200_000 || self.convs.contains_key(&(name.to_string(), ai.clone(), ap, bi.clone(), bp)) {
            let c = self.convs.entry((name.to_string(), ai.clone(), ap, bi.clone(), bp)).or_insert_with(|| Conversation { protocol: name.into(), a_ip: ai, a_port: ap, b_ip: bi, b_port: bp, ..Default::default() });
            c.packets += 1;
            c.bytes += len;
            if let Some(t) = &ts {
                if c.first_ts.as_ref().is_none_or(|f| t < f) {
                    c.first_ts = Some(t.clone());
                }
                if c.last_ts.as_ref().is_none_or(|l| t > l) {
                    c.last_ts = Some(t.clone());
                }
            }
        }
        if proto == 17 && (sport == Some(53) || dport == Some(53) || sport == Some(5353) || dport == Some(5353)) {
            if let Some(payload) = p.get(8..) {
                self.dns(payload, src, dst, ts);
            }
        }
    }

    fn dns(&mut self, d: &[u8], src: &str, dst: &str, ts: Option<String>) {
        if self.s.dns.len() >= MAX_DNS {
            self.s.dns_truncated = true;
            return;
        }
        if d.len() < 12 {
            return self.bad();
        }
        self.proto("DNS");
        let flags = be16(d, 2).unwrap_or(0);
        let is_resp = flags & 0x8000 != 0;
        let qd = be16(d, 4).unwrap_or(0).min(16);
        let an = be16(d, 6).unwrap_or(0).min(64);
        let mut off = 12;
        let mut qname = String::new();
        for _ in 0..qd {
            let Some((name, n)) = dns_name(d, off) else { return self.bad() };
            off = n;
            let qt = be16(d, off).unwrap_or(0);
            off += 4;
            if qname.is_empty() {
                qname = name.clone();
            }
            if !is_resp {
                self.s.dns.push(DnsObservation { ts: ts.clone(), src_ip: src.into(), dst_ip: dst.into(), kind: "query".into(), name, qtype: qtype(qt), answer: String::new() });
            }
        }
        if !is_resp {
            return;
        }
        for _ in 0..an {
            let Some((name, n)) = dns_name(d, off) else { return };
            off = n;
            let (Some(t), Some(rdlen)) = (be16(d, off), be16(d, off + 8)) else { return };
            off += 10;
            let Some(rdata) = d.get(off..off + rdlen as usize) else { return self.bad() };
            let answer = match (t, rdata.len()) {
                (1, 4) => IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])).to_string(),
                (28, 16) => {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(rdata);
                    Ipv6Addr::from(a).to_string()
                }
                (5 | 2 | 12, _) => dns_name(d, off).map(|x| x.0).unwrap_or_default(),
                _ => format!("<{} bytes>", rdata.len()),
            };
            off += rdlen as usize;
            if self.s.dns.len() < MAX_DNS {
                self.s.dns.push(DnsObservation { ts: ts.clone(), src_ip: src.into(), dst_ip: dst.into(), kind: "answer".into(), name, qtype: qtype(t), answer });
            }
        }
    }

    fn finish(mut self) -> CaptureSummary {
        let top = |m: &HashMap<String, (u64, u64)>| {
            let mut v: Vec<(String, u64, u64)> = m.iter().map(|(k, (p, b))| (k.clone(), *p, *b)).collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            v.truncate(50);
            v
        };
        self.s.top_src = top(&self.src);
        self.s.top_dst = top(&self.dst);
        let mut ports: Vec<(String, u64)> = self.ports.into_iter().collect();
        ports.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        ports.truncate(50);
        self.s.top_dst_ports = ports;
        self.s.size_histogram = SIZE_BUCKETS.iter().zip(self.sizes.iter()).map(|((_, n), c)| (n.to_string(), *c)).collect();
        if self.s.packet_count == 0 {
            self.s.size_min = 0;
        } else {
            self.s.size_avg = (self.size_sum as f64 / self.s.packet_count as f64 * 10.0).round() / 10.0;
        }
        self.s.per_minute = self.minutes.into_iter().collect();
        self.s.conversation_count = self.convs.len();
        let mut convs: Vec<Conversation> = self.convs.into_values().collect();
        convs.sort_by_key(|c| std::cmp::Reverse(c.bytes));
        convs.truncate(MAX_CONV_STORED);
        self.s.conversations = convs;
        if let (Some(f), Some(l)) = (&self.s.first_ts, &self.s.last_ts) {
            if let (Ok(a), Ok(b)) = (chrono::DateTime::parse_from_rfc3339(f), chrono::DateTime::parse_from_rfc3339(l)) {
                self.s.duration_seconds = (b - a).num_milliseconds() as f64 / 1000.0;
            }
        }
        self.s
    }
}

fn qtype(t: u16) -> String {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        65 => "HTTPS",
        255 => "ANY",
        _ => return t.to_string(),
    }
    .into()
}

/// Decode a (possibly compressed) DNS name. Returns (name, offset after name).
fn dns_name(d: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut off = start;
    let mut end: Option<usize> = None;
    let mut jumps = 0;
    loop {
        let len = *d.get(off)? as usize;
        if len == 0 {
            off += 1;
            break;
        }
        if len & 0xc0 == 0xc0 {
            let ptr = ((len & 0x3f) << 8) | *d.get(off + 1)? as usize;
            if end.is_none() {
                end = Some(off + 2);
            }
            jumps += 1;
            if jumps > 16 || ptr >= d.len() {
                return None;
            }
            off = ptr;
            continue;
        }
        if len > 63 {
            return None;
        }
        let label = d.get(off + 1..off + 1 + len)?;
        labels.push(label.iter().map(|&c| if c.is_ascii_graphic() { (c as char).to_ascii_lowercase() } else { '?' }).collect());
        off += 1 + len;
        if labels.len() > 127 {
            return None;
        }
    }
    Some((labels.join("."), end.unwrap_or(off)))
}

fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> AppResult<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(&mut buf[filled..])?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(AppError::Parse("truncated record at end of capture".into()));
        }
        filled += n;
    }
    Ok(true)
}

fn link_name(l: u16) -> String {
    match l {
        0 => "NULL/Loopback".into(),
        1 => "Ethernet".into(),
        101 | 12 | 14 => "Raw IP".into(),
        113 => "Linux cooked (SLL)".into(),
        276 => "Linux cooked v2 (SLL2)".into(),
        105 => "IEEE 802.11".into(),
        127 => "802.11 Radiotap".into(),
        228 => "Raw IPv4".into(),
        229 => "Raw IPv6".into(),
        other => format!("linktype {other}"),
    }
}

/// Analyse a capture stream. `progress` receives bytes consumed.
pub fn analyze<R: Read>(mut r: R, cancel: Option<&std::sync::atomic::AtomicBool>, mut progress: impl FnMut(u64)) -> AppResult<CaptureSummary> {
    let mut agg = Agg::new();
    let mut magic = [0u8; 4];
    if !read_exact_or_eof(&mut r, &mut magic)? {
        return Err(AppError::Parse("empty file".into()));
    }
    let mut consumed: u64 = 4;
    let cancelled = || cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed));
    match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0xc3, 0xd4] | [0x4d, 0x3c, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d] => {
            let le = magic[0] == 0xd4 || magic[0] == 0x4d;
            let nanos = magic == [0x4d, 0x3c, 0xb2, 0xa1] || magic == [0xa1, 0xb2, 0x3c, 0x4d];
            let u32f = |b: &[u8]| if le { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) } else { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) };
            let u16f = |b: &[u8]| if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) };
            let mut hdr = [0u8; 20];
            if !read_exact_or_eof(&mut r, &mut hdr)? {
                return Err(AppError::Parse("truncated pcap header".into()));
            }
            consumed += 20;
            agg.s.format = "pcap".into();
            agg.s.version = format!("{}.{}", u16f(&hdr[0..2]), u16f(&hdr[2..4]));
            agg.s.snaplen = u32f(&hdr[12..16]);
            let link = (u32f(&hdr[16..20]) & 0xffff) as u16;
            agg.s.link_types = vec![link_name(link)];
            if nanos {
                agg.s.notes.push("Nanosecond-resolution timestamps.".into());
            }
            let mut rec = [0u8; 16];
            let mut data = vec![0u8; 65536];
            loop {
                if agg.s.packet_count >= limits::MAX_PACKETS {
                    agg.s.truncated = true;
                    break;
                }
                if agg.s.packet_count % 10_000 == 0 && cancelled() {
                    return Err(AppError::Cancelled);
                }
                match read_exact_or_eof(&mut r, &mut rec) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(_) => {
                        agg.s.malformed += 1;
                        agg.s.notes.push("Capture ends with a truncated record header.".into());
                        break;
                    }
                }
                let (sec, frac, incl, orig) = (u32f(&rec[0..4]), u32f(&rec[4..8]), u32f(&rec[8..12]) as usize, u32f(&rec[12..16]));
                if incl > limits::MAX_PACKET_LEN {
                    agg.s.malformed += 1;
                    agg.s.notes.push(format!("Stopped at an implausible record length ({incl} bytes); the file may be corrupt."));
                    break;
                }
                if data.len() < incl {
                    data.resize(incl, 0);
                }
                match read_exact_or_eof(&mut r, &mut data[..incl]) {
                    Ok(true) => {}
                    _ => {
                        agg.s.malformed += 1;
                        agg.s.notes.push("Capture ends with a truncated packet.".into());
                        break;
                    }
                }
                consumed += 16 + incl as u64;
                let nsec = if nanos { frac.min(999_999_999) } else { frac.min(999_999).saturating_mul(1000) };
                agg.packet(link, &data[..incl], orig.max(incl as u32), ts_string(sec as i64, nsec));
                progress(consumed);
            }
        }
        [0x0a, 0x0d, 0x0d, 0x0a] => {
            agg.s.format = "pcapng".into();
            parse_pcapng(&mut r, &mut agg, cancel, &mut progress)?;
        }
        _ => return Err(AppError::Parse("not a PCAP or PCAPNG file (unrecognised magic number)".into())),
    }
    Ok(agg.finish())
}

struct Iface {
    link: u16,
    tsresol: f64, // seconds per unit
}

fn parse_pcapng<R: Read>(r: &mut R, agg: &mut Agg, cancel: Option<&std::sync::atomic::AtomicBool>, progress: &mut impl FnMut(u64)) -> AppResult<()> {
    // We already consumed the SHB block type. Read SHB total length + byte-order magic.
    let mut first = [0u8; 8];
    if !read_exact_or_eof(r, &mut first)? {
        return Err(AppError::Parse("truncated pcapng header".into()));
    }
    let bom = &first[4..8];
    let le = match bom {
        [0x4d, 0x3c, 0x2b, 0x1a] => true,
        [0x1a, 0x2b, 0x3c, 0x4d] => false,
        _ => return Err(AppError::Parse("invalid pcapng byte-order magic".into())),
    };
    let u32f = move |b: &[u8]| if le { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) } else { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) };
    let u16f = move |b: &[u8]| if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) };
    let shb_len = u32f(&first[0..4]) as usize;
    if !(28..=1 << 20).contains(&shb_len) {
        return Err(AppError::Parse("invalid section header length".into()));
    }
    let mut rest = vec![0u8; shb_len - 12];
    if !read_exact_or_eof(r, &mut rest)? {
        return Err(AppError::Parse("truncated section header".into()));
    }
    agg.s.version = format!("{}.{}", u16f(&rest[0..2]), u16f(&rest[2..4]));
    let mut consumed = shb_len as u64;
    let mut ifaces: Vec<Iface> = Vec::new();
    let mut hdr = [0u8; 8];
    loop {
        if agg.s.packet_count >= limits::MAX_PACKETS {
            agg.s.truncated = true;
            break;
        }
        if agg.s.packet_count % 10_000 == 0 && cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err(AppError::Cancelled);
        }
        match read_exact_or_eof(r, &mut hdr) {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => {
                agg.s.malformed += 1;
                break;
            }
        }
        let btype = u32f(&hdr[0..4]);
        let blen = u32f(&hdr[4..8]) as usize;
        if btype == 0x0a0d0d0a {
            agg.s.notes.push("Multiple sections present; only the first section's byte order is used.".into());
        }
        if blen < 12 || blen % 4 != 0 || blen > limits::MAX_PACKET_LEN + 64 {
            agg.s.malformed += 1;
            agg.s.notes.push(format!("Stopped at an invalid block length ({blen})."));
            break;
        }
        let mut body = vec![0u8; blen - 8];
        if !read_exact_or_eof(r, &mut body).unwrap_or(false) {
            agg.s.malformed += 1;
            agg.s.notes.push("Capture ends with a truncated block.".into());
            break;
        }
        consumed += blen as u64;
        let body = &body[..body.len() - 4]; // trailing length
        match btype {
            1 if body.len() >= 8 => {
                let link = u16f(&body[0..2]);
                if agg.s.snaplen == 0 {
                    agg.s.snaplen = u32f(&body[4..8]);
                }
                // Options: look for if_tsresol (code 9).
                let mut tsresol = 1e-6;
                let mut o = 8;
                while o + 4 <= body.len() {
                    let code = u16f(&body[o..o + 2]);
                    let len = u16f(&body[o + 2..o + 4]) as usize;
                    if code == 0 {
                        break;
                    }
                    if code == 9 && len >= 1 && o + 4 < body.len() {
                        let v = body[o + 4];
                        tsresol = if v & 0x80 != 0 { 2f64.powi(-((v & 0x7f) as i32)) } else { 10f64.powi(-(v as i32)) };
                    }
                    o += 4 + len.div_ceil(4) * 4;
                }
                let name = link_name(link);
                if !agg.s.link_types.contains(&name) {
                    agg.s.link_types.push(name);
                }
                if ifaces.len() < 256 {
                    ifaces.push(Iface { link, tsresol });
                }
            }
            6 if body.len() >= 20 => {
                let ifid = u32f(&body[0..4]) as usize;
                let ts = ((u32f(&body[4..8]) as u64) << 32) | u32f(&body[8..12]) as u64;
                let cap = u32f(&body[12..16]) as usize;
                let orig = u32f(&body[16..20]);
                let Some(iface) = ifaces.get(ifid) else {
                    agg.s.malformed += 1;
                    continue;
                };
                let Some(data) = body.get(20..20 + cap) else {
                    agg.s.malformed += 1;
                    continue;
                };
                let secs_f = ts as f64 * iface.tsresol;
                let secs = secs_f.floor() as i64;
                let nanos = ((secs_f - secs as f64) * 1e9).round().clamp(0.0, 999_999_999.0) as u32;
                agg.packet(iface.link, data, orig.max(cap as u32), ts_string(secs, nanos));
            }
            3 if body.len() >= 4 => {
                let orig = u32f(&body[0..4]);
                let link = ifaces.first().map(|i| i.link).unwrap_or(1);
                let cap = (orig as usize).min(body.len() - 4);
                agg.packet(link, &body[4..4 + cap], orig, None);
                if !agg.s.notes.iter().any(|n| n.contains("Simple Packet")) {
                    agg.s.notes.push("Simple Packet Blocks carry no timestamps; those packets are not on the timeline.".into());
                }
            }
            _ => {}
        }
        progress(consumed);
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Build a synthetic legacy pcap with Ethernet/IPv4/UDP DNS query and TCP SYN.
    pub fn synthetic_pcap() -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0]);
        let mut add = |ts: u32, pkt: Vec<u8>| {
            f.extend_from_slice(&ts.to_le_bytes());
            f.extend_from_slice(&0u32.to_le_bytes());
            f.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            f.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            f.extend_from_slice(&pkt);
        };
        let eth = |payload: Vec<u8>| {
            let mut p = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00];
            p.extend(payload);
            p
        };
        let ipv4 = |proto: u8, src: [u8; 4], dst: [u8; 4], l4: Vec<u8>| {
            let total = (20 + l4.len()) as u16;
            let mut p = vec![0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0, 0, 64, proto, 0, 0];
            p.extend_from_slice(&src);
            p.extend_from_slice(&dst);
            p.extend(l4);
            p
        };
        // DNS query for evil.example.test A
        let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in ["evil", "example", "test"] {
            dns.push(l.len() as u8);
            dns.extend_from_slice(l.as_bytes());
        }
        dns.extend_from_slice(&[0, 0, 1, 0, 1]);
        let mut udp = vec![0xc3, 0x50, 0, 53, 0, (8 + dns.len()) as u8, 0, 0];
        udp.extend(dns);
        add(1_700_000_000, eth(ipv4(17, [192, 168, 1, 10], [192, 168, 1, 1], udp)));
        let tcp: Vec<u8> = vec![0xc3, 0x51, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0];
        add(1_700_000_001, eth(ipv4(6, [192, 168, 1, 10], [203, 0, 113, 80], tcp.clone())));
        let mut reply = tcp;
        reply.swap(0, 2);
        reply.swap(1, 3);
        reply[13] = 0x12; // SYN-ACK
        add(1_700_000_002, eth(ipv4(6, [203, 0, 113, 80], [192, 168, 1, 10], reply)));
        f
    }

    #[test]
    fn analyses_synthetic_capture() {
        let s = analyze(std::io::Cursor::new(synthetic_pcap()), None, |_| {}).unwrap();
        assert_eq!(s.format, "pcap");
        assert_eq!(s.packet_count, 3);
        assert_eq!(s.protocols.get("TCP"), Some(&2));
        assert_eq!(s.protocols.get("DNS"), Some(&1));
        assert_eq!(s.dns[0].name, "evil.example.test");
        assert_eq!(s.dns[0].qtype, "A");
        assert_eq!(s.conversations.iter().filter(|c| c.protocol == "TCP").count(), 1, "both directions are one conversation");
        assert_eq!(s.first_ts.as_deref(), Some("2023-11-14T22:13:20.000Z"));
        assert_eq!(s.duration_seconds, 2.0);
        assert_eq!(s.malformed, 0);
        assert!(s.top_dst_ports.iter().any(|(p, _)| p == "TCP/443"));
    }

    #[test]
    fn malformed_captures_are_handled() {
        assert!(analyze(std::io::Cursor::new(b"nope".to_vec()), None, |_| {}).is_err());
        let mut f = synthetic_pcap();
        f.truncate(f.len() - 7);
        let s = analyze(std::io::Cursor::new(f), None, |_| {}).unwrap();
        assert_eq!(s.packet_count, 2);
        assert!(s.malformed >= 1);
        // Absurd record length stops parsing safely.
        let mut g = synthetic_pcap()[..24].to_vec();
        g.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff, 0x7f]);
        let s = analyze(std::io::Cursor::new(g), None, |_| {}).unwrap();
        assert_eq!(s.packet_count, 0);
        assert_eq!(s.malformed, 1);
    }

    #[test]
    fn dns_name_pointer_loops_rejected() {
        let d = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 12];
        assert!(dns_name(&d, 12).is_none());
    }

    #[test]
    fn pcapng_basic() {
        // SHB + IDB(ethernet) + one EPB carrying the first synthetic packet.
        let legacy = synthetic_pcap();
        let pkt = &legacy[24 + 16..24 + 16 + (u32::from_le_bytes(legacy[32..36].try_into().unwrap()) as usize)];
        let mut f = Vec::new();
        f.extend_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]);
        f.extend_from_slice(&28u32.to_le_bytes());
        f.extend_from_slice(&[0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0]);
        f.extend_from_slice(&(-1i64).to_le_bytes());
        f.extend_from_slice(&28u32.to_le_bytes());
        f.extend_from_slice(&1u32.to_le_bytes());
        f.extend_from_slice(&20u32.to_le_bytes());
        f.extend_from_slice(&[1, 0, 0, 0, 0xff, 0xff, 0, 0]);
        f.extend_from_slice(&20u32.to_le_bytes());
        let padded = pkt.len().div_ceil(4) * 4;
        let blen = 32 + padded;
        f.extend_from_slice(&6u32.to_le_bytes());
        f.extend_from_slice(&(blen as u32).to_le_bytes());
        f.extend_from_slice(&0u32.to_le_bytes());
        let ts: u64 = 1_700_000_000_000_000;
        f.extend_from_slice(&((ts >> 32) as u32).to_le_bytes());
        f.extend_from_slice(&(ts as u32).to_le_bytes());
        f.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        f.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        f.extend_from_slice(pkt);
        f.extend(std::iter::repeat_n(0u8, padded - pkt.len()));
        f.extend_from_slice(&(blen as u32).to_le_bytes());
        let s = analyze(std::io::Cursor::new(f), None, |_| {}).unwrap();
        assert_eq!(s.format, "pcapng");
        assert_eq!(s.packet_count, 1);
        assert_eq!(s.first_ts.as_deref(), Some("2023-11-14T22:13:20.000Z"));
        assert_eq!(s.dns.len(), 1);
    }
}
