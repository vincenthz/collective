//! Packets, handshake fragmentation, stateless cookies, and frames, as
//! PROTOCOL.md lays them out.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use hiss::zeroize::zeroize_array;

use crate::codec::{R, Reader, Short, put_addr, put_varint, varint_len};
use crate::keys::Suite;
use crate::noise;
use crate::random::Random;

pub const INIT: u8 = 1;
pub const RESP: u8 = 2;
pub const DATA: u8 = 3;
pub const PROBE: u8 = 4;
pub const PROBE_REPLY: u8 = 5;
/// An init to the relay: suite, sender, collective hint, cookie, fragment, payload
pub const RELAY_INIT: u8 = 6;
/// Stateless anti-amplification cookie from responder to initiator
pub const COOKIE: u8 = 7;

/// Default packet cap between members on direct paths (fits IPv6 1280 MTU)
pub const MAX_PACKET: usize = 1200;
/// Safe packet cap when forwarding over a UDP relay (1160 + 65 relay framing + 48 IPv6/UDP = 1273 <= 1280)
pub const SAFE_RELAY_PEER_PACKET: usize = 1160;
/// Upper direct-path packet cap unlocked via DPLPMTUD padded probes (1360 + 48 = 1408 <= 1492 PPPoE)
pub const MAX_PMTUD_PACKET: usize = 1360;
/// Maximum packet between a member and the relay (it wraps forwarded ones)
pub const MAX_RELAY_PACKET: usize = 1400;
/// Max handshake payload per fragment (keeps every fragment <= MAX_PACKET)
pub const MAX_FRAG_PAYLOAD: usize = 1120;
/// Max fragments in one handshake message
pub const MAX_FRAGS: usize = 8;
/// Max reassembled handshake message size
pub const MAX_HANDSHAKE_MSG: usize = MAX_FRAG_PAYLOAD * MAX_FRAGS;
/// type, receiver, counter
pub const DATA_HEADER: usize = 13;
pub const PROBE_LEN: usize = 32;

/// Where a packet came from, or goes to
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PathAddr {
    Udp(SocketAddr),
    /// a TCP connection, by its remote address
    Tcp(SocketAddr),
    /// through the relay
    Relay,
}

impl PathAddr {
    pub fn is_direct(&self) -> bool {
        !matches!(self, PathAddr::Relay)
    }

    pub fn udp(&self) -> Option<SocketAddr> {
        match self {
            PathAddr::Udp(a) => Some(*a),
            _ => None,
        }
    }

    /// Bytes of the remote IP address (for stateless cookie binding over UDP)
    pub fn udp_ip_bytes(&self) -> Option<Vec<u8>> {
        match self {
            PathAddr::Udp(a) => Some(match a.ip() {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            }),
            _ => None,
        }
    }
}

impl std::fmt::Display for PathAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathAddr::Udp(a) => write!(f, "udp {a}"),
            PathAddr::Tcp(a) => write!(f, "tcp {a}"),
            PathAddr::Relay => write!(f, "relay"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Packet<'a> {
    Init {
        suite: Suite,
        sender: u32,
        cookie: [u8; 16],
        frag_idx: u8,
        frag_cnt: u8,
        payload: &'a [u8],
    },
    Resp {
        suite: Suite,
        sender: u32,
        receiver: u32,
        /// 2, 3, or 4 (step 2 for IK/pqIK & XX/pqXX; step 3 for XX/pqXX; step 4 for pqXX)
        step: u8,
        frag_idx: u8,
        frag_cnt: u8,
        payload: &'a [u8],
    },
    Data {
        receiver: u32,
        counter: u64,
        /// the header: the AEAD's associated data
        header: &'a [u8],
        ciphertext: &'a [u8],
    },
    RelayInit {
        suite: Suite,
        sender: u32,
        hint: [u8; 8],
        cookie: [u8; 16],
        frag_idx: u8,
        frag_cnt: u8,
        payload: &'a [u8],
    },
    Cookie {
        receiver: u32,
        cookie: [u8; 16],
    },
    Probe {
        nonce: [u8; 8],
    },
    ProbeReply {
        nonce: [u8; 8],
        addr: Option<SocketAddr>,
    },
}

fn valid_frag(idx: u8, cnt: u8, payload: &[u8]) -> bool {
    cnt >= 1
        && (cnt as usize) <= MAX_FRAGS
        && idx < cnt
        && !payload.is_empty()
        && payload.len() <= MAX_FRAG_PAYLOAD
}

pub fn parse_packet(b: &[u8]) -> Option<Packet<'_>> {
    if b.len() > MAX_RELAY_PACKET {
        return None;
    }
    let mut r = Reader::new(b);
    let p = match r.u8().ok()? {
        INIT => {
            let suite = Suite::from_code(r.u8().ok()?)?;
            let sender = r.u32().ok()?;
            let cookie = r.array().ok()?;
            let frag_idx = r.u8().ok()?;
            let frag_cnt = r.u8().ok()?;
            let payload = r.rest();
            if !valid_frag(frag_idx, frag_cnt, payload) {
                return None;
            }
            return Some(Packet::Init {
                suite,
                sender,
                cookie,
                frag_idx,
                frag_cnt,
                payload,
            });
        }
        RELAY_INIT => {
            let suite = Suite::from_code(r.u8().ok()?)?;
            let sender = r.u32().ok()?;
            let hint = r.array().ok()?;
            let cookie = r.array().ok()?;
            let frag_idx = r.u8().ok()?;
            let frag_cnt = r.u8().ok()?;
            let payload = r.rest();
            if !valid_frag(frag_idx, frag_cnt, payload) {
                return None;
            }
            return Some(Packet::RelayInit {
                suite,
                sender,
                hint,
                cookie,
                frag_idx,
                frag_cnt,
                payload,
            });
        }
        RESP => {
            let suite = Suite::from_code(r.u8().ok()?)?;
            let sender = r.u32().ok()?;
            let receiver = r.u32().ok()?;
            let step = r.u8().ok()?;
            if !(2..=4).contains(&step) {
                return None;
            }
            let frag_idx = r.u8().ok()?;
            let frag_cnt = r.u8().ok()?;
            let payload = r.rest();
            if !valid_frag(frag_idx, frag_cnt, payload) {
                return None;
            }
            return Some(Packet::Resp {
                suite,
                sender,
                receiver,
                step,
                frag_idx,
                frag_cnt,
                payload,
            });
        }
        DATA => {
            let receiver = r.u32().ok()?;
            let counter = r.u64().ok()?;
            let ciphertext = r.rest();
            if ciphertext.len() < crate::noise::TAG {
                return None;
            }
            return Some(Packet::Data {
                receiver,
                counter,
                header: &b[..DATA_HEADER],
                ciphertext,
            });
        }
        COOKIE => Packet::Cookie {
            receiver: r.u32().ok()?,
            cookie: r.array().ok()?,
        },
        PROBE => {
            if b.len() < PROBE_LEN {
                return None;
            }
            return Some(Packet::Probe {
                nonce: r.array().ok()?,
            });
        }
        PROBE_REPLY => Packet::ProbeReply {
            nonce: r.array().ok()?,
            addr: r.addr().ok()?,
        },
        _ => return None,
    };
    (r.left() == 0).then_some(p)
}

fn split_chunks(msg: &[u8]) -> (u8, impl Iterator<Item = (u8, &[u8])>) {
    let cnt = msg.len().div_ceil(MAX_FRAG_PAYLOAD).max(1);
    assert!(cnt <= MAX_FRAGS, "handshake message too large to fragment");
    (
        cnt as u8,
        msg.chunks(MAX_FRAG_PAYLOAD)
            .enumerate()
            .map(|(i, c)| (i as u8, c)),
    )
}

/// Encodes a peer `Init` message into one or more UDP-sized packets
pub fn init_packets(suite: Suite, sender: u32, cookie: [u8; 16], msg1: &[u8]) -> Vec<Vec<u8>> {
    let (cnt, chunks) = split_chunks(msg1);
    chunks
        .map(|(idx, chunk)| {
            let mut b = Vec::with_capacity(24 + chunk.len());
            b.push(INIT);
            b.push(suite.code());
            b.extend_from_slice(&sender.to_be_bytes());
            b.extend_from_slice(&cookie);
            b.push(idx);
            b.push(cnt);
            b.extend_from_slice(chunk);
            b
        })
        .collect()
}

/// Encodes a `RelayInit` message into one or more UDP-sized packets
pub fn relay_init_packets(
    suite: Suite,
    sender: u32,
    hint: &[u8; 8],
    cookie: [u8; 16],
    msg1: &[u8],
) -> Vec<Vec<u8>> {
    let (cnt, chunks) = split_chunks(msg1);
    chunks
        .map(|(idx, chunk)| {
            let mut b = Vec::with_capacity(32 + chunk.len());
            b.push(RELAY_INIT);
            b.push(suite.code());
            b.extend_from_slice(&sender.to_be_bytes());
            b.extend_from_slice(hint);
            b.extend_from_slice(&cookie);
            b.push(idx);
            b.push(cnt);
            b.extend_from_slice(chunk);
            b
        })
        .collect()
}

/// Encodes a handshake response (`step` = 2, 3, or 4) into one or more packets
pub fn resp_packets(
    suite: Suite,
    sender: u32,
    receiver: u32,
    step: u8,
    payload: &[u8],
) -> Vec<Vec<u8>> {
    let (cnt, chunks) = split_chunks(payload);
    chunks
        .map(|(idx, chunk)| {
            let mut b = Vec::with_capacity(13 + chunk.len());
            b.push(RESP);
            b.push(suite.code());
            b.extend_from_slice(&sender.to_be_bytes());
            b.extend_from_slice(&receiver.to_be_bytes());
            b.push(step);
            b.push(idx);
            b.push(cnt);
            b.extend_from_slice(chunk);
            b
        })
        .collect()
}

pub fn cookie_packet(receiver: u32, cookie: [u8; 16]) -> Vec<u8> {
    let mut b = Vec::with_capacity(21);
    b.push(COOKIE);
    b.extend_from_slice(&receiver.to_be_bytes());
    b.extend_from_slice(&cookie);
    b
}

pub fn data_header(receiver: u32, counter: u64) -> [u8; DATA_HEADER] {
    let mut h = [0; DATA_HEADER];
    h[0] = DATA;
    h[1..5].copy_from_slice(&receiver.to_be_bytes());
    h[5..].copy_from_slice(&counter.to_be_bytes());
    h
}

pub fn probe(nonce: [u8; 8]) -> Vec<u8> {
    let mut b = vec![PROBE];
    b.extend_from_slice(&nonce);
    b.resize(PROBE_LEN, 0);
    b
}

pub fn probe_reply(nonce: [u8; 8], addr: SocketAddr) -> Vec<u8> {
    let mut b = vec![PROBE_REPLY];
    b.extend_from_slice(&nonce);
    put_addr(&mut b, Some(addr));
    b
}

// ---- Handshake fragment reassembly

const REASSEMBLY_TTL: Duration = Duration::from_secs(5);
const MAX_REASSEMBLY_ENTRIES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FragKey {
    pub from: PathAddr,
    pub kind: u8,
    pub suite: Suite,
    pub sender: u32,
    pub receiver: u32,
    pub step: u8,
}

struct FragEntry {
    started: Instant,
    cnt: u8,
    parts: Vec<Option<Vec<u8>>>,
    received: u8,
    bytes: usize,
}

/// Bounded reassembly buffer for multi-fragment PQ handshake messages
#[derive(Default)]
pub struct Reassembler {
    entries: HashMap<FragKey, FragEntry>,
}

impl Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prune(&mut self, now: Instant) {
        self.entries
            .retain(|_, e| now.saturating_duration_since(e.started) < REASSEMBLY_TTL);
    }

    /// Feeds one fragment; returns `Some(complete_payload)` once all fragments arrive.
    /// Single-fragment packets return immediately without allocating an entry.
    pub fn push(
        &mut self,
        now: Instant,
        key: FragKey,
        frag_idx: u8,
        frag_cnt: u8,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        if frag_cnt == 1 && frag_idx == 0 {
            return Some(payload.to_vec());
        }
        if !valid_frag(frag_idx, frag_cnt, payload) {
            return None;
        }
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= MAX_REASSEMBLY_ENTRIES {
                self.prune(now);
                if self.entries.len() >= MAX_REASSEMBLY_ENTRIES {
                    return None;
                }
            }
            self.entries.insert(
                key,
                FragEntry {
                    started: now,
                    cnt: frag_cnt,
                    parts: vec![None; frag_cnt as usize],
                    received: 0,
                    bytes: 0,
                },
            );
        }
        let e = self.entries.get_mut(&key)?;
        if e.cnt != frag_cnt {
            self.entries.remove(&key);
            return None;
        }
        let slot = &mut e.parts[frag_idx as usize];
        if slot.is_none() {
            if e.bytes + payload.len() > MAX_HANDSHAKE_MSG {
                self.entries.remove(&key);
                return None;
            }
            e.bytes += payload.len();
            *slot = Some(payload.to_vec());
            e.received += 1;
        }
        if e.received == e.cnt {
            let e = self.entries.remove(&key)?;
            let mut full = Vec::with_capacity(e.bytes);
            for p in e.parts {
                full.extend_from_slice(&p?);
            }
            return Some(full);
        }
        None
    }
}

// ---- Stateless anti-amplification cookies

const COOKIE_ROTATE: Duration = Duration::from_secs(120);

/// Rotating stateless cookie secret (current + previous 2-minute window)
pub struct CookieSecret {
    current: [u8; 32],
    previous: [u8; 32],
    rotated: Instant,
}

impl Drop for CookieSecret {
    fn drop(&mut self) {
        zeroize_array(&mut self.current);
        zeroize_array(&mut self.previous);
    }
}

impl CookieSecret {
    pub fn new(now: Instant, rng: &mut Random) -> Self {
        let cur: [u8; 32] = rng.bytes();
        CookieSecret {
            current: cur,
            previous: cur,
            rotated: now,
        }
    }

    pub fn maybe_rotate(&mut self, now: Instant, rng: &mut Random) {
        if now.saturating_duration_since(self.rotated) >= COOKIE_ROTATE {
            self.previous = self.current;
            self.current = rng.bytes();
            self.rotated = now;
        }
    }

    pub fn make(&self, from: PathAddr, sender: u32) -> Option<[u8; 16]> {
        let ip = from.udp_ip_bytes()?;
        Some(noise::cookie(&self.current, &ip, sender))
    }

    pub fn verify(&self, from: PathAddr, sender: u32, given: &[u8; 16]) -> bool {
        let Some(ip) = from.udp_ip_bytes() else {
            return true;
        };
        if given == &[0u8; 16] {
            return false;
        }
        let a = noise::cookie(&self.current, &ip, sender);
        let b = noise::cookie(&self.previous, &ip, sender);
        ct_eq_16(given, &a) || ct_eq_16(given, &b)
    }
}

fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---- Frames

pub const F_PADDING: u8 = 0;
pub const F_PING: u8 = 1;
pub const F_ACK: u8 = 2;
pub const F_STREAM: u8 = 3;
pub const F_STREAM_FIN: u8 = 4;
pub const F_MAX_STREAM_DATA: u8 = 5;
pub const F_RESET_STREAM: u8 = 6;
pub const F_STOP_SENDING: u8 = 7;
pub const F_DATAGRAM: u8 = 8;
pub const F_PATH_CHALLENGE: u8 = 9;
pub const F_PATH_RESPONSE: u8 = 10;
pub const F_CLOSE: u8 = 11;
pub const F_MAX_DATA: u8 = 12;
pub const F_PN_BASE: u8 = 13;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ack {
    pub delay_us: u64,
    /// inclusive ranges of packet numbers, highest first
    pub ranges: Vec<(u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    Padding,
    Ping,
    Ack(Ack),
    Stream {
        id: u64,
        offset: u64,
        data: &'a [u8],
        fin: bool,
    },
    MaxStreamData {
        id: u64,
        max: u64,
    },
    MaxData(u64),
    ResetStream {
        id: u64,
        code: u64,
        final_size: u64,
    },
    StopSending {
        id: u64,
        code: u64,
    },
    Datagram(&'a [u8]),
    PathChallenge([u8; 8]),
    PathResponse {
        data: [u8; 8],
        addr: Option<SocketAddr>,
    },
    Close {
        code: u64,
        reason: &'a str,
    },
    /// Packet-number base for the current key generation (sent until first ack in epoch)
    PnBase(u64),
}

impl Frame<'_> {
    /// Frames that ask for an ack
    pub fn eliciting(&self) -> bool {
        !matches!(
            self,
            Frame::Padding
                | Frame::Ack(_)
                | Frame::Close { .. }
                | Frame::PathChallenge(_)
                | Frame::PathResponse { .. }
                | Frame::PnBase(_)
        )
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Frame::Padding => out.push(F_PADDING),
            Frame::Ping => out.push(F_PING),
            Frame::Ack(a) => {
                out.push(F_ACK);
                let (hi, lo) = a.ranges[0];
                put_varint(out, hi);
                put_varint(out, a.delay_us);
                put_varint(out, (a.ranges.len() - 1) as u64);
                put_varint(out, hi - lo);
                let mut prev_lo = lo;
                for &(hi, lo) in &a.ranges[1..] {
                    put_varint(out, prev_lo - hi - 2);
                    put_varint(out, hi - lo);
                    prev_lo = lo;
                }
            }
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => {
                out.push(if *fin { F_STREAM_FIN } else { F_STREAM });
                put_varint(out, *id);
                put_varint(out, *offset);
                put_varint(out, data.len() as u64);
                out.extend_from_slice(data);
            }
            Frame::MaxStreamData { id, max } => {
                out.push(F_MAX_STREAM_DATA);
                put_varint(out, *id);
                put_varint(out, *max);
            }
            Frame::MaxData(max) => {
                out.push(F_MAX_DATA);
                put_varint(out, *max);
            }
            Frame::ResetStream {
                id,
                code,
                final_size,
            } => {
                out.push(F_RESET_STREAM);
                put_varint(out, *id);
                put_varint(out, *code);
                put_varint(out, *final_size);
            }
            Frame::StopSending { id, code } => {
                out.push(F_STOP_SENDING);
                put_varint(out, *id);
                put_varint(out, *code);
            }
            Frame::Datagram(d) => {
                out.push(F_DATAGRAM);
                put_varint(out, d.len() as u64);
                out.extend_from_slice(d);
            }
            Frame::PathChallenge(d) => {
                out.push(F_PATH_CHALLENGE);
                out.extend_from_slice(d);
            }
            Frame::PathResponse { data, addr } => {
                out.push(F_PATH_RESPONSE);
                out.extend_from_slice(data);
                put_addr(out, *addr);
            }
            Frame::Close { code, reason } => {
                out.push(F_CLOSE);
                put_varint(out, *code);
                put_varint(out, reason.len() as u64);
                out.extend_from_slice(reason.as_bytes());
            }
            Frame::PnBase(base) => {
                out.push(F_PN_BASE);
                put_varint(out, *base);
            }
        }
    }
}

/// The bytes a stream frame takes beyond its data
pub fn stream_overhead(id: u64, offset: u64, len: usize) -> usize {
    1 + varint_len(id) + varint_len(offset) + varint_len(len as u64)
}

pub fn datagram_overhead(len: usize) -> usize {
    1 + varint_len(len as u64)
}

pub fn pn_base_overhead(base: u64) -> usize {
    1 + varint_len(base)
}

pub fn parse_frames(b: &[u8]) -> R<Vec<Frame<'_>>> {
    let mut r = Reader::new(b);
    let mut frames = Vec::new();
    while r.left() > 0 {
        let f = match r.u8()? {
            F_PADDING => {
                if r.rest().iter().any(|&b| b != 0) {
                    return Err(Short);
                }
                Frame::Padding
            }
            F_PING => Frame::Ping,
            F_ACK => {
                let largest = r.varint()?;
                let delay_us = r.varint()?;
                let count = r.len(256)?;
                let first = r.varint()?;
                let lo = largest.checked_sub(first).ok_or(Short)?;
                let mut ranges = vec![(largest, lo)];
                let mut prev_lo = lo;
                for _ in 0..count {
                    let gap = r.varint()?;
                    let len = r.varint()?;
                    let step = gap.checked_add(2).ok_or(Short)?;
                    let hi = prev_lo.checked_sub(step).ok_or(Short)?;
                    let lo = hi.checked_sub(len).ok_or(Short)?;
                    ranges.push((hi, lo));
                    prev_lo = lo;
                }
                Frame::Ack(Ack { delay_us, ranges })
            }
            t @ (F_STREAM | F_STREAM_FIN) => {
                let id = r.varint()?;
                let offset = r.varint()?;
                let len = r.len(MAX_RELAY_PACKET)?;
                Frame::Stream {
                    id,
                    offset,
                    data: r.bytes(len)?,
                    fin: t == F_STREAM_FIN,
                }
            }
            F_MAX_STREAM_DATA => Frame::MaxStreamData {
                id: r.varint()?,
                max: r.varint()?,
            },
            F_MAX_DATA => Frame::MaxData(r.varint()?),
            F_RESET_STREAM => Frame::ResetStream {
                id: r.varint()?,
                code: r.varint()?,
                final_size: r.varint()?,
            },
            F_STOP_SENDING => Frame::StopSending {
                id: r.varint()?,
                code: r.varint()?,
            },
            F_DATAGRAM => {
                let len = r.len(MAX_RELAY_PACKET)?;
                Frame::Datagram(r.bytes(len)?)
            }
            F_PATH_CHALLENGE => Frame::PathChallenge(r.array()?),
            F_PATH_RESPONSE => Frame::PathResponse {
                data: r.array()?,
                addr: r.addr()?,
            },
            F_CLOSE => {
                let code = r.varint()?;
                let len = r.len(MAX_RELAY_PACKET)?;
                let reason = std::str::from_utf8(r.bytes(len)?).map_err(|_| Short)?;
                Frame::Close { code, reason }
            }
            F_PN_BASE => Frame::PnBase(r.varint()?),
            _ => return Err(Short),
        };
        frames.push(f);
    }
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_and_fragments() {
        let big = vec![7u8; 4736];
        let pkts = init_packets(Suite::Pq1024, 5, [9; 16], &big);
        assert_eq!(pkts.len(), 5);
        assert!(pkts.iter().all(|p| p.len() <= MAX_PACKET));
        let mut re = Reassembler::new();
        let now = Instant::now();
        let from = PathAddr::Udp("1.2.3.4:5".parse().unwrap());
        let mut done = None;
        for p in pkts.iter().rev() {
            match parse_packet(p).unwrap() {
                Packet::Init {
                    suite,
                    sender,
                    cookie,
                    frag_idx,
                    frag_cnt,
                    payload,
                } => {
                    assert_eq!((suite, sender, cookie), (Suite::Pq1024, 5, [9; 16]));
                    done = re.push(
                        now,
                        FragKey {
                            from,
                            kind: INIT,
                            suite,
                            sender,
                            receiver: 0,
                            step: 1,
                        },
                        frag_idx,
                        frag_cnt,
                        payload,
                    );
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(done.unwrap(), big);

        let rpkts = relay_init_packets(Suite::Pq768, 7, &[3; 8], [1; 16], &vec![2u8; 1184]);
        assert_eq!(rpkts.len(), 2);
        assert!(rpkts.iter().all(|p| p.len() <= MAX_PACKET));

        let resp = resp_packets(Suite::Pq1024, 1, 2, 2, &vec![8u8; 3168]);
        assert_eq!(resp.len(), 3);
        assert!(resp.iter().all(|p| p.len() <= MAX_PACKET));

        let ck = cookie_packet(42, [5; 16]);
        assert_eq!(
            parse_packet(&ck),
            Some(Packet::Cookie {
                receiver: 42,
                cookie: [5; 16]
            })
        );

        let mut rng = Random::new([4; 32]);
        let cs = CookieSecret::new(now, &mut rng);
        let c = cs.make(from, 99).unwrap();
        assert!(cs.verify(from, 99, &c));
        assert!(!cs.verify(from, 100, &c));
        assert!(!cs.verify(from, 99, &[0; 16]));
    }

    #[test]
    fn frames() {
        let frames = vec![
            Frame::Ping,
            Frame::Ack(Ack {
                delay_us: 1000,
                ranges: vec![(100, 90), (80, 80), (10, 0)],
            }),
            Frame::Stream {
                id: 3,
                offset: 1 << 20,
                data: b"hello",
                fin: false,
            },
            Frame::Stream {
                id: 0,
                offset: 0,
                data: b"",
                fin: true,
            },
            Frame::MaxStreamData {
                id: 3,
                max: 1 << 30,
            },
            Frame::MaxData(4 << 20),
            Frame::ResetStream {
                id: 5,
                code: 1,
                final_size: 42,
            },
            Frame::StopSending { id: 6, code: 2 },
            Frame::Datagram(b"dgram"),
            Frame::PathChallenge([1; 8]),
            Frame::PathResponse {
                data: [2; 8],
                addr: Some("[::1]:9".parse().unwrap()),
            },
            Frame::PnBase(12345),
            Frame::Close {
                code: 3,
                reason: "bye",
            },
            Frame::Padding,
        ];
        let mut b = Vec::new();
        for f in &frames {
            f.encode(&mut b);
        }
        b.extend_from_slice(&[0; 10]);
        assert_eq!(parse_frames(&b).unwrap(), frames);
        assert!(parse_frames(&[F_STREAM, 1, 0, 10, 1]).is_err());
        assert!(parse_frames(&[0, 1]).is_err());
        let mut x = 12345u32;
        for len in 0..200 {
            let g: Vec<u8> = (0..len)
                .map(|_| {
                    x = x.wrapping_mul(1103515245).wrapping_add(12345);
                    (x >> 16) as u8
                })
                .collect();
            let _ = parse_frames(&g);
            let _ = parse_packet(&g);
        }
    }
}
