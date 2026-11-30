//! Packets and frames, as PROTOCOL.md lays them out.

use std::net::SocketAddr;

use crate::codec::{R, Reader, Short, put_addr, put_varint, varint_len};
use crate::noise::{MSG1, MSG2};

pub const INIT: u8 = 1;
pub const RESP: u8 = 2;
pub const DATA: u8 = 3;
pub const PROBE: u8 = 4;
pub const PROBE_REPLY: u8 = 5;
/// An init to the relay: the collective's hint, then an init
pub const RELAY_INIT: u8 = 6;

/// A packet between members, on any path
pub const MAX_PACKET: usize = 1200;
/// A packet between a member and the relay (it wraps forwarded ones)
pub const MAX_RELAY_PACKET: usize = 1400;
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
        sender: u32,
        msg1: &'a [u8; MSG1],
    },
    Resp {
        sender: u32,
        receiver: u32,
        msg2: &'a [u8; MSG2],
    },
    Data {
        receiver: u32,
        counter: u64,
        /// the header: the AEAD's associated data
        header: &'a [u8],
        ciphertext: &'a [u8],
    },
    RelayInit {
        sender: u32,
        hint: [u8; 8],
        msg1: &'a [u8; MSG1],
    },
    Probe {
        nonce: [u8; 8],
    },
    ProbeReply {
        nonce: [u8; 8],
        addr: Option<SocketAddr>,
    },
}

pub fn parse_packet(b: &[u8]) -> Option<Packet<'_>> {
    let mut r = Reader::new(b);
    let p = match r.u8().ok()? {
        INIT => Packet::Init {
            sender: r.u32().ok()?,
            msg1: r.bytes(MSG1).ok()?.try_into().ok()?,
        },
        RELAY_INIT => Packet::RelayInit {
            sender: r.u32().ok()?,
            hint: r.array().ok()?,
            msg1: r.bytes(MSG1).ok()?.try_into().ok()?,
        },
        RESP => Packet::Resp {
            sender: r.u32().ok()?,
            receiver: r.u32().ok()?,
            msg2: r.bytes(MSG2).ok()?.try_into().ok()?,
        },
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

pub fn init(sender: u32, msg1: &[u8; MSG1]) -> Vec<u8> {
    let mut b = vec![INIT];
    b.extend_from_slice(&sender.to_be_bytes());
    b.extend_from_slice(msg1);
    b
}

pub fn relay_init(sender: u32, hint: &[u8; 8], msg1: &[u8; MSG1]) -> Vec<u8> {
    let mut b = vec![RELAY_INIT];
    b.extend_from_slice(&sender.to_be_bytes());
    b.extend_from_slice(hint);
    b.extend_from_slice(msg1);
    b
}

pub fn resp(sender: u32, receiver: u32, msg2: &[u8; MSG2]) -> Vec<u8> {
    let mut b = vec![RESP];
    b.extend_from_slice(&sender.to_be_bytes());
    b.extend_from_slice(&receiver.to_be_bytes());
    b.extend_from_slice(msg2);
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
    ResetStream {
        id: u64,
        code: u64,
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
            Frame::ResetStream { id, code } => {
                out.push(F_RESET_STREAM);
                put_varint(out, *id);
                put_varint(out, *code);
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
                    let hi = prev_lo.checked_sub(gap + 2).ok_or(Short)?;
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
            F_RESET_STREAM => Frame::ResetStream {
                id: r.varint()?,
                code: r.varint()?,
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
    fn packets() {
        let m1 = [7u8; MSG1];
        let b = init(5, &m1);
        assert_eq!(
            parse_packet(&b),
            Some(Packet::Init {
                sender: 5,
                msg1: &m1
            })
        );
        let b = relay_init(5, &[3; 8], &m1);
        assert_eq!(
            parse_packet(&b),
            Some(Packet::RelayInit {
                sender: 5,
                hint: [3; 8],
                msg1: &m1
            })
        );
        assert_eq!(parse_packet(&b[..b.len() - 1]), None);
        let m2 = [8u8; MSG2];
        let b = resp(1, 2, &m2);
        assert_eq!(
            parse_packet(&b),
            Some(Packet::Resp {
                sender: 1,
                receiver: 2,
                msg2: &m2
            })
        );
        let mut b = data_header(9, 77).to_vec();
        b.extend_from_slice(&[0; 20]);
        match parse_packet(&b) {
            Some(Packet::Data {
                receiver: 9,
                counter: 77,
                ciphertext,
                ..
            }) => assert_eq!(ciphertext.len(), 20),
            p => panic!("{p:?}"),
        }
        let b = probe([1; 8]);
        assert_eq!(b.len(), PROBE_LEN);
        assert_eq!(parse_packet(&b), Some(Packet::Probe { nonce: [1; 8] }));
        let a = "1.2.3.4:5".parse().unwrap();
        assert_eq!(
            parse_packet(&probe_reply([2; 8], a)),
            Some(Packet::ProbeReply {
                nonce: [2; 8],
                addr: Some(a)
            })
        );
        assert_eq!(parse_packet(&[INIT, 0, 0]), None);
        assert_eq!(parse_packet(&[99]), None);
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
            Frame::ResetStream { id: 5, code: 1 },
            Frame::StopSending { id: 6, code: 2 },
            Frame::Datagram(b"dgram"),
            Frame::PathChallenge([1; 8]),
            Frame::PathResponse {
                data: [2; 8],
                addr: Some("[::1]:9".parse().unwrap()),
            },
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
        // garbage never panics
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
