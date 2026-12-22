//! A session with a peer (or the relay), sans I/O: packets in, packets out,
//! timers. It carries the reliability (acks, loss, retransmission), the
//! congestion window, the streams and datagrams, and, between members, the
//! paths: which ones work, and which one to use.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::keys::KeyId;
use crate::noise::{Keys, TAG};
use crate::random::Random;
use crate::ranges::Ranges;
use crate::recovery::{MAX_ACK_DELAY, NewReno, Rtt};
use crate::stream::{Read, Stream, WINDOW};
use crate::wire::{self, Ack, DATA_HEADER, Frame, PathAddr};

/// The control stream
pub const CONTROL: u64 = 0;
/// Streams a peer may have open at once
const MAX_PEER_STREAMS: usize = 1024;
/// Maximum tracked direct paths per session
const MAX_PATHS: usize = 64;
/// Maximum queued path responses
const MAX_RESPONSES: usize = 64;
/// Packet numbers this far behind the highest are refused (replays)
const REPLAY_WINDOW: u64 = 4096;
const MAX_ACK_RANGES: usize = 32;
const MAX_DATAGRAMS: usize = 256;

pub const KEEPALIVE: Duration = Duration::from_secs(10);
pub const DEAD: Duration = Duration::from_secs(30);
pub const IDLE: Duration = Duration::from_secs(120);
const IN_USE: Duration = Duration::from_secs(45);
const PROBE_EVERY: Duration = Duration::from_secs(20);
const HEARTBEAT: Duration = Duration::from_secs(3);
const TRUST: Duration = Duration::from_millis(6500);
const TCP_AFTER: Duration = Duration::from_secs(2);
const TCP_AGAIN: Duration = Duration::from_secs(30);
/// No challenge again to the same path sooner
const CHALLENGE_GAP: Duration = Duration::from_millis(900);

/// Where we learned of a path
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Origin {
    Local,
    Reflexive,
    Mapped,
    Advertised,
    Remembered,
    /// a challenge came from there
    PeerReflexive,
    Tcp,
}

impl Origin {
    pub fn name(&self) -> &'static str {
        match self {
            Origin::Local => "local",
            Origin::Reflexive => "reflexive",
            Origin::Mapped => "mapped",
            Origin::Advertised => "advertised",
            Origin::Remembered => "remembered",
            Origin::PeerReflexive => "peer-reflexive",
            Origin::Tcp => "tcp",
        }
    }

    pub fn parse(s: &str) -> Option<Origin> {
        Some(match s {
            "local" => Origin::Local,
            "reflexive" => Origin::Reflexive,
            "mapped" => Origin::Mapped,
            "advertised" => Origin::Advertised,
            "remembered" => Origin::Remembered,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Path {
    pub addr: PathAddr,
    pub origin: Origin,
    pub rtt: Option<Duration>,
    pub last_pong: Option<Instant>,
    challenges: Vec<([u8; 8], Instant)>,
    last_challenge: Option<Instant>,
}

impl Path {
    fn trusted(&self, now: Instant) -> bool {
        self.last_pong
            .is_some_and(|t| now.saturating_duration_since(t) <= TRUST)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A data packet came on a session we answered: the initiator holds
    /// the keys (not a replayed init)
    Confirmed,
    StreamOpened(u64),
    Datagram(Vec<u8>),
    /// A challenge from a path we didn't know
    PathSeen(PathAddr),
    PathChanged(PathAddr),
    /// How the peer sees us
    Observed(SocketAddr),
    /// UDP doesn't get through: try TCP to these
    WantTcp(Vec<SocketAddr>),
    Closed(String),
}

#[derive(Debug, Clone)]
enum SentFrame {
    Stream {
        id: u64,
        off: u64,
        len: usize,
        fin: bool,
    },
    MaxStreamData(u64),
    Reset {
        id: u64,
        code: u64,
    },
    Stop {
        id: u64,
        code: u64,
    },
    Ack(u64),
}

#[derive(Debug)]
struct Sent {
    time: Instant,
    size: usize,
    frames: Vec<SentFrame>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Queued {
    MaxStreamData(u64),
    Reset { id: u64, code: u64 },
    Stop { id: u64, code: u64 },
    Ping,
}

/// What a stream write can't do
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// no such stream (any more)
    Unknown,
    /// finished or reset by us, or the peer asked us to stop (its code)
    Closed(Option<u64>),
}

pub struct Session {
    pub peer: KeyId,
    pub initiator: bool,
    pub local_index: u32,
    pub remote_index: u32,
    pub hash: Vec<u8>,
    keys: Keys,
    max_packet: usize,
    pub confirmed: bool,

    // receiving
    received: Ranges,
    recv_floor: u64,
    to_ack: Ranges,
    ack_dirty: bool,
    unacked_eliciting: u32,
    ack_at: Option<Instant>,
    largest_recv_at: Option<Instant>,

    // sending
    sent: BTreeMap<u64, Sent>,
    in_flight: usize,
    largest_acked: Option<u64>,
    pub rtt: Rtt,
    cc: NewReno,
    pto_count: u32,
    last_eliciting: Option<Instant>,
    loss_time: Option<Instant>,
    probes: u32,
    queued: VecDeque<Queued>,
    responses: VecDeque<(PathAddr, [u8; 8])>,
    challenges: VecDeque<(PathAddr, [u8; 8])>,
    datagrams: VecDeque<Vec<u8>>,

    // streams
    streams: BTreeMap<u64, Stream>,
    next_stream: u64,
    peer_streams_seen: BTreeSet<u64>,
    opened: VecDeque<u64>,
    /// streams whose state changed, for the application
    pub touched: BTreeSet<u64>,
    send_cursor: u64,

    // paths
    pub path: PathAddr,
    probing: bool,
    paths: Vec<Path>,
    pub relay_ok: bool,
    next_probe: Option<Instant>,
    probe_started: Option<Instant>,
    udp_answered: bool,
    tcp_asked: Option<Instant>,

    // time
    pub started: Instant,
    pub last_recv: Instant,
    last_send: Instant,
    last_app: Instant,
    close: Option<String>,
    close_at: Option<Instant>,
    closed: Option<String>,
    events: VecDeque<Event>,
    random: Random,
}

impl Session {
    /// A session just made: `path` is where the handshake went. `probing`
    /// (between members) looks for and moves to the best path.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        peer: KeyId,
        initiator: bool,
        local_index: u32,
        remote_index: u32,
        keys: Keys,
        path: PathAddr,
        max_packet: usize,
        probing: bool,
        now: Instant,
        random: Random,
    ) -> Session {
        let mut streams = BTreeMap::new();
        streams.insert(CONTROL, Stream::new());
        Session {
            random,
            peer,
            initiator,
            local_index,
            remote_index,
            hash: keys.hash.clone(),
            keys,
            max_packet,
            confirmed: initiator,
            received: Ranges::new(),
            recv_floor: 0,
            to_ack: Ranges::new(),
            ack_dirty: false,
            unacked_eliciting: 0,
            ack_at: None,
            largest_recv_at: None,
            sent: BTreeMap::new(),
            in_flight: 0,
            largest_acked: None,
            rtt: Rtt::default(),
            cc: NewReno::new(max_packet),
            pto_count: 0,
            last_eliciting: None,
            loss_time: None,
            probes: 0,
            queued: VecDeque::new(),
            responses: VecDeque::new(),
            challenges: VecDeque::new(),
            datagrams: VecDeque::new(),
            streams,
            next_stream: if initiator { 1 } else { 2 },
            peer_streams_seen: BTreeSet::new(),
            opened: VecDeque::new(),
            touched: BTreeSet::new(),
            send_cursor: 0,
            path,
            probing,
            paths: Vec::new(),
            relay_ok: false,
            next_probe: probing.then_some(now),
            probe_started: None,
            udp_answered: false,
            tcp_asked: None,
            started: now,
            last_recv: now,
            last_send: now,
            last_app: now,
            close: None,
            close_at: None,
            closed: None,
            events: VecDeque::new(),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.is_some()
    }

    pub fn closed_reason(&self) -> Option<&str> {
        self.closed.as_deref()
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    pub fn paths(&self) -> &[Path] {
        &self.paths
    }

    /// Closes it: a close frame goes out, then it's gone
    pub fn close(&mut self, reason: &str) {
        if self.closed.is_none() && self.close.is_none() {
            self.close = Some(reason.to_string());
        }
    }

    fn closed_now(&mut self, reason: String) {
        if self.closed.is_none() {
            for (&id, s) in self.streams.iter_mut() {
                if !s.recv.done() {
                    s.recv.reset = Some(u64::MAX);
                }
                s.send.do_reset(u64::MAX);
                self.touched.insert(id);
            }
            self.events.push_back(Event::Closed(reason.clone()));
            self.closed = Some(reason);
        }
    }

    // ---- receiving

    /// A data packet for this session, from `from`
    pub fn handle(&mut self, now: Instant, from: PathAddr, counter: u64, header: &[u8], ct: &[u8]) {
        if self.closed.is_some()
            || counter == u64::MAX
            || counter < self.recv_floor
            || self.received.contains(counter)
            || ct.len() > self.max_packet
        {
            return;
        }
        let mut plain = vec![0; ct.len()];
        let Ok(n) = self.keys.recv.decrypt_at(counter, header, ct, &mut plain) else {
            return;
        };
        plain.truncate(n);
        self.received.insert(counter..counter + 1);
        let largest = self.received.max().unwrap_or(0);
        if largest >= REPLAY_WINDOW && largest - REPLAY_WINDOW > self.recv_floor {
            self.recv_floor = largest - REPLAY_WINDOW;
            self.received.remove_below(self.recv_floor);
        }
        self.last_recv = now;
        if !self.confirmed {
            self.confirmed = true;
            self.events.push_back(Event::Confirmed);
        }
        let frames = match wire::parse_frames(&plain) {
            Ok(f) => f,
            Err(_) => {
                self.close("malformed frames");
                return;
            }
        };
        let eliciting = frames.iter().any(|f| f.eliciting());
        if eliciting || frames.iter().any(|f| matches!(f, Frame::Stream { .. })) {
            if self.to_ack.max().is_none_or(|m| counter > m) {
                self.largest_recv_at = Some(now);
            }
            self.to_ack.insert(counter..counter + 1);
            self.ack_dirty = true;
            self.unacked_eliciting += 1;
            if self.unacked_eliciting >= 2 {
                self.ack_at = Some(now);
            } else if self.ack_at.is_none() {
                self.ack_at = Some(now + MAX_ACK_DELAY);
            }
        }
        for f in frames {
            self.frame(now, from, f);
            if self.closed.is_some() {
                return;
            }
        }
    }

    fn frame(&mut self, now: Instant, from: PathAddr, f: Frame<'_>) {
        match f {
            Frame::Padding | Frame::Ping => {}
            Frame::Ack(a) => self.on_ack(now, a),
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => {
                if !self.stream_for_peer(id) {
                    return;
                }
                if id != CONTROL {
                    self.last_app = now;
                }
                let s = self.streams.get_mut(&id).unwrap();
                if s.recv.on_data(offset, data, fin).is_err() {
                    self.close("flow control");
                    return;
                }
                self.touched.insert(id);
            }
            Frame::MaxStreamData { id, max } => {
                if let Some(s) = self.streams.get_mut(&id)
                    && max > s.send.peer_max
                {
                    s.send.peer_max = max;
                    self.touched.insert(id);
                }
            }
            Frame::ResetStream { id, code } => {
                if self.stream_for_peer(id) {
                    let s = self.streams.get_mut(&id).unwrap();
                    if s.recv.reset.is_none() {
                        s.recv.reset = Some(code);
                        self.touched.insert(id);
                    }
                }
            }
            Frame::StopSending { id, code } => {
                if let Some(s) = self.streams.get_mut(&id)
                    && s.send.stopped.is_none()
                    && s.send.reset.is_none()
                {
                    s.send.stopped = Some(code);
                    s.send.do_reset(code);
                    self.queued.push_back(Queued::Reset { id, code });
                    self.touched.insert(id);
                }
            }
            Frame::Datagram(d) => {
                self.events.push_back(Event::Datagram(d.to_vec()));
            }
            Frame::PathChallenge(data) => {
                // not looking for paths: not answering on them either
                if !self.probing {
                    return;
                }
                if self.responses.len() < MAX_RESPONSES {
                    self.responses.push_back((from, data));
                }
                if from.is_direct() {
                    if !self.paths.iter().any(|p| p.addr == from) && self.paths.len() < MAX_PATHS {
                        self.add_path(from, Origin::PeerReflexive, now);
                        self.events.push_back(Event::PathSeen(from));
                    }
                    // it got through to us: the way back is open too, check it
                    if !self.paths.iter().any(|p| p.addr == from && p.trusted(now)) {
                        self.challenge(from, now);
                    }
                }
            }
            Frame::PathResponse { data, addr } => self.on_response(now, from, data, addr),
            Frame::Close { reason, .. } => {
                self.closed_now(format!("closed by the peer: {reason}"));
            }
        }
    }

    /// The stream `id` for data from the peer: ours, or one it may open
    fn stream_for_peer(&mut self, id: u64) -> bool {
        if self.streams.contains_key(&id) {
            return true;
        }
        let peer_parity = if self.initiator { 0 } else { 1 };
        if id == CONTROL || id % 2 != peer_parity || self.peer_streams_seen.contains(&id) {
            return false;
        }
        if id >= self.next_stream && id % 2 == self.next_stream % 2 {
            return false;
        }
        let open = self
            .streams
            .keys()
            .filter(|&&k| k % 2 == peer_parity && k != CONTROL)
            .count();
        if open >= MAX_PEER_STREAMS {
            self.queued.push_back(Queued::Stop { id, code: 1 });
            return false;
        }
        self.peer_streams_seen.insert(id);
        self.streams.insert(id, Stream::new());
        self.opened.push_back(id);
        self.events.push_back(Event::StreamOpened(id));
        true
    }

    fn on_ack(&mut self, now: Instant, a: Ack) {
        let largest = a.ranges[0].0;
        let mut newly: Vec<(u64, Sent)> = Vec::new();
        for &(hi, lo) in &a.ranges {
            let pns: Vec<u64> = self.sent.range(lo..=hi).map(|(&pn, _)| pn).collect();
            for pn in pns {
                newly.push((pn, self.sent.remove(&pn).unwrap()));
            }
        }
        if newly.is_empty() {
            return;
        }
        if self.largest_acked.is_none_or(|l| largest > l) {
            self.largest_acked = Some(largest);
        }
        if let Some((pn, p)) = newly.iter().find(|(pn, _)| *pn == largest) {
            let _ = pn;
            self.rtt.update(
                now.saturating_duration_since(p.time),
                Duration::from_micros(a.delay_us),
            );
        }
        for (_, p) in newly {
            self.in_flight -= p.size;
            self.cc.on_ack(p.size, p.time);
            for f in p.frames {
                match f {
                    SentFrame::Stream { id, off, len, fin } => {
                        if let Some(s) = self.streams.get_mut(&id) {
                            s.send.on_acked(off, len, fin);
                            self.touched.insert(id);
                        }
                    }
                    SentFrame::Ack(l) => {
                        // the peer has our ack up to `l`: older ranges can go
                        let floor = l.saturating_sub(64);
                        self.to_ack.remove_below(floor);
                    }
                    _ => {}
                }
            }
        }
        self.pto_count = 0;
        self.detect_lost(now);
    }

    fn detect_lost(&mut self, now: Instant) {
        self.loss_time = None;
        let Some(la) = self.largest_acked else {
            return;
        };
        let delay = self.rtt.loss_delay();
        let mut lost = Vec::new();
        for (&pn, p) in self.sent.range(..la) {
            if pn + 3 <= la || now.saturating_duration_since(p.time) >= delay {
                lost.push(pn);
            } else {
                let t = p.time + delay;
                self.loss_time = Some(self.loss_time.map_or(t, |l| l.min(t)));
            }
        }
        if lost.is_empty() {
            return;
        }
        let mut latest = None;
        for pn in lost {
            let p = self.sent.remove(&pn).unwrap();
            self.in_flight -= p.size;
            latest = Some(latest.map_or(p.time, |t: Instant| t.max(p.time)));
            self.requeue(p.frames);
        }
        if let Some(t) = latest {
            self.cc.on_loss(t, now);
        }
    }

    fn requeue(&mut self, frames: Vec<SentFrame>) {
        for f in frames {
            match f {
                SentFrame::Stream { id, off, len, fin } => {
                    if let Some(s) = self.streams.get_mut(&id) {
                        s.send.on_lost(off, len, fin);
                    }
                }
                SentFrame::MaxStreamData(id) => {
                    if self.streams.contains_key(&id) {
                        self.queued.push_back(Queued::MaxStreamData(id));
                    }
                }
                SentFrame::Reset { id, code } => self.queued.push_back(Queued::Reset { id, code }),
                SentFrame::Stop { id, code } => self.queued.push_back(Queued::Stop { id, code }),
                SentFrame::Ack(_) => {}
            }
        }
    }

    // ---- paths

    fn add_path(&mut self, addr: PathAddr, origin: Origin, now: Instant) {
        if self.paths.len() >= MAX_PATHS {
            return;
        }
        self.paths.push(Path {
            addr,
            origin,
            rtt: None,
            last_pong: None,
            challenges: Vec::new(),
            last_challenge: None,
        });
        // something new to try: soon
        if self.next_probe.is_none_or(|t| t > now) {
            self.next_probe = Some(now);
        }
    }

    /// A direct path to try
    pub fn add_candidate(&mut self, addr: PathAddr, origin: Origin, now: Instant) {
        if !self.probing || !addr.is_direct() {
            return;
        }
        match self.paths.iter_mut().find(|p| p.addr == addr) {
            Some(p) => {
                if origin < p.origin {
                    p.origin = origin;
                }
            }
            None => self.add_path(addr, origin, now),
        }
    }

    /// A TCP path closed
    pub fn remove_path(&mut self, addr: PathAddr, now: Instant) {
        self.paths.retain(|p| p.addr != addr);
        if self.path == addr {
            self.select_path(now, true);
        }
    }

    fn challenge(&mut self, addr: PathAddr, now: Instant) {
        let Some(p) = self.paths.iter_mut().find(|p| p.addr == addr) else {
            return;
        };
        if p.last_challenge
            .is_some_and(|t| now.saturating_duration_since(t) < CHALLENGE_GAP)
        {
            return;
        }
        let data: [u8; 8] = self.random.bytes();
        p.challenges.push((data, now));
        if p.challenges.len() > 8 {
            p.challenges.remove(0);
        }
        p.last_challenge = Some(now);
        self.challenges.push_back((addr, data));
    }

    fn on_response(
        &mut self,
        now: Instant,
        from: PathAddr,
        data: [u8; 8],
        observed: Option<SocketAddr>,
    ) {
        let Some(p) = self.paths.iter_mut().find(|p| p.addr == from) else {
            return;
        };
        let Some(i) = p.challenges.iter().position(|(d, _)| *d == data) else {
            return;
        };
        let (_, sent) = p.challenges.remove(i);
        let rtt = now.saturating_duration_since(sent);
        p.rtt = Some(match p.rtt {
            Some(old) => (old * 3 + rtt) / 4,
            None => rtt,
        });
        p.last_pong = Some(now);
        if matches!(from, PathAddr::Udp(_)) {
            self.udp_answered = true;
        }
        if let Some(o) = observed {
            self.events.push_back(Event::Observed(o));
        }
        self.select_path(now, false);
    }

    /// In use: open streams, or application data lately
    pub fn in_use(&self, now: Instant) -> bool {
        self.streams.len() > 1 || now.saturating_duration_since(self.last_app) < IN_USE
    }

    fn select_path(&mut self, now: Instant, force: bool) {
        if !self.probing {
            return;
        }
        let cur = self.path;
        let rtt_of =
            |a: PathAddr, paths: &[Path]| paths.iter().find(|p| p.addr == a).and_then(|p| p.rtt);
        let best = |tcp: bool| {
            self.paths
                .iter()
                .filter(|p| p.trusted(now) && matches!(p.addr, PathAddr::Tcp(_)) == tcp)
                .min_by_key(|p| p.rtt.unwrap_or(Duration::MAX))
                .map(|p| p.addr)
        };
        let cur_trusted = self.paths.iter().any(|p| p.addr == cur && p.trusted(now));
        let new = if let Some(b) = best(false) {
            match (
                cur_trusted && matches!(cur, PathAddr::Udp(_)),
                rtt_of(b, &self.paths),
                rtt_of(cur, &self.paths),
            ) {
                // better by 10%, and by a millisecond at least
                (true, Some(rb), Some(rc))
                    if rb + (rc / 10).max(Duration::from_millis(1)) >= rc =>
                {
                    cur
                }
                _ => b,
            }
        } else if let Some(t) = best(true) {
            if cur_trusted && matches!(cur, PathAddr::Tcp(_)) {
                cur
            } else {
                t
            }
        } else if self.relay_ok {
            PathAddr::Relay
        } else if force {
            // the most recently answered direct path, if any
            self.paths
                .iter()
                .filter(|p| p.last_pong.is_some())
                .max_by_key(|p| p.last_pong)
                .map(|p| p.addr)
                .unwrap_or(cur)
        } else {
            cur
        };
        if new != cur {
            self.path = new;
            // another path: measure it again
            self.rtt = Rtt::default();
            if let Some(r) = rtt_of(new, &self.paths) {
                self.rtt.update(r, Duration::ZERO);
            }
            self.cc = NewReno::new(self.max_packet);
            self.events.push_back(Event::PathChanged(new));
        }
    }

    fn tick_paths(&mut self, now: Instant) {
        if !self.probing {
            return;
        }
        let used = self.in_use(now);
        if let Some(t) = self.next_probe
            && t <= now
        {
            let addrs: Vec<PathAddr> = self.paths.iter().map(|p| p.addr).collect();
            for a in addrs {
                self.challenge(a, now);
            }
            if self.probe_started.is_none() && !self.paths.is_empty() {
                self.probe_started = Some(now);
            }
            self.next_probe = used.then_some(now + PROBE_EVERY);
        } else if self.next_probe.is_none() && used {
            self.next_probe = Some(now);
        }
        if used && self.path.is_direct() {
            let due = self
                .paths
                .iter()
                .find(|p| p.addr == self.path)
                .is_some_and(|p| {
                    p.last_challenge
                        .is_none_or(|t| now.saturating_duration_since(t) >= HEARTBEAT)
                });
            if due {
                self.challenge(self.path, now);
            }
        }
        if let Some(t) = self.probe_started
            && !self.udp_answered
            && now.saturating_duration_since(t) >= TCP_AFTER
            && self
                .tcp_asked
                .is_none_or(|a| now.saturating_duration_since(a) >= TCP_AGAIN)
        {
            let addrs: Vec<SocketAddr> = self
                .paths
                .iter()
                .filter(|p| {
                    matches!(
                        p.origin,
                        Origin::Local | Origin::Advertised | Origin::Remembered
                    )
                })
                .filter_map(|p| p.addr.udp())
                .collect();
            self.tcp_asked = Some(now);
            if !addrs.is_empty() {
                self.events.push_back(Event::WantTcp(addrs));
            }
        }
        // trust runs out: move
        self.select_path(now, false);
    }

    pub fn set_relay_ok(&mut self, ok: bool, now: Instant) {
        self.relay_ok = ok;
        if self.probing {
            self.select_path(now, !ok && self.path == PathAddr::Relay);
        }
    }

    // ---- timers

    fn pto_deadline(&self) -> Option<Instant> {
        if self.sent.is_empty() {
            return None;
        }
        let t = self.last_eliciting?;
        Some(t + self.rtt.pto() * 2u32.pow(self.pto_count.min(6)))
    }

    /// When `tick` should run next
    pub fn timeout(&self) -> Option<Instant> {
        if self.closed.is_some() {
            return None;
        }
        let mut t = vec![
            self.close_at.map(|c| c + Duration::from_secs(1)),
            Some(self.last_recv + DEAD),
            Some(self.last_send + KEEPALIVE),
            self.ack_at,
            self.loss_time.or_else(|| self.pto_deadline()),
        ];
        if self.probing {
            t.push(self.next_probe);
            t.push(Some(self.idle_deadline()));
            if self.path.is_direct() {
                let hb = self
                    .paths
                    .iter()
                    .find(|p| p.addr == self.path)
                    .and_then(|p| p.last_challenge)
                    .map(|c| c + HEARTBEAT);
                t.push(hb);
                let trust = self
                    .paths
                    .iter()
                    .find(|p| p.addr == self.path)
                    .and_then(|p| p.last_pong)
                    .map(|c| c + TRUST + Duration::from_millis(1));
                t.push(trust);
            }
            if let Some(s) = self.probe_started
                && !self.udp_answered
            {
                t.push(Some(s + TCP_AFTER));
            }
        }
        t.into_iter().flatten().min()
    }

    fn idle_deadline(&self) -> Instant {
        self.last_app + IDLE
    }

    /// Timers that fired
    pub fn tick(&mut self, now: Instant) {
        if self.closed.is_some() {
            return;
        }
        if now.saturating_duration_since(self.last_recv) >= DEAD {
            self.closed_now("timed out".into());
            return;
        }
        if self.probing && self.streams.len() == 1 && now >= self.idle_deadline() {
            self.close("idle");
        }
        if let Some(t) = self.loss_time
            && t <= now
        {
            self.detect_lost(now);
        } else if let Some(t) = self.pto_deadline()
            && t <= now
        {
            self.pto_count += 1;
            if self.pto_count >= 4 {
                self.cc.on_persistent_congestion();
            }
            self.probes = 2;
            // the oldest data again
            if let Some((_, p)) = self.sent.iter().next() {
                let frames = p.frames.clone();
                self.requeue(frames);
            }
            self.last_eliciting = Some(now);
        }
        if now.saturating_duration_since(self.last_send) >= KEEPALIVE
            && !self.queued.contains(&Queued::Ping)
        {
            self.queued.push_back(Queued::Ping);
        }
        self.tick_paths(now);
    }

    // ---- sending

    /// The next packet to send, and where; None when there's nothing
    pub fn poll_transmit(&mut self, now: Instant) -> Option<(PathAddr, Vec<u8>)> {
        if self.closed.is_some() {
            return None;
        }
        // what is queued goes before the close (for a second at most)
        let pending_send = !self.queued.is_empty()
            || !self.sent.is_empty()
            || self.streams.values().any(|s| s.send.wants_send());
        let draining = self.close.is_some()
            && self
                .close_at
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(1))
            && pending_send;
        if self.close.is_some() && self.close_at.is_none() {
            self.close_at = Some(now);
            if pending_send {
                return self.poll_transmit(now);
            }
        }
        if !draining && let Some(reason) = self.close.take() {
            let mut f = Vec::new();
            Frame::Close {
                code: 0,
                reason: &reason,
            }
            .encode(&mut f);
            let pkt = self.seal(&f, now);
            self.closed_now(reason);
            return pkt.map(|p| (self.path, p));
        }
        if let Some((to, data)) = self.responses.pop_front() {
            let mut f = Vec::new();
            Frame::PathResponse {
                data,
                addr: to.udp(),
            }
            .encode(&mut f);
            return self.seal(&f, now).map(|p| (to, p));
        }
        if let Some((to, data)) = self.challenges.pop_front() {
            let mut f = Vec::new();
            Frame::PathChallenge(data).encode(&mut f);
            return self.seal(&f, now).map(|p| (to, p));
        }
        let budget = self.max_packet - DATA_HEADER - TAG;
        let mut out = Vec::with_capacity(budget);
        let mut frames = Vec::new();

        let ack_due = self.ack_dirty && self.ack_at.is_some_and(|t| t <= now);
        if let Some(a) = self.ack_frame(now) {
            let largest = a.ranges[0].0;
            let mut b = Vec::new();
            Frame::Ack(a).encode(&mut b);
            if b.len() <= budget {
                out.extend_from_slice(&b);
                frames.push(SentFrame::Ack(largest));
            }
        }
        let ack_len = out.len();

        while let Some(q) = self.queued.front().copied() {
            let mut b = Vec::new();
            let sf = match q {
                Queued::MaxStreamData(id) => {
                    let Some(s) = self.streams.get(&id) else {
                        self.queued.pop_front();
                        continue;
                    };
                    Frame::MaxStreamData {
                        id,
                        max: s.recv.max(),
                    }
                    .encode(&mut b);
                    Some(SentFrame::MaxStreamData(id))
                }
                Queued::Reset { id, code } => {
                    Frame::ResetStream { id, code }.encode(&mut b);
                    Some(SentFrame::Reset { id, code })
                }
                Queued::Stop { id, code } => {
                    Frame::StopSending { id, code }.encode(&mut b);
                    Some(SentFrame::Stop { id, code })
                }
                Queued::Ping => {
                    Frame::Ping.encode(&mut b);
                    None
                }
            };
            if out.len() + b.len() > budget {
                break;
            }
            self.queued.pop_front();
            out.extend_from_slice(&b);
            if let Some(sf) = sf {
                frames.push(sf);
            }
        }

        let may_send = self.in_flight + self.max_packet <= self.cc.window || self.probes > 0;
        if may_send {
            self.stream_frames(&mut out, &mut frames, budget);
            while let Some(d) = self.datagrams.front() {
                let need = wire::datagram_overhead(d.len()) + d.len();
                if need > budget {
                    self.datagrams.pop_front();
                    continue;
                }
                if out.len() + need > budget {
                    break;
                }
                let d = self.datagrams.pop_front().unwrap();
                Frame::Datagram(&d).encode(&mut out);
            }
        }
        let eliciting = out.len() > ack_len;
        if !eliciting && self.probes > 0 && self.last_eliciting.is_some() {
            Frame::Ping.encode(&mut out);
        }
        let eliciting = out.len() > ack_len;
        if out.is_empty() || (!eliciting && !ack_due && !self.ack_dirty) {
            return None;
        }
        if !eliciting && !ack_due {
            // an ack alone waits for its time, or for something to go with
            return None;
        }
        let pn = self.keys.send.next_counter();
        let pkt = self.seal(&out, now)?;
        if ack_len > 0 {
            self.ack_dirty = false;
            self.unacked_eliciting = 0;
            self.ack_at = None;
        }
        if eliciting {
            self.probes = self.probes.saturating_sub(1);
            self.in_flight += pkt.len();
            self.last_eliciting = Some(now);
            self.sent.insert(
                pn,
                Sent {
                    time: now,
                    size: pkt.len(),
                    frames,
                },
            );
        }
        Some((self.path, pkt))
    }

    fn ack_frame(&self, now: Instant) -> Option<Ack> {
        if !self.ack_dirty {
            return None;
        }
        let ranges: Vec<(u64, u64)> = self
            .to_ack
            .iter()
            .rev()
            .take(MAX_ACK_RANGES)
            .map(|r| (r.end - 1, r.start))
            .collect();
        if ranges.is_empty() {
            return None;
        }
        let delay = self
            .largest_recv_at
            .map(|t| now.saturating_duration_since(t).as_micros() as u64)
            .unwrap_or(0);
        Some(Ack {
            delay_us: delay,
            ranges,
        })
    }

    fn stream_frames(&mut self, out: &mut Vec<u8>, frames: &mut Vec<SentFrame>, budget: usize) {
        // the control stream first, then the others in turn
        let mut ids: Vec<u64> = Vec::new();
        if self
            .streams
            .get(&CONTROL)
            .is_some_and(|s| s.send.wants_send())
        {
            ids.push(CONTROL);
        }
        let others: Vec<u64> = self
            .streams
            .iter()
            .filter(|(id, s)| **id != CONTROL && s.send.wants_send())
            .map(|(id, _)| *id)
            .collect();
        let split = others
            .iter()
            .position(|&id| id > self.send_cursor)
            .unwrap_or(0);
        ids.extend_from_slice(&others[split..]);
        ids.extend_from_slice(&others[..split]);
        for id in ids {
            loop {
                let room = budget.saturating_sub(out.len());
                let s = self.streams.get_mut(&id).unwrap();
                let over = wire::stream_overhead(id, s.send.peer_max, room);
                if room <= over {
                    return;
                }
                let Some((off, data, fin)) = s.send.next_frame(room - over) else {
                    break;
                };
                Frame::Stream {
                    id,
                    offset: off,
                    data: &data,
                    fin,
                }
                .encode(out);
                frames.push(SentFrame::Stream {
                    id,
                    off,
                    len: data.len(),
                    fin,
                });
                if id != CONTROL {
                    self.send_cursor = id;
                }
            }
        }
    }

    fn seal(&mut self, plain: &[u8], now: Instant) -> Option<Vec<u8>> {
        let counter = self.keys.send.next_counter();
        let header = wire::data_header(self.remote_index, counter);
        let mut pkt = vec![0; DATA_HEADER + plain.len() + TAG];
        pkt[..DATA_HEADER].copy_from_slice(&header);
        let (c, n) = self
            .keys
            .send
            .encrypt_next(&header, plain, &mut pkt[DATA_HEADER..])
            .ok()?;
        debug_assert_eq!(c, counter);
        pkt.truncate(DATA_HEADER + n);
        self.last_send = now;
        Some(pkt)
    }

    // ---- streams and datagrams, for the application

    pub fn open_stream(&mut self, now: Instant) -> Option<u64> {
        if self.closed.is_some() || self.close.is_some() {
            return None;
        }
        let id = self.next_stream;
        self.next_stream += 2;
        self.streams.insert(id, Stream::new());
        self.last_app = now;
        Some(id)
    }

    /// A stream the peer opened
    pub fn accept_stream(&mut self) -> Option<u64> {
        self.opened.pop_front()
    }

    pub fn write(&mut self, id: u64, data: &[u8], now: Instant) -> Result<usize, StreamError> {
        let s = self.streams.get_mut(&id).ok_or(StreamError::Unknown)?;
        if let Some(c) = s.send.stopped {
            return Err(StreamError::Closed(Some(c)));
        }
        if s.send.closed() {
            return Err(StreamError::Closed(None));
        }
        if id != CONTROL && !data.is_empty() {
            self.last_app = now;
        }
        Ok(s.send.write(data))
    }

    /// All written on `id` was acked, the end too (or it's gone)
    pub fn send_done(&self, id: u64) -> bool {
        self.streams.get(&id).is_none_or(|s| s.send.done())
    }

    /// Room for writes on `id`
    pub fn writable(&self, id: u64) -> usize {
        self.streams.get(&id).map_or(0, |s| s.send.capacity())
    }

    /// Unacked bytes on `id`
    pub fn unacked(&self, id: u64) -> usize {
        self.streams.get(&id).map_or(0, |s| s.send.unacked())
    }

    /// Whether the peer stopped `id`, and why
    pub fn stopped(&self, id: u64) -> Option<u64> {
        self.streams.get(&id).and_then(|s| s.send.stopped)
    }

    pub fn finish(&mut self, id: u64) {
        if let Some(s) = self.streams.get_mut(&id) {
            s.send.finish();
        }
    }

    pub fn reset(&mut self, id: u64, code: u64) {
        if let Some(s) = self.streams.get_mut(&id)
            && s.send.reset.is_none()
            && !s.send.fin_acked
        {
            s.send.do_reset(code);
            self.queued.push_back(Queued::Reset { id, code });
        }
    }

    pub fn read(&mut self, id: u64, buf: &mut [u8], now: Instant) -> Read {
        let Some(s) = self.streams.get_mut(&id) else {
            return Read::Reset(u64::MAX);
        };
        let r = s.recv.read(buf);
        if let Read::Data(_) = r {
            if id != CONTROL {
                self.last_app = now;
            }
            if s.recv.window_update().is_some() {
                self.queued.push_back(Queued::MaxStreamData(id));
            }
        }
        r
    }

    pub fn readable(&self, id: u64) -> bool {
        self.streams.get(&id).is_some_and(|s| s.recv.readable())
    }

    /// We read no more of `id`
    pub fn stop(&mut self, id: u64, code: u64) {
        if let Some(s) = self.streams.get_mut(&id)
            && !s.recv.done()
        {
            s.recv.do_stop();
            self.queued.push_back(Queued::Stop { id, code });
        }
    }

    /// The application let go of `id`: it's forgotten once done
    pub fn release(&mut self, id: u64) {
        if id == CONTROL {
            return;
        }
        if let Some(s) = self.streams.get_mut(&id) {
            s.released = true;
            if !s.send.closed() {
                s.send.finish();
            }
        }
        self.stop(id, 0);
        self.forget_done();
    }

    fn forget_done(&mut self) {
        let done: Vec<u64> = self
            .streams
            .iter()
            .filter(|(id, s)| **id != CONTROL && s.done())
            .map(|(id, _)| *id)
            .collect();
        for id in done {
            self.streams.remove(&id);
        }
    }

    /// Unreliable, dropped when the window is full
    pub fn send_datagram(&mut self, d: Vec<u8>) {
        if self.datagrams.len() >= MAX_DATAGRAMS {
            self.datagrams.pop_front();
        }
        self.datagrams.push_back(d);
    }

    /// Done streams are forgotten as their acks come in
    pub fn cleanup(&mut self) {
        self.forget_done();
    }

    pub fn stream_count(&self) -> usize {
        self.streams.len() - 1
    }

    pub fn window(&self) -> usize {
        self.cc.window
    }

    pub fn is_stream(&self, id: u64) -> bool {
        self.streams.contains_key(&id)
    }

    pub fn receive_window() -> u64 {
        WINDOW
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{AdminKey, Identity, Suite};
    use crate::noise::{self, Kind, PeerInitiator};

    fn pair(probing: bool) -> (Session, Session, Instant) {
        let a = Identity::generate(Suite::Classic25519, crate::random::os());
        let b = Identity::generate(Suite::Classic25519, crate::random::os());
        let c = AdminKey::generate(Suite::Classic25519, crate::random::os()).collective();
        let p = noise::prologue(Kind::Peer, Suite::Classic25519, &c);
        let (m1, mut init) = PeerInitiator::start(&a, &b.public, &p, crate::random::os()).unwrap();
        let (_, m2, kb) = noise::peer_respond(&b, &p, &m1, crate::random::os()).unwrap();
        let ka = init.finish(&m2).unwrap();
        let now = Instant::now();
        let sa = Session::new(
            b.id,
            true,
            1,
            2,
            ka,
            PathAddr::Relay,
            wire::MAX_PACKET,
            probing,
            now,
            Random::new(crate::random::os()),
        );
        let sb = Session::new(
            a.id,
            false,
            2,
            1,
            kb,
            PathAddr::Relay,
            wire::MAX_PACKET,
            probing,
            now,
            Random::new(crate::random::os()),
        );
        (sa, sb, now)
    }

    /// A deterministic lossy link: drops one in `drop`, swaps neighbours
    struct Net {
        x: u64,
        drop: u64,
    }

    impl Net {
        fn lose(&mut self) -> bool {
            self.x = self
                .x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.drop > 0 && (self.x >> 33).is_multiple_of(self.drop)
        }
    }

    fn deliver(to: &mut Session, now: Instant, pkt: &[u8]) {
        if let Some(wire::Packet::Data {
            counter,
            header,
            ciphertext,
            ..
        }) = wire::parse_packet(pkt)
        {
            to.handle(now, PathAddr::Relay, counter, header, ciphertext);
        }
    }

    /// Runs both until `done`, with a fake clock and a 10 ms one-way delay
    fn run(
        a: &mut Session,
        b: &mut Session,
        mut now: Instant,
        net: &mut Net,
        mut step: impl FnMut(&mut Session, &mut Session, Instant) -> bool,
    ) -> Instant {
        let delay = Duration::from_millis(10);
        let mut wire_ab: Vec<(Instant, Vec<u8>)> = Vec::new();
        let mut wire_ba: Vec<(Instant, Vec<u8>)> = Vec::new();
        for _ in 0..200_000 {
            if step(a, b, now) {
                return now;
            }
            while let Some((_, p)) = a.poll_transmit(now) {
                if !net.lose() {
                    wire_ab.push((now + delay, p));
                }
            }
            while let Some((_, p)) = b.poll_transmit(now) {
                if !net.lose() {
                    wire_ba.push((now + delay, p));
                }
            }
            // reorder a little: deliver in a scrambled order within a tick
            let (due, rest): (Vec<_>, Vec<_>) = wire_ab.drain(..).partition(|(t, _)| *t <= now);
            wire_ab = rest;
            for (i, (_, p)) in due.iter().enumerate().rev() {
                let _ = i;
                deliver(b, now, p);
            }
            let (due, rest): (Vec<_>, Vec<_>) = wire_ba.drain(..).partition(|(t, _)| *t <= now);
            wire_ba = rest;
            for (_, p) in due.iter().rev() {
                deliver(a, now, p);
            }
            let next = [a.timeout(), b.timeout()]
                .into_iter()
                .flatten()
                .chain(wire_ab.iter().map(|(t, _)| *t))
                .chain(wire_ba.iter().map(|(t, _)| *t))
                .min()
                .unwrap_or(now + Duration::from_millis(1));
            now = next.max(now + Duration::from_micros(100));
            a.tick(now);
            b.tick(now);
        }
        panic!(
            "didn't finish: a in_flight {} window {} sent {} pto {} | b to_ack {:?} streams {:?}",
            a.in_flight,
            a.cc.window,
            a.sent.len(),
            a.pto_count,
            b.to_ack.len(),
            b.streams
                .iter()
                .map(|(k, s)| (*k, s.recv.max(), s.recv.readable()))
                .collect::<Vec<_>>()
        );
    }

    fn transfer(drop: u64, size: usize) {
        let (mut a, mut b, now) = pair(false);
        let data: Vec<u8> = (0..size).map(|i| (i * 7 + i / 251) as u8).collect();
        let id = a.open_stream(now).unwrap();
        let mut sent = 0;
        let mut got = Vec::new();
        let mut bid = None;
        let mut buf = vec![0; 65536];
        let mut net = Net { x: 42, drop };
        run(&mut a, &mut b, now, &mut net, |a, b, now| {
            if sent < data.len() {
                sent += a.write(id, &data[sent..], now).unwrap();
                if sent == data.len() {
                    a.finish(id);
                }
            }
            if bid.is_none() {
                bid = b.accept_stream();
            }
            if let Some(bid) = bid {
                loop {
                    match b.read(bid, &mut buf, now) {
                        Read::Data(n) => got.extend_from_slice(&buf[..n]),
                        Read::End => return a.unacked(id) == 0,
                        _ => break,
                    }
                }
            }
            false
        });
        eprintln!("sent {sent} got {}", got.len());
        assert_eq!(got.len(), data.len());
        assert!(got == data);
    }

    #[test]
    fn transfer_clean() {
        transfer(0, 3 << 20);
    }

    #[test]
    fn transfer_lossy() {
        transfer(10, 1 << 20);
    }

    #[test]
    fn transfer_very_lossy() {
        transfer(3, 200_000);
    }

    #[test]
    fn replays_dropped() {
        let (mut a, mut b, now) = pair(false);
        let id = a.open_stream(now).unwrap();
        a.write(id, b"x", now).unwrap();
        let (_, p) = a.poll_transmit(now).unwrap();
        deliver(&mut b, now, &p);
        deliver(&mut b, now, &p);
        let bid = b.accept_stream().unwrap();
        let mut buf = [0; 8];
        assert_eq!(b.read(bid, &mut buf, now), Read::Data(1));
        assert!(b.accept_stream().is_none());
        assert_eq!(b.read(bid, &mut buf, now), Read::Blocked);
    }

    #[test]
    fn close_and_dead() {
        let (mut a, mut b, now) = pair(false);
        a.close("bye");
        let (_, p) = a.poll_transmit(now).unwrap();
        assert!(a.is_closed());
        deliver(&mut b, now, &p);
        assert!(b.is_closed());
        let events: Vec<Event> = std::iter::from_fn(|| b.poll_event()).collect();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::Closed(r) if r.contains("bye")))
        );

        let (mut a, _, now) = pair(false);
        a.tick(now + DEAD);
        assert_eq!(a.closed_reason(), Some("timed out"));
    }

    #[test]
    fn paths_move_to_direct() {
        let (mut a, mut b, now) = pair(true);
        a.set_relay_ok(true, now);
        b.set_relay_ok(true, now);
        let da: PathAddr = PathAddr::Udp("10.0.0.2:7701".parse().unwrap());
        let db: PathAddr = PathAddr::Udp("10.0.0.1:7701".parse().unwrap());
        a.add_candidate(da, Origin::Local, now);
        a.tick(now);
        // the challenge goes to b's direct address; b answers it there
        let mut moved = false;
        for _ in 0..10 {
            while let Some((to, p)) = a.poll_transmit(now) {
                if let Some(wire::Packet::Data {
                    counter,
                    header,
                    ciphertext,
                    ..
                }) = wire::parse_packet(&p)
                {
                    let from = if to == da { db } else { PathAddr::Relay };
                    b.handle(now, from, counter, header, ciphertext);
                }
            }
            while let Some((to, p)) = b.poll_transmit(now) {
                if let Some(wire::Packet::Data {
                    counter,
                    header,
                    ciphertext,
                    ..
                }) = wire::parse_packet(&p)
                {
                    let from = if to == db { da } else { PathAddr::Relay };
                    a.handle(now, from, counter, header, ciphertext);
                }
            }
            while let Some(e) = a.poll_event() {
                if e == Event::PathChanged(da) {
                    moved = true;
                }
            }
        }
        assert!(moved);
        assert_eq!(a.path, da);
        // b learned a's address from the challenge
        assert!(b.paths().iter().any(|p| p.addr == db));
        // no more answers: back to the relay once trust runs out
        a.tick(now + TRUST + Duration::from_millis(10));
        assert_eq!(a.path, PathAddr::Relay);
    }
}
