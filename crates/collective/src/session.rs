//! A session with a peer (or the relay), sans I/O: packets in, packets out,
//! timers. It carries the reliability (acks, loss, retransmission), the
//! congestion window, the streams and datagrams, and, between members, the
//! paths: which ones work, and which one to use.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::keys::KeyId;
use crate::noise::{Keys, TAG, TransportRecv, TransportSend};
use crate::random::Random;
use crate::ranges::Ranges;
use crate::recovery::{MAX_ACK_DELAY, NewReno, Pacer, Rtt};
use crate::stream::{CONN_WINDOW, Read, Stream, WINDOW};
use crate::wire::{
    self, Ack, DATA_HEADER, Frame, MAX_PMTUD_PACKET, MAX_RELAY_PACKET, PathAddr,
    SAFE_RELAY_PEER_PACKET,
};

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
/// Default interval between ephemeral re-handshakes (1 hour)
pub const REKEY_AFTER: Duration = Duration::from_secs(3600);
/// Also trigger an ephemeral re-handshake after this many packets sent in one key epoch
pub const REKEY_AFTER_PACKETS: u64 = 1 << 24;
/// How long previous-epoch receive keys remain valid for in-flight packets
const KEY_GRACE: Duration = DEAD;
/// How long staged responder keys wait for the initiator's confirming packet
const STAGED_TIMEOUT: Duration = DEAD;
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
    pub last_data: Option<Instant>,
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
    /// Still on the relay while in use: send a synchronized Punch (CallMeMaybe)
    /// to coordinate simultaneous direct probing with the peer
    WantPunch,
    /// Ephemeral re-handshake completed for key epoch
    Rekeyed(u64),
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
    MaxData,
    Reset {
        id: u64,
        code: u64,
        final_size: u64,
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
    MaxData,
    Reset { id: u64, code: u64, final_size: u64 },
    Stop { id: u64, code: u64 },
    Ping,
}

struct RecvSlot {
    local_index: u32,
    recv: TransportRecv,
    received: Ranges,
    recv_floor: u64,
    recv_base: Option<u64>,
}

impl RecvSlot {
    fn new(local_index: u32, recv: TransportRecv, recv_base: Option<u64>) -> RecvSlot {
        RecvSlot {
            local_index,
            recv,
            received: Ranges::new(),
            recv_floor: 0,
            recv_base,
        }
    }

    fn decrypt(
        &mut self,
        counter: u64,
        header: &[u8],
        ct: &[u8],
        max_packet: usize,
    ) -> Option<Vec<u8>> {
        if counter == u64::MAX
            || counter < self.recv_floor
            || self.received.contains(counter)
            || ct.len() > max_packet
        {
            return None;
        }
        let mut plain = vec![0; ct.len()];
        let n = self.recv.decrypt_at(counter, header, ct, &mut plain).ok()?;
        plain.truncate(n);
        self.received.insert(counter..counter + 1);
        let largest = self.received.max().unwrap_or(0);
        if largest >= REPLAY_WINDOW && largest - REPLAY_WINDOW > self.recv_floor {
            self.recv_floor = largest - REPLAY_WINDOW;
            self.received.remove_below(self.recv_floor);
        }
        Some(plain)
    }
}

struct StagedKey {
    epoch: u64,
    remote_index: u32,
    send: TransportSend,
    recv: RecvSlot,
    hash: Vec<u8>,
    started: Instant,
}

struct PrevRecv {
    slot: RecvSlot,
    expires: Instant,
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
    /// initial handshake hash (stable across rekeys, used for session binding)
    pub hash: Vec<u8>,
    /// latest key epoch's handshake hash (chained into the next rekey prologue)
    rekey_hash: Vec<u8>,
    key_epoch: u64,
    last_rekey: Instant,
    rekey_after: Duration,
    rekey_enabled: bool,
    rekey_in_flight: bool,
    send_keys: TransportSend,
    send_base: u64,
    send_base_acked: bool,
    curr_recv: RecvSlot,
    prev_recv: Option<PrevRecv>,
    staged: Option<StagedKey>,
    retired_indices: Vec<u32>,
    max_packet: usize,
    max_recv_packet: usize,
    /// Current effective outgoing packet size cap (1160 on relay, 1200 default direct,
    /// up to MAX_PMTUD_PACKET=1360 once DPLPMTUD succeeds)
    path_mtu: usize,
    /// In-flight PMTUD padded probe: (target_path, challenge_token, target_mtu)
    pmtud_probe: Option<(PathAddr, [u8; 8], usize)>,
    /// Queued PMTUD probe packet to transmit: (target_path, challenge_token, target_mtu)
    pmtud_pending: Option<(PathAddr, [u8; 8], usize)>,
    /// Whether PMTUD has already been attempted for the current active direct path
    pmtud_tried: bool,
    pub confirmed: bool,

    // receiving
    to_ack: Ranges,
    ack_dirty: bool,
    unacked_eliciting: u32,
    ack_at: Option<Instant>,
    largest_recv_at: Option<Instant>,

    // sending & pacing
    sent: BTreeMap<u64, Sent>,
    in_flight: usize,
    largest_acked: Option<u64>,
    pub rtt: Rtt,
    cc: NewReno,
    pacer: Pacer,
    pace_at: Option<Instant>,
    pto_count: u32,
    last_eliciting: Option<Instant>,
    loss_time: Option<Instant>,
    probes: u32,
    queued: VecDeque<Queued>,
    responses: VecDeque<(PathAddr, [u8; 8])>,
    challenges: VecDeque<(PathAddr, [u8; 8])>,
    /// Active birthday-paradox challenge tokens (recognised from any UDP source)
    birthday_challenges: Vec<([u8; 8], Instant)>,
    datagrams: VecDeque<Vec<u8>>,

    // streams & connection-level flow control (applies to all non-CONTROL streams)
    streams: BTreeMap<u64, Stream>,
    next_stream: u64,
    peer_streams_seen: BTreeSet<u64>,
    opened: VecDeque<u64>,
    /// streams whose state changed, for the application
    pub touched: BTreeSet<u64>,
    send_cursor: u64,
    conn_sent: u64,
    conn_send_max: u64,
    conn_recv_highest: u64,
    conn_consumed: u64,
    conn_recv_max: u64,
    /// stopped app streams already forgotten before receiving FIN/RESET_STREAM: id -> highest
    stopped_streams: HashMap<u64, u64>,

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
        let hash = keys.hash;
        let initial_mtu = if path == PathAddr::Relay {
            max_packet.min(SAFE_RELAY_PEER_PACKET)
        } else {
            max_packet
        };
        let max_recv_packet = max_packet.max(MAX_RELAY_PACKET);
        Session {
            random,
            peer,
            initiator,
            local_index,
            remote_index,
            rekey_hash: hash.clone(),
            hash,
            key_epoch: 0,
            last_rekey: now,
            rekey_after: REKEY_AFTER,
            rekey_enabled: false,
            rekey_in_flight: false,
            send_keys: keys.send,
            send_base: 0,
            send_base_acked: true,
            curr_recv: RecvSlot::new(local_index, keys.recv, Some(0)),
            prev_recv: None,
            staged: None,
            retired_indices: Vec::new(),
            max_packet,
            max_recv_packet,
            path_mtu: initial_mtu,
            pmtud_probe: None,
            pmtud_pending: None,
            pmtud_tried: false,
            confirmed: initiator,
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
            pacer: Pacer::new(max_packet, now),
            pace_at: None,
            pto_count: 0,
            last_eliciting: None,
            loss_time: None,
            probes: 0,
            queued: VecDeque::new(),
            responses: VecDeque::new(),
            challenges: VecDeque::new(),
            birthday_challenges: Vec::new(),
            datagrams: VecDeque::new(),
            streams,
            next_stream: if initiator { 1 } else { 2 },
            peer_streams_seen: BTreeSet::new(),
            opened: VecDeque::new(),
            touched: BTreeSet::new(),
            send_cursor: 0,
            conn_sent: 0,
            conn_send_max: CONN_WINDOW,
            conn_recv_highest: 0,
            conn_consumed: 0,
            conn_recv_max: CONN_WINDOW,
            stopped_streams: HashMap::new(),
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

    /// Current effective outgoing packet cap (incorporating relay safety cap and DPLPMTUD)
    pub fn path_mtu(&self) -> usize {
        self.path_mtu
    }

    /// Consecutive probe timeouts on the current path (0 when healthy)
    pub fn pto_count(&self) -> u32 {
        self.pto_count
    }

    pub fn key_epoch(&self) -> u64 {
        self.key_epoch
    }

    pub fn rekey_hash(&self) -> &[u8] {
        &self.rekey_hash
    }

    pub fn set_rekey_after(&mut self, d: Duration) {
        self.rekey_after = d;
    }

    /// Enables or disables timer-driven re-handshakes (enabled once verified/registered)
    pub fn set_rekey_enabled(&mut self, enabled: bool) {
        self.rekey_enabled = enabled;
    }

    /// Marks whether an initiator re-handshake is currently in flight
    pub fn set_rekey_in_flight(&mut self, in_flight: bool) {
        self.rekey_in_flight = in_flight;
    }

    /// True if the session is ready to start or accept a new ephemeral re-handshake
    pub fn can_rekey(&self) -> bool {
        self.closed.is_none()
            && self.close.is_none()
            && self.send_base_acked
            && !self.rekey_in_flight
            && self.staged.is_none()
    }

    /// True on the initiator when the re-handshake timer or packet threshold has fired
    pub fn rekey_due(&self, now: Instant) -> bool {
        self.initiator
            && self.rekey_enabled
            && self.can_rekey()
            && (now.saturating_duration_since(self.last_rekey) >= self.rekey_after
                || self.send_keys.next_counter() >= REKEY_AFTER_PACKETS)
    }

    fn next_send_pn(&self) -> u64 {
        self.send_base + self.send_keys.next_counter()
    }

    /// Initiator installs completed re-handshake keys immediately, keeping the
    /// previous receive keys for `KEY_GRACE` so in-flight packets still decrypt.
    pub fn activate_rekey(
        &mut self,
        epoch: u64,
        local_index: u32,
        remote_index: u32,
        keys: Keys,
        now: Instant,
    ) {
        let old_curr = std::mem::replace(
            &mut self.curr_recv,
            RecvSlot::new(local_index, keys.recv, None),
        );
        if let Some(older) = self.prev_recv.replace(PrevRecv {
            slot: old_curr,
            expires: now + KEY_GRACE,
        }) {
            self.retired_indices.push(older.slot.local_index);
        }
        let new_base = self.next_send_pn();
        self.local_index = local_index;
        self.remote_index = remote_index;
        self.send_keys = keys.send;
        self.send_base = new_base;
        self.send_base_acked = false;
        self.rekey_hash = keys.hash;
        self.key_epoch = epoch;
        self.last_rekey = now;
        self.rekey_in_flight = false;
        if !self.queued.contains(&Queued::Ping) {
            self.queued.push_back(Queued::Ping);
        }
        self.events.push_back(Event::Rekeyed(epoch));
    }

    /// Responder stages new re-handshake keys for decryption; sending switches
    /// once the initiator sends the first valid packet under the new keys.
    pub fn stage_rekey(
        &mut self,
        epoch: u64,
        local_index: u32,
        remote_index: u32,
        keys: Keys,
        now: Instant,
    ) {
        if let Some(old) = self.staged.replace(StagedKey {
            epoch,
            remote_index,
            send: keys.send,
            recv: RecvSlot::new(local_index, keys.recv, None),
            hash: keys.hash,
            started: now,
        }) {
            self.retired_indices.push(old.recv.local_index);
        }
    }

    /// Old wire local indices whose grace/staging window expired
    pub fn take_retired_indices(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.retired_indices)
    }

    /// All wire local indices currently bound to this session (active, staged, grace)
    pub fn local_indices(&self) -> Vec<u32> {
        let mut out = vec![self.curr_recv.local_index];
        if let Some(p) = &self.prev_recv {
            out.push(p.slot.local_index);
        }
        if let Some(s) = &self.staged {
            out.push(s.recv.local_index);
        }
        out
    }

    pub fn conn_send_window(&self) -> u64 {
        self.conn_send_max
    }

    pub fn conn_recv_window(&self) -> u64 {
        self.conn_recv_max
    }

    pub fn conn_receive_window() -> u64 {
        CONN_WINDOW
    }

    fn maybe_update_conn_window(&mut self) {
        if self.conn_recv_max.saturating_sub(self.conn_consumed) < CONN_WINDOW / 2 {
            self.conn_recv_max = self.conn_consumed + CONN_WINDOW;
            if !self.queued.contains(&Queued::MaxData) {
                self.queued.push_back(Queued::MaxData);
            }
        }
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

    /// A data packet for this session, addressed to wire index `receiver`, from `from`
    pub fn handle(
        &mut self,
        now: Instant,
        from: PathAddr,
        receiver: u32,
        counter: u64,
        header: &[u8],
        ct: &[u8],
    ) {
        if self.closed.is_some() {
            return;
        }
        #[derive(Clone, Copy)]
        enum Slot {
            Current,
            Staged,
            Prev,
        }
        let slot = if receiver == self.curr_recv.local_index {
            Slot::Current
        } else if self
            .staged
            .as_ref()
            .is_some_and(|s| s.recv.local_index == receiver)
        {
            Slot::Staged
        } else if self
            .prev_recv
            .as_ref()
            .is_some_and(|p| p.slot.local_index == receiver)
        {
            Slot::Prev
        } else {
            return;
        };
        let plain = match slot {
            Slot::Current => self.curr_recv.decrypt(counter, header, ct, self.max_recv_packet),
            Slot::Staged => self
                .staged
                .as_mut()
                .unwrap()
                .recv
                .decrypt(counter, header, ct, self.max_recv_packet),
            Slot::Prev => self
                .prev_recv
                .as_mut()
                .unwrap()
                .slot
                .decrypt(counter, header, ct, self.max_recv_packet),
        };
        let Some(plain) = plain else {
            return;
        };
        let frames = match wire::parse_frames(&plain) {
            Ok(f) => f,
            Err(_) => {
                self.close("malformed frames");
                return;
            }
        };
        // Resolve the packet-number base for this key slot before accounting ACKs
        let mut declared_base: Option<u64> = None;
        for f in &frames {
            if let Frame::PnBase(b) = *f {
                if let Some(prev) = declared_base
                    && prev != b
                {
                    self.close("conflicting pn base");
                    return;
                }
                declared_base = Some(b);
            }
        }
        let recv_slot = match slot {
            Slot::Current => &mut self.curr_recv,
            Slot::Staged => &mut self.staged.as_mut().unwrap().recv,
            Slot::Prev => &mut self.prev_recv.as_mut().unwrap().slot,
        };
        if let Some(b) = declared_base {
            match recv_slot.recv_base {
                None => recv_slot.recv_base = Some(b),
                Some(existing) if existing != b => {
                    self.close("conflicting pn base");
                    return;
                }
                Some(_) => {}
            }
        }
        let Some(base) = recv_slot.recv_base else {
            self.close("missing pn base");
            return;
        };
        let Some(pn) = base.checked_add(counter) else {
            self.close("packet number overflow");
            return;
        };

        // First valid packet under responder's staged key confirms and activates it
        if matches!(slot, Slot::Staged) {
            let staged = self.staged.take().unwrap();
            let old_curr = std::mem::replace(&mut self.curr_recv, staged.recv);
            if let Some(older) = self.prev_recv.replace(PrevRecv {
                slot: old_curr,
                expires: now + KEY_GRACE,
            }) {
                self.retired_indices.push(older.slot.local_index);
            }
            let new_base = self.next_send_pn();
            self.local_index = self.curr_recv.local_index;
            self.remote_index = staged.remote_index;
            self.send_keys = staged.send;
            self.send_base = new_base;
            self.send_base_acked = false;
            self.rekey_hash = staged.hash;
            self.key_epoch = staged.epoch;
            self.last_rekey = now;
            if !self.queued.contains(&Queued::Ping) {
                self.queued.push_back(Queued::Ping);
            }
            self.events.push_back(Event::Rekeyed(staged.epoch));
        }

        self.last_recv = now;
        if !self.confirmed {
            self.confirmed = true;
            self.events.push_back(Event::Confirmed);
        }
        // Passive peer-reflexive roaming: if authenticated data arrives from a
        // direct address we don't know (or don't currently trust), record it
        // and immediately challenge it rather than waiting for TRUST expiry.
        if self.probing && from.is_direct() {
            let has_data_frame = frames.iter().any(|f| {
                !matches!(
                    f,
                    Frame::PathChallenge(_) | Frame::PathResponse { .. } | Frame::Padding
                )
            });
            if !self.paths.iter().any(|p| p.addr == from) && self.paths.len() < MAX_PATHS {
                self.add_path(from, Origin::PeerReflexive, now);
                self.events.push_back(Event::PathSeen(from));
                self.challenge(from, now);
            } else if from != self.path
                && !self.paths.iter().any(|p| p.addr == from && p.trusted(now))
            {
                self.challenge(from, now);
            }
            if has_data_frame
                && let Some(p) = self.paths.iter_mut().find(|p| p.addr == from)
            {
                p.last_data = Some(now);
            }
        }
        let eliciting = frames.iter().any(|f| f.eliciting());
        if eliciting || frames.iter().any(|f| matches!(f, Frame::Stream { .. })) {
            if self.to_ack.max().is_none_or(|m| pn > m) {
                self.largest_recv_at = Some(now);
            }
            self.to_ack.insert(pn..pn + 1);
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
            Frame::Padding | Frame::Ping | Frame::PnBase(_) => {}
            Frame::Ack(a) => self.on_ack(now, a),
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => {
                if id != CONTROL
                    && let Some(&prev) = self.stopped_streams.get(&id)
                {
                    let Some(end) = offset.checked_add(data.len() as u64) else {
                        self.close("flow control");
                        return;
                    };
                    if end > prev {
                        let delta = end - prev;
                        if self.conn_recv_highest.saturating_add(delta) > self.conn_recv_max {
                            self.close("connection flow control");
                            return;
                        }
                        self.conn_recv_highest += delta;
                        self.conn_consumed += delta;
                        self.stopped_streams.insert(id, end);
                        self.maybe_update_conn_window();
                    }
                    if fin {
                        self.stopped_streams.remove(&id);
                    }
                    return;
                }
                if !self.stream_for_peer(id) {
                    return;
                }
                if id != CONTROL {
                    self.last_app = now;
                }
                let s = self.streams.get_mut(&id).unwrap();
                let (h_delta, c_delta) = match s.recv.on_data(offset, data, fin) {
                    Ok(d) => d,
                    Err(_) => {
                        self.close("flow control");
                        return;
                    }
                };
                if id != CONTROL {
                    if self.conn_recv_highest.saturating_add(h_delta) > self.conn_recv_max {
                        self.close("connection flow control");
                        return;
                    }
                    self.conn_recv_highest += h_delta;
                    self.conn_consumed += c_delta;
                    if c_delta > 0 {
                        self.maybe_update_conn_window();
                    }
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
            Frame::MaxData(max) => {
                if max > self.conn_send_max {
                    self.conn_send_max = max;
                }
            }
            Frame::ResetStream {
                id,
                code,
                final_size,
            } => {
                if id != CONTROL
                    && let Some(prev) = self.stopped_streams.remove(&id)
                {
                    if final_size < prev {
                        self.close("flow control");
                        return;
                    }
                    let delta = final_size - prev;
                    if self.conn_recv_highest.saturating_add(delta) > self.conn_recv_max {
                        self.close("connection flow control");
                        return;
                    }
                    self.conn_recv_highest += delta;
                    self.conn_consumed += delta;
                    if delta > 0 {
                        self.maybe_update_conn_window();
                    }
                    return;
                }
                if self.stream_for_peer(id) {
                    let s = self.streams.get_mut(&id).unwrap();
                    let was_reset = s.recv.reset.is_some();
                    let (h_delta, c_delta) = match s.recv.on_reset(code, final_size) {
                        Ok(d) => d,
                        Err(_) => {
                            self.close("flow control");
                            return;
                        }
                    };
                    if id != CONTROL {
                        if self.conn_recv_highest.saturating_add(h_delta) > self.conn_recv_max {
                            self.close("connection flow control");
                            return;
                        }
                        self.conn_recv_highest += h_delta;
                        self.conn_consumed += c_delta;
                        if c_delta > 0 {
                            self.maybe_update_conn_window();
                        }
                    }
                    if !was_reset {
                        self.touched.insert(id);
                    }
                }
            }
            Frame::StopSending { id, code } => {
                if let Some(s) = self.streams.get_mut(&id)
                    && s.send.stopped.is_none()
                    && s.send.reset.is_none()
                {
                    let final_size = s.send.next_offset();
                    s.send.stopped = Some(code);
                    s.send.do_reset(code);
                    self.queued.push_back(Queued::Reset {
                        id,
                        code,
                        final_size,
                    });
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
        for (pn, p) in newly {
            if !self.send_base_acked && pn >= self.send_base {
                self.send_base_acked = true;
            }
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
                SentFrame::MaxData => {
                    if !self.queued.contains(&Queued::MaxData) {
                        self.queued.push_back(Queued::MaxData);
                    }
                }
                SentFrame::Reset {
                    id,
                    code,
                    final_size,
                } => self.queued.push_back(Queued::Reset {
                    id,
                    code,
                    final_size,
                }),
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
            last_data: None,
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

    /// Immediately probes all known direct candidate paths (used when receiving
    /// a synchronized `Punch` / CallMeMaybe message from the peer).
    pub fn probe_now(&mut self, now: Instant) {
        if !self.probing || self.closed.is_some() {
            return;
        }
        let addrs: Vec<PathAddr> = self.paths.iter().map(|p| p.addr).collect();
        for a in addrs {
            self.challenge(a, now);
        }
        if self.probe_started.is_none() && !self.paths.is_empty() {
            self.probe_started = Some(now);
        }
    }

    /// Creates a fresh sealed `PathChallenge` packet for birthday-paradox probing
    /// and registers its 8-byte token so a `PathResponse` from *any* direct UDP
    /// source address validates that path without bloating `self.paths`.
    pub fn seal_birthday_challenge(&mut self, now: Instant) -> Option<Vec<u8>> {
        if !self.probing || self.closed.is_some() {
            return None;
        }
        let data: [u8; 8] = self.random.bytes();
        self.birthday_challenges
            .retain(|(_, t)| now.saturating_duration_since(*t) <= TRUST);
        if self.birthday_challenges.len() >= 16 {
            self.birthday_challenges.remove(0);
        }
        self.birthday_challenges.push((data, now));
        let mut f = Vec::new();
        Frame::PathChallenge(data).encode(&mut f);
        self.seal(&f, now)
    }

    /// Creates another sealed packet carrying an existing birthday token (so a
    /// single birthday burst of 256 packets shares one token slot while keeping
    /// strictly unique AEAD counters).
    pub fn seal_birthday_challenge_with(&mut self, token: [u8; 8], now: Instant) -> Option<Vec<u8>> {
        if !self.probing || self.closed.is_some() {
            return None;
        }
        let mut f = Vec::new();
        Frame::PathChallenge(token).encode(&mut f);
        self.seal(&f, now)
    }

    /// Allocates and registers a fresh birthday-probing challenge token.
    pub fn new_birthday_token(&mut self, now: Instant) -> [u8; 8] {
        let data: [u8; 8] = self.random.bytes();
        self.birthday_challenges
            .retain(|(_, t)| now.saturating_duration_since(*t) <= TRUST);
        if self.birthday_challenges.len() >= 16 {
            self.birthday_challenges.remove(0);
        }
        self.birthday_challenges.push((data, now));
        data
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
        // Check if this answers an in-flight DPLPMTUD padded probe
        if let Some((target, token, mtu)) = self.pmtud_probe
            && target == from
            && token == data
        {
            self.pmtud_probe = None;
            if self.path == from {
                self.path_mtu = mtu;
            }
            if let Some(p) = self.paths.iter_mut().find(|p| p.addr == from) {
                p.last_pong = Some(now);
            }
            if let Some(o) = observed {
                self.events.push_back(Event::Observed(o));
            }
            return;
        }
        let sent = if let Some(p) = self.paths.iter_mut().find(|p| p.addr == from)
            && let Some(i) = p.challenges.iter().position(|(d, _)| *d == data)
        {
            let (_, s) = p.challenges.remove(i);
            Some(s)
        } else if from.is_direct()
            && let Some((_, s)) = self
                .birthday_challenges
                .iter()
                .find(|(d, _)| *d == data)
                .copied()
        {
            if !self.paths.iter().any(|p| p.addr == from) && self.paths.len() < MAX_PATHS {
                self.add_path(from, Origin::PeerReflexive, now);
                self.events.push_back(Event::PathSeen(from));
            }
            Some(s)
        } else {
            None
        };
        let Some(sent) = sent else {
            return;
        };
        let Some(p) = self.paths.iter_mut().find(|p| p.addr == from) else {
            return;
        };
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
        // Detect NAT port rebinding: if the peer is actively sending authenticated
        // Data from a different trusted UDP port on the same IP, switch immediately
        // instead of waiting for the dead old port's TRUST window to expire.
        let rebind = match cur {
            PathAddr::Udp(old) if cur_trusted => {
                let cur_data = self
                    .paths
                    .iter()
                    .find(|p| p.addr == cur)
                    .and_then(|p| p.last_data);
                self.paths
                    .iter()
                    .filter(|p| {
                        p.trusted(now)
                            && matches!(p.addr, PathAddr::Udp(a) if a.ip() == old.ip() && a.port() != old.port())
                            && p.last_data.is_some()
                            && p.last_data > cur_data
                    })
                    .max_by_key(|p| p.last_data)
                    .map(|p| p.addr)
            }
            _ => None,
        };
        let new = if let Some(r) = rebind {
            r
        } else if let Some(b) = best(false) {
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
            // Reset PMTUD and pick safe baseline MTU for the new path
            self.pmtud_probe = None;
            self.pmtud_pending = None;
            self.pmtud_tried = false;
            self.path_mtu = if new == PathAddr::Relay {
                self.max_packet.min(SAFE_RELAY_PEER_PACKET)
            } else {
                self.max_packet
            };
            // Falling back to relay (e.g. after roaming onto a UDP-blocked network):
            // clear udp_answered & tcp_asked so direct TCP fallback can trigger again.
            if new == PathAddr::Relay {
                self.udp_answered = false;
                self.tcp_asked = None;
                self.probe_started = Some(now);
            }
            // another path: measure it again
            self.rtt = Rtt::default();
            if let Some(r) = rtt_of(new, &self.paths) {
                self.rtt.update(r, Duration::ZERO);
            }
            self.cc = NewReno::new(self.path_mtu);
            self.pacer.reset(now);
            self.pace_at = None;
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
            // While stuck on the relay and in use, request a synchronized
            // Punch (CallMeMaybe) so both sides open NAT pinholes together.
            if used && self.path == PathAddr::Relay && self.relay_ok {
                self.events.push_back(Event::WantPunch);
            }
            self.next_probe = used.then_some(now + PROBE_EVERY);
        } else if self.next_probe.is_none() && used {
            self.next_probe = Some(now);
        }
        // Schedule one DPLPMTUD padded probe once a direct UDP path is active
        if used
            && matches!(self.path, PathAddr::Udp(_))
            && !self.pmtud_tried
            && self.path_mtu < MAX_PMTUD_PACKET
        {
            self.pmtud_tried = true;
            let token: [u8; 8] = self.random.bytes();
            self.pmtud_pending = Some((self.path, token, MAX_PMTUD_PACKET));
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
            self.pace_at,
            self.loss_time.or_else(|| self.pto_deadline()),
            self.prev_recv.as_ref().map(|p| p.expires),
            self.staged.as_ref().map(|s| s.started + STAGED_TIMEOUT),
            (self.initiator && self.rekey_enabled && self.can_rekey())
                .then_some(self.last_rekey + self.rekey_after),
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
        if self.pace_at.is_some_and(|t| t <= now) {
            self.pace_at = None;
        }
        if let Some(p) = &self.prev_recv
            && now >= p.expires
        {
            let expired = self.prev_recv.take().unwrap();
            self.retired_indices.push(expired.slot.local_index);
        }
        if let Some(s) = &self.staged
            && now.saturating_duration_since(s.started) >= STAGED_TIMEOUT
        {
            let expired = self.staged.take().unwrap();
            self.retired_indices.push(expired.recv.local_index);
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
            // DPLPMTUD blackhole detection (RFC 8899 §5.4): on direct peer
            // sessions, if consecutive PTOs occur above the safe baseline MTU,
            // drop back immediately. Never shrink relay transport sessions
            // (probing == false), which must carry full forwarded peer packets.
            if self.probing && self.pto_count >= 2 && self.path_mtu > SAFE_RELAY_PEER_PACKET {
                self.path_mtu = SAFE_RELAY_PEER_PACKET;
                self.pmtud_probe = None;
                self.pmtud_pending = None;
            }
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

    fn has_paced_data(&self) -> bool {
        if !self.datagrams.is_empty() {
            return true;
        }
        let conn_avail = self.conn_send_max.saturating_sub(self.conn_sent);
        self.streams.iter().any(|(&id, s)| {
            let avail = if id == CONTROL { u64::MAX } else { conn_avail };
            s.send.wants_send_with(avail)
        })
    }

    // ---- sending

    /// The next packet to send, and where; None when there's nothing
    pub fn poll_transmit(&mut self, now: Instant) -> Option<(PathAddr, Vec<u8>)> {
        if self.closed.is_some() {
            return None;
        }
        // what is queued goes before the close (for a second at most)
        let conn_avail = self.conn_send_max.saturating_sub(self.conn_sent);
        let pending_send = !self.queued.is_empty()
            || !self.sent.is_empty()
            || self.streams.iter().any(|(&id, s)| {
                let avail = if id == CONTROL { u64::MAX } else { conn_avail };
                s.send.wants_send_with(avail)
            });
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
        if let Some((to, token, target_mtu)) = self.pmtud_pending.take() {
            let pn_base_len = if self.send_base_acked {
                0
            } else {
                wire::pn_base_overhead(self.send_base)
            };
            let target_plain = target_mtu.saturating_sub(DATA_HEADER + TAG + pn_base_len);
            let mut f = Vec::with_capacity(target_plain);
            Frame::PathChallenge(token).encode(&mut f);
            if f.len() < target_plain {
                f.resize(target_plain, 0);
            }
            self.pmtud_probe = Some((to, token, target_mtu));
            return self.seal(&f, now).map(|p| (to, p));
        }
        let pn_base_len = if self.send_base_acked {
            0
        } else {
            wire::pn_base_overhead(self.send_base)
        };
        let budget = self.path_mtu.saturating_sub(DATA_HEADER + TAG + pn_base_len);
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
                Queued::MaxData => {
                    Frame::MaxData(self.conn_recv_max).encode(&mut b);
                    Some(SentFrame::MaxData)
                }
                Queued::Reset {
                    id,
                    code,
                    final_size,
                } => {
                    Frame::ResetStream {
                        id,
                        code,
                        final_size,
                    }
                    .encode(&mut b);
                    Some(SentFrame::Reset {
                        id,
                        code,
                        final_size,
                    })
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

        let cwnd_ok = self.in_flight + self.path_mtu <= self.cc.window;
        let pace_at = if cwnd_ok && self.probes == 0 && self.has_paced_data() {
            self.pacer.delay(now, self.cc.window, self.rtt.srtt)
        } else {
            None
        };
        self.pace_at = pace_at;
        let may_send = (cwnd_ok && pace_at.is_none()) || self.probes > 0;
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
        let pn = self.next_send_pn();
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
            self.pacer.on_sent(now, pkt.len(), self.cc.window, self.rtt.srtt);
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
        let conn_avail = self.conn_send_max.saturating_sub(self.conn_sent);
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
            .filter(|(id, s)| **id != CONTROL && s.send.wants_send_with(conn_avail))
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
                let avail = if id == CONTROL {
                    u64::MAX
                } else {
                    self.conn_send_max.saturating_sub(self.conn_sent)
                };
                let s = self.streams.get_mut(&id).unwrap();
                let over = wire::stream_overhead(id, s.send.peer_max, room);
                if room <= over {
                    return;
                }
                let Some((off, data, fin, fresh)) = s.send.next_frame_with(room - over, avail)
                else {
                    break;
                };
                if id != CONTROL {
                    self.conn_sent += fresh as u64;
                }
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
        let mut prefixed;
        let payload = if !self.send_base_acked {
            prefixed = Vec::with_capacity(wire::pn_base_overhead(self.send_base) + plain.len());
            Frame::PnBase(self.send_base).encode(&mut prefixed);
            prefixed.extend_from_slice(plain);
            &prefixed
        } else {
            plain
        };
        let counter = self.send_keys.next_counter();
        let header = wire::data_header(self.remote_index, counter);
        let mut pkt = vec![0; DATA_HEADER + payload.len() + TAG];
        pkt[..DATA_HEADER].copy_from_slice(&header);
        let (c, n) = self
            .send_keys
            .encrypt_next(&header, payload, &mut pkt[DATA_HEADER..])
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
            let final_size = s.send.next_offset();
            s.send.do_reset(code);
            self.queued.push_back(Queued::Reset {
                id,
                code,
                final_size,
            });
        }
    }

    pub fn read(&mut self, id: u64, buf: &mut [u8], now: Instant) -> Read {
        let Some(s) = self.streams.get_mut(&id) else {
            return Read::Reset(u64::MAX);
        };
        let r = s.recv.read(buf);
        if let Read::Data(n) = r {
            if id != CONTROL {
                self.last_app = now;
            }
            if s.recv.window_update().is_some() {
                self.queued.push_back(Queued::MaxStreamData(id));
            }
            if id != CONTROL {
                self.conn_consumed += n as u64;
                self.maybe_update_conn_window();
            }
        }
        r
    }

    pub fn readable(&self, id: u64) -> bool {
        self.streams.get(&id).is_some_and(|s| s.recv.readable())
    }

    /// We read no more of `id`
    pub fn stop(&mut self, id: u64, code: u64) {
        let mut delta = 0;
        let mut stopped = false;
        if let Some(s) = self.streams.get_mut(&id)
            && !s.recv.done()
        {
            delta = s.recv.do_stop();
            stopped = true;
            self.queued.push_back(Queued::Stop { id, code });
        }
        if stopped && id != CONTROL && delta > 0 {
            self.conn_consumed += delta;
            self.maybe_update_conn_window();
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
            if let Some(s) = self.streams.remove(&id)
                && s.recv.stopped
                && !s.recv.has_final_size()
                && self.stopped_streams.len() < MAX_PEER_STREAMS * 4
            {
                self.stopped_streams.insert(id, s.recv.highest());
            }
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
            receiver,
            counter,
            header,
            ciphertext,
        }) = wire::parse_packet(pkt)
        {
            to.handle(now, PathAddr::Relay, receiver, counter, header, ciphertext);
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
                    receiver,
                    counter,
                    header,
                    ciphertext,
                }) = wire::parse_packet(&p)
                {
                    let from = if to == da { db } else { PathAddr::Relay };
                    b.handle(now, from, receiver, counter, header, ciphertext);
                }
            }
            while let Some((to, p)) = b.poll_transmit(now) {
                if let Some(wire::Packet::Data {
                    receiver,
                    counter,
                    header,
                    ciphertext,
                }) = wire::parse_packet(&p)
                {
                    let from = if to == db { da } else { PathAddr::Relay };
                    a.handle(now, from, receiver, counter, header, ciphertext);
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

    #[test]
    fn pacing_spaces_burst() {
        let (mut a, _, now) = pair(false);
        let id = a.open_stream(now).unwrap();
        // Queue enough data for 10 full packets (initial cwnd = 10)
        a.write(id, &vec![0xab; 12_000], now).unwrap();

        let mut sent_t0 = 0;
        while a.poll_transmit(now).is_some() {
            sent_t0 += 1;
        }
        // Only PACING_BURST_PACKETS (4) go out in the initial burst
        assert_eq!(sent_t0, crate::recovery::PACING_BURST_PACKETS);

        // Session exposes a pacing deadline in the near future
        let next = a.timeout().expect("pacing deadline expected");
        assert!(next > now && next < now + Duration::from_secs(1));

        // Before deadline: nothing sends
        assert!(a.poll_transmit(now + Duration::from_micros(1)).is_none());

        // At deadline: one more packet sends
        a.tick(next);
        assert!(a.poll_transmit(next).is_some());
    }

    #[test]
    fn connection_flow_control_multi_stream() {
        let (mut a, mut b, now) = pair(false);
        // Open 6 streams and write 1 MiB to each (6 MiB > CONN_WINDOW = 4 MiB)
        let mut sids = Vec::new();
        for _ in 0..6 {
            let id = a.open_stream(now).unwrap();
            assert_eq!(a.write(id, &vec![0x5a; WINDOW as usize], now).unwrap(), WINDOW as usize);
            a.finish(id);
            sids.push(id);
        }
        // Run WITHOUT reading on b until a stops making progress (hits CONN_WINDOW)
        let mut net = Net { x: 7, drop: 0 };
        let stop_at = now + Duration::from_secs(2);
        let t1 = run(&mut a, &mut b, now, &mut net, |a, _, t| {
            t >= stop_at && a.conn_sent == CONN_WINDOW
        });
        assert_eq!(a.conn_sent, CONN_WINDOW);
        assert_eq!(b.conn_recv_highest, CONN_WINDOW);
        assert!(!b.is_closed());

        // Stream 0 (CONTROL) must remain completely unblocked even when CONN_WINDOW is full!
        let ctrl_msg = b"urgent-crl-update";
        a.write(CONTROL, ctrl_msg, t1).unwrap();
        let mut got_ctrl = Vec::new();
        let mut cbuf = [0u8; 64];
        let t2 = run(&mut a, &mut b, t1, &mut net, |_, b, t| {
            while let Read::Data(n) = b.read(CONTROL, &mut cbuf, t) {
                got_ctrl.extend_from_slice(&cbuf[..n]);
            }
            got_ctrl == ctrl_msg
        });
        assert_eq!(got_ctrl, ctrl_msg);

        // Now read all 6 streams on b: MaxData updates replenish the window and all 6 MiB arrive
        let mut accepted = Vec::new();
        let mut total_read = 0usize;
        let mut done_streams = BTreeSet::new();
        let mut buf = vec![0u8; 65536];
        run(&mut a, &mut b, t2, &mut net, |a, b, t| {
            while let Some(id) = b.accept_stream() {
                accepted.push(id);
            }
            for &id in &accepted {
                if done_streams.contains(&id) {
                    continue;
                }
                loop {
                    match b.read(id, &mut buf, t) {
                        Read::Data(n) => total_read += n,
                        Read::End => {
                            done_streams.insert(id);
                            break;
                        }
                        _ => break,
                    }
                }
            }
            done_streams.len() == 6 && sids.iter().all(|&id| a.send_done(id))
        });
        assert_eq!(total_read, 6 * WINDOW as usize);
        assert!(a.conn_send_window() > CONN_WINDOW);
    }

    #[test]
    fn connection_flow_control_reset_and_stop_no_leak() {
        let (mut a, mut b, now) = pair(false);
        let mut net = Net { x: 99, drop: 12 };
        let chunk = vec![0x33u8; 256 * 1024]; // 256 KiB per stream
        // 24 streams * 256 KiB = 6 MiB > CONN_WINDOW (4 MiB):
        // alternating sender-reset and receiver-stop/release must leak 0 bytes of window
        let mut t = now;
        for round in 0..24u64 {
            let id = a.open_stream(t).unwrap();
            a.write(id, &chunk, t).unwrap();
            let mut stopped = false;
            let mut reset_sent = false;
            let mut bid = None;
            t = run(&mut a, &mut b, t, &mut net, |a, b, now| {
                if bid.is_none() {
                    bid = b.accept_stream();
                }
                if round % 2 == 0 {
                    // Receiver stops & releases immediately after seeing the stream
                    if let Some(id) = bid
                        && !stopped
                    {
                        b.release(id);
                        stopped = true;
                    }
                    a.stopped(id).is_some() && b.stopped_streams.is_empty()
                } else {
                    // Sender resets after some data is in flight
                    if !reset_sent && a.streams[&id].send.next_offset() >= 64 * 1024 {
                        a.reset(id, 42);
                        reset_sent = true;
                    }
                    bid.is_some_and(|id| {
                        let mut tmp = [0u8; 16];
                        matches!(b.read(id, &mut tmp, now), Read::Reset(42))
                    })
                }
            });
            a.release(id);
            if let Some(id) = bid {
                b.release(id);
            }
        }
        // Final stream must still transfer cleanly with full window available
        let final_id = a.open_stream(t).unwrap();
        let payload = vec![0x77u8; 512 * 1024];
        a.write(final_id, &payload, t).unwrap();
        a.finish(final_id);
        let mut bid = None;
        let mut got = Vec::new();
        let mut buf = vec![0u8; 65536];
        run(&mut a, &mut b, t, &mut net, |a, b, now| {
            if bid.is_none() {
                bid = b.accept_stream();
            }
            if let Some(id) = bid {
                loop {
                    match b.read(id, &mut buf, now) {
                        Read::Data(n) => got.extend_from_slice(&buf[..n]),
                        Read::End => return a.send_done(final_id),
                        _ => break,
                    }
                }
            }
            false
        });
        assert_eq!(got, payload);
        assert!(b.conn_recv_highest <= b.conn_recv_max);
    }

    #[test]
    fn connection_flow_control_violation_closes() {
        let (mut a, mut b, now) = pair(false);
        // Artificially raise sender's view of peer connection window so it sends > CONN_WINDOW
        a.conn_send_max = CONN_WINDOW * 2;
        for _ in 0..5 {
            let id = a.open_stream(now).unwrap();
            a.write(id, &vec![1u8; WINDOW as usize], now).unwrap();
        }
        let mut net = Net { x: 1, drop: 0 };
        run(&mut a, &mut b, now, &mut net, |_, b, _| b.is_closed());
        assert_eq!(b.closed_reason(), Some("connection flow control"));
    }

    #[test]
    fn seamless_rekey_under_loss_and_reordering() {
        let ia = Identity::generate(Suite::Pq768, crate::random::os());
        let ib = Identity::generate(Suite::Pq768, crate::random::os());
        let c = AdminKey::generate(Suite::Pq768, crate::random::os()).collective();
        let p0 = noise::prologue(Kind::Peer, Suite::Pq768, &c);
        let (m1, mut init) = PeerInitiator::start(&ia, &ib.public, &p0, crate::random::os()).unwrap();
        let (_, m2, kb) = noise::peer_respond(&ib, &p0, &m1, crate::random::os()).unwrap();
        let ka = init.finish(&m2).unwrap();
        let now = Instant::now();
        let mut a = Session::new(
            ib.id,
            true,
            10,
            20,
            ka,
            PathAddr::Relay,
            wire::MAX_PACKET,
            false,
            now,
            Random::new(crate::random::os()),
        );
        let mut b = Session::new(
            ia.id,
            false,
            20,
            10,
            kb,
            PathAddr::Relay,
            wire::MAX_PACKET,
            false,
            now,
            Random::new(crate::random::os()),
        );

        let size = 6 << 20; // 6 MiB (> CONN_WINDOW, exercises MaxData + pacing + 3 rekeys!)
        let data: Vec<u8> = (0..size).map(|i| (i * 13 + i / 257) as u8).collect();
        let id = a.open_stream(now).unwrap();
        let mut sent = 0;
        let mut got = Vec::new();
        let mut bid = None;
        let mut buf = vec![0u8; 65536];
        let mut net = Net { x: 12345, drop: 10 };
        let mut rekeys_done = 0u64;
        let mut next_idx = 100u32;

        let t_end = run(&mut a, &mut b, now, &mut net, |a, b, t| {
            // Trigger 3 seamless ephemeral re-handshakes mid-transfer (at 1M, 3M, 5M)
            let target_rekeys = if got.len() >= 5 << 20 {
                3
            } else if got.len() >= 3 << 20 {
                2
            } else if got.len() >= 1 << 20 {
                1
            } else {
                0
            };
            if rekeys_done < target_rekeys
                && a.key_epoch() == rekeys_done
                && b.key_epoch() == rekeys_done
                && a.can_rekey()
                && b.can_rekey()
            {
                let epoch = rekeys_done + 1;
                let rp = noise::rekey_prologue(
                    Kind::Peer,
                    Suite::Pq768,
                    &c,
                    a.rekey_hash(),
                    epoch,
                );
                assert_eq!(a.rekey_hash(), b.rekey_hash());
                let (rm1, mut ri) =
                    PeerInitiator::start(&ia, &ib.public, &rp, crate::random::os()).unwrap();
                let (who, rm2, rkb) =
                    noise::peer_respond(&ib, &rp, &rm1, crate::random::os()).unwrap();
                assert_eq!(who, ia.public);
                let rka = ri.finish(&rm2).unwrap();
                let la = next_idx;
                let lb = next_idx + 1;
                next_idx += 2;
                b.stage_rekey(epoch, lb, la, rkb, t);
                a.activate_rekey(epoch, la, lb, rka, t);
                rekeys_done = epoch;
            }
            if sent < data.len() {
                sent += a.write(id, &data[sent..], t).unwrap();
                if sent == data.len() {
                    a.finish(id);
                }
            }
            if bid.is_none() {
                bid = b.accept_stream();
            }
            if let Some(bid) = bid {
                loop {
                    match b.read(bid, &mut buf, t) {
                        Read::Data(n) => got.extend_from_slice(&buf[..n]),
                        Read::End => return a.unacked(id) == 0 && b.key_epoch() == 3,
                        _ => break,
                    }
                }
            }
            false
        });
        assert_eq!(a.key_epoch(), 3);
        assert_eq!(b.key_epoch(), 3);
        assert_eq!(got.len(), data.len());
        assert!(got == data);

        // Advance past KEY_GRACE (keeping session alive) and verify old keys retire
        let mut t = t_end;
        for _ in 0..4 {
            t += Duration::from_secs(9);
            a.tick(t);
            b.tick(t);
            while let Some((_, p)) = a.poll_transmit(t) {
                deliver(&mut b, t, &p);
            }
            while let Some((_, p)) = b.poll_transmit(t) {
                deliver(&mut a, t, &p);
            }
        }
        assert!(!a.take_retired_indices().is_empty());
        assert!(!b.take_retired_indices().is_empty());
        assert_eq!(a.local_indices().len(), 1);
        assert_eq!(b.local_indices().len(), 1);
    }

    #[test]
    fn pmtud_upgrade_and_blackhole_fallback() {
        use crate::wire::Packet;
        let (mut a, mut b, now) = pair(true);
        // Relay path caps outgoing peer packets to SAFE_RELAY_PEER_PACKET (1160)
        assert_eq!(a.path_mtu(), SAFE_RELAY_PEER_PACKET);
        let da = PathAddr::Udp("10.0.0.2:7701".parse().unwrap());
        let db = PathAddr::Udp("10.0.0.1:7701".parse().unwrap());
        a.add_candidate(da, Origin::Local, now);
        b.add_candidate(db, Origin::Local, now);
        let id = a.open_stream(now).unwrap();
        let mut t = now;
        let mut saw_pmtud_pkt = false;
        for _ in 0..40 {
            a.tick(t);
            b.tick(t);
            while let Some((to, p)) = a.poll_transmit(t) {
                if p.len() == MAX_PMTUD_PACKET {
                    saw_pmtud_pkt = true;
                }
                let from = if to == da { db } else { PathAddr::Relay };
                if let Some(Packet::Data {
                    receiver,
                    counter,
                    header,
                    ciphertext,
                }) = wire::parse_packet(&p)
                {
                    b.handle(t, from, receiver, counter, header, ciphertext);
                }
            }
            while let Some((to, p)) = b.poll_transmit(t) {
                let from = if to == db { da } else { PathAddr::Relay };
                if let Some(Packet::Data {
                    receiver,
                    counter,
                    header,
                    ciphertext,
                }) = wire::parse_packet(&p)
                {
                    a.handle(t, from, receiver, counter, header, ciphertext);
                }
            }
            if a.path == da && a.path_mtu() == MAX_PMTUD_PACKET {
                break;
            }
            t += Duration::from_millis(50);
        }
        assert!(saw_pmtud_pkt, "expected a 1360-byte padded DPLPMTUD probe");
        assert_eq!(a.path, da);
        assert_eq!(a.path_mtu(), MAX_PMTUD_PACKET);

        // Now simulate a path MTU blackhole: drop all packets from `a` so 2 PTOs fire
        a.write(id, &[42u8; 4096], t).unwrap();
        while a.poll_transmit(t).is_some() {}
        for _ in 0..20 {
            t += Duration::from_millis(250);
            a.tick(t);
            while a.poll_transmit(t).is_some() {}
            if a.path_mtu() == SAFE_RELAY_PEER_PACKET {
                break;
            }
        }
        assert_eq!(
            a.path_mtu(),
            SAFE_RELAY_PEER_PACKET,
            "blackhole should drop MTU back to SAFE_RELAY_PEER_PACKET"
        );
    }

    #[test]
    fn udp_answered_resets_on_relay_fallback() {
        use crate::wire::Packet;
        let (mut a, mut b, now) = pair(true);
        a.set_relay_ok(true, now);
        b.set_relay_ok(true, now);
        let da = PathAddr::Udp("10.0.0.2:7701".parse().unwrap());
        let db = PathAddr::Udp("10.0.0.1:7701".parse().unwrap());
        a.add_candidate(da, Origin::Local, now);
        b.add_candidate(db, Origin::Local, now);
        let _id = a.open_stream(now).unwrap();
        let mut t = now;
        for _ in 0..20 {
            a.tick(t);
            b.tick(t);
            while let Some((to, p)) = a.poll_transmit(t) {
                let from = if to == da { db } else { PathAddr::Relay };
                if let Some(Packet::Data {
                    receiver,
                    counter,
                    header,
                    ciphertext,
                }) = wire::parse_packet(&p)
                {
                    b.handle(t, from, receiver, counter, header, ciphertext);
                }
            }
            while let Some((to, p)) = b.poll_transmit(t) {
                let from = if to == db { da } else { PathAddr::Relay };
                if let Some(Packet::Data {
                    receiver,
                    counter,
                    header,
                    ciphertext,
                }) = wire::parse_packet(&p)
                {
                    a.handle(t, from, receiver, counter, header, ciphertext);
                }
            }
            if a.path == da {
                break;
            }
            t += Duration::from_millis(50);
        }
        assert_eq!(a.path, da);
        // Drain prior events
        while a.poll_event().is_some() {}

        // Now block all UDP (only deliver relay packets): trust expires -> fallback to Relay ->
        // udp_answered resets -> WantTcp fires again!
        let mut wanted_tcp = false;
        for _ in 0..40 {
            t += Duration::from_millis(500);
            a.tick(t);
            b.tick(t);
            while let Some((to, p)) = a.poll_transmit(t) {
                if to == PathAddr::Relay {
                    deliver(&mut b, t, &p);
                }
            }
            while let Some((to, p)) = b.poll_transmit(t) {
                if to == PathAddr::Relay {
                    deliver(&mut a, t, &p);
                }
            }
            while let Some(e) = a.poll_event() {
                if matches!(e, Event::WantTcp(ref addrs) if addrs.contains(&"10.0.0.2:7701".parse().unwrap()))
                {
                    wanted_tcp = true;
                }
            }
            if wanted_tcp {
                break;
            }
        }
        assert!(wanted_tcp, "expected WantTcp after falling back from UDP to relay");
    }
}
