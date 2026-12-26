//! A member's node, sans I/O: a client's or a service's sessions with its
//! peers (a client opens them to services; a service takes them from
//! clients) and with the relay, the handshakes (`IK`/`pqIK` with peers,
//! `XX`/`pqXX` with the relay), stateless cookies, handshake fragmentation,
//! the directory, what it trusts (the admin chain, the revocation list), and
//! its endpoints.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cert::{Cert, Crl, Membership, Role, Trust};
use crate::codec::canonical;
use crate::control::{
    ControlQueue, Decoder, Endpoint, FromRelay, Member, PeerMsg, ToRelay,
};
use crate::keys::{AdminPublicKey, Identity, KeyId, PublicKey, Suite};
use crate::noise::{self, Kind, PeerInitiator, RelayInitStep, RelayInitiator};
use crate::random::{Random, SEED};
use crate::session::{CONTROL, Event, Origin, REKEY_AFTER, Session};
use crate::stream::Read;
use crate::wire::{
    self, CookieSecret, FragKey, MAX_PACKET, MAX_RELAY_PACKET, Packet, PathAddr, Reassembler,
};
use crate::{Error, Result};

const HANDSHAKE_RETRY: Duration = Duration::from_secs(1);
const HANDSHAKE_GIVE_UP: Duration = Duration::from_secs(10);
const REKEY_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_TCP_AFTER: Duration = Duration::from_secs(1);
const RELAY_BACKOFF_MIN: Duration = Duration::from_secs(1);
const RELAY_BACKOFF_MAX: Duration = Duration::from_secs(30);
const PROBE_EVERY: Duration = Duration::from_secs(20);
const HAIRPIN_TIMEOUT: Duration = Duration::from_secs(2);
const BIRTHDAY_COOLDOWN: Duration = Duration::from_secs(15);
const BIRTHDAY_SOCK_TTL: Duration = Duration::from_secs(10);
const DEFAULT_BIRTHDAY_PROBES: usize = 256;
const HELLO_WITHIN: Duration = Duration::from_secs(5);
const SEEN_INIT: Duration = Duration::from_secs(10);
const RECHECK_EVERY: Duration = Duration::from_secs(30);
const MAX_REMEMBERED: usize = 8;
/// Inits answered per peer id per second at most
const INIT_RATE: usize = 8;
const MAX_PEER_CONNS: usize = 1024;
const MAX_UNVERIFIED_CONNS: usize = 64;
const COOKIE_THRESHOLD: usize = 16;
const MAX_SEEN_INITS: usize = 4096;

const FORWARD_TO: u8 = 1;
const FORWARDED_FROM: u8 = 2;

#[derive(Debug, Clone)]
pub struct Config {
    /// the UDP port (and TCP) we listen on
    pub port: u16,
    /// try direct paths (off: everything through the relay)
    pub direct: bool,
    /// where we can be reached too (a forwarded port); port 0: ours.
    /// The runtime resolves names: the core does no lookups
    pub advertise: Vec<SocketAddr>,
}

/// What the runtime sends
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transmit {
    Udp(SocketAddr, Vec<u8>),
    /// Send a UDP packet from ephemeral birthday socket slot `sock_id` (1..=65535)
    UdpFrom(u16, SocketAddr, Vec<u8>),
    /// Close unused ephemeral birthday UDP sockets
    CloseUdpSockets(Vec<u16>),
    /// one packet on the TCP connection with this remote address
    Tcp(SocketAddr, Vec<u8>),
    /// open a TCP connection there (then [`Core::tcp_connected`])
    ConnectTcp(SocketAddr),
    /// look this `HOST:PORT` up (the relay's), then give what it is with
    /// [`Core::relay_resolved`], none if it can't be
    Resolve(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreEvent {
    /// A verified session with the peer: streams can be opened
    Ready(KeyId),
    /// No session could be made
    Unreachable(KeyId, String),
    /// The session `index` with the peer is gone
    SessionClosed(u32, KeyId, String),
    /// The peer opened stream `id` on session `index`
    StreamOpened(u32, u64),
    /// The relay registration: up or down (and why)
    Relay(bool, String),
    /// The session's path changed
    Path(KeyId, PathAddr),
    /// Something worth a line in a log
    Log(String),
}

/// What we know of a member
#[derive(Debug, Clone)]
pub struct MemberInfo {
    pub cert: Cert,
    pub online: bool,
    /// from the directory or its hello
    pub endpoints: Vec<(SocketAddr, Origin)>,
    /// direct paths that worked
    pub remembered: Vec<SocketAddr>,
    /// preferred relay for reaching this member when relaying
    pub home_relay: Option<KeyId>,
    /// whether this member reported endpoint-dependent (hard/symmetric) NAT
    pub hard_nat: bool,
}

struct PendingRekey {
    epoch: u64,
    local_index: u32,
    hs: PeerInitiator,
    started: Instant,
}

struct Conn {
    session: Session,
    kind: Kind,
    /// which relay this connection is to (for `Kind::Relay`)
    relay_key: Option<KeyId>,
    /// remote peer's static public key (for IK/pqIK re-handshakes)
    peer_pk: Option<PublicKey>,
    ctrl_out: ControlQueue,
    decoder: Decoder,
    verified: bool,
    /// whether we have sent our `Hello` on this peer session
    hello_sent: bool,
    /// peer's hello, deferred until the admin lists it names arrive
    deferred: Option<PeerMsg>,
    /// in-flight initiator ephemeral re-handshake
    pending_rekey: Option<PendingRekey>,
}

struct PendingPeerInit {
    index: u32,
    suite: Suite,
    hs: PeerInitiator,
    msg1: Vec<u8>,
    cookie: [u8; 16],
}

struct PendingRelayInit {
    index: u32,
    suite: Suite,
    hint: [u8; 8],
    hs: RelayInitiator,
    msg1: Vec<u8>,
    cookie: [u8; 16],
    /// cached msg3 packets for retransmission while awaiting pqXX msg4
    msg3_pkts: Option<(PathAddr, Vec<Vec<u8>>)>,
}

#[derive(Default)]
struct Peer {
    /// the established session
    session: Option<u32>,
    inits: Vec<PendingPeerInit>,
    /// when we started trying, the next retry, the TCP attempts
    trying: Option<(Instant, Instant, bool)>,
    answered: VecDeque<Instant>,
    /// consecutive synchronized punch rounds while still on relay
    punch_rounds: u32,
    /// last time a birthday-paradox probing round ran for this peer
    last_birthday: Option<Instant>,
    /// ephemeral UDP socket slots opened for this peer's birthday probing
    birthday_socks: Vec<(u16, Instant)>,
    /// relay that most recently delivered a forwarded packet from this peer
    active_relay: Option<KeyId>,
}

impl Peer {
    fn is_idle(&self) -> bool {
        self.session.is_none()
            && self.inits.is_empty()
            && self.trying.is_none()
            && self.answered.is_empty()
            && self.birthday_socks.is_empty()
    }
}

struct RelayState {
    addr: crate::cert::RelayAddr,
    resolved: Vec<SocketAddr>,
    conn: Option<u32>,
    inits: Vec<PendingRelayInit>,
    attempt: Option<Instant>,
    tcp: Option<SocketAddr>,
    tcp_tried: Vec<SocketAddr>,
    next_attempt: Instant,
    backoff: Duration,
    registered: bool,
    replaced: bool,
    synced: bool,
    next_id: u64,
    next_probe: Instant,
    probes: Vec<([u8; 8], SocketAddr, Instant)>,
    rtt: Option<Duration>,
}

impl RelayState {
    fn new(addr: crate::cert::RelayAddr, now: Instant) -> RelayState {
        RelayState {
            addr,
            resolved: Vec::new(),
            conn: None,
            inits: Vec::new(),
            attempt: None,
            tcp: None,
            tcp_tried: Vec::new(),
            next_attempt: now,
            backoff: RELAY_BACKOFF_MIN,
            registered: false,
            replaced: false,
            synced: false,
            next_id: 1,
            next_probe: now,
            probes: Vec::new(),
            rtt: None,
        }
    }
}

/// What is kept between runs (the node's state file)
#[derive(Default, Serialize, Deserialize)]
pub struct Saved {
    /// the port of last time (peers and NATs may still know it)
    #[serde(default)]
    pub port: Option<u16>,
    /// our certificate, if it was signed again since the membership's
    #[serde(default)]
    pub cert: Option<String>,
    /// the founder's signing public key
    #[serde(default)]
    pub founder: Option<AdminPublicKey>,
    /// the admin lists after the founder's
    #[serde(default)]
    pub admins: Vec<String>,
    #[serde(default)]
    pub crl: Option<String>,
    #[serde(default)]
    pub members: Vec<SavedMember>,
}

#[derive(Serialize, Deserialize)]
pub struct SavedMember {
    pub cert: String,
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
    #[serde(default)]
    pub remembered: Vec<String>,
}

pub struct Core {
    me: Identity,
    cert: Cert,
    config: Config,
    trust: Trust,
    pub members: HashMap<KeyId, MemberInfo>,
    conns: HashMap<u32, Conn>,
    /// wire `receiver` index -> permanent conn id in `conns`
    index_to_conn: HashMap<u32, u32>,
    peers: HashMap<KeyId, Peer>,
    relays: Vec<RelayState>,
    /// lowest-RTT registered relay (advertised to peers for single-hop forwarding)
    home_relay: Option<KeyId>,
    /// inits answered lately, by msg1 dedup hash
    seen_inits: HashMap<[u8; 32], Instant>,
    reassembler: Reassembler,
    cookies: CookieSecret,
    local: Vec<IpAddr>,
    reflexive: BTreeMap<bool, SocketAddr>,
    /// remote destination IP -> external SocketAddr our UDP socket appeared as
    observed_by_dest: HashMap<IpAddr, SocketAddr>,
    /// true when distinct destination IPs observe different external ports (symmetric/hard NAT)
    hard_nat: bool,
    /// in-flight hairpinning self-probe: (nonce, sent_at)
    hairpin_probe: Option<([u8; 8], Instant)>,
    /// whether our NAT supports hairpinning (None = unknown / not yet tested)
    hairpin_ok: Option<bool>,
    /// remote UDP addr -> winning ephemeral birthday socket id (0 or absent = main socket)
    udp_sock: HashMap<SocketAddr, u16>,
    next_birthday_sock: u16,
    birthday_probes: usize,
    mapped: Option<SocketAddr>,
    advertised: Vec<SocketAddr>,
    sent_endpoints: Vec<Endpoint>,
    sent_home_relay: Option<KeyId>,
    out: VecDeque<Transmit>,
    events: VecDeque<CoreEvent>,
    dirty: bool,
    revoked: bool,
    /// every name seen, for messages about identities gone
    names: HashMap<KeyId, String>,
    random: Random,
    /// the wall clock at an instant: unix time is that plus the time since
    clock: (Instant, u64),
    next_recheck: Instant,
    rekey_after: Duration,
}

impl Core {
    /// `now` and `unix_ms` are the same moment, on the monotonic clock
    /// and in unix time (ms): certificates' expiry is checked in unix time,
    /// counted from there (`set_clock` sets it again). `seed`: random
    /// bytes, which everything random the core does is drawn from.
    pub fn new(
        me: Identity,
        membership: &Membership,
        config: Config,
        now: Instant,
        unix_ms: u64,
        seed: [u8; SEED],
    ) -> Result<Core> {
        let cert = membership.cert()?;
        if cert.key != me.public {
            return Err(Error::Config(
                "the membership's certificate is for another key".into(),
            ));
        }
        if cert.collective != membership.collective {
            return Err(Error::Config(
                "the membership's certificate is another collective's".into(),
            ));
        }
        let advertised = config
            .advertise
            .iter()
            .map(|&a| {
                if a.port() == 0 {
                    SocketAddr::new(a.ip(), config.port)
                } else {
                    a
                }
            })
            .collect();
        let mut random = Random::new(seed);
        let cookies = CookieSecret::new(now, &mut random);
        let relays: Vec<RelayState> = membership
            .all_relays()
            .into_iter()
            .map(|r| RelayState::new(r, now))
            .collect();
        let home_relay = relays.first().map(|r| r.addr.key);
        let mut core = Core {
            trust: membership.trust(),
            members: HashMap::new(),
            conns: HashMap::new(),
            index_to_conn: HashMap::new(),
            peers: HashMap::new(),
            relays,
            home_relay,
            seen_inits: HashMap::new(),
            reassembler: Reassembler::new(),
            cookies,
            local: Vec::new(),
            reflexive: BTreeMap::new(),
            observed_by_dest: HashMap::new(),
            hard_nat: false,
            hairpin_probe: None,
            hairpin_ok: None,
            udp_sock: HashMap::new(),
            next_birthday_sock: 1,
            birthday_probes: DEFAULT_BIRTHDAY_PROBES,
            mapped: None,
            advertised,
            sent_endpoints: Vec::new(),
            sent_home_relay: None,
            out: VecDeque::new(),
            events: VecDeque::new(),
            dirty: false,
            revoked: false,
            names: HashMap::new(),
            random,
            clock: (now, unix_ms),
            next_recheck: now + RECHECK_EVERY,
            rekey_after: REKEY_AFTER,
            config,
            cert: cert.clone(),
            me,
        };
        core.learn(now, cert, Vec::new(), false, None);
        Ok(core)
    }

    /// The wall clock at `now` is `unix_ms` (after a jump, a sleep)
    pub fn set_clock(&mut self, now: Instant, unix_ms: u64) {
        self.clock = (now, unix_ms);
    }

    /// Unix time (ms) at `now`
    pub fn unix_ms(&self, now: Instant) -> u64 {
        let (at, ms) = self.clock;
        ms + now.saturating_duration_since(at).as_millis() as u64
    }

    pub fn suite(&self) -> Suite {
        self.me.suite()
    }

    pub fn role(&self) -> Role {
        self.cert.role
    }

    pub fn trust(&self) -> &Trust {
        &self.trust
    }

    /// This identity's 32-byte key identifier
    pub fn key(&self) -> KeyId {
        self.me.id
    }

    pub fn name(&self) -> &str {
        &self.cert.name
    }

    pub fn relay_up(&self) -> bool {
        self.relays.iter().any(|r| r.registered)
    }

    /// This node's currently selected lowest-RTT home relay
    pub fn home_relay(&self) -> Option<KeyId> {
        self.home_relay
    }

    /// True if this node has detected an endpoint-dependent (hard / symmetric) NAT
    pub fn hard_nat(&self) -> bool {
        self.hard_nat
    }

    /// Whether our NAT supports hairpinning (None if not yet determined)
    pub fn hairpin_ok(&self) -> Option<bool> {
        self.hairpin_ok
    }

    /// Overrides the number of probes per birthday-paradox round (default 256)
    pub fn set_birthday_probes(&mut self, count: usize) {
        self.birthday_probes = count.clamp(1, 512);
    }

    /// Call when OS link/route state changes: resets NAT/hairpin observations,
    /// immediately re-probes all relays, and triggers synchronized punches on
    /// active peer sessions.
    pub fn network_changed(&mut self, now: Instant) {
        self.observed_by_dest.clear();
        self.hard_nat = false;
        self.hairpin_probe = None;
        self.hairpin_ok = None;
        for r in &mut self.relays {
            r.next_probe = now;
            if r.conn.is_none() && !r.replaced {
                r.backoff = RELAY_BACKOFF_MIN;
                r.next_attempt = now;
            }
        }
        if !self.config.direct {
            return;
        }
        let active: Vec<(u32, KeyId)> = self
            .conns
            .iter()
            .filter(|(_, c)| c.kind == Kind::Peer && c.verified && c.session.in_use(now))
            .map(|(&idx, c)| (idx, c.session.peer))
            .collect();
        for (idx, peer) in active {
            self.trigger_punch(now, idx, peer);
        }
    }

    /// Whether a name unknown now may still turn up: at least one relay's
    /// directory hasn't come yet
    pub fn may_learn(&self) -> bool {
        !self.revoked
            && self
                .relays
                .iter()
                .any(|r| !r.synced && !r.replaced)
    }

    /// Overrides the ephemeral re-handshake interval for this node's sessions
    pub fn set_rekey_after(&mut self, d: Duration) {
        self.rekey_after = d;
        for c in self.conns.values_mut() {
            c.session.set_rekey_after(d);
        }
    }

    fn conn_id_for(&self, receiver: u32) -> Option<u32> {
        self.index_to_conn
            .get(&receiver)
            .copied()
            .or_else(|| self.conns.contains_key(&receiver).then_some(receiver))
    }

    fn alloc_index(&mut self) -> u32 {
        loop {
            let idx = self.random.u32();
            if idx != 0
                && !self.conns.contains_key(&idx)
                && !self.index_to_conn.contains_key(&idx)
                && !self
                    .relays
                    .iter()
                    .any(|r| r.inits.iter().any(|p| p.index == idx))
                && !self
                    .peers
                    .values()
                    .any(|p| p.inits.iter().any(|x| x.index == idx))
            {
                return idx;
            }
        }
    }

    fn relay_idx(&self, key: &KeyId) -> Option<usize> {
        self.relays.iter().position(|r| r.addr.key == *key)
    }

    fn alloc_birthday_sock(&mut self) -> u16 {
        for _ in 0..65535 {
            let id = self.next_birthday_sock;
            self.next_birthday_sock = if id == u16::MAX { 1 } else { id + 1 };
            let used = self.udp_sock.values().any(|&s| s == id)
                || self
                    .peers
                    .values()
                    .any(|p| p.birthday_socks.iter().any(|&(s, _)| s == id));
            if !used {
                return id;
            }
        }
        1
    }

    // ---- what is kept between runs

    pub fn load_saved(&mut self, now: Instant, saved: Saved) {
        if let Some(f) = saved.founder {
            let _ = self.trust.set_founder(f);
        }
        self.trust.load_chain(&saved.admins);
        if let Some(c) = saved
            .crl
            .and_then(|c| Crl::from_base64(&c, &self.trust.collective).ok())
        {
            let _ = self.trust.set_crl(c);
        }
        let unix_ms = self.unix_ms(now);
        if let Some(c) = saved.cert.and_then(|c| Cert::from_base64(&c).ok())
            && c.key == self.me.public
            && c.role == self.cert.role
            && (c.issued_ms > self.cert.issued_ms || self.trust.check(&self.cert, unix_ms).is_err())
            && self.trust.check(&c, unix_ms).is_ok()
        {
            self.cert = c.clone();
            self.learn(now, c, Vec::new(), false, None);
        }
        for m in saved.members {
            let Ok(cert) = Cert::from_base64(&m.cert) else {
                continue;
            };
            if cert.role != Role::Service || self.trust.check(&cert, unix_ms).is_err() {
                continue;
            }
            let key = cert.key_id();
            self.learn(now, cert, parse_endpoints(&m.endpoints), false, None);
            if let Some(info) = self.members.get_mut(&key) {
                info.remembered = m.remembered.iter().filter_map(|a| a.parse().ok()).collect();
            }
        }
    }

    /// To be saved, even if nothing changed
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// Something changed worth saving
    pub fn take_dirty(&mut self) -> Option<Saved> {
        if !std::mem::take(&mut self.dirty) {
            return None;
        }
        Some(Saved {
            port: Some(self.config.port),
            cert: Some(self.cert.to_base64()),
            founder: self.trust.founder().cloned(),
            admins: self.trust.chain_base64(),
            crl: self.trust.crl().map(|c| c.to_base64()),
            members: self
                .members
                .values()
                .filter(|m| m.cert.key_id() != self.me.id && m.cert.role == Role::Service)
                .map(|m| SavedMember {
                    cert: m.cert.to_base64(),
                    endpoints: m
                        .endpoints
                        .iter()
                        .map(|(a, o)| Endpoint {
                            addr: a.to_string(),
                            kind: o.name().into(),
                        })
                        .collect(),
                    remembered: m.remembered.iter().map(|a| a.to_string()).collect(),
                })
                .collect(),
        })
    }

    // ---- the directory

    fn learn(
        &mut self,
        now: Instant,
        cert: Cert,
        endpoints: Vec<(SocketAddr, Origin)>,
        online: bool,
        home_relay: Option<KeyId>,
    ) {
        let key = cert.key_id();
        self.names.insert(key, cert.name.clone());
        let stale: Vec<KeyId> = self
            .members
            .values()
            .filter(|m| m.cert.name == cert.name && m.cert.role == cert.role && m.cert.key_id() != key)
            .map(|m| m.cert.key_id())
            .collect();
        for k in stale {
            let old = &self.members[&k].cert;
            if old.issued_ms < cert.issued_ms || (old.issued_ms == cert.issued_ms && k < key) {
                self.members.remove(&k);
            }
        }
        let info = self.members.entry(key).or_insert_with(|| MemberInfo {
            cert: cert.clone(),
            online,
            endpoints: Vec::new(),
            remembered: Vec::new(),
            home_relay,
            hard_nat: false,
        });
        if cert.issued_ms >= info.cert.issued_ms {
            info.cert = cert;
        }
        info.online = online;
        if let Some(hr) = home_relay {
            info.home_relay = Some(hr);
        }
        if !endpoints.is_empty() || !online {
            info.endpoints = endpoints;
        }
        self.dirty = true;
        self.add_candidates(key, now);
    }

    /// A service by name or 32-byte key id
    pub fn lookup(&self, who: &str) -> Result<KeyId> {
        let service = |m: &&MemberInfo| m.cert.role == Role::Service;
        if let Some(m) = self.members.values().filter(service).find(|m| m.cert.name == who) {
            return Ok(m.cert.key_id());
        }
        if let Ok(k) = who.parse::<KeyId>()
            && self.members.get(&k).filter(service).is_some()
        {
            return Ok(k);
        }
        Err(Error::Unknown(who.to_string()))
    }

    pub fn member_name(&self, k: &KeyId) -> Option<&str> {
        self.members
            .get(k)
            .map(|m| m.cert.name.as_str())
            .or_else(|| self.names.get(k).map(String::as_str))
    }

    /// Where to try a peer directly
    fn candidates(&self, key: &KeyId) -> Vec<(SocketAddr, Origin)> {
        let mut out = Vec::new();
        if !self.config.direct {
            return out;
        }
        if let Some(m) = self.members.get(key) {
            out.extend(m.endpoints.iter().copied());
            out.extend(m.remembered.iter().map(|a| (*a, Origin::Remembered)));
        }
        out.sort();
        out.dedup_by_key(|(a, _)| *a);
        let own = self.endpoints();
        let own_v4_pub = self.reflexive.get(&false).map(SocketAddr::ip);
        let has_local = out.iter().any(|(_, o)| *o == Origin::Local);
        out.retain(|(a, o)| {
            if own.iter().any(|e| e.addr == a.to_string()) || !usable(a) {
                return false;
            }
            // If our NAT does not support hairpinning and the peer shares our
            // public IPv4 with LAN candidates available, skip the hairpinned IP.
            if self.hairpin_ok == Some(false)
                && has_local
                && matches!(o, Origin::Reflexive | Origin::Mapped)
                && own_v4_pub.is_some_and(|ip| ip == a.ip())
            {
                return false;
            }
            true
        });
        out
    }

    fn add_candidates(&mut self, key: KeyId, now: Instant) {
        let Some(idx) = self.peers.get(&key).and_then(|p| p.session) else {
            return;
        };
        let cands = self.candidates(&key);
        if let Some(c) = self.conns.get_mut(&idx) {
            for (a, o) in cands {
                c.session.add_candidate(PathAddr::Udp(a), o, now);
            }
        }
    }

    // ---- our endpoints

    pub fn endpoints(&self) -> Vec<Endpoint> {
        if !self.config.direct {
            return Vec::new();
        }
        let mut out = Vec::new();
        for ip in &self.local {
            out.push(Endpoint {
                addr: SocketAddr::new(*ip, self.config.port).to_string(),
                kind: "local".into(),
            });
        }
        for a in self.reflexive.values() {
            out.push(Endpoint {
                addr: a.to_string(),
                kind: "reflexive".into(),
            });
        }
        if let Some(a) = self.mapped {
            out.push(Endpoint {
                addr: a.to_string(),
                kind: "mapped".into(),
            });
        }
        for a in &self.advertised {
            out.push(Endpoint {
                addr: a.to_string(),
                kind: "advertised".into(),
            });
        }
        out.dedup_by(|a, b| a.addr == b.addr);
        out
    }

    pub fn set_local_addrs(&mut self, now: Instant, addrs: Vec<IpAddr>) {
        if !self.config.direct {
            return;
        }
        if addrs != self.local {
            self.local = addrs;
            self.endpoints_changed(now);
        }
    }

    pub fn set_mapped(&mut self, now: Instant, a: Option<SocketAddr>) {
        if !self.config.direct {
            return;
        }
        if a != self.mapped {
            self.mapped = a;
            self.endpoints_changed(now);
        }
    }

    /// Updates advertised endpoints (e.g. after async DNS resolution of DDNS hostnames)
    pub fn set_advertised(&mut self, now: Instant, addrs: Vec<SocketAddr>) {
        if !self.config.direct {
            return;
        }
        let port = self.config.port;
        let resolved: Vec<SocketAddr> = addrs
            .into_iter()
            .map(|a| {
                let a = canonical(a);
                if a.port() == 0 {
                    SocketAddr::new(a.ip(), port)
                } else {
                    a
                }
            })
            .collect();
        if resolved != self.advertised {
            self.advertised = resolved;
            self.endpoints_changed(now);
        }
    }

    fn set_reflexive(&mut self, now: Instant, dest_ip: Option<IpAddr>, a: SocketAddr) {
        let a = canonical(a);
        if !usable(&a) || !self.config.direct {
            return;
        }
        // NAT classification: compare our observed external address across
        // distinct destination IPs of the same family (MappingVariesByDestIP).
        if let Some(dest) = dest_ip {
            self.record_observation(dest, a);
        }
        let v6 = a.is_ipv6();
        let changed = self.reflexive.get(&v6) != Some(&a);
        if changed {
            self.reflexive.insert(v6, a);
            // Trigger a hairpinning self-probe on IPv4 reflexive address discovery
            if !v6 && self.hairpin_ok.is_none() && self.hairpin_probe.is_none() {
                let nonce: [u8; 8] = self.random.bytes();
                self.hairpin_probe = Some((nonce, now));
                self.out.push_back(Transmit::Udp(a, wire::probe(nonce)));
            }
            self.endpoints_changed(now);
        }
    }

    fn record_observation(&mut self, dest_ip: IpAddr, observed: SocketAddr) {
        if observed.ip().is_loopback() || dest_ip.is_loopback() {
            return;
        }
        self.observed_by_dest.insert(dest_ip, observed);
        if self.observed_by_dest.len() > 32
            && let Some(&old) = self.observed_by_dest.keys().find(|&&k| k != dest_ip)
        {
            self.observed_by_dest.remove(&old);
        }
        // If two distinct destination IPs see the same public IPv4 with
        // different external ports, we are behind an endpoint-dependent (hard) NAT.
        let mut saw_hard = false;
        let obs_v4: Vec<(IpAddr, SocketAddr)> = self
            .observed_by_dest
            .iter()
            .filter(|(_, o)| o.is_ipv4())
            .map(|(&d, &o)| (d, o))
            .collect();
        for i in 0..obs_v4.len() {
            for j in (i + 1)..obs_v4.len() {
                if obs_v4[i].0 != obs_v4[j].0
                    && obs_v4[i].1.ip() == obs_v4[j].1.ip()
                    && obs_v4[i].1.port() != obs_v4[j].1.port()
                {
                    saw_hard = true;
                    break;
                }
            }
        }
        if saw_hard && !self.hard_nat {
            self.hard_nat = true;
            self.events.push_back(CoreEvent::Log(
                "hard/symmetric NAT detected (mapping varies by destination)".into(),
            ));
        }
    }

    fn endpoints_changed(&mut self, now: Instant) {
        let eps = self.endpoints();
        if eps == self.sent_endpoints && self.home_relay == self.sent_home_relay {
            return;
        }
        let eps_diff = eps != self.sent_endpoints;
        self.sent_endpoints = eps.clone();
        self.sent_home_relay = self.home_relay;
        let home = self.home_relay;
        let relay_keys: Vec<KeyId> = self
            .relays
            .iter()
            .filter(|r| r.registered)
            .map(|r| r.addr.key)
            .collect();
        for rk in relay_keys {
            self.send_relay_to(
                rk,
                &ToRelay::Endpoints {
                    endpoints: eps.clone(),
                    home_relay: home,
                },
                now,
            );
        }
        if eps_diff {
            let verified: Vec<u32> = self
                .conns
                .iter()
                .filter(|(_, c)| c.kind == Kind::Peer && c.verified)
                .map(|(i, _)| *i)
                .collect();
            for i in verified {
                self.send_peer(
                    i,
                    &PeerMsg::Endpoints {
                        endpoints: eps.clone(),
                    },
                    now,
                );
            }
        }
    }

    /// Selects the lowest-RTT registered relay as `home_relay` (with hysteresis).
    fn update_home_relay(&mut self, now: Instant) {
        let cur_ok = self.home_relay.is_some_and(|k| {
            self.relays
                .iter()
                .any(|r| r.addr.key == k && r.registered)
        });
        let cur_rtt = self.home_relay.and_then(|k| {
            self.relays
                .iter()
                .find(|r| r.addr.key == k && r.registered)
                .and_then(|r| r.rtt)
        });
        let best = self
            .relays
            .iter()
            .filter(|r| r.registered)
            .min_by_key(|r| r.rtt.unwrap_or(Duration::MAX))
            .map(|r| (r.addr.key, r.rtt));
        let Some((best_key, best_rtt)) = best else {
            return;
        };
        let switch = if !cur_ok {
            true
        } else if Some(best_key) == self.home_relay {
            false
        } else {
            match (best_rtt, cur_rtt) {
                (Some(br), Some(cr)) => {
                    br + (cr * 15 / 100).max(Duration::from_millis(5)) < cr
                }
                (Some(_), None) => true,
                _ => false,
            }
        };
        if switch {
            self.home_relay = Some(best_key);
            self.events.push_back(CoreEvent::Log(format!(
                "home relay: {} ({:?})",
                best_key.short(),
                best_rtt
            )));
            self.endpoints_changed(now);
        }
    }

    // ---- connecting

    /// Makes sure a session with `who` is coming: [`CoreEvent::Ready`] when
    /// it can be used (at once if it is), or [`CoreEvent::Unreachable`]
    pub fn connect(&mut self, now: Instant, who: &str) -> Result<KeyId> {
        if self.revoked {
            return Err(Error::Refused("this identity was revoked".into()));
        }
        if self.role() == Role::Service {
            return Err(Error::Refused("a service opens no streams".into()));
        }
        let key = self.lookup(who)?;
        if key == self.me.id {
            return Err(Error::Config("that's this identity".into()));
        }
        if self.trust.revoked(&key) {
            return Err(Error::Refused(format!("{who} is revoked")));
        }
        let peer_suite = self.members[&key].cert.key.suite();
        if peer_suite != self.me.suite() {
            return Err(Error::Config(format!(
                "{who} uses suite {peer_suite}, this identity uses {}",
                self.me.suite()
            )));
        }
        if self.ready(&key).is_some() {
            self.events.push_back(CoreEvent::Ready(key));
            return Ok(key);
        }
        let peer = self.peers.entry(key).or_default();
        if peer.trying.is_none() {
            peer.trying = Some((now, now + HANDSHAKE_RETRY, false));
            if peer.session.is_none() {
                self.initiate(key);
            }
        }
        Ok(key)
    }

    /// The verified session with `key`
    pub fn ready(&self, key: &KeyId) -> Option<u32> {
        let idx = self.peers.get(key)?.session?;
        self.conns
            .get(&idx)
            .filter(|c| c.verified && !c.session.is_closed())?;
        Some(idx)
    }

    fn initiate(&mut self, key: KeyId) {
        let Some(peer_pk) = self.members.get(&key).map(|m| m.cert.key.clone()) else {
            return;
        };
        let suite = self.me.suite();
        if peer_pk.suite() != suite {
            return;
        }
        let prologue = noise::prologue(Kind::Peer, suite, &self.trust.collective);
        let Some((msg1, hs)) =
            PeerInitiator::start(&self.me, &peer_pk, &prologue, self.random.bytes())
        else {
            return;
        };
        let index = self.alloc_index();
        let cookie = [0u8; 16];
        self.send_peer_init(key, suite, index, cookie, &msg1);
        let peer = self.peers.entry(key).or_default();
        peer.inits.push(PendingPeerInit {
            index,
            suite,
            hs,
            msg1,
            cookie,
        });
        if peer.inits.len() > 4 {
            peer.inits.remove(0);
        }
    }

    fn send_peer_init(&mut self, key: KeyId, suite: Suite, index: u32, cookie: [u8; 16], msg1: &[u8]) {
        let pkts = wire::init_packets(suite, index, cookie, msg1);
        if self.relay_up() {
            for p in &pkts {
                self.forward(key, p.clone());
            }
        }
        for (a, _) in self.candidates(&key) {
            for p in &pkts {
                self.emit_udp(a, p.clone());
            }
        }
    }

    fn emit_udp(&mut self, to: SocketAddr, data: Vec<u8>) {
        if let Some(&sock_id) = self.udp_sock.get(&to)
            && sock_id > 0
        {
            self.out.push_back(Transmit::UdpFrom(sock_id, to, data));
        } else {
            self.out.push_back(Transmit::Udp(to, data));
        }
    }

    fn connect_relay(&mut self, ri: usize, now: Instant) {
        if self.relays[ri].replaced {
            return;
        }
        let addr_str = self.relays[ri].addr.addr.clone();
        if let Ok(a) = addr_str.parse::<SocketAddr>() {
            self.relays[ri].resolved = vec![canonical(a)];
            self.relay_init(ri, now);
        } else {
            self.out.push_back(Transmit::Resolve(addr_str));
        }
        self.relays[ri].next_attempt = now + self.relays[ri].backoff;
    }

    /// What the relay's `HOST:PORT` of [`Transmit::Resolve`] is
    pub fn relay_resolved(&mut self, now: Instant, host: &str, addrs: Vec<SocketAddr>) {
        let indices: Vec<usize> = self
            .relays
            .iter()
            .enumerate()
            .filter(|(_, r)| !r.replaced && r.conn.is_none() && r.addr.addr == host)
            .map(|(i, _)| i)
            .collect();
        for ri in indices {
            if addrs.is_empty() {
                self.events
                    .push_back(CoreEvent::Relay(false, format!("can't resolve {host}")));
                self.relays[ri].backoff = (self.relays[ri].backoff * 2).min(RELAY_BACKOFF_MAX);
                continue;
            }
            self.relays[ri].resolved = addrs.iter().copied().map(canonical).collect();
            self.relays[ri].tcp_tried.clear();
            self.relay_init(ri, now);
        }
    }

    fn relay_init(&mut self, ri: usize, now: Instant) {
        let suite = self.me.suite();
        let prologue = noise::prologue(Kind::Relay, suite, &self.trust.collective);
        let relay_key = self.relays[ri].addr.key;
        let Some((msg1, hs)) =
            RelayInitiator::start(&self.me, relay_key, &prologue, self.random.bytes())
        else {
            return;
        };
        let index = self.alloc_index();
        let hint = noise::relay_hint(&relay_key, &self.trust.collective);
        let cookie = [0u8; 16];
        let pkts = wire::relay_init_packets(suite, index, &hint, cookie, &msg1);
        for a in self.relays[ri].resolved.clone() {
            for p in &pkts {
                self.out.push_back(Transmit::Udp(a, p.clone()));
            }
        }
        if let Some(a) = self.relays[ri].tcp {
            for p in &pkts {
                self.out.push_back(Transmit::Tcp(a, p.clone()));
            }
        }
        let r = &mut self.relays[ri];
        r.inits.push(PendingRelayInit {
            index,
            suite,
            hint,
            hs,
            msg1,
            cookie,
            msg3_pkts: None,
        });
        if r.inits.len() > 4 {
            r.inits.remove(0);
        }
        r.attempt.get_or_insert(now);
    }

    fn relay_retry(&mut self, ri: usize, now: Instant) {
        let r = &mut self.relays[ri];
        r.next_attempt = now + r.backoff;
        r.backoff = (r.backoff * 2).min(RELAY_BACKOFF_MAX);
    }

    // ---- packets in

    pub fn handle_udp(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        self.handle_udp_on(now, 0, from, data);
    }

    /// Handles a UDP datagram arriving on socket slot `sock_id` (0 = main socket,
    /// 1..=65535 = ephemeral birthday-probing socket).
    pub fn handle_udp_on(&mut self, now: Instant, sock_id: u16, from: SocketAddr, data: &[u8]) {
        let from = canonical(from);
        if sock_id > 0 {
            self.handle_on(now, sock_id, PathAddr::Udp(from), data);
        } else {
            self.handle(now, PathAddr::Udp(from), data);
        }
    }

    pub fn handle_tcp(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        self.handle(now, PathAddr::Tcp(canonical(from)), data);
    }

    fn handle(&mut self, now: Instant, from: PathAddr, data: &[u8]) {
        self.handle_on(now, 0, from, data);
    }

    fn handle_on(&mut self, now: Instant, sock_id: u16, from: PathAddr, data: &[u8]) {
        let Some(p) = wire::parse_packet(data) else {
            return;
        };
        match p {
            Packet::Data {
                receiver,
                counter,
                header,
                ciphertext,
            } => {
                if let Some(conn_id) = self.conn_id_for(receiver)
                    && let Some(c) = self.conns.get_mut(&conn_id)
                {
                    if c.kind == Kind::Relay && from == PathAddr::Relay {
                        return;
                    }
                    let prev_recv = c.session.last_recv;
                    c.session
                        .handle(now, from, receiver, counter, header, ciphertext);
                    // Bind the winning ephemeral birthday socket to `from` only
                    // after `session.handle` authentically decrypted the packet.
                    if sock_id > 0
                        && c.kind == Kind::Peer
                        && c.session.last_recv == now
                        && prev_recv <= now
                        && let PathAddr::Udp(a) = from
                    {
                        self.udp_sock.insert(a, sock_id);
                    }
                    self.after_session(now, conn_id);
                }
            }
            Packet::Init {
                suite,
                sender,
                cookie,
                frag_idx,
                frag_cnt,
                payload,
            } => self.on_init(now, from, suite, sender, cookie, frag_idx, frag_cnt, payload),
            Packet::Resp {
                suite,
                sender,
                receiver,
                step,
                frag_idx,
                frag_cnt,
                payload,
            } => self.on_resp(now, from, suite, sender, receiver, step, frag_idx, frag_cnt, payload),
            Packet::Cookie { receiver, cookie } => self.on_cookie(from, receiver, cookie),
            Packet::ProbeReply { nonce, addr } => {
                let mut matched = None;
                for (ri, r) in self.relays.iter_mut().enumerate() {
                    if let Some(i) = r.probes.iter().position(|(n, _, _)| *n == nonce) {
                        let (_, target, sent) = r.probes.remove(i);
                        let sample = now.saturating_duration_since(sent);
                        r.rtt = Some(match r.rtt {
                            Some(old) => (old * 3 + sample) / 4,
                            None => sample,
                        });
                        matched = Some((ri, target.ip()));
                        break;
                    }
                }
                if let Some((_, target_ip)) = matched {
                    if let Some(a) = addr {
                        self.set_reflexive(now, Some(target_ip), a);
                    }
                    self.update_home_relay(now);
                }
            }
            Packet::Probe { nonce } => {
                // Hairpinning self-probe returned through our own NAT!
                if let Some((expected, _)) = self.hairpin_probe
                    && expected == nonce
                {
                    self.hairpin_probe = None;
                    self.hairpin_ok = Some(true);
                }
            }
            Packet::RelayInit { .. } => {}
        }
    }

    fn on_cookie(&mut self, from: PathAddr, receiver: u32, cookie: [u8; 16]) {
        for r in &mut self.relays {
            if let Some(p) = r.inits.iter_mut().find(|p| p.index == receiver) {
                if from == PathAddr::Relay {
                    return;
                }
                p.cookie = cookie;
                let pkts = wire::relay_init_packets(p.suite, p.index, &p.hint, cookie, &p.msg1);
                for pkt in pkts {
                    match from {
                        PathAddr::Udp(a) => self.out.push_back(Transmit::Udp(a, pkt)),
                        PathAddr::Tcp(a) => self.out.push_back(Transmit::Tcp(a, pkt)),
                        PathAddr::Relay => {}
                    }
                }
                return;
            }
        }
        let found = self.peers.iter_mut().find_map(|(&k, peer)| {
            peer.inits
                .iter_mut()
                .find(|p| p.index == receiver)
                .map(|p| {
                    p.cookie = cookie;
                    (k, p.suite, p.index, p.msg1.clone())
                })
        });
        if let Some((key, suite, index, msg1)) = found {
            for pkt in wire::init_packets(suite, index, cookie, &msg1) {
                self.send_to(from, key, pkt);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_init(
        &mut self,
        now: Instant,
        from: PathAddr,
        suite: Suite,
        sender: u32,
        cookie: [u8; 16],
        frag_idx: u8,
        frag_cnt: u8,
        payload: &[u8],
    ) {
        // A client takes no sessions; suite must match ours
        if self.role() == Role::Client || suite != self.me.suite() {
            return;
        }
        let unverified = self
            .conns
            .values()
            .filter(|c| c.kind == Kind::Peer && !c.verified)
            .count();
        // Stateless cookie gate over UDP for multi-fragment (PQ) inits or under load
        if matches!(from, PathAddr::Udp(_))
            && (frag_cnt > 1 || unverified >= COOKIE_THRESHOLD)
            && !self.cookies.verify(from, sender, &cookie)
        {
            if frag_idx == 0
                && let Some(c) = self.cookies.make(from, sender)
                && let PathAddr::Udp(a) = from
            {
                self.out.push_back(Transmit::Udp(a, wire::cookie_packet(sender, c)));
            }
            return;
        }
        if self.conns.len() >= MAX_PEER_CONNS || unverified >= MAX_UNVERIFIED_CONNS {
            return;
        }
        let Some(msg1) = self.reassembler.push(
            now,
            FragKey {
                from,
                kind: wire::INIT,
                suite,
                sender,
                receiver: 0,
                step: 1,
            },
            frag_idx,
            frag_cnt,
            payload,
        ) else {
            return;
        };
        let dedup = noise::msg1_dedup_key(&msg1);
        if self.seen_inits.contains_key(&dedup) {
            return;
        }
        let prologue = noise::prologue(Kind::Peer, suite, &self.trust.collective);
        let Some((peer_pk, msg2, keys)) =
            noise::peer_respond(&self.me, &prologue, &msg1, self.random.bytes())
        else {
            return;
        };
        if self.seen_inits.len() < MAX_SEEN_INITS {
            self.seen_inits.insert(dedup, now);
        }
        let peer_id = peer_pk.id();
        if peer_id == self.me.id || self.trust.revoked(&peer_id) {
            return;
        }
        let p = self.peers.entry(peer_id).or_default();
        while p
            .answered
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > Duration::from_secs(1))
        {
            p.answered.pop_front();
        }
        if p.answered.len() >= INIT_RATE {
            return;
        }
        p.answered.push_back(now);
        // Simultaneous open tie-break
        if !p.inits.is_empty() && self.me.id.0 < peer_id.0 {
            return;
        }
        p.inits.clear();
        let index = self.alloc_index();
        let mut session = Session::new(
            peer_id,
            false,
            index,
            sender,
            keys,
            from,
            MAX_PACKET,
            self.config.direct,
            now,
            self.random.fork(),
        );
        session.set_rekey_after(self.rekey_after);
        session.set_relay_ok(self.relay_up(), now);
        for pkt in wire::resp_packets(suite, index, sender, 2, &msg2) {
            self.send_to(from, peer_id, pkt);
        }
        // Deferred say_hello: we do NOT send our cert or endpoints until the
        // initiator confirms the handshake and presents a valid certificate.
        self.index_to_conn.insert(index, index);
        self.conns.insert(
            index,
            Conn {
                session,
                kind: Kind::Peer,
                relay_key: None,
                peer_pk: Some(peer_pk),
                ctrl_out: ControlQueue::default(),
                decoder: Decoder::default(),
                verified: false,
                hello_sent: false,
                deferred: None,
                pending_rekey: None,
            },
        );
        self.after_session(now, index);
    }

    #[allow(clippy::too_many_arguments)]
    fn on_resp(
        &mut self,
        now: Instant,
        from: PathAddr,
        suite: Suite,
        sender: u32,
        receiver: u32,
        step: u8,
        frag_idx: u8,
        frag_cnt: u8,
        payload: &[u8],
    ) {
        if suite != self.me.suite() {
            return;
        }
        let Some(full) = self.reassembler.push(
            now,
            FragKey {
                from,
                kind: wire::RESP,
                suite,
                sender,
                receiver,
                step,
            },
            frag_idx,
            frag_cnt,
            payload,
        ) else {
            return;
        };

        // Relay handshake response (step 2 or step 4 of XX / pqXX)
        let relay_match = self.relays.iter().enumerate().find_map(|(ri, r)| {
            r.inits
                .iter()
                .position(|p| p.index == receiver)
                .map(|i| (ri, i))
        });
        if let Some((ri, i)) = relay_match {
            if from == PathAddr::Relay {
                return;
            }
            match step {
                2 => {
                    if self.relays[ri].inits[i].hs.awaiting_msg4() {
                        return;
                    }
                    match self.relays[ri].inits[i].hs.handle_msg2(&full) {
                        Some(RelayInitStep::Done { msg3, keys }) => {
                            let relay_pk = self.relays[ri].inits[i].hs.relay_key().cloned();
                            let pkts = wire::resp_packets(suite, receiver, sender, 3, &msg3);
                            for pkt in pkts {
                                match from {
                                    PathAddr::Udp(a) => self.out.push_back(Transmit::Udp(a, pkt)),
                                    PathAddr::Tcp(a) => self.out.push_back(Transmit::Tcp(a, pkt)),
                                    PathAddr::Relay => {}
                                }
                            }
                            self.install_relay_session(ri, now, from, receiver, sender, keys, relay_pk);
                        }
                        Some(RelayInitStep::NeedMsg4 { msg3 }) => {
                            let pkts = wire::resp_packets(suite, receiver, sender, 3, &msg3);
                            for pkt in &pkts {
                                match from {
                                    PathAddr::Udp(a) => {
                                        self.out.push_back(Transmit::Udp(a, pkt.clone()))
                                    }
                                    PathAddr::Tcp(a) => {
                                        self.out.push_back(Transmit::Tcp(a, pkt.clone()))
                                    }
                                    PathAddr::Relay => {}
                                }
                            }
                            self.relays[ri].inits[i].msg3_pkts = Some((from, pkts));
                        }
                        None => {}
                    }
                }
                4 => {
                    let relay_pk = self.relays[ri].inits[i].hs.relay_key().cloned();
                    let Some(keys) = self.relays[ri].inits[i].hs.handle_msg4(&full) else {
                        return;
                    };
                    self.install_relay_session(ri, now, from, receiver, sender, keys, relay_pk);
                }
                _ => {}
            }
            return;
        }

        // Peer handshake response (step 2 of IK / pqIK)
        if step != 2 {
            return;
        }
        let Some((key, i)) = self.peers.iter().find_map(|(k, p)| {
            p.inits
                .iter()
                .position(|x| x.index == receiver)
                .map(|i| (*k, i))
        }) else {
            return;
        };
        let peer = self.peers.get_mut(&key).unwrap();
        let Some(keys) = peer.inits[i].hs.finish(&full) else {
            return;
        };
        peer.inits.clear();
        let peer_pk = self.members.get(&key).map(|m| m.cert.key.clone());
        let mut session = Session::new(
            key,
            true,
            receiver,
            sender,
            keys,
            from,
            MAX_PACKET,
            self.config.direct,
            now,
            self.random.fork(),
        );
        session.set_rekey_after(self.rekey_after);
        session.set_relay_ok(self.relay_up(), now);
        self.index_to_conn.insert(receiver, receiver);
        self.conns.insert(
            receiver,
            Conn {
                session,
                kind: Kind::Peer,
                relay_key: None,
                peer_pk,
                ctrl_out: ControlQueue::default(),
                decoder: Decoder::default(),
                verified: false,
                hello_sent: false,
                deferred: None,
                pending_rekey: None,
            },
        );
        self.install(key, receiver, now);
        self.say_hello(receiver, now);
        self.after_session(now, receiver);
    }

    #[allow(clippy::too_many_arguments)]
    fn install_relay_session(
        &mut self,
        ri: usize,
        now: Instant,
        from: PathAddr,
        receiver: u32,
        sender: u32,
        keys: noise::Keys,
        relay_pk: Option<PublicKey>,
    ) {
        let relay_key = self.relays[ri].addr.key;
        self.relays[ri].inits.clear();
        self.relays[ri].attempt = None;
        let mut session = Session::new(
            relay_key,
            true,
            receiver,
            sender,
            keys,
            from,
            MAX_RELAY_PACKET,
            false,
            now,
            self.random.fork(),
        );
        session.set_rekey_after(self.rekey_after);
        self.index_to_conn.insert(receiver, receiver);
        self.conns.insert(
            receiver,
            Conn {
                session,
                kind: Kind::Relay,
                relay_key: Some(relay_key),
                peer_pk: relay_pk,
                ctrl_out: ControlQueue::default(),
                decoder: Decoder::default(),
                verified: true,
                hello_sent: true,
                deferred: None,
                pending_rekey: None,
            },
        );
        self.relays[ri].conn = Some(receiver);
        let id = self.relay_id(ri);
        let endpoints = self.endpoints();
        self.sent_endpoints = endpoints.clone();
        self.sent_home_relay = self.home_relay;
        let founder = self.trust.founder().map(AdminPublicKey::to_bytes);
        let home_relay = self.home_relay;
        self.send_relay_to(
            relay_key,
            &ToRelay::Register {
                id,
                cert: self.cert.to_bytes(),
                admins: self.trust.admins_seq(),
                founder,
                endpoints,
                home_relay,
            },
            now,
        );
    }

    /// `index` is now the session with `key`: an older one goes
    fn install(&mut self, key: KeyId, index: u32, now: Instant) {
        let peer = self.peers.entry(key).or_default();
        let old = peer.session.replace(index);
        if let Some(old) = old
            && old != index
            && let Some(c) = self.conns.get_mut(&old)
        {
            c.session.close("replaced by a new session");
        }
        self.add_candidates(key, now);
    }

    fn say_hello(&mut self, index: u32, now: Instant) {
        if let Some(c) = self.conns.get_mut(&index) {
            if c.hello_sent {
                return;
            }
            c.hello_sent = true;
        } else {
            return;
        }
        let msg = PeerMsg::Hello {
            cert: self.cert.to_bytes(),
            crl: self.trust.crl_seq(),
            admins: self.trust.admins_seq(),
            founder: self.trust.founder().map(AdminPublicKey::to_bytes),
            endpoints: self.endpoints(),
            home_relay: self.home_relay,
            hard_nat: self.hard_nat,
        };
        self.send_peer(index, &msg, now);
    }

    fn send_peer(&mut self, index: u32, msg: &PeerMsg, now: Instant) {
        if let Some(c) = self.conns.get_mut(&index) {
            if !c.ctrl_out.enqueue(msg) {
                c.session.close("control stream backlog");
                return;
            }
            if !c.ctrl_out.flush(&mut c.session, now) {
                c.session.close("control stream closed");
            }
        }
    }

    fn relay_id(&mut self, ri: usize) -> u64 {
        self.relays[ri].next_id += 1;
        self.relays[ri].next_id
    }

    fn send_relay_to(&mut self, relay_key: KeyId, msg: &ToRelay, now: Instant) {
        let Some(conn_id) = self
            .relays
            .iter()
            .find(|r| r.addr.key == relay_key)
            .and_then(|r| r.conn)
        else {
            return;
        };
        if let Some(c) = self.conns.get_mut(&conn_id) {
            if !c.ctrl_out.enqueue(msg) {
                c.session.close("control stream backlog");
                return;
            }
            if !c.ctrl_out.flush(&mut c.session, now) {
                c.session.close("control stream closed");
            }
        }
    }

    /// Best registered relay session index for forwarding packets to `to`:
    /// prefers the relay that most recently delivered traffic from `to`
    /// (`active_relay`), then `to`'s advertised `home_relay`, then our own
    /// `home_relay`, else any registered relay.
    fn relay_conn_for(&self, to: &KeyId) -> Option<u32> {
        if let Some(active) = self.peers.get(to).and_then(|p| p.active_relay)
            && let Some(c) = self
                .relays
                .iter()
                .find(|r| r.addr.key == active && r.registered)
                .and_then(|r| r.conn)
        {
            return Some(c);
        }
        if let Some(peer_hr) = self.members.get(to).and_then(|m| m.home_relay)
            && let Some(c) = self
                .relays
                .iter()
                .find(|r| r.addr.key == peer_hr && r.registered)
                .and_then(|r| r.conn)
        {
            return Some(c);
        }
        if let Some(my_hr) = self.home_relay
            && let Some(c) = self
                .relays
                .iter()
                .find(|r| r.addr.key == my_hr && r.registered)
                .and_then(|r| r.conn)
        {
            return Some(c);
        }
        self.relays
            .iter()
            .find(|r| r.registered)
            .and_then(|r| r.conn)
    }

    /// A packet for `to`, through the best relay. When `failover` is true
    /// (the relayed peer session experienced a PTO, e.g. its preferred home
    /// relay silently blackholed), fans out across all other registered relays
    /// for sub-second failover before the 30s relay DEAD timeout fires.
    fn forward_with(&mut self, to: KeyId, packet: Vec<u8>, failover: bool) {
        let primary = self.relay_conn_for(&to);
        if let Some(conn_id) = primary
            && let Some(c) = self.conns.get_mut(&conn_id)
        {
            let mut d = vec![FORWARD_TO];
            d.extend_from_slice(&to.0);
            d.extend_from_slice(&packet);
            c.session.send_datagram(d);
        }
        if failover {
            let backups: Vec<u32> = self
                .relays
                .iter()
                .filter(|r| r.registered && r.conn != primary)
                .filter_map(|r| r.conn)
                .collect();
            for conn_id in backups {
                if let Some(c) = self.conns.get_mut(&conn_id) {
                    let mut d = vec![FORWARD_TO];
                    d.extend_from_slice(&to.0);
                    d.extend_from_slice(&packet);
                    c.session.send_datagram(d);
                }
            }
        }
    }

    /// A packet for `to`, through the best relay
    fn forward(&mut self, to: KeyId, packet: Vec<u8>) {
        self.forward_with(to, packet, false);
    }

    fn send_to(&mut self, path: PathAddr, peer: KeyId, packet: Vec<u8>) {
        match path {
            PathAddr::Udp(a) => self.emit_udp(a, packet),
            PathAddr::Tcp(a) => self.out.push_back(Transmit::Tcp(a, packet)),
            PathAddr::Relay => self.forward(peer, packet),
        }
    }

    /// What a session's input led to
    fn after_session(&mut self, now: Instant, index: u32) {
        let Some(c) = self.conns.get_mut(&index) else {
            return;
        };
        let retired = c.session.take_retired_indices();
        if !c.ctrl_out.flush(&mut c.session, now) {
            c.session.close("control stream closed");
        }
        let kind = c.kind;
        let peer = c.session.peer;
        let mut events = Vec::new();
        while let Some(e) = c.session.poll_event() {
            events.push(e);
        }
        let mut buf = vec![0; 65536];
        let mut broken = false;
        loop {
            match c.session.read(CONTROL, &mut buf, now) {
                Read::Data(n) => c.decoder.push(&buf[..n]),
                Read::Blocked => break,
                _ => {
                    broken = true;
                    break;
                }
            }
        }
        if broken {
            c.session.close("control stream closed");
        }
        for r in retired {
            self.index_to_conn.remove(&r);
        }
        for e in events {
            self.session_event(now, index, kind, peer, e);
        }
        match kind {
            Kind::Peer => {
                while let Some(c) = self.conns.get_mut(&index) {
                    match c.decoder.pop::<PeerMsg>() {
                        Ok(Some(m)) => self.peer_msg(now, index, m),
                        Ok(None) => break,
                        Err(e) => {
                            c.session.close(&e);
                            break;
                        }
                    }
                }
            }
            Kind::Relay => {
                while let Some(c) = self.conns.get_mut(&index) {
                    let relay_key = c.relay_key;
                    match c.decoder.pop::<FromRelay>() {
                        Ok(Some(m)) => {
                            if let Some(rk) = relay_key {
                                self.relay_msg(now, rk, m);
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            c.session.close(&e);
                            break;
                        }
                    }
                }
            }
        }
        if let Some(c) = self.conns.get(&index)
            && c.session.is_closed()
        {
            let reason = c.session.closed_reason().unwrap_or("closed").to_string();
            self.drop_conn(now, index, reason);
        }
    }

    fn session_event(&mut self, now: Instant, index: u32, kind: Kind, peer: KeyId, e: Event) {
        match e {
            Event::Confirmed => {
                if kind == Kind::Peer {
                    self.install(peer, index, now);
                }
            }
            Event::StreamOpened(id) => {
                if let Some(c) = self.conns.get_mut(&index) {
                    // Nothing may open streams until verified (and only clients to services)
                    if kind == Kind::Relay || self.cert.role == Role::Client || !c.verified {
                        c.session.stop(id, 1);
                    } else {
                        self.events.push_back(CoreEvent::StreamOpened(index, id));
                    }
                }
            }
            Event::Datagram(d) => {
                if kind == Kind::Relay && d.len() > 33 && d[0] == FORWARDED_FROM {
                    let from: [u8; 32] = d[1..33].try_into().unwrap();
                    let via = self.conns.get(&index).and_then(|c| c.relay_key);
                    self.handle_forwarded(now, via, KeyId(from), &d[33..]);
                }
            }
            Event::PathSeen(_) => {}
            Event::PathChanged(p) => {
                if let PathAddr::Udp(a) = p {
                    if let Some(m) = self.members.get_mut(&peer)
                        && !m.remembered.contains(&a)
                    {
                        m.remembered.insert(0, a);
                        m.remembered.truncate(MAX_REMEMBERED);
                        self.dirty = true;
                    }
                    // Direct UDP succeeded: reset punch counter and close all
                    // losing ephemeral birthday sockets for this peer.
                    let winner_sock = self.udp_sock.get(&a).copied().unwrap_or(0);
                    if let Some(pr) = self.peers.get_mut(&peer) {
                        pr.punch_rounds = 0;
                        let mut close = Vec::new();
                        pr.birthday_socks.retain(|&(s, _)| {
                            if s == winner_sock {
                                true
                            } else {
                                close.push(s);
                                false
                            }
                        });
                        if !close.is_empty() {
                            self.out.push_back(Transmit::CloseUdpSockets(close));
                        }
                    }
                }
                self.events.push_back(CoreEvent::Path(peer, p));
            }
            Event::Observed(obs) => {
                if kind == Kind::Peer
                    && let Some(c) = self.conns.get(&index)
                {
                    let peer_ip = c.session.path.udp().map(|a| a.ip()).or_else(|| {
                        c.session
                            .paths()
                            .iter()
                            .rev()
                            .find_map(|p| p.addr.udp().map(|a| a.ip()))
                    });
                    if let Some(dest) = peer_ip {
                        self.record_observation(dest, canonical(obs));
                    }
                }
            }
            Event::WantTcp(addrs) => {
                for a in addrs {
                    self.out.push_back(Transmit::ConnectTcp(a));
                }
            }
            Event::WantPunch => {
                if kind == Kind::Peer {
                    self.trigger_punch(now, index, peer);
                }
            }
            Event::Rekeyed(epoch) => {
                let who = if kind == Kind::Relay {
                    "relay".to_string()
                } else {
                    self.member_name(&peer)
                        .map(str::to_string)
                        .unwrap_or_else(|| peer.short())
                };
                self.events
                    .push_back(CoreEvent::Log(format!("rekeyed {who} (epoch {epoch})")));
            }
            Event::Closed(_) => {}
        }
    }

    /// Initiates a synchronized `Punch` (CallMeMaybe) round over the active
    /// peer session (typically relayed), escalating to birthday-paradox probing
    /// when a hard/symmetric NAT is detected or normal punching repeatedly fails.
    fn trigger_punch(&mut self, now: Instant, conn_id: u32, peer: KeyId) {
        if !self.config.direct {
            return;
        }
        let verified = self
            .conns
            .get(&conn_id)
            .is_some_and(|c| c.kind == Kind::Peer && c.verified);
        if !verified {
            return;
        }
        let peer_hard = self.members.get(&peer).is_some_and(|m| m.hard_nat);
        let p = self.peers.entry(peer).or_default();
        p.punch_rounds = p.punch_rounds.saturating_add(1);
        let cooldown_ok = p
            .last_birthday
            .is_none_or(|t| now.saturating_duration_since(t) >= BIRTHDAY_COOLDOWN);
        let birthday = cooldown_ok && ((self.hard_nat ^ peer_hard) || p.punch_rounds >= 2);
        let msg = PeerMsg::Punch {
            endpoints: self.endpoints(),
            hard_nat: self.hard_nat,
            birthday,
        };
        self.send_peer(conn_id, &msg, now);
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.session.probe_now(now);
        }
        if birthday {
            self.start_birthday_round(now, conn_id, peer);
        }
    }

    /// Runs one round of Tailscale-style birthday-paradox probing between a
    /// hard-NAT peer (opens `N` ephemeral UDP sockets targeting peer's reflexive
    /// `IP:port`) and an easy-NAT peer (sprays `N` random ports on peer's
    /// reflexive IP from its main UDP socket).
    fn start_birthday_round(&mut self, now: Instant, conn_id: u32, peer: KeyId) {
        if !self.config.direct {
            return;
        }
        let peer_hard = self.members.get(&peer).is_some_and(|m| m.hard_nat);
        let cooldown_ok = self
            .peers
            .get(&peer)
            .and_then(|p| p.last_birthday)
            .is_none_or(|t| now.saturating_duration_since(t) >= BIRTHDAY_COOLDOWN);
        if !cooldown_ok {
            return;
        }
        // Pick the peer's public/reflexive IPv4 endpoint
        let target = self
            .candidates(&peer)
            .into_iter()
            .find(|(a, o)| a.is_ipv4() && matches!(o, Origin::Reflexive | Origin::Mapped))
            .or_else(|| {
                self.candidates(&peer)
                    .into_iter()
                    .find(|(a, _)| a.is_ipv4())
            })
            .map(|(a, _)| a);
        let Some(target) = target else {
            return;
        };
        let count = self.birthday_probes;
        let token = match self.conns.get_mut(&conn_id) {
            Some(c) if c.kind == Kind::Peer && c.verified => c.session.new_birthday_token(now),
            _ => return,
        };
        // Decide role: hard-NAT side opens N ephemeral sockets; easy-NAT side
        // sprays N random destination ports. If both/neither detected hard_nat,
        // deterministically tie-break by KeyId so the two sides play opposite roles!
        let act_as_hard = if self.hard_nat != peer_hard {
            self.hard_nat
        } else {
            self.me.id.0 > peer.0
        };
        self.peers.entry(peer).or_default().last_birthday = Some(now);
        if act_as_hard {
            let mut opened = Vec::with_capacity(count);
            for _ in 0..count {
                let sock_id = self.alloc_birthday_sock();
                let Some(pkt) = self
                    .conns
                    .get_mut(&conn_id)
                    .and_then(|c| c.session.seal_birthday_challenge_with(token, now))
                else {
                    break;
                };
                opened.push((sock_id, now));
                self.out.push_back(Transmit::UdpFrom(sock_id, target, pkt));
            }
            self.peers
                .entry(peer)
                .or_default()
                .birthday_socks
                .extend(opened);
        } else {
            let mut chosen = std::collections::HashSet::with_capacity(count);
            for _ in 0..count {
                let mut port = 1024 + (self.random.u32() % (65536 - 1024)) as u16;
                while !chosen.insert(port) {
                    port = if port == u16::MAX { 1024 } else { port + 1 };
                }
                let dst = SocketAddr::new(target.ip(), port);
                let Some(pkt) = self
                    .conns
                    .get_mut(&conn_id)
                    .and_then(|c| c.session.seal_birthday_challenge_with(token, now))
                else {
                    break;
                };
                self.out.push_back(Transmit::Udp(dst, pkt));
            }
        }
    }

    fn start_rekey(&mut self, now: Instant, conn_id: u32) {
        let Some((kind, relay_key, peer_pk, next_epoch, prev_hash)) =
            self.conns.get(&conn_id).and_then(|c| {
                if c.pending_rekey.is_some() || !c.session.can_rekey() {
                    return None;
                }
                Some((
                    c.kind,
                    c.relay_key,
                    c.peer_pk.clone()?,
                    c.session.key_epoch() + 1,
                    c.session.rekey_hash().to_vec(),
                ))
            })
        else {
            return;
        };
        let suite = self.me.suite();
        let prologue =
            noise::rekey_prologue(kind, suite, &self.trust.collective, &prev_hash, next_epoch);
        let Some((msg, hs)) =
            PeerInitiator::start(&self.me, &peer_pk, &prologue, self.random.bytes())
        else {
            return;
        };
        let local_index = self.alloc_index();
        self.index_to_conn.insert(local_index, conn_id);
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.session.set_rekey_in_flight(true);
            c.pending_rekey = Some(PendingRekey {
                epoch: next_epoch,
                local_index,
                hs,
                started: now,
            });
        }
        match kind {
            Kind::Peer => {
                self.send_peer(
                    conn_id,
                    &PeerMsg::RekeyInit {
                        epoch: next_epoch,
                        index: local_index,
                        msg,
                    },
                    now,
                );
            }
            Kind::Relay => {
                if let Some(rk) = relay_key {
                    self.send_relay_to(
                        rk,
                        &ToRelay::RekeyInit {
                            epoch: next_epoch,
                            index: local_index,
                            msg,
                        },
                        now,
                    );
                }
            }
        }
    }

    fn finish_rekey(
        &mut self,
        now: Instant,
        conn_id: u32,
        epoch: u64,
        remote_index: u32,
        msg: &[u8],
    ) {
        if remote_index == 0 {
            return;
        }
        let Some(c) = self.conns.get_mut(&conn_id) else {
            return;
        };
        let Some(pr) = c.pending_rekey.as_mut() else {
            return;
        };
        if pr.epoch != epoch {
            return;
        }
        let Some(keys) = pr.hs.finish(msg) else {
            return;
        };
        let pr = c.pending_rekey.take().unwrap();
        c.session
            .activate_rekey(epoch, pr.local_index, remote_index, keys, now);
        for r in c.session.take_retired_indices() {
            self.index_to_conn.remove(&r);
        }
    }

    fn handle_forwarded(&mut self, now: Instant, via: Option<KeyId>, from: KeyId, packet: &[u8]) {
        match wire::parse_packet(packet) {
            Some(Packet::Data { receiver, .. }) => {
                if let Some(conn_id) = self.conn_id_for(receiver)
                    && self
                        .conns
                        .get(&conn_id)
                        .is_some_and(|c| c.kind == Kind::Peer && c.session.peer == from)
                {
                    let prev = self.conns[&conn_id].session.last_recv;
                    self.handle(now, PathAddr::Relay, packet);
                    // Only pin `active_relay` after the forwarded packet authentically decrypted
                    if let Some(rk) = via
                        && self
                            .conns
                            .get(&conn_id)
                            .is_some_and(|c| c.session.last_recv == now && prev <= now)
                    {
                        self.peers.entry(from).or_default().active_relay = Some(rk);
                    }
                }
            }
            Some(Packet::Init { .. })
            | Some(Packet::Resp { .. })
            | Some(Packet::Cookie { .. }) => {
                if let Some(rk) = via {
                    self.peers.entry(from).or_default().active_relay = Some(rk);
                }
                self.handle(now, PathAddr::Relay, packet);
            }
            _ => {}
        }
    }

    fn peer_msg(&mut self, now: Instant, index: u32, m: PeerMsg) {
        let unix_ms = self.unix_ms(now);
        let Some(c) = self.conns.get_mut(&index) else {
            return;
        };
        let peer = c.session.peer;
        match m {
            PeerMsg::Hello {
                ref cert,
                crl,
                admins,
                ref founder,
                ref endpoints,
                home_relay,
                hard_nat,
            } => {
                if c.verified {
                    return;
                }
                let cert = match Cert::from_bytes(cert) {
                    Ok(cert) if cert.key_id() == peer => cert,
                    _ => {
                        c.session.close("not a certificate for this key");
                        return;
                    }
                };
                let wanted = match self.cert.role {
                    Role::Client => Role::Service,
                    Role::Service => Role::Client,
                };
                if cert.role != wanted {
                    c.session
                        .close(&format!("a {} can't talk to a {}", self.cert.role, cert.role));
                    return;
                }
                if let Some(fb) = founder
                    && let Ok(fpk) = AdminPublicKey::from_bytes(fb)
                {
                    let _ = self.trust.set_founder(fpk);
                }
                if let Err(e) = self.trust.check(&cert, unix_ms) {
                    if admins > self.trust.admins_seq() && !self.trust.is_admin(&cert.signer) {
                        // Signed by an admin we don't know yet: ask the peer for
                        // the missing lists without revealing our cert/endpoints yet.
                        let since = self.trust.admins_seq();
                        if let Some(c) = self.conns.get_mut(&index) {
                            c.deferred = Some(m);
                        }
                        self.send_peer(index, &PeerMsg::NeedAdmins { since }, now);
                        return;
                    }
                    if let Some(c) = self.conns.get_mut(&index) {
                        c.session.close(&e.to_string());
                    }
                    self.events
                        .push_back(CoreEvent::Log(format!("refused {}: {e}", peer.short())));
                    return;
                }
                if let Some(c) = self.conns.get_mut(&index) {
                    c.verified = true;
                    c.session.set_rekey_enabled(true);
                }
                // Responder sends Hello only after verifying the peer's certificate
                self.say_hello(index, now);
                let online = self.members.get(&peer).is_some_and(|m| m.online);
                self.learn(now, cert, parse_endpoints(endpoints), online, home_relay);
                if let Some(info) = self.members.get_mut(&peer) {
                    info.hard_nat = hard_nat;
                }
                if self.peers.get(&peer).and_then(|p| p.session) == Some(index) {
                    let p = self.peers.get_mut(&peer).unwrap();
                    p.trying = None;
                    p.inits.clear();
                    self.events.push_back(CoreEvent::Ready(peer));
                }
                if admins < self.trust.admins_seq() {
                    let lists = self
                        .trust
                        .since(admins)
                        .iter()
                        .map(|a| a.to_bytes())
                        .collect();
                    self.send_peer(index, &PeerMsg::Admins { lists }, now);
                }
                if crl < self.trust.crl_seq()
                    && let Some(c) = self.trust.crl()
                {
                    let msg = PeerMsg::Crl { crl: c.to_bytes() };
                    self.send_peer(index, &msg, now);
                }
            }
            PeerMsg::NeedAdmins { since } => {
                if since < self.trust.admins_seq() {
                    let lists = self
                        .trust
                        .since(since)
                        .iter()
                        .map(|a| a.to_bytes())
                        .collect();
                    self.send_peer(index, &PeerMsg::Admins { lists }, now);
                }
            }
            PeerMsg::Endpoints { endpoints } => {
                if c.verified
                    && let Some(m) = self.members.get_mut(&peer)
                {
                    m.endpoints = parse_endpoints(&endpoints);
                    self.dirty = true;
                    self.add_candidates(peer, now);
                }
            }
            PeerMsg::Punch {
                endpoints,
                hard_nat,
                birthday,
            } => {
                if !c.verified || !self.config.direct {
                    return;
                }
                if let Some(m) = self.members.get_mut(&peer) {
                    if !endpoints.is_empty() {
                        m.endpoints = parse_endpoints(&endpoints);
                        self.dirty = true;
                    }
                    m.hard_nat = hard_nat;
                }
                self.add_candidates(peer, now);
                if let Some(c) = self.conns.get_mut(&index) {
                    c.session.probe_now(now);
                }
                if birthday || (self.hard_nat ^ hard_nat) {
                    self.start_birthday_round(now, index, peer);
                }
            }
            PeerMsg::Crl { crl } => {
                if c.verified
                    && let Ok(crl) = Crl::from_bytes(&crl, &self.trust.collective)
                {
                    self.new_crl(now, crl);
                }
            }
            PeerMsg::Admins { lists } => {
                let deferred = c.deferred.take();
                self.new_admins(now, &lists);
                if let Some(h) = deferred {
                    self.peer_msg(now, index, h);
                }
            }
            PeerMsg::RekeyInit {
                epoch,
                index: remote_index,
                msg,
            } => {
                if !c.verified
                    || c.session.initiator
                    || remote_index == 0
                    || epoch != c.session.key_epoch() + 1
                    || !c.session.can_rekey()
                {
                    return;
                }
                let Some(peer_pk) = c.peer_pk.clone() else {
                    return;
                };
                let prev_hash = c.session.rekey_hash().to_vec();
                let prologue = noise::rekey_prologue(
                    Kind::Peer,
                    self.me.suite(),
                    &self.trust.collective,
                    &prev_hash,
                    epoch,
                );
                let Some((claimed_pk, msg2, keys)) =
                    noise::peer_respond(&self.me, &prologue, &msg, self.random.bytes())
                else {
                    return;
                };
                if claimed_pk != peer_pk {
                    return;
                }
                let new_local = self.alloc_index();
                self.index_to_conn.insert(new_local, index);
                if let Some(c) = self.conns.get_mut(&index) {
                    c.session.stage_rekey(epoch, new_local, remote_index, keys, now);
                    for r in c.session.take_retired_indices() {
                        self.index_to_conn.remove(&r);
                    }
                }
                self.send_peer(
                    index,
                    &PeerMsg::RekeyResp {
                        epoch,
                        index: new_local,
                        msg: msg2,
                    },
                    now,
                );
            }
            PeerMsg::RekeyResp {
                epoch,
                index: remote_index,
                msg,
            } => {
                if c.verified && c.session.initiator {
                    self.finish_rekey(now, index, epoch, remote_index, &msg);
                }
            }
            PeerMsg::Unknown => {}
        }
    }

    /// Admin lists that may follow on ours
    fn new_admins(&mut self, now: Instant, lists: &[Vec<u8>]) {
        match self.trust.extend_all(lists) {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => {
                self.events
                    .push_back(CoreEvent::Log(format!("admin lists: {e}")));
                return;
            }
        }
        self.dirty = true;
        self.events.push_back(CoreEvent::Log(format!(
            "admin list {}: {} admins",
            self.trust.admins_seq(),
            self.trust.admins().len()
        )));
        self.recheck(now);
    }

    /// Drops the members, and the sessions, that the trust refuses now
    fn recheck(&mut self, now: Instant) {
        let me = self.me.id;
        let unix_ms = self.unix_ms(now);
        let refused: Vec<KeyId> = self
            .members
            .values()
            .filter(|m| m.cert.key_id() != me && self.trust.check(&m.cert, unix_ms).is_err())
            .map(|m| m.cert.key_id())
            .collect();
        if refused.is_empty() {
            return;
        }
        for k in &refused {
            self.members.remove(k);
        }
        let cut: Vec<u32> = self
            .conns
            .iter()
            .filter(|(_, c)| c.kind == Kind::Peer && refused.contains(&c.session.peer))
            .map(|(i, _)| *i)
            .collect();
        for i in cut {
            if let Some(c) = self.conns.get_mut(&i) {
                c.session.close("its certificate is refused now");
            }
            self.after_session(now, i);
        }
        self.dirty = true;
    }

    fn new_crl(&mut self, now: Instant, crl: Crl) {
        let me_out = crl.revoked(&self.me.id);
        match self.trust.set_crl(crl) {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => {
                self.events
                    .push_back(CoreEvent::Log(format!("revocation list: {e}")));
                return;
            }
        }
        self.dirty = true;
        if me_out {
            self.revoked = true;
            for r in &mut self.relays {
                r.replaced = true;
            }
            for c in self.conns.values_mut() {
                c.session.close("revoked");
            }
            self.events
                .push_back(CoreEvent::Relay(false, "this identity was revoked".into()));
            return;
        }
        self.recheck(now);
    }

    fn relay_msg(&mut self, now: Instant, relay_key: KeyId, m: FromRelay) {
        let Some(ri) = self.relay_idx(&relay_key) else {
            return;
        };
        match m {
            FromRelay::Registered { observed, .. } => {
                self.relays[ri].registered = true;
                self.relays[ri].backoff = RELAY_BACKOFF_MIN;
                let dest_ip = self.relays[ri]
                    .conn
                    .and_then(|i| self.conns.get(&i))
                    .and_then(|c| c.session.path.udp().map(|a| a.ip()));
                if let Some(c) = self.relays[ri].conn.and_then(|i| self.conns.get_mut(&i)) {
                    c.session.set_rekey_enabled(true);
                }
                if let Some(a) = observed.and_then(|a| a.parse().ok()) {
                    self.set_reflexive(now, dest_ip, a);
                }
                self.update_home_relay(now);
                let id = self.relay_id(ri);
                self.send_relay_to(
                    relay_key,
                    &ToRelay::Directory {
                        id,
                        cert: None,
                        founder: None,
                        cursor: 0,
                    },
                    now,
                );
                for c in self.conns.values_mut() {
                    if c.kind == Kind::Peer {
                        c.session.set_relay_ok(true, now);
                    }
                }
                self.events
                    .push_back(CoreEvent::Relay(true, "registered".into()));
                let trying: Vec<KeyId> = self
                    .peers
                    .iter()
                    .filter(|(_, p)| p.trying.is_some() && p.session.is_none())
                    .map(|(k, _)| *k)
                    .collect();
                for k in trying {
                    self.initiate(k);
                }
            }
            FromRelay::Directory {
                members,
                more,
                next_cursor,
                ..
            } => {
                for m in members {
                    self.relay_member(now, relay_key, m);
                }
                if more {
                    let id = self.relay_id(ri);
                    self.send_relay_to(
                        relay_key,
                        &ToRelay::Directory {
                            id,
                            cert: None,
                            founder: None,
                            cursor: next_cursor,
                        },
                        now,
                    );
                } else {
                    self.relays[ri].synced = true;
                }
            }
            FromRelay::Member { member } => self.relay_member(now, relay_key, member),
            FromRelay::Crl { crl } => {
                if let Ok(crl) = Crl::from_bytes(&crl, &self.trust.collective) {
                    self.new_crl(now, crl);
                }
            }
            FromRelay::Admins { lists } => self.new_admins(now, &lists),
            FromRelay::Cert { cert } => {
                let unix_ms = self.unix_ms(now);
                if let Ok(c) = Cert::from_bytes(&cert)
                    && c.key == self.me.public
                    && c.role == self.cert.role
                    && (c.issued_ms > self.cert.issued_ms
                        || self.trust.check(&self.cert, unix_ms).is_err())
                    && self.trust.check(&c, unix_ms).is_ok()
                {
                    self.events.push_back(CoreEvent::Log(format!(
                        "our certificate signed again, by {}",
                        c.signer.short()
                    )));
                    self.cert = c.clone();
                    self.learn(now, c, Vec::new(), false, None);
                }
            }
            FromRelay::Observed { addr } => {
                let dest_ip = self.relays[ri]
                    .conn
                    .and_then(|i| self.conns.get(&i))
                    .and_then(|c| c.session.path.udp().map(|a| a.ip()));
                if let Ok(a) = addr.parse() {
                    self.set_reflexive(now, dest_ip, a);
                }
            }
            FromRelay::Replaced {} => {
                self.relays[ri].replaced = true;
                self.events.push_back(CoreEvent::Relay(
                    false,
                    "this key registered from elsewhere: not reconnecting".into(),
                ));
                if let Some(i) = self.relays[ri].conn
                    && let Some(c) = self.conns.get_mut(&i)
                {
                    c.session.close("replaced");
                }
            }
            FromRelay::RekeyResp {
                epoch,
                index: remote_index,
                msg,
            } => {
                if let Some(conn_id) = self.relays[ri].conn {
                    self.finish_rekey(now, conn_id, epoch, remote_index, &msg);
                }
            }
            FromRelay::Error { message, .. } => {
                self.events
                    .push_back(CoreEvent::Relay(false, format!("relay: {message}")));
            }
            _ => {}
        }
    }

    fn relay_member(&mut self, now: Instant, via_relay: KeyId, m: Member) {
        let Ok(cert) = Cert::from_bytes(&m.cert) else {
            return;
        };
        if cert.role != Role::Service
            || self.trust.check(&cert, self.unix_ms(now)).is_err()
            || cert.key_id() == self.me.id
        {
            return;
        }
        let key = cert.key_id();
        // Keep online true if another relay still reports the service online
        let home = m.home_relay.or(Some(via_relay));
        self.learn(now, cert, parse_endpoints(&m.endpoints), m.online, home);
        self.add_candidates(key, now);
    }

    fn drop_conn(&mut self, now: Instant, index: u32, reason: String) {
        let Some(c) = self.conns.remove(&index) else {
            return;
        };
        self.index_to_conn.remove(&index);
        for idx in c.session.local_indices() {
            self.index_to_conn.remove(&idx);
        }
        if let Some(pr) = c.pending_rekey {
            self.index_to_conn.remove(&pr.local_index);
        }
        let peer = c.session.peer;
        if c.kind == Kind::Relay {
            if let Some(rk) = c.relay_key
                && let Some(ri) = self.relay_idx(&rk)
                && self.relays[ri].conn == Some(index)
            {
                self.relays[ri].conn = None;
                self.relays[ri].registered = false;
                for p in self.peers.values_mut() {
                    if p.active_relay == Some(rk) {
                        p.active_relay = None;
                    }
                }
                self.relay_retry(ri, now);
                self.update_home_relay(now);
                let any_up = self.relay_up();
                for c in self.conns.values_mut() {
                    if c.kind == Kind::Peer {
                        c.session.set_relay_ok(any_up, now);
                    }
                }
                if !any_up {
                    self.events.push_back(CoreEvent::Relay(false, reason));
                }
            }
            return;
        }
        if let Some(p) = self.peers.get_mut(&peer)
            && p.session == Some(index)
        {
            p.session = None;
            let close: Vec<u16> = p.birthday_socks.drain(..).map(|(s, _)| s).collect();
            if !close.is_empty() {
                self.udp_sock.retain(|_, s| !close.contains(s));
                self.out.push_back(Transmit::CloseUdpSockets(close));
            }
        }
        if self.peers.get(&peer).is_some_and(Peer::is_idle) {
            self.peers.remove(&peer);
        }
        self.events
            .push_back(CoreEvent::SessionClosed(index, peer, reason));
    }

    // ---- TCP

    pub fn tcp_connected(&mut self, now: Instant, addr: SocketAddr) {
        let addr = canonical(addr);
        let mut matched_relay = false;
        for r in &mut self.relays {
            if r.resolved.contains(&addr) && r.conn.is_none() {
                r.tcp = Some(addr);
                for p in &r.inits {
                    for pkt in
                        wire::relay_init_packets(p.suite, p.index, &p.hint, p.cookie, &p.msg1)
                    {
                        self.out.push_back(Transmit::Tcp(addr, pkt));
                    }
                }
                matched_relay = true;
            }
        }
        if matched_relay {
            return;
        }
        for c in self.conns.values_mut() {
            if c.kind == Kind::Peer
                && c.session
                    .paths()
                    .iter()
                    .any(|p| p.addr == PathAddr::Udp(addr))
            {
                c.session
                    .add_candidate(PathAddr::Tcp(addr), Origin::Tcp, now);
            }
        }
        let inits: Vec<Vec<Vec<u8>>> = self
            .peers
            .iter()
            .filter(|(k, p)| {
                !p.inits.is_empty() && self.candidates(k).iter().any(|(a, _)| *a == addr)
            })
            .filter_map(|(_, p)| {
                p.inits
                    .last()
                    .map(|i| wire::init_packets(i.suite, i.index, i.cookie, &i.msg1))
            })
            .collect();
        for pkts in inits {
            for pkt in pkts {
                self.out.push_back(Transmit::Tcp(addr, pkt));
            }
        }
    }

    pub fn tcp_closed(&mut self, now: Instant, addr: SocketAddr) {
        let addr = canonical(addr);
        let path = PathAddr::Tcp(addr);
        for r in &mut self.relays {
            if r.tcp == Some(addr) {
                r.tcp = None;
            }
            r.tcp_tried.retain(|a| *a != addr);
        }
        let idxs: Vec<u32> = self.conns.keys().copied().collect();
        for i in idxs {
            let c = self.conns.get_mut(&i).unwrap();
            if c.kind == Kind::Relay && c.session.path == path {
                c.session.close("TCP connection lost");
            } else if c.kind == Kind::Peer {
                c.session.remove_path(path, now);
            }
            self.after_session(now, i);
        }
    }

    // ---- time

    pub fn timeout(&self) -> Option<Instant> {
        let mut t: Vec<Instant> = self
            .conns
            .values()
            .filter_map(|c| c.session.timeout())
            .collect();
        for c in self.conns.values() {
            if let Some(pr) = &c.pending_rekey {
                t.push(pr.started + REKEY_TIMEOUT);
            }
        }
        t.push(self.next_recheck);
        if let Some((_, sent)) = self.hairpin_probe {
            t.push(sent + HAIRPIN_TIMEOUT);
        }
        for p in self.peers.values() {
            if let Some((_, next, _)) = p.trying {
                t.push(next);
            }
            for &(_, opened) in &p.birthday_socks {
                t.push(opened + BIRTHDAY_SOCK_TTL);
            }
        }
        for r in &self.relays {
            if r.conn.is_none() && !r.replaced {
                t.push(r.next_attempt);
                if let Some(a) = r.attempt {
                    t.push(a + RELAY_TCP_AFTER);
                }
            }
            if self.config.direct {
                t.push(r.next_probe);
            }
        }
        t.into_iter().min()
    }

    pub fn tick(&mut self, now: Instant) {
        self.cookies.maybe_rotate(now, &mut self.random);
        self.reassembler.prune(now);
        self.seen_inits
            .retain(|_, t| now.saturating_duration_since(*t) < SEEN_INIT);
        if let Some((_, sent)) = self.hairpin_probe
            && now.saturating_duration_since(sent) >= HAIRPIN_TIMEOUT
        {
            self.hairpin_probe = None;
            self.hairpin_ok = Some(false);
        }
        // Expire unused ephemeral birthday sockets so FDs never accumulate
        let active_socks: std::collections::HashSet<u16> =
            self.udp_sock.values().copied().collect();
        let mut to_close = Vec::new();
        for p in self.peers.values_mut() {
            while p
                .answered
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) > Duration::from_secs(1))
            {
                p.answered.pop_front();
            }
            p.birthday_socks.retain(|&(s, opened)| {
                if active_socks.contains(&s) {
                    true
                } else if now.saturating_duration_since(opened) >= BIRTHDAY_SOCK_TTL {
                    to_close.push(s);
                    false
                } else {
                    true
                }
            });
        }
        if !to_close.is_empty() {
            self.out.push_back(Transmit::CloseUdpSockets(to_close));
        }
        self.peers.retain(|_, p| !p.is_idle());

        if self.next_recheck <= now {
            self.next_recheck = now + RECHECK_EVERY;
            self.recheck(now);
        }

        let idxs: Vec<u32> = self.conns.keys().copied().collect();
        for i in idxs {
            let mut due_rekey = false;
            let mut expired_rekey_idx = None;
            if let Some(c) = self.conns.get_mut(&i) {
                c.session.tick(now);
                if let Some(pr) = &c.pending_rekey
                    && now.saturating_duration_since(pr.started) >= REKEY_TIMEOUT
                {
                    expired_rekey_idx = Some(c.pending_rekey.take().unwrap().local_index);
                    c.session.set_rekey_in_flight(false);
                }
                if c.kind == Kind::Peer
                    && !c.verified
                    && now.saturating_duration_since(c.session.started) >= HELLO_WITHIN
                {
                    c.session.close("no certificate");
                }
                if c.pending_rekey.is_none() && c.session.rekey_due(now) {
                    due_rekey = match c.kind {
                        Kind::Peer => c.verified,
                        Kind::Relay => c.relay_key.is_some_and(|rk| {
                            self.relays
                                .iter()
                                .any(|r| r.addr.key == rk && r.registered)
                        }),
                    };
                }
            }
            if let Some(idx) = expired_rekey_idx {
                self.index_to_conn.remove(&idx);
            }
            if due_rekey {
                self.start_rekey(now, i);
            }
            self.after_session(now, i);
        }

        // Handshakes: retry or give up
        let trying: Vec<(KeyId, Instant, Instant, bool)> = self
            .peers
            .iter()
            .filter_map(|(k, p)| p.trying.map(|(s, n, t)| (*k, s, n, t)))
            .collect();
        for (k, started, next, tcp) in trying {
            if self.ready(&k).is_some() {
                if let Some(p) = self.peers.get_mut(&k) {
                    p.trying = None;
                }
                continue;
            }
            let has_session = self.peers.get(&k).is_some_and(|p| p.session.is_some());
            if now.saturating_duration_since(started) >= HANDSHAKE_GIVE_UP {
                if let Some(p) = self.peers.get_mut(&k) {
                    p.trying = None;
                    p.inits.clear();
                }
                let why = if has_session {
                    "it didn't show a valid certificate".to_string()
                } else if self.relay_up() {
                    "no answer, directly or through the relay".to_string()
                } else {
                    "no answer directly, and the relay is not reachable".to_string()
                };
                self.events.push_back(CoreEvent::Unreachable(k, why));
                continue;
            }
            if next <= now && !has_session {
                let elapsed = now.saturating_duration_since(started);
                let tcp_now = !tcp && elapsed >= Duration::from_secs(2);
                if let Some(p) = self.peers.get_mut(&k) {
                    p.trying = Some((
                        started,
                        now + HANDSHAKE_RETRY * (1 << elapsed.as_secs().min(3)) as u32,
                        tcp || tcp_now,
                    ));
                }
                self.initiate(k);
                if tcp_now {
                    for (a, o) in self.candidates(&k) {
                        if matches!(o, Origin::Local | Origin::Advertised | Origin::Remembered) {
                            self.out.push_back(Transmit::ConnectTcp(a));
                        }
                    }
                }
            }
        }

        // Relays: connect, Happy Eyeballs TCP fallback across all resolved
        // addresses, and periodic UDP RTT / reflexive probes
        for ri in 0..self.relays.len() {
            if self.relays[ri].conn.is_none() && !self.relays[ri].replaced {
                if let Some(a) = self.relays[ri].attempt
                    && now.saturating_duration_since(a) >= RELAY_TCP_AFTER
                    && self.relays[ri].tcp.is_none()
                    && !self.relays[ri].resolved.is_empty()
                {
                    let to_try: Vec<SocketAddr> = self.relays[ri]
                        .resolved
                        .iter()
                        .copied()
                        .filter(|addr| !self.relays[ri].tcp_tried.contains(addr))
                        .collect();
                    for addr in to_try {
                        self.relays[ri].tcp_tried.push(addr);
                        self.out.push_back(Transmit::ConnectTcp(addr));
                    }
                    self.relays[ri].attempt = None;
                }
                if self.relays[ri].next_attempt <= now {
                    self.connect_relay(ri, now);
                    self.relays[ri].backoff =
                        (self.relays[ri].backoff * 2).min(RELAY_BACKOFF_MAX);
                }
            }
            if self.relays[ri].next_probe <= now && self.config.direct {
                self.relays[ri].next_probe = now + PROBE_EVERY;
                self.relays[ri].probes.clear();
                let targets = self.relays[ri].resolved.clone();
                for a in targets {
                    let nonce: [u8; 8] = self.random.bytes();
                    self.relays[ri].probes.push((nonce, a, now));
                    self.out.push_back(Transmit::Udp(a, wire::probe(nonce)));
                }
            }
        }
    }

    // ---- packets out

    pub fn poll_transmit(&mut self, now: Instant) -> Option<Transmit> {
        if let Some(t) = self.out.pop_front() {
            return Some(t);
        }
        let relay_conns: Vec<u32> = self.relays.iter().filter_map(|r| r.conn).collect();
        let peer_idxs: Vec<u32> = self
            .conns
            .keys()
            .copied()
            .filter(|i| !relay_conns.contains(i))
            .collect();
        for i in peer_idxs {
            let c = self.conns.get_mut(&i).unwrap();
            let _ = c.ctrl_out.flush(&mut c.session, now);
            let peer = c.session.peer;
            let relay_failover = c.session.pto_count() >= 1;
            let mut pkts = Vec::new();
            while let Some(p) = c.session.poll_transmit(now) {
                pkts.push(p);
            }
            let closed = c.session.is_closed();
            for (path, pkt) in pkts {
                match path {
                    PathAddr::Udp(a) => self.emit_udp(a, pkt),
                    PathAddr::Tcp(a) => self.out.push_back(Transmit::Tcp(a, pkt)),
                    PathAddr::Relay => self.forward_with(peer, pkt, relay_failover),
                }
            }
            if closed {
                self.after_session(now, i);
            }
        }
        for r in relay_conns {
            if let Some(c) = self.conns.get_mut(&r) {
                let _ = c.ctrl_out.flush(&mut c.session, now);
                while let Some((path, pkt)) = c.session.poll_transmit(now) {
                    match path {
                        PathAddr::Udp(a) => self.out.push_back(Transmit::Udp(a, pkt)),
                        PathAddr::Tcp(a) => self.out.push_back(Transmit::Tcp(a, pkt)),
                        PathAddr::Relay => {}
                    }
                }
                if c.session.is_closed() {
                    self.after_session(now, r);
                }
            }
        }
        self.out.pop_front()
    }

    pub fn poll_event(&mut self) -> Option<CoreEvent> {
        self.events.pop_front()
    }

    // ---- for the runtime: sessions and their streams

    pub fn session_mut(&mut self, index: u32) -> Option<&mut Session> {
        self.conns
            .get_mut(&index)
            .filter(|c| c.kind == Kind::Peer)
            .map(|c| &mut c.session)
    }

    pub fn session(&self, index: u32) -> Option<&Session> {
        self.conns
            .get(&index)
            .filter(|c| c.kind == Kind::Peer)
            .map(|c| &c.session)
    }

    /// Sessions whose streams changed
    pub fn touched(&mut self) -> Vec<u32> {
        self.conns
            .iter_mut()
            .filter(|(_, c)| c.kind == Kind::Peer && !c.session.touched.is_empty())
            .map(|(i, _)| *i)
            .collect()
    }

    /// After the runtime used a session (wrote, read): its events
    pub fn poke(&mut self, now: Instant, index: u32) {
        self.after_session(now, index);
    }

    pub fn peer_sessions(&self) -> Vec<(KeyId, &Session)> {
        self.peers
            .iter()
            .filter_map(|(k, p)| {
                p.session
                    .and_then(|i| self.conns.get(&i))
                    .map(|c| (*k, &c.session))
            })
            .collect()
    }

    pub fn shutdown(&mut self) {
        for c in self.conns.values_mut() {
            c.session.close("shutting down");
        }
    }
}

fn parse_endpoints(eps: &[Endpoint]) -> Vec<(SocketAddr, Origin)> {
    eps.iter()
        .filter_map(|e| {
            let a: SocketAddr = e.addr.parse().ok()?;
            Some((
                canonical(a),
                Origin::parse(&e.kind).unwrap_or(Origin::Advertised),
            ))
        })
        .take(32)
        .collect()
}

/// Worth sending to
fn usable(a: &SocketAddr) -> bool {
    a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_multicast()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::RelayAddr;
    use crate::keys::AdminKey;
    use crate::noise::RelayResponder;
    use crate::random::os;

    const NOW: u64 = 1_700_000_000_000;

    fn member(suite: Suite, admin: &AdminKey, role: Role, name: &str) -> (Identity, Membership) {
        let id = Identity::generate(suite, os());
        let c = admin.collective();
        let cert = Cert::sign(admin, c, role, id.public.clone(), name, 0, NOW).unwrap();
        let relay = RelayAddr {
            key: Identity::generate(suite, os()).id,
            addr: "127.0.0.1:9".into(),
        };
        (
            id,
            Membership::new(&cert, relay, &Trust::new(admin.public.clone())),
        )
    }

    fn config(port: u16) -> Config {
        Config {
            port,
            direct: true,
            advertise: Vec::new(),
        }
    }

    fn drain(c: &mut Core, now: Instant) -> Vec<Transmit> {
        std::iter::from_fn(|| c.poll_transmit(now)).collect()
    }

    #[test]
    fn lan_without_relay_all_suites() {
        for suite in Suite::ALL {
            let admin = AdminKey::generate(suite, os());
            let (ia, ma) = member(suite, &admin, Role::Service, "a");
            let (ib, mb) = member(suite, &admin, Role::Client, "b");
            let now = Instant::now();
            let mut a = Core::new(ia, &ma, config(7001), now, NOW, os()).unwrap();
            let mut b = Core::new(ib, &mb, config(7002), now, NOW, os()).unwrap();
            let addr_a: SocketAddr = "10.0.0.1:7001".parse().unwrap();
            let addr_b: SocketAddr = "10.0.0.2:7002".parse().unwrap();
            a.set_local_addrs(now, vec![addr_a.ip()]);
            b.set_local_addrs(now, vec![addr_b.ip()]);
            b.load_saved(
                now,
                Saved {
                    members: vec![SavedMember {
                        cert: ma.cert.clone(),
                        endpoints: vec![Endpoint {
                            addr: addr_a.to_string(),
                            kind: "local".into(),
                        }],
                        remembered: Vec::new(),
                    }],
                    ..Saved::default()
                },
            );
            let ka = a.key();
            b.connect(now, "a").unwrap();
            assert!(
                lan(&mut a, &mut b, addr_a, addr_b, now),
                "no session over the LAN for {suite}"
            );
            let idx = b.ready(&ka).unwrap();
            assert_eq!(b.session(idx).unwrap().path, PathAddr::Udp(addr_a));
        }
    }

    fn lan(
        a: &mut Core,
        b: &mut Core,
        addr_a: SocketAddr,
        addr_b: SocketAddr,
        now: Instant,
    ) -> bool {
        let ka = a.key();
        let mut t = now;
        let mut ready = false;
        let mut after = 0;
        for _ in 0..300 {
            let from_b = drain(b, t);
            let from_a = drain(a, t);
            for tr in from_b {
                if let Transmit::Udp(dst, p) = tr
                    && dst == addr_a
                {
                    a.handle_udp(t, addr_b, &p);
                }
            }
            for tr in from_a {
                if let Transmit::Udp(dst, p) = tr
                    && dst == addr_b
                {
                    b.handle_udp(t, addr_a, &p);
                }
            }
            while let Some(e) = b.poll_event() {
                if e == CoreEvent::Ready(ka) {
                    ready = true;
                }
            }
            if ready {
                after += 1;
                if after > 10 {
                    return true;
                }
            }
            t += Duration::from_millis(5);
            a.tick(t);
            b.tick(t);
        }
        ready
    }

    fn knows(c: &mut Core, cert: &str, at: SocketAddr) {
        c.load_saved(
            Instant::now(),
            Saved {
                members: vec![SavedMember {
                    cert: cert.into(),
                    endpoints: vec![Endpoint {
                        addr: at.to_string(),
                        kind: "local".into(),
                    }],
                    remembered: Vec::new(),
                }],
                ..Saved::default()
            },
        );
    }

    #[test]
    fn relay_by_name() {
        let admin = AdminKey::generate(Suite::Classic25519, os());
        let (id, mut m) = member(Suite::Classic25519, &admin, Role::Client, "a");
        m.relay.addr = "relay.example:7700".into();
        let now = Instant::now();
        let mut c = Core::new(id, &m, config(7001), now, NOW, os()).unwrap();
        c.tick(now);
        assert_eq!(
            drain(&mut c, now),
            vec![Transmit::Resolve("relay.example:7700".into())]
        );
        c.relay_resolved(now, "relay.example:7700", Vec::new());
        assert!(std::iter::from_fn(|| c.poll_event())
            .any(|e| matches!(e, CoreEvent::Relay(false, ref m) if m.contains("can't resolve"))));
        assert!(drain(&mut c, now).is_empty());
        let later = c.timeout().unwrap();
        assert!(later > now);
        c.tick(later);
        assert_eq!(
            drain(&mut c, later),
            vec![Transmit::Resolve("relay.example:7700".into())]
        );
        let at: SocketAddr = "203.0.113.1:7700".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:203.0.113.1]:7700".parse().unwrap();
        c.relay_resolved(later, "relay.example:7700", vec![mapped]);
        let out = drain(&mut c, later);
        assert!(!out.is_empty());
        assert!(out.iter().all(|t| matches!(t, Transmit::Udp(a, _) if *a == at)));
        c.relay_resolved(
            later,
            "elsewhere:7700",
            vec!["198.51.100.1:7700".parse().unwrap()],
        );
        assert!(drain(&mut c, later).is_empty());
    }

    #[test]
    fn endpoints_are_addresses() {
        let eps = parse_endpoints(&[
            Endpoint {
                addr: "peer.example:7001".into(),
                kind: "advertised".into(),
            },
            Endpoint {
                addr: "10.0.0.1:7001".into(),
                kind: "local".into(),
            },
        ]);
        assert_eq!(eps, vec![("10.0.0.1:7001".parse().unwrap(), Origin::Local)]);
    }

    #[test]
    fn newer_admins_in_hello() {
        let founder = AdminKey::generate(Suite::Classic25519, os());
        let c0 = founder.collective();
        let second = AdminKey::generate(Suite::Pq768, os());
        let mut newer = Trust::new(founder.public.clone());
        let l1 = newer
            .next(
                &founder,
                [
                    (founder.id, founder.public.clone()),
                    (second.id, second.public.clone()),
                ]
                .into(),
                NOW,
            )
            .unwrap();
        newer.extend(l1).unwrap();
        let relay = RelayAddr {
            key: Identity::generate(Suite::Classic448, os()).id,
            addr: "127.0.0.1:9".into(),
        };
        let (ia, ma) = member(Suite::Classic448, &founder, Role::Service, "a");
        let ib = Identity::generate(Suite::Classic448, os());
        let cert_b = Cert::sign(&second, c0, Role::Client, ib.public.clone(), "b", 0, NOW).unwrap();
        let mb = Membership::new(&cert_b, relay, &newer);
        let now = Instant::now();
        let mut a = Core::new(ia, &ma, config(7001), now, NOW, os()).unwrap();
        let mut b = Core::new(ib, &mb, config(7002), now, NOW, os()).unwrap();
        assert_eq!((a.trust().admins_seq(), b.trust().admins_seq()), (0, 1));
        let addr_a: SocketAddr = "10.0.0.1:7001".parse().unwrap();
        let addr_b: SocketAddr = "10.0.0.2:7002".parse().unwrap();
        a.set_local_addrs(now, vec![addr_a.ip()]);
        b.set_local_addrs(now, vec![addr_b.ip()]);
        knows(&mut b, &ma.cert, addr_a);
        b.connect(now, "a").unwrap();
        assert!(lan(&mut a, &mut b, addr_a, addr_b, now), "the hello wasn't taken");
        assert_eq!(a.trust().admins_seq(), 1);
        assert!(a.members.get(&b.key()).is_some_and(|m| m.cert.role == Role::Client));
        assert_eq!(a.take_dirty().unwrap().admins.len(), 1);
    }

    #[test]
    fn roles() {
        let admin = AdminKey::generate(Suite::Classic25519, os());
        let (is, ms) = member(Suite::Classic25519, &admin, Role::Service, "s");
        let (ic, mc) = member(Suite::Classic25519, &admin, Role::Client, "c");
        let (ic2, mc2) = member(Suite::Classic25519, &admin, Role::Client, "c2");
        let now = Instant::now();
        let at: SocketAddr = "10.0.0.1:7001".parse().unwrap();
        let mut s = Core::new(is, &ms, config(7001), now, NOW, os()).unwrap();
        knows(&mut s, &ms.cert, at);
        assert!(matches!(s.connect(now, "s"), Err(Error::Refused(_))));
        let mut c = Core::new(ic, &mc, config(7002), now, NOW, os()).unwrap();
        knows(&mut c, &mc2.cert, at);
        assert!(c.lookup("c2").is_err());
        assert!(c.lookup(&ic2.id.to_string()).is_err());
        let mut c2 = Core::new(ic2, &mc2, config(7003), now, NOW, os()).unwrap();
        let (msg1, _) = PeerInitiator::start(
            &Identity::generate(Suite::Classic25519, os()),
            &c2.me.public,
            &noise::prologue(Kind::Peer, Suite::Classic25519, &admin.collective()),
            os(),
        )
        .unwrap();
        for pkt in wire::init_packets(Suite::Classic25519, 1, [0; 16], &msg1) {
            c2.handle_udp(now, at, &pkt);
        }
        assert!(drain(&mut c2, now)
            .iter()
            .all(|t| !matches!(t, Transmit::Udp(a, _) if *a == at)));
    }

    #[test]
    fn revoked_peer_refused() {
        let admin = AdminKey::generate(Suite::Classic25519, os());
        let (ia, ma) = member(Suite::Classic25519, &admin, Role::Client, "a");
        let now = Instant::now();
        let mut a = Core::new(ia, &ma, config(7001), now, NOW, os()).unwrap();
        let (ib, mb) = member(Suite::Classic25519, &admin, Role::Service, "b");
        let kb = ib.id;
        a.load_saved(
            now,
            Saved {
                members: vec![SavedMember {
                    cert: mb.cert.clone(),
                    endpoints: Vec::new(),
                    remembered: Vec::new(),
                }],
                ..Saved::default()
            },
        );
        assert!(a.lookup("b").is_ok());
        let c = admin.collective();
        a.new_crl(now, Crl::sign(&admin, c, 1, [kb].into(), NOW));
        assert!(a.lookup("b").is_err());
        a.new_crl(now, Crl::sign(&admin, c, 2, [kb, a.key()].into(), NOW));
        assert!(matches!(a.connect(now, "x"), Err(Error::Refused(_))));
    }

    type FakeRelayConn = (
        Session,
        PublicKey,
        ControlQueue,
        Decoder,
        Option<KeyId>,
        SocketAddr,
    );

    struct FakeRelay {
        me: Identity,
        collective: crate::keys::CollectiveId,
        prologue: Vec<u8>,
        pending: HashMap<u32, (RelayResponder, u32, SocketAddr)>,
        conns: HashMap<u32, FakeRelayConn>,
        index_to_conn: HashMap<u32, u32>,
        #[allow(clippy::type_complexity)]
        online: HashMap<KeyId, (u32, Vec<u8>, Vec<Endpoint>, Option<KeyId>)>,
        reassembler: Reassembler,
        cookies: CookieSecret,
        out: Vec<(SocketAddr, Vec<u8>)>,
        random: Random,
    }

    impl FakeRelay {
        fn handle(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
            let suite = self.me.suite();
            match wire::parse_packet(data) {
                Some(Packet::RelayInit {
                    suite: s,
                    sender,
                    cookie,
                    frag_idx,
                    frag_cnt,
                    payload,
                    ..
                }) if s == suite => {
                    if frag_cnt > 1 && !self.cookies.verify(PathAddr::Udp(from), sender, &cookie) {
                        if frag_idx == 0 {
                            let c = self.cookies.make(PathAddr::Udp(from), sender).unwrap();
                            self.out.push((from, wire::cookie_packet(sender, c)));
                        }
                        return;
                    }
                    let Some(msg1) = self.reassembler.push(
                        now,
                        FragKey {
                            from: PathAddr::Udp(from),
                            kind: wire::RELAY_INIT,
                            suite,
                            sender,
                            receiver: 0,
                            step: 1,
                        },
                        frag_idx,
                        frag_cnt,
                        payload,
                    ) else {
                        return;
                    };
                    let (msg2, resp) =
                        RelayResponder::accept(&self.me, &self.prologue, &msg1, self.random.bytes())
                            .unwrap();
                    let idx = self.random.u32().max(1);
                    self.pending.insert(idx, (resp, sender, from));
                    for pkt in wire::resp_packets(suite, idx, sender, 2, &msg2) {
                        self.out.push((from, pkt));
                    }
                }
                Some(Packet::Resp {
                    suite: s,
                    sender,
                    receiver,
                    step: 3,
                    frag_idx,
                    frag_cnt,
                    payload,
                }) if s == suite => {
                    let Some(msg3) = self.reassembler.push(
                        now,
                        FragKey {
                            from: PathAddr::Udp(from),
                            kind: wire::RESP,
                            suite,
                            sender,
                            receiver,
                            step: 3,
                        },
                        frag_idx,
                        frag_cnt,
                        payload,
                    ) else {
                        return;
                    };
                    let Some((mut resp, remote_idx, _)) = self.pending.remove(&receiver) else {
                        return;
                    };
                    let done = resp.handle_msg3(&msg3).unwrap();
                    if let Some(msg4) = done.msg4 {
                        for pkt in wire::resp_packets(suite, receiver, remote_idx, 4, &msg4) {
                            self.out.push((from, pkt));
                        }
                    }
                    let sess = Session::new(
                        done.peer.id(),
                        false,
                        receiver,
                        remote_idx,
                        done.keys,
                        PathAddr::Udp(from),
                        MAX_RELAY_PACKET,
                        false,
                        now,
                        self.random.fork(),
                    );
                    self.index_to_conn.insert(receiver, receiver);
                    self.conns.insert(
                        receiver,
                        (
                            sess,
                            done.peer,
                            ControlQueue::default(),
                            Decoder::default(),
                            None,
                            from,
                        ),
                    );
                }
                Some(Packet::Data {
                    receiver,
                    counter,
                    header,
                    ciphertext,
                }) => {
                    let conn_id = self
                        .index_to_conn
                        .get(&receiver)
                        .copied()
                        .unwrap_or(receiver);
                    let Some((s, ..)) = self.conns.get_mut(&conn_id) else {
                        return;
                    };
                    s.handle(now, PathAddr::Udp(from), receiver, counter, header, ciphertext);
                    self.process(now, conn_id);
                }
                Some(Packet::Probe { nonce }) => {
                    self.out.push((from, wire::probe_reply(nonce, from)))
                }
                _ => {}
            }
        }

        fn send(&mut self, idx: u32, m: &FromRelay, now: Instant) {
            let (s, _, q, ..) = self.conns.get_mut(&idx).unwrap();
            assert!(q.enqueue(m));
            let _ = q.flush(s, now);
        }

        fn member(&self, k: &KeyId) -> Member {
            let (_, cert, eps, home) = &self.online[k];
            Member {
                cert: cert.clone(),
                online: true,
                endpoints: eps.clone(),
                home_relay: *home,
            }
        }

        fn push(&mut self, k: KeyId, now: Instant) {
            let m = self.member(&k);
            let to: Vec<u32> = self
                .online
                .iter()
                .filter(|(o, _)| **o != k)
                .map(|(_, v)| v.0)
                .collect();
            for i in to {
                self.send(i, &FromRelay::Member { member: m.clone() }, now);
            }
        }

        fn process(&mut self, now: Instant, idx: u32) {
            let (s, peer_pk, q, d, member, from) = self.conns.get_mut(&idx).unwrap();
            let _ = q.flush(s, now);
            let (peer, peer_pk, from, member) = (s.peer, peer_pk.clone(), *from, *member);
            let mut buf = vec![0; 65536];
            while let Read::Data(n) = s.read(CONTROL, &mut buf, now) {
                d.push(&buf[..n]);
            }
            let mut msgs = Vec::new();
            while let Ok(Some(m)) = d.pop::<ToRelay>() {
                msgs.push(m);
            }
            let mut dgrams = Vec::new();
            while let Some(e) = s.poll_event() {
                if let Event::Datagram(x) = e {
                    dgrams.push(x);
                }
            }
            for x in dgrams {
                if let (Some(me), FORWARD_TO) = (member, x[0]) {
                    let to = KeyId(x[1..33].try_into().unwrap());
                    if let Some((i, ..)) = self.online.get(&to) {
                        let mut f = vec![FORWARDED_FROM];
                        f.extend_from_slice(&me.0);
                        f.extend_from_slice(&x[33..]);
                        self.conns.get_mut(i).unwrap().0.send_datagram(f);
                    }
                }
            }
            for m in msgs {
                match m {
                    ToRelay::Register {
                        id,
                        cert,
                        endpoints,
                        home_relay,
                        ..
                    } => {
                        self.online.insert(peer, (idx, cert, endpoints, home_relay));
                        self.conns.get_mut(&idx).unwrap().4 = Some(peer);
                        self.send(
                            idx,
                            &FromRelay::Registered {
                                id,
                                observed: Some(from.to_string()),
                                crl: 0,
                            },
                            now,
                        );
                        self.push(peer, now);
                    }
                    ToRelay::Directory { id, .. } => {
                        let members = self.online.keys().map(|k| self.member(k)).collect();
                        self.send(
                            idx,
                            &FromRelay::Directory {
                                id,
                                members,
                                more: false,
                                next_cursor: 0,
                            },
                            now,
                        );
                    }
                    ToRelay::Endpoints {
                        endpoints,
                        home_relay,
                    } => {
                        if let Some(o) = self.online.get_mut(&peer) {
                            o.2 = endpoints;
                            if home_relay.is_some() {
                                o.3 = home_relay;
                            }
                        }
                        self.push(peer, now);
                    }
                    ToRelay::RekeyInit {
                        epoch,
                        index: remote_index,
                        msg,
                    } => {
                        let prev_hash = self.conns[&idx].0.rekey_hash().to_vec();
                        let prologue = noise::rekey_prologue(
                            Kind::Relay,
                            self.me.suite(),
                            &self.collective,
                            &prev_hash,
                            epoch,
                        );
                        if let Some((claimed, msg2, keys)) =
                            noise::peer_respond(&self.me, &prologue, &msg, self.random.bytes())
                            && claimed == peer_pk
                        {
                            let new_local = loop {
                                let i = self.random.u32().max(1);
                                if !self.index_to_conn.contains_key(&i) {
                                    break i;
                                }
                            };
                            self.index_to_conn.insert(new_local, idx);
                            self.conns
                                .get_mut(&idx)
                                .unwrap()
                                .0
                                .stage_rekey(epoch, new_local, remote_index, keys, now);
                            self.send(
                                idx,
                                &FromRelay::RekeyResp {
                                    epoch,
                                    index: new_local,
                                    msg: msg2,
                                },
                                now,
                            );
                        }
                    }
                    _ => {}
                }
            }
        }

        fn transmit(&mut self, now: Instant) {
            let mut retired = Vec::new();
            for (s, _, q, ..) in self.conns.values_mut() {
                let _ = q.flush(s, now);
                s.tick(now);
                retired.extend(s.take_retired_indices());
                while let Some((PathAddr::Udp(a), p)) = s.poll_transmit(now) {
                    self.out.push((a, p));
                }
            }
            for r in retired {
                self.index_to_conn.remove(&r);
            }
        }
    }

    struct Nat {
        private: SocketAddr,
        public: SocketAddr,
        sent_to: std::collections::HashSet<SocketAddr>,
    }

    fn hole_punch_for_suite(suite: Suite) {
        let admin = AdminKey::generate(suite, os());
        let relay_id = Identity::generate(suite, os());
        let relay_addr: SocketAddr = "203.0.113.1:7700".parse().unwrap();
        let trust = Trust::new(admin.public.clone());
        let mk = |role: Role, name: &str| {
            let id = Identity::generate(suite, os());
            let c = admin.collective();
            let cert = Cert::sign(&admin, c, role, id.public.clone(), name, 0, NOW).unwrap();
            let relay = RelayAddr {
                key: relay_id.id,
                addr: relay_addr.to_string(),
            };
            (id, Membership::new(&cert, relay, &trust))
        };
        let (ia, ma) = mk(Role::Service, "a");
        let (ib, mb) = mk(Role::Client, "b");
        let now = Instant::now();
        let mut cfg = config(7001);
        let mut a = Core::new(ia, &ma, cfg.clone(), now, NOW, os()).unwrap();
        cfg.port = 7002;
        let mut b = Core::new(ib, &mb, cfg, now, NOW, os()).unwrap();
        let mut nat_a = Nat {
            private: "192.168.1.2:7001".parse().unwrap(),
            public: "198.51.100.1:40001".parse().unwrap(),
            sent_to: Default::default(),
        };
        let mut nat_b = Nat {
            private: "10.0.0.2:7002".parse().unwrap(),
            public: "198.51.100.2:40002".parse().unwrap(),
            sent_to: Default::default(),
        };
        a.set_local_addrs(now, vec![nat_a.private.ip()]);
        b.set_local_addrs(now, vec![nat_b.private.ip()]);
        let mut rng = Random::new(os());
        let cookies = CookieSecret::new(now, &mut rng);
        let mut relay = FakeRelay {
            collective: admin.collective(),
            prologue: noise::prologue(Kind::Relay, suite, &admin.collective()),
            me: relay_id,
            pending: HashMap::new(),
            conns: HashMap::new(),
            index_to_conn: HashMap::new(),
            online: HashMap::new(),
            reassembler: Reassembler::new(),
            cookies,
            out: Vec::new(),
            random: rng,
        };
        let (mut filtered, mut unroutable) = (0, 0);
        let mut t = now;
        let mut connected = false;
        let mut stream = None;
        for step in 0..4000 {
            let mut wire: Vec<(SocketAddr, SocketAddr, Vec<u8>)> = Vec::new();
            for (core, nat) in [(&mut a, &mut nat_a), (&mut b, &mut nat_b)] {
                while let Some(tr) = core.poll_transmit(t) {
                    if let Transmit::Udp(dst, p) = tr {
                        nat.sent_to.insert(dst);
                        wire.push((nat.public, dst, p));
                    }
                }
            }
            relay.transmit(t);
            wire.extend(
                std::mem::take(&mut relay.out)
                    .into_iter()
                    .map(|(dst, p)| (relay_addr, dst, p)),
            );
            for (src, dst, p) in wire {
                if dst == relay_addr {
                    relay.handle(t, src, &p);
                    continue;
                }
                let Some((core, nat)) = [(&mut a, &nat_a), (&mut b, &nat_b)]
                    .into_iter()
                    .find(|(_, n)| n.public == dst)
                else {
                    unroutable += 1;
                    continue;
                };
                if nat.sent_to.contains(&src) {
                    core.handle_udp(t, src, &p);
                } else {
                    filtered += 1;
                }
            }
            if !connected && a.relay_up() && b.relay_up() && b.lookup("a").is_ok() {
                b.connect(t, "a").unwrap();
                connected = true;
            }
            if let Some(idx) = b.ready(&a.key()) {
                if stream.is_none() {
                    let s = b.session_mut(idx).unwrap();
                    stream = s.open_stream(t);
                }
                let sb = b.session(idx).unwrap().path;
                let sa = a.ready(&b.key()).and_then(|i| a.session(i)).map(|s| s.path);
                if sb == PathAddr::Udp(nat_a.public) && sa == Some(PathAddr::Udp(nat_b.public)) {
                    assert!(filtered > 0, "the NATs refused nothing");
                    eprintln!(
                        "[{suite}] direct both ways after {} ms; NATs refused {filtered}, {unroutable} to private addresses",
                        step * 10
                    );
                    return;
                }
            }
            t += Duration::from_millis(10);
            a.tick(t);
            b.tick(t);
        }
        panic!(
            "[{suite}] no direct path: b {:?}, a {:?}",
            b.peer_sessions()
                .iter()
                .map(|(_, s)| s.path)
                .collect::<Vec<_>>(),
            a.peer_sessions()
                .iter()
                .map(|(_, s)| s.path)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn hole_punching() {
        for suite in Suite::ALL {
            hole_punch_for_suite(suite);
        }
    }

    #[test]
    fn ephemeral_rekey_lan_all_suites() {
        assert_eq!(REKEY_AFTER, Duration::from_secs(3600));
        for suite in Suite::ALL {
            let admin = AdminKey::generate(suite, os());
            let (ia, ma) = member(suite, &admin, Role::Service, "a");
            let (ib, mb) = member(suite, &admin, Role::Client, "b");
            let now = Instant::now();
            let mut a = Core::new(ia, &ma, config(7001), now, NOW, os()).unwrap();
            let mut b = Core::new(ib, &mb, config(7002), now, NOW, os()).unwrap();
            a.set_rekey_after(Duration::from_secs(30));
            b.set_rekey_after(Duration::from_secs(30));
            let addr_a: SocketAddr = "10.0.0.1:7001".parse().unwrap();
            let addr_b: SocketAddr = "10.0.0.2:7002".parse().unwrap();
            a.set_local_addrs(now, vec![addr_a.ip()]);
            b.set_local_addrs(now, vec![addr_b.ip()]);
            knows(&mut b, &ma.cert, addr_a);
            let ka = a.key();
            let kb = b.key();
            b.connect(now, "a").unwrap();
            assert!(lan(&mut a, &mut b, addr_a, addr_b, now));

            let b_idx = b.ready(&ka).unwrap();
            let a_idx = a.ready(&kb).unwrap();
            let initial_b_local = b.session(b_idx).unwrap().local_index;
            let initial_a_local = a.session(a_idx).unwrap().local_index;

            let mut t = now + Duration::from_secs(2);
            let sid = b.session_mut(b_idx).unwrap().open_stream(t).unwrap();
            b.session_mut(b_idx)
                .unwrap()
                .write(sid, b"before-rekey|", t)
                .unwrap();

            // Run across 2 full rekey cycles, keeping the stream alive
            let mut aid = None;
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            let mut sent_mid = false;
            let mut sent_after = false;

            for _ in 0..800 {
                for tr in drain(&mut b, t) {
                    if let Transmit::Udp(dst, p) = tr
                        && dst == addr_a
                    {
                        a.handle_udp(t, addr_b, &p);
                    }
                }
                for tr in drain(&mut a, t) {
                    if let Transmit::Udp(dst, p) = tr
                        && dst == addr_b
                    {
                        b.handle_udp(t, addr_a, &p);
                    }
                }
                if aid.is_none() {
                    aid = a.session_mut(a_idx).unwrap().accept_stream();
                }
                if let Some(id) = aid {
                    while let Read::Data(n) = a.session_mut(a_idx).unwrap().read(id, &mut buf, t) {
                        got.extend_from_slice(&buf[..n]);
                    }
                }
                let be = b.session(b_idx).unwrap().key_epoch();
                let ae = a.session(a_idx).unwrap().key_epoch();
                if !sent_mid && be >= 1 && ae >= 1 {
                    b.session_mut(b_idx)
                        .unwrap()
                        .write(sid, b"after-rekey-1|", t)
                        .unwrap();
                    sent_mid = true;
                }
                if !sent_after && be >= 2 && ae >= 2 {
                    b.session_mut(b_idx)
                        .unwrap()
                        .write(sid, b"after-rekey-2", t)
                        .unwrap();
                    sent_after = true;
                }
                if got == b"before-rekey|after-rekey-1|after-rekey-2" {
                    break;
                }
                // Step by 500ms (well within KEEPALIVE=10s / DEAD=30s)
                t += Duration::from_millis(500);
                a.tick(t);
                b.tick(t);
            }

            assert_eq!(
                got, b"before-rekey|after-rekey-1|after-rekey-2",
                "[{suite}] stream interrupted across rekey"
            );
            assert!(b.session(b_idx).unwrap().key_epoch() >= 2, "[{suite}]");
            assert!(a.session(a_idx).unwrap().key_epoch() >= 2, "[{suite}]");
            assert_ne!(b.session(b_idx).unwrap().local_index, initial_b_local);
            assert_ne!(a.session(a_idx).unwrap().local_index, initial_a_local);
        }
    }

    #[test]
    fn ephemeral_rekey_relay_and_peer_all_suites() {
        for suite in Suite::ALL {
            let admin = AdminKey::generate(suite, os());
            let relay_id = Identity::generate(suite, os());
            let relay_addr: SocketAddr = "203.0.113.1:7700".parse().unwrap();
            let trust = Trust::new(admin.public.clone());
            let mk = |role: Role, name: &str| {
                let id = Identity::generate(suite, os());
                let c = admin.collective();
                let cert = Cert::sign(&admin, c, role, id.public.clone(), name, 0, NOW).unwrap();
                let relay = RelayAddr {
                    key: relay_id.id,
                    addr: relay_addr.to_string(),
                };
                (id, Membership::new(&cert, relay, &trust))
            };
            let (ia, ma) = mk(Role::Service, "a");
            let (ib, mb) = mk(Role::Client, "b");
            let now = Instant::now();
            let cfg_a = Config {
                port: 7001,
                direct: false,
                advertise: Vec::new(),
            };
            let cfg_b = Config {
                port: 7002,
                direct: false,
                advertise: Vec::new(),
            };
            let mut a = Core::new(ia, &ma, cfg_a, now, NOW, os()).unwrap();
            let mut b = Core::new(ib, &mb, cfg_b, now, NOW, os()).unwrap();
            a.set_rekey_after(Duration::from_secs(15));
            b.set_rekey_after(Duration::from_secs(15));
            let addr_a: SocketAddr = "198.51.100.1:7001".parse().unwrap();
            let addr_b: SocketAddr = "198.51.100.2:7002".parse().unwrap();
            let mut rng = Random::new(os());
            let cookies = CookieSecret::new(now, &mut rng);
            let mut relay = FakeRelay {
                collective: admin.collective(),
                prologue: noise::prologue(Kind::Relay, suite, &admin.collective()),
                me: relay_id,
                pending: HashMap::new(),
                conns: HashMap::new(),
                index_to_conn: HashMap::new(),
                online: HashMap::new(),
                reassembler: Reassembler::new(),
                cookies,
                out: Vec::new(),
                random: rng,
            };

            let mut t = now;
            let mut connected = false;
            let mut sid = None;
            let mut aid = None;
            let mut sent_after = false;
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];

            for _ in 0..800 {
                for (core, src) in [(&mut a, addr_a), (&mut b, addr_b)] {
                    while let Some(tr) = core.poll_transmit(t) {
                        if let Transmit::Udp(dst, p) = tr
                            && dst == relay_addr
                        {
                            relay.handle(t, src, &p);
                        }
                    }
                }
                relay.transmit(t);
                for (dst, p) in std::mem::take(&mut relay.out) {
                    if dst == addr_a {
                        a.handle_udp(t, relay_addr, &p);
                    } else if dst == addr_b {
                        b.handle_udp(t, relay_addr, &p);
                    }
                }
                if !connected && a.relay_up() && b.relay_up() && b.lookup("a").is_ok() {
                    b.connect(t, "a").unwrap();
                    connected = true;
                }
                if let Some(b_idx) = b.ready(&a.key()) {
                    if sid.is_none() {
                        let id = b.session_mut(b_idx).unwrap().open_stream(t).unwrap();
                        b.session_mut(b_idx)
                            .unwrap()
                            .write(id, b"relay-before|", t)
                            .unwrap();
                        sid = Some(id);
                    }
                    if let Some(a_idx) = a.ready(&b.key()) {
                        if aid.is_none() {
                            aid = a.session_mut(a_idx).unwrap().accept_stream();
                        }
                        if let Some(id) = aid {
                            while let Read::Data(n) =
                                a.session_mut(a_idx).unwrap().read(id, &mut buf, t)
                            {
                                got.extend_from_slice(&buf[..n]);
                            }
                        }
                        let relay_rekeyed = relay
                            .conns
                            .values()
                            .all(|(s, ..)| s.key_epoch() >= 1)
                            && relay.conns.len() == 2;
                        let peer_rekeyed = b.session(b_idx).unwrap().key_epoch() >= 1
                            && a.session(a_idx).unwrap().key_epoch() >= 1;
                        if !sent_after && relay_rekeyed && peer_rekeyed {
                            b.session_mut(b_idx)
                                .unwrap()
                                .write(sid.unwrap(), b"relay-after", t)
                                .unwrap();
                            sent_after = true;
                        }
                    }
                }
                if got == b"relay-before|relay-after" {
                    break;
                }
                t += Duration::from_millis(100);
                a.tick(t);
                b.tick(t);
            }

            assert_eq!(
                got, b"relay-before|relay-after",
                "[{suite}] relay+peer stream failed across rekey"
            );
            assert!(relay.conns.values().all(|(s, ..)| s.key_epoch() >= 1));
            let b_idx = b.ready(&a.key()).unwrap();
            let a_idx = a.ready(&b.key()).unwrap();
            assert!(b.session(b_idx).unwrap().key_epoch() >= 1);
            assert!(a.session(a_idx).unwrap().key_epoch() >= 1);
        }
    }

    #[test]
    fn symmetric_nat_birthday_hole_punch() {
        // Service A sits behind a Hard (Symmetric) NAT: every (sock_id, dst) gets a fresh
        // random external port in [1024..=65535].
        // Client B sits behind an Easy Port-Restricted NAT: single external port, drops all
        // unsolicited packets from IP:port pairs B hasn't sent to.
        // Two relays (R1, R2) let A automatically classify its NAT as hard_nat == true.
        let suite = Suite::Classic25519;
        let admin = AdminKey::generate(suite, os());
        let r1_id = Identity::generate(suite, os());
        let r2_id = Identity::generate(suite, os());
        let r1_addr: SocketAddr = "203.0.113.1:7700".parse().unwrap();
        let r2_addr: SocketAddr = "203.0.113.2:7700".parse().unwrap();
        let trust = Trust::new(admin.public.clone());
        let relays = vec![
            RelayAddr {
                key: r1_id.id,
                addr: r1_addr.to_string(),
            },
            RelayAddr {
                key: r2_id.id,
                addr: r2_addr.to_string(),
            },
        ];
        let mk = |role: Role, name: &str| {
            let id = Identity::generate(suite, os());
            let cert =
                Cert::sign(&admin, admin.collective(), role, id.public.clone(), name, 0, NOW)
                    .unwrap();
            (id, Membership::with_relays(&cert, relays.clone(), &trust).unwrap())
        };
        let (ia, ma) = mk(Role::Service, "a");
        let (ib, mb) = mk(Role::Client, "b");
        let now = Instant::now();
        let mut a = Core::new(ia, &ma, config(7001), now, NOW, [11u8; 32]).unwrap();
        let mut b = Core::new(ib, &mb, config(7002), now, NOW, [22u8; 32]).unwrap();
        // Use 300 probes over a 64512-port space -> ~75% single-round hit rate; deterministic seed hits cleanly.
        a.set_birthday_probes(320);
        b.set_birthday_probes(320);

        let a_pub_ip: IpAddr = "198.51.100.10".parse().unwrap();
        let b_pub: SocketAddr = "198.51.100.20:42000".parse().unwrap();
        a.set_local_addrs(now, vec!["192.168.1.10".parse().unwrap()]);
        b.set_local_addrs(now, vec!["10.0.0.20".parse().unwrap()]);

        // Hard NAT for A: maps (sock_id, dst) -> unique external port on a_pub_ip
        let mut hard_rng = Random::new([33u8; 32]);
        let mut hard_map: HashMap<(u16, SocketAddr), u16> = HashMap::new();
        let mut hard_rev: HashMap<u16, (u16, SocketAddr)> = HashMap::new();
        // Easy port-restricted NAT for B
        let mut b_sent_to: std::collections::HashSet<SocketAddr> = Default::default();

        let mk_relay = |me: Identity| {
            let mut rng = Random::new(os());
            let cookies = CookieSecret::new(now, &mut rng);
            FakeRelay {
                collective: admin.collective(),
                prologue: noise::prologue(Kind::Relay, suite, &admin.collective()),
                me,
                pending: HashMap::new(),
                conns: HashMap::new(),
                index_to_conn: HashMap::new(),
                online: HashMap::new(),
                reassembler: Reassembler::new(),
                cookies,
                out: Vec::new(),
                random: rng,
            }
        };
        let mut r1 = mk_relay(r1_id);
        let mut r2 = mk_relay(r2_id);

        let mut t = now;
        let mut connected = false;
        let mut stream = None;
        let mut closed_birthday_socks = 0usize;

        for _ in 0..8000 {
            let mut wire: Vec<(SocketAddr, SocketAddr, Vec<u8>)> = Vec::new();
            // Drain A through Hard (Symmetric) NAT
            while let Some(tr) = a.poll_transmit(t) {
                match tr {
                    Transmit::Udp(dst, p) => {
                        let ext_port = *hard_map.entry((0, dst)).or_insert_with(|| loop {
                            let port = 1024 + (hard_rng.u32() % (65536 - 1024)) as u16;
                            if let std::collections::hash_map::Entry::Vacant(e) =
                                hard_rev.entry(port)
                            {
                                e.insert((0, dst));
                                break port;
                            }
                        });
                        wire.push((SocketAddr::new(a_pub_ip, ext_port), dst, p));
                    }
                    Transmit::UdpFrom(sock_id, dst, p) => {
                        let ext_port = *hard_map.entry((sock_id, dst)).or_insert_with(|| loop {
                            let port = 1024 + (hard_rng.u32() % (65536 - 1024)) as u16;
                            if let std::collections::hash_map::Entry::Vacant(e) =
                                hard_rev.entry(port)
                            {
                                e.insert((sock_id, dst));
                                break port;
                            }
                        });
                        wire.push((SocketAddr::new(a_pub_ip, ext_port), dst, p));
                    }
                    Transmit::CloseUdpSockets(ids) => closed_birthday_socks += ids.len(),
                    _ => {}
                }
            }
            // Drain B through Easy Port-Restricted NAT
            while let Some(tr) = b.poll_transmit(t) {
                if let Transmit::Udp(dst, p) = tr {
                    b_sent_to.insert(dst);
                    wire.push((b_pub, dst, p));
                }
            }
            r1.transmit(t);
            r2.transmit(t);
            wire.extend(
                std::mem::take(&mut r1.out)
                    .into_iter()
                    .map(|(dst, p)| (r1_addr, dst, p)),
            );
            wire.extend(
                std::mem::take(&mut r2.out)
                    .into_iter()
                    .map(|(dst, p)| (r2_addr, dst, p)),
            );

            for (src, dst, p) in wire {
                if dst == r1_addr {
                    r1.handle(t, src, &p);
                } else if dst == r2_addr {
                    r2.handle(t, src, &p);
                } else if dst == b_pub {
                    if b_sent_to.contains(&src) {
                        b.handle_udp(t, src, &p);
                    }
                } else if dst.ip() == a_pub_ip
                    && let Some(&(sock_id, expected_src)) = hard_rev.get(&dst.port())
                    && expected_src == src
                {
                    a.handle_udp_on(t, sock_id, src, &p);
                }
            }

            if !connected && a.relay_up() && b.relay_up() && b.lookup("a").is_ok() && a.hard_nat() {
                b.connect(t, "a").unwrap();
                connected = true;
            }
            if let Some(idx) = b.ready(&a.key()) {
                if stream.is_none() {
                    stream = b.session_mut(idx).unwrap().open_stream(t);
                }
                let bp = b.session(idx).unwrap().path;
                let ap = a.ready(&b.key()).and_then(|i| a.session(i)).map(|s| s.path);
                if matches!(bp, PathAddr::Udp(x) if x.ip() == a_pub_ip)
                    && ap == Some(PathAddr::Udp(b_pub))
                {
                    // Drain any queued CloseUdpSockets emitted on PathChanged
                    while let Some(tr) = a.poll_transmit(t) {
                        if let Transmit::CloseUdpSockets(ids) = tr {
                            closed_birthday_socks += ids.len();
                        }
                    }
                    assert!(a.hard_nat(), "A should have detected hard/symmetric NAT");
                    assert!(!b.hard_nat(), "B should remain easy NAT");
                    assert!(
                        closed_birthday_socks > 0,
                        "losing ephemeral birthday sockets should be closed on win"
                    );
                    return;
                }
            }
            t += Duration::from_millis(25);
            a.tick(t);
            b.tick(t);
        }
        panic!(
            "birthday hole punch failed: a.hard_nat={}, b.hard_nat={}, b_path={:?}, a_path={:?}",
            a.hard_nat(),
            b.hard_nat(),
            b.peer_sessions().iter().map(|(_, s)| s.path).collect::<Vec<_>>(),
            a.peer_sessions().iter().map(|(_, s)| s.path).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn multi_relay_home_selection_and_failover() {
        let suite = Suite::Classic25519;
        let admin = AdminKey::generate(suite, os());
        let r1_id = Identity::generate(suite, os());
        let r2_id = Identity::generate(suite, os());
        let r1_key = r1_id.id;
        let r2_key = r2_id.id;
        let r1_addr: SocketAddr = "203.0.113.1:7700".parse().unwrap();
        let r2_addr: SocketAddr = "203.0.113.2:7700".parse().unwrap();
        let trust = Trust::new(admin.public.clone());
        let relays = vec![
            RelayAddr {
                key: r1_key,
                addr: r1_addr.to_string(),
            },
            RelayAddr {
                key: r2_key,
                addr: r2_addr.to_string(),
            },
        ];
        let mk = |role: Role, name: &str| {
            let id = Identity::generate(suite, os());
            let cert =
                Cert::sign(&admin, admin.collective(), role, id.public.clone(), name, 0, NOW)
                    .unwrap();
            (id, Membership::with_relays(&cert, relays.clone(), &trust).unwrap())
        };
        let (ia, ma) = mk(Role::Service, "a");
        let (ib, mb) = mk(Role::Client, "b");
        let now = Instant::now();
        // Direct disabled on client B so traffic uses relays; A has direct enabled so probes measure RTT
        let mut a = Core::new(ia, &ma, config(7001), now, NOW, os()).unwrap();
        let mut b = Core::new(
            ib,
            &mb,
            Config {
                port: 7002,
                direct: true,
                advertise: Vec::new(),
            },
            now,
            NOW,
            os(),
        )
        .unwrap();
        let addr_a: SocketAddr = "198.51.100.1:7001".parse().unwrap();
        let addr_b: SocketAddr = "198.51.100.2:7002".parse().unwrap();

        let mk_relay = |me: Identity| {
            let mut rng = Random::new(os());
            let cookies = CookieSecret::new(now, &mut rng);
            FakeRelay {
                collective: admin.collective(),
                prologue: noise::prologue(Kind::Relay, suite, &admin.collective()),
                me,
                pending: HashMap::new(),
                conns: HashMap::new(),
                index_to_conn: HashMap::new(),
                online: HashMap::new(),
                reassembler: Reassembler::new(),
                cookies,
                out: Vec::new(),
                random: rng,
            }
        };
        let mut r1 = mk_relay(r1_id);
        let mut r2 = mk_relay(r2_id);

        // Queue with simulated latency: R1 = 120ms one-way, R2 = 10ms one-way
        let mut delayed: Vec<(Instant, SocketAddr, SocketAddr, Vec<u8>)> = Vec::new();
        let mut t = now;
        let mut r2_killed = false;
        let mut sid = None;
        let mut aid = None;
        let mut got = Vec::new();
        let mut sent_after_failover = false;

        for _ in 0..4000 {
            for (core, src) in [(&mut a, addr_a), (&mut b, addr_b)] {
                while let Some(tr) = core.poll_transmit(t) {
                    if let Transmit::Udp(dst, p) = tr {
                        if dst == r1_addr {
                            delayed.push((t + Duration::from_millis(120), src, dst, p));
                        } else if dst == r2_addr && !r2_killed {
                            delayed.push((t + Duration::from_millis(10), src, dst, p));
                        }
                        // Block direct A<->B so traffic stays relayed
                    }
                }
            }
            r1.transmit(t);
            if !r2_killed {
                r2.transmit(t);
            }
            for (dst, p) in std::mem::take(&mut r1.out) {
                delayed.push((t + Duration::from_millis(120), r1_addr, dst, p));
            }
            for (dst, p) in std::mem::take(&mut r2.out) {
                if !r2_killed {
                    delayed.push((t + Duration::from_millis(10), r2_addr, dst, p));
                }
            }
            let mut rest = Vec::new();
            for (at, src, dst, p) in delayed.drain(..) {
                if at > t {
                    rest.push((at, src, dst, p));
                    continue;
                }
                if dst == r1_addr {
                    r1.handle(t, src, &p);
                } else if dst == r2_addr && !r2_killed {
                    r2.handle(t, src, &p);
                } else if dst == addr_a {
                    a.handle_udp(t, src, &p);
                } else if dst == addr_b {
                    b.handle_udp(t, src, &p);
                }
            }
            delayed = rest;

            // Once both pick the faster relay R2 as home_relay, connect and send data
            if sid.is_none()
                && a.home_relay() == Some(r2_key)
                && b.home_relay() == Some(r2_key)
                && b.lookup("a").is_ok()
            {
                if b.ready(&a.key()).is_none() {
                    let _ = b.connect(t, "a");
                }
                if let Some(idx) = b.ready(&a.key()) {
                    let s = b.session_mut(idx).unwrap().open_stream(t).unwrap();
                    b.session_mut(idx).unwrap().write(s, b"via-r2|", t).unwrap();
                    sid = Some(s);
                }
            }
            if let Some(a_idx) = a.ready(&b.key()) {
                if aid.is_none() {
                    aid = a.session_mut(a_idx).unwrap().accept_stream();
                }
                if let Some(id) = aid {
                    let mut buf = [0u8; 256];
                    while let Read::Data(n) = a.session_mut(a_idx).unwrap().read(id, &mut buf, t) {
                        got.extend_from_slice(&buf[..n]);
                    }
                }
            }
            // Kill R2 mid-stream: both should fail over to R1 and keep the stream alive!
            if !r2_killed && got == b"via-r2|" {
                r2_killed = true;
            }
            if r2_killed
                && !sent_after_failover
                && a.home_relay() == Some(r1_key)
                && b.home_relay() == Some(r1_key)
                && let Some(idx) = b.ready(&a.key())
            {
                b.session_mut(idx)
                    .unwrap()
                    .write(sid.unwrap(), b"via-r1", t)
                    .unwrap();
                sent_after_failover = true;
            }
            if got == b"via-r2|via-r1" {
                assert_eq!(a.home_relay(), Some(r1_key));
                assert_eq!(b.home_relay(), Some(r1_key));
                return;
            }
            t += Duration::from_millis(25);
            a.tick(t);
            b.tick(t);
        }
        panic!(
            "multi-relay failover failed: got={:?}, a_hr={:?}, b_hr={:?}",
            String::from_utf8_lossy(&got),
            a.home_relay(),
            b.home_relay()
        );
    }

    #[test]
    fn hairpinning_and_happy_eyeballs_and_passive_roaming() {
        let suite = Suite::Classic25519;
        let admin = AdminKey::generate(suite, os());
        let (ia, ma) = member(suite, &admin, Role::Service, "a");
        let (ib, mut mb) = member(suite, &admin, Role::Client, "b");
        mb.relay.addr = "relay.example:7700".into();
        let now = Instant::now();
        let mut a = Core::new(ia, &ma, config(7001), now, NOW, os()).unwrap();
        let mut b = Core::new(ib, &mb, config(7002), now, NOW, os()).unwrap();

        // 1) Happy Eyeballs: relay resolves to 2 addresses; after RELAY_TCP_AFTER both get ConnectTcp
        b.tick(now);
        let trs = drain(&mut b, now);
        assert!(trs.contains(&Transmit::Resolve("relay.example:7700".into())));
        let r_v6: SocketAddr = "[2001:db8::1]:7700".parse().unwrap();
        let r_v4: SocketAddr = "203.0.113.9:7700".parse().unwrap();
        b.relay_resolved(now, "relay.example:7700", vec![r_v6, r_v4]);
        let _ = drain(&mut b, now);
        let t1 = now + RELAY_TCP_AFTER + Duration::from_millis(10);
        b.tick(t1);
        let trs = drain(&mut b, t1);
        assert!(trs.contains(&Transmit::ConnectTcp(r_v6)));
        assert!(trs.contains(&Transmit::ConnectTcp(r_v4)));

        // 2) Hairpinning detection: reflexive IPv4 triggers self-probe; timeout -> hairpin_ok == Some(false)
        let pub_ip: SocketAddr = "198.51.100.5:40001".parse().unwrap();
        a.set_reflexive(now, Some(r_v4.ip()), pub_ip);
        let trs = drain(&mut a, now);
        assert!(trs.iter().any(|t| matches!(t, Transmit::Udp(d, _) if *d == pub_ip)));
        assert_eq!(a.hairpin_ok(), None);
        a.tick(now + HAIRPIN_TIMEOUT + Duration::from_millis(10));
        assert_eq!(a.hairpin_ok(), Some(false));

        // 3) Passive roaming on Data packets: establish LAN session, then silently change B's UDP port
        let addr_a: SocketAddr = "10.0.0.1:7001".parse().unwrap();
        let addr_b: SocketAddr = "10.0.0.2:7002".parse().unwrap();
        let addr_b_new: SocketAddr = "10.0.0.2:9999".parse().unwrap();
        a.set_local_addrs(now, vec![addr_a.ip()]);
        b.set_local_addrs(now, vec![addr_b.ip()]);
        knows(&mut b, &ma.cert, addr_a);
        b.connect(now, "a").unwrap();
        assert!(lan(&mut a, &mut b, addr_a, addr_b, now));

        let mut t = now + Duration::from_secs(2);
        let b_idx = b.ready(&a.key()).unwrap();
        let sid = b.session_mut(b_idx).unwrap().open_stream(t).unwrap();
        b.session_mut(b_idx).unwrap().write(sid, b"roam!", t).unwrap();
        // Deliver packets from B with its NEW NAT port `addr_b_new`
        for _ in 0..40 {
            for tr in drain(&mut b, t) {
                if let Transmit::Udp(dst, p) = tr
                    && dst == addr_a
                {
                    a.handle_udp(t, addr_b_new, &p);
                }
            }
            for tr in drain(&mut a, t) {
                if let Transmit::Udp(dst, p) = tr
                    && dst == addr_b_new
                {
                    b.handle_udp(t, addr_a, &p);
                }
            }
            if a.ready(&b.key())
                .and_then(|i| a.session(i))
                .is_some_and(|s| s.path == PathAddr::Udp(addr_b_new))
            {
                return;
            }
            t += Duration::from_millis(50);
            a.tick(t);
            b.tick(t);
        }
        panic!("A did not passively roam to B's new UDP port");
    }
}
