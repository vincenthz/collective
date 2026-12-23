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
}

impl Peer {
    fn is_idle(&self) -> bool {
        self.session.is_none()
            && self.inits.is_empty()
            && self.trying.is_none()
            && self.answered.is_empty()
    }
}

struct Relay {
    addr: crate::cert::RelayAddr,
    resolved: Vec<SocketAddr>,
    conn: Option<u32>,
    inits: Vec<PendingRelayInit>,
    attempt: Option<Instant>,
    tcp: Option<SocketAddr>,
    next_attempt: Instant,
    backoff: Duration,
    registered: bool,
    replaced: bool,
    next_id: u64,
    next_probe: Instant,
    probes: Vec<[u8; 8]>,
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
    relay: Relay,
    /// inits answered lately, by msg1 dedup hash
    seen_inits: HashMap<[u8; 32], Instant>,
    reassembler: Reassembler,
    cookies: CookieSecret,
    local: Vec<IpAddr>,
    reflexive: BTreeMap<bool, SocketAddr>,
    mapped: Option<SocketAddr>,
    advertised: Vec<SocketAddr>,
    sent_endpoints: Vec<Endpoint>,
    out: VecDeque<Transmit>,
    events: VecDeque<CoreEvent>,
    dirty: bool,
    revoked: bool,
    /// the relay's directory came (names can be looked up)
    synced: bool,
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
        let mut core = Core {
            trust: membership.trust(),
            members: HashMap::new(),
            conns: HashMap::new(),
            index_to_conn: HashMap::new(),
            peers: HashMap::new(),
            relay: Relay {
                addr: membership.relay.clone(),
                resolved: Vec::new(),
                conn: None,
                inits: Vec::new(),
                attempt: None,
                tcp: None,
                next_attempt: now,
                backoff: RELAY_BACKOFF_MIN,
                registered: false,
                replaced: false,
                next_id: 1,
                next_probe: now,
                probes: Vec::new(),
            },
            seen_inits: HashMap::new(),
            reassembler: Reassembler::new(),
            cookies,
            local: Vec::new(),
            reflexive: BTreeMap::new(),
            mapped: None,
            advertised,
            sent_endpoints: Vec::new(),
            out: VecDeque::new(),
            events: VecDeque::new(),
            dirty: false,
            revoked: false,
            synced: false,
            names: HashMap::new(),
            random,
            clock: (now, unix_ms),
            next_recheck: now + RECHECK_EVERY,
            rekey_after: REKEY_AFTER,
            config,
            cert: cert.clone(),
            me,
        };
        core.learn(now, cert, Vec::new(), false);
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
        self.relay.registered
    }

    /// Whether a name unknown now may still turn up: the relay's directory
    /// hasn't come yet
    pub fn may_learn(&self) -> bool {
        !self.synced && !self.relay.replaced && !self.revoked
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
                && !self.relay.inits.iter().any(|p| p.index == idx)
                && !self
                    .peers
                    .values()
                    .any(|p| p.inits.iter().any(|x| x.index == idx))
            {
                return idx;
            }
        }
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
            self.learn(now, c, Vec::new(), false);
        }
        for m in saved.members {
            let Ok(cert) = Cert::from_base64(&m.cert) else {
                continue;
            };
            if cert.role != Role::Service || self.trust.check(&cert, unix_ms).is_err() {
                continue;
            }
            let key = cert.key_id();
            self.learn(now, cert, parse_endpoints(&m.endpoints), false);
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
        });
        if cert.issued_ms >= info.cert.issued_ms {
            info.cert = cert;
        }
        info.online = online;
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
        out.retain(|(a, _)| !own.iter().any(|e| e.addr == a.to_string()) && usable(a));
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

    fn set_reflexive(&mut self, now: Instant, a: SocketAddr) {
        let a = canonical(a);
        if !usable(&a) || !self.config.direct {
            return;
        }
        let v6 = a.is_ipv6();
        if self.reflexive.get(&v6) != Some(&a) {
            self.reflexive.insert(v6, a);
            self.endpoints_changed(now);
        }
    }

    fn endpoints_changed(&mut self, now: Instant) {
        let eps = self.endpoints();
        if eps == self.sent_endpoints {
            return;
        }
        self.sent_endpoints = eps.clone();
        if self.relay.registered {
            self.send_relay(
                &ToRelay::Endpoints {
                    endpoints: eps.clone(),
                },
                now,
            );
        }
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
        if self.relay.registered {
            for p in &pkts {
                self.forward(key, p.clone());
            }
        }
        for (a, _) in self.candidates(&key) {
            for p in &pkts {
                self.out.push_back(Transmit::Udp(a, p.clone()));
            }
        }
    }

    fn connect_relay(&mut self, now: Instant) {
        if self.relay.replaced {
            return;
        }
        if let Ok(a) = self.relay.addr.addr.parse::<SocketAddr>() {
            self.relay.resolved = vec![canonical(a)];
            self.relay_init(now);
        } else {
            self.out
                .push_back(Transmit::Resolve(self.relay.addr.addr.clone()));
        }
        self.relay.next_attempt = now + self.relay.backoff;
    }

    /// What the relay's `HOST:PORT` of [`Transmit::Resolve`] is
    pub fn relay_resolved(&mut self, now: Instant, host: &str, addrs: Vec<SocketAddr>) {
        if self.relay.replaced || self.relay.conn.is_some() || host != self.relay.addr.addr {
            return;
        }
        if addrs.is_empty() {
            self.events
                .push_back(CoreEvent::Relay(false, format!("can't resolve {host}")));
            self.relay.backoff = (self.relay.backoff * 2).min(RELAY_BACKOFF_MAX);
            return;
        }
        self.relay.resolved = addrs.into_iter().map(canonical).collect();
        self.relay_init(now);
    }

    fn relay_init(&mut self, now: Instant) {
        let suite = self.me.suite();
        let prologue = noise::prologue(Kind::Relay, suite, &self.trust.collective);
        let Some((msg1, hs)) =
            RelayInitiator::start(&self.me, self.relay.addr.key, &prologue, self.random.bytes())
        else {
            return;
        };
        let index = self.alloc_index();
        let hint = noise::relay_hint(&self.relay.addr.key, &self.trust.collective);
        let cookie = [0u8; 16];
        let pkts = wire::relay_init_packets(suite, index, &hint, cookie, &msg1);
        for a in self.relay.resolved.clone() {
            for p in &pkts {
                self.out.push_back(Transmit::Udp(a, p.clone()));
            }
        }
        if let Some(a) = self.relay.tcp {
            for p in &pkts {
                self.out.push_back(Transmit::Tcp(a, p.clone()));
            }
        }
        self.relay.inits.push(PendingRelayInit {
            index,
            suite,
            hint,
            hs,
            msg1,
            cookie,
            msg3_pkts: None,
        });
        if self.relay.inits.len() > 4 {
            self.relay.inits.remove(0);
        }
        self.relay.attempt.get_or_insert(now);
    }

    fn relay_retry(&mut self, now: Instant) {
        self.relay.next_attempt = now + self.relay.backoff;
        self.relay.backoff = (self.relay.backoff * 2).min(RELAY_BACKOFF_MAX);
    }

    // ---- packets in

    pub fn handle_udp(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        self.handle(now, PathAddr::Udp(canonical(from)), data);
    }

    pub fn handle_tcp(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        self.handle(now, PathAddr::Tcp(canonical(from)), data);
    }

    fn handle(&mut self, now: Instant, from: PathAddr, data: &[u8]) {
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
                    c.session
                        .handle(now, from, receiver, counter, header, ciphertext);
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
                if let Some(i) = self.relay.probes.iter().position(|n| *n == nonce) {
                    self.relay.probes.remove(i);
                    if let Some(a) = addr {
                        self.set_reflexive(now, a);
                    }
                }
            }
            Packet::Probe { .. } | Packet::RelayInit { .. } => {}
        }
    }

    fn on_cookie(&mut self, from: PathAddr, receiver: u32, cookie: [u8; 16]) {
        if let Some(p) = self.relay.inits.iter_mut().find(|p| p.index == receiver) {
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
        session.set_relay_ok(self.relay.registered, now);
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
        if let Some(i) = self.relay.inits.iter().position(|p| p.index == receiver) {
            if from == PathAddr::Relay {
                return;
            }
            match step {
                2 => {
                    if self.relay.inits[i].hs.awaiting_msg4() {
                        return;
                    }
                    match self.relay.inits[i].hs.handle_msg2(&full) {
                        Some(RelayInitStep::Done { msg3, keys }) => {
                            let relay_pk = self.relay.inits[i].hs.relay_key().cloned();
                            let pkts = wire::resp_packets(suite, receiver, sender, 3, &msg3);
                            for pkt in pkts {
                                match from {
                                    PathAddr::Udp(a) => self.out.push_back(Transmit::Udp(a, pkt)),
                                    PathAddr::Tcp(a) => self.out.push_back(Transmit::Tcp(a, pkt)),
                                    PathAddr::Relay => {}
                                }
                            }
                            self.install_relay_session(now, from, receiver, sender, keys, relay_pk);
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
                            self.relay.inits[i].msg3_pkts = Some((from, pkts));
                        }
                        None => {}
                    }
                }
                4 => {
                    let relay_pk = self.relay.inits[i].hs.relay_key().cloned();
                    let Some(keys) = self.relay.inits[i].hs.handle_msg4(&full) else {
                        return;
                    };
                    self.install_relay_session(now, from, receiver, sender, keys, relay_pk);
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
        session.set_relay_ok(self.relay.registered, now);
        self.index_to_conn.insert(receiver, receiver);
        self.conns.insert(
            receiver,
            Conn {
                session,
                kind: Kind::Peer,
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

    fn install_relay_session(
        &mut self,
        now: Instant,
        from: PathAddr,
        receiver: u32,
        sender: u32,
        keys: noise::Keys,
        relay_pk: Option<PublicKey>,
    ) {
        self.relay.inits.clear();
        self.relay.attempt = None;
        let mut session = Session::new(
            self.relay.addr.key,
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
                peer_pk: relay_pk,
                ctrl_out: ControlQueue::default(),
                decoder: Decoder::default(),
                verified: true,
                hello_sent: true,
                deferred: None,
                pending_rekey: None,
            },
        );
        self.relay.conn = Some(receiver);
        let id = self.relay_id();
        let endpoints = self.endpoints();
        self.sent_endpoints = endpoints.clone();
        let founder = self.trust.founder().map(AdminPublicKey::to_bytes);
        self.send_relay(
            &ToRelay::Register {
                id,
                cert: self.cert.to_bytes(),
                admins: self.trust.admins_seq(),
                founder,
                endpoints,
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

    fn relay_id(&mut self) -> u64 {
        self.relay.next_id += 1;
        self.relay.next_id
    }

    fn send_relay(&mut self, msg: &ToRelay, now: Instant) {
        if let Some(c) = self.relay.conn.and_then(|i| self.conns.get_mut(&i)) {
            if !c.ctrl_out.enqueue(msg) {
                c.session.close("control stream backlog");
                return;
            }
            if !c.ctrl_out.flush(&mut c.session, now) {
                c.session.close("control stream closed");
            }
        }
    }

    /// A packet for `to`, through the relay
    fn forward(&mut self, to: KeyId, packet: Vec<u8>) {
        if let Some(c) = self.relay.conn.and_then(|i| self.conns.get_mut(&i)) {
            let mut d = vec![FORWARD_TO];
            d.extend_from_slice(&to.0);
            d.extend_from_slice(&packet);
            c.session.send_datagram(d);
        }
    }

    fn send_to(&mut self, path: PathAddr, peer: KeyId, packet: Vec<u8>) {
        match path {
            PathAddr::Udp(a) => self.out.push_back(Transmit::Udp(a, packet)),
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
                    match c.decoder.pop::<FromRelay>() {
                        Ok(Some(m)) => self.relay_msg(now, m),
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
                    self.handle_forwarded(now, KeyId(from), &d[33..]);
                }
            }
            Event::PathSeen(_) => {}
            Event::PathChanged(p) => {
                if let PathAddr::Udp(a) = p
                    && let Some(m) = self.members.get_mut(&peer)
                    && !m.remembered.contains(&a)
                {
                    m.remembered.insert(0, a);
                    m.remembered.truncate(MAX_REMEMBERED);
                    self.dirty = true;
                }
                self.events.push_back(CoreEvent::Path(peer, p));
            }
            Event::Observed(_) => {}
            Event::WantTcp(addrs) => {
                for a in addrs {
                    self.out.push_back(Transmit::ConnectTcp(a));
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

    fn start_rekey(&mut self, now: Instant, conn_id: u32) {
        let Some((kind, peer_pk, next_epoch, prev_hash)) =
            self.conns.get(&conn_id).and_then(|c| {
                if c.pending_rekey.is_some() || !c.session.can_rekey() {
                    return None;
                }
                Some((
                    c.kind,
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
                self.send_relay(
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

    fn handle_forwarded(&mut self, now: Instant, from: KeyId, packet: &[u8]) {
        match wire::parse_packet(packet) {
            Some(Packet::Data { receiver, .. }) => {
                if let Some(conn_id) = self.conn_id_for(receiver)
                    && self
                        .conns
                        .get(&conn_id)
                        .is_some_and(|c| c.kind == Kind::Peer && c.session.peer == from)
                {
                    self.handle(now, PathAddr::Relay, packet);
                }
            }
            Some(Packet::Init { .. })
            | Some(Packet::Resp { .. })
            | Some(Packet::Cookie { .. }) => self.handle(now, PathAddr::Relay, packet),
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
                self.learn(now, cert, parse_endpoints(endpoints), online);
                if self.peers.get(&peer).and_then(|p| p.session) == Some(index) {
                    let p = self.peers.get_mut(&peer).unwrap();
                    p.trying = None;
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
            self.relay.replaced = true;
            for c in self.conns.values_mut() {
                c.session.close("revoked");
            }
            self.events
                .push_back(CoreEvent::Relay(false, "this identity was revoked".into()));
            return;
        }
        self.recheck(now);
    }

    fn relay_msg(&mut self, now: Instant, m: FromRelay) {
        match m {
            FromRelay::Registered { observed, .. } => {
                self.relay.registered = true;
                self.relay.backoff = RELAY_BACKOFF_MIN;
                if let Some(c) = self.relay.conn.and_then(|i| self.conns.get_mut(&i)) {
                    c.session.set_rekey_enabled(true);
                }
                if let Some(a) = observed.and_then(|a| a.parse().ok()) {
                    self.set_reflexive(now, a);
                }
                let id = self.relay_id();
                self.send_relay(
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
                    .filter(|(_, p)| p.trying.is_some())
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
                    self.relay_member(now, m);
                }
                if more {
                    let id = self.relay_id();
                    self.send_relay(
                        &ToRelay::Directory {
                            id,
                            cert: None,
                            founder: None,
                            cursor: next_cursor,
                        },
                        now,
                    );
                } else {
                    self.synced = true;
                }
            }
            FromRelay::Member { member } => self.relay_member(now, member),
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
                    self.learn(now, c, Vec::new(), false);
                }
            }
            FromRelay::Observed { addr } => {
                if let Ok(a) = addr.parse() {
                    self.set_reflexive(now, a);
                }
            }
            FromRelay::Replaced {} => {
                self.relay.replaced = true;
                self.events.push_back(CoreEvent::Relay(
                    false,
                    "this key registered from elsewhere: not reconnecting".into(),
                ));
                if let Some(i) = self.relay.conn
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
                if let Some(conn_id) = self.relay.conn {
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

    fn relay_member(&mut self, now: Instant, m: Member) {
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
        self.learn(now, cert, parse_endpoints(&m.endpoints), m.online);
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
            if self.relay.conn == Some(index) {
                self.relay.conn = None;
                self.relay.registered = false;
                self.relay_retry(now);
                for c in self.conns.values_mut() {
                    c.session.set_relay_ok(false, now);
                }
                self.events.push_back(CoreEvent::Relay(false, reason));
            }
            return;
        }
        if let Some(p) = self.peers.get_mut(&peer)
            && p.session == Some(index)
        {
            p.session = None;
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
        if self.relay.resolved.contains(&addr) && self.relay.conn.is_none() {
            self.relay.tcp = Some(addr);
            for p in &self.relay.inits {
                for pkt in wire::relay_init_packets(p.suite, p.index, &p.hint, p.cookie, &p.msg1) {
                    self.out.push_back(Transmit::Tcp(addr, pkt));
                }
            }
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
        if self.relay.tcp == Some(addr) {
            self.relay.tcp = None;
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
        for p in self.peers.values() {
            if let Some((_, next, _)) = p.trying {
                t.push(next);
            }
        }
        if self.relay.conn.is_none() && !self.relay.replaced {
            t.push(self.relay.next_attempt);
            if let Some(a) = self.relay.attempt {
                t.push(a + RELAY_TCP_AFTER);
            }
        }
        if self.config.direct {
            t.push(self.relay.next_probe);
        }
        t.into_iter().min()
    }

    pub fn tick(&mut self, now: Instant) {
        self.cookies.maybe_rotate(now, &mut self.random);
        self.reassembler.prune(now);
        self.seen_inits
            .retain(|_, t| now.saturating_duration_since(*t) < SEEN_INIT);
        for p in self.peers.values_mut() {
            while p
                .answered
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) > Duration::from_secs(1))
            {
                p.answered.pop_front();
            }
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
                        Kind::Relay => self.relay.registered,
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
                } else if self.relay.registered {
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

        // The relay
        if self.relay.conn.is_none() && !self.relay.replaced {
            if let Some(a) = self.relay.attempt
                && now.saturating_duration_since(a) >= RELAY_TCP_AFTER
                && self.relay.tcp.is_none()
                && let Some(&addr) = self.relay.resolved.first()
            {
                self.out.push_back(Transmit::ConnectTcp(addr));
                self.relay.attempt = None;
            }
            if self.relay.next_attempt <= now {
                self.connect_relay(now);
                self.relay.backoff = (self.relay.backoff * 2).min(RELAY_BACKOFF_MAX);
            }
        }
        if self.relay.next_probe <= now && self.config.direct {
            self.relay.next_probe = now + PROBE_EVERY;
            self.relay.probes.clear();
            for a in self.relay.resolved.clone() {
                let nonce: [u8; 8] = self.random.bytes();
                self.relay.probes.push(nonce);
                self.out.push_back(Transmit::Udp(a, wire::probe(nonce)));
            }
        }
    }

    // ---- packets out

    pub fn poll_transmit(&mut self, now: Instant) -> Option<Transmit> {
        if let Some(t) = self.out.pop_front() {
            return Some(t);
        }
        let relay = self.relay.conn;
        let idxs: Vec<u32> = self
            .conns
            .keys()
            .copied()
            .filter(|i| Some(*i) != relay)
            .collect();
        for i in idxs {
            let c = self.conns.get_mut(&i).unwrap();
            let _ = c.ctrl_out.flush(&mut c.session, now);
            let peer = c.session.peer;
            let mut pkts = Vec::new();
            while let Some(p) = c.session.poll_transmit(now) {
                pkts.push(p);
            }
            let closed = c.session.is_closed();
            for (path, pkt) in pkts {
                match path {
                    PathAddr::Udp(a) => self.out.push_back(Transmit::Udp(a, pkt)),
                    PathAddr::Tcp(a) => self.out.push_back(Transmit::Tcp(a, pkt)),
                    PathAddr::Relay => {
                        if let Some(r) = relay.and_then(|r| self.conns.get_mut(&r)) {
                            let mut d = vec![FORWARD_TO];
                            d.extend_from_slice(&peer.0);
                            d.extend_from_slice(&pkt);
                            r.session.send_datagram(d);
                        }
                    }
                }
            }
            if closed {
                self.after_session(now, i);
            }
        }
        if let Some(r) = relay
            && let Some(c) = self.conns.get_mut(&r)
        {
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
        online: HashMap<KeyId, (u32, Vec<u8>, Vec<Endpoint>)>,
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
            let (_, cert, eps) = &self.online[k];
            Member {
                cert: cert.clone(),
                online: true,
                endpoints: eps.clone(),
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
                        ..
                    } => {
                        self.online.insert(peer, (idx, cert, endpoints));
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
                    ToRelay::Endpoints { endpoints } => {
                        if let Some(o) = self.online.get_mut(&peer) {
                            o.2 = endpoints;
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
}
