//! A member's node, sans I/O: a client's or a service's sessions with its
//! peers (a client opens them to services; a service takes them from
//! clients) and with the relay, the handshakes, the directory, what it
//! trusts (the admin chain, the revocation list), its endpoints. The
//! runtime feeds it packets and time, and sends what it gives back.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cert::{Cert, Crl, Membership, Role, Trust};
use crate::codec::canonical;
use crate::control::{self, Decoder, Endpoint, FromRelay, Member, PeerMsg, ToRelay};
use crate::keys::{Identity, PublicKey};
use crate::random::{Random, SEED};
use crate::noise::{self, Initiating, Kind};
use crate::session::{CONTROL, Event, Origin, Session};
use crate::stream::Read;
use crate::wire::{self, MAX_PACKET, MAX_RELAY_PACKET, Packet, PathAddr};
use crate::{Error, Result};

const HANDSHAKE_RETRY: Duration = Duration::from_secs(1);
const HANDSHAKE_GIVE_UP: Duration = Duration::from_secs(10);
const RELAY_TCP_AFTER: Duration = Duration::from_secs(1);
const RELAY_BACKOFF_MIN: Duration = Duration::from_secs(1);
const RELAY_BACKOFF_MAX: Duration = Duration::from_secs(30);
const PROBE_EVERY: Duration = Duration::from_secs(20);
const HELLO_WITHIN: Duration = Duration::from_secs(5);
const SEEN_INIT: Duration = Duration::from_secs(10);
const MAX_REMEMBERED: usize = 8;
/// Inits answered per peer key per second at most
const INIT_RATE: usize = 8;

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
    Ready(PublicKey),
    /// No session could be made
    Unreachable(PublicKey, String),
    /// The session `index` with the peer is gone
    SessionClosed(u32, PublicKey, String),
    /// The peer opened stream `id` on session `index`
    StreamOpened(u32, u64),
    /// The relay registration: up or down (and why)
    Relay(bool, String),
    /// The session's path changed
    Path(PublicKey, PathAddr),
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

struct Conn {
    session: Session,
    kind: Kind,
    decoder: Decoder,
    verified: bool,
    /// streams the peer opened before its hello checked
    early: Vec<u64>,
    /// its hello, until the admin lists it names come
    deferred: Option<PeerMsg>,
}

struct PendingInit {
    index: u32,
    hs: Initiating,
    packet: Vec<u8>,
}

#[derive(Default)]
struct Peer {
    /// the established session
    session: Option<u32>,
    inits: Vec<PendingInit>,
    /// when we started trying, the next retry, the TCP attempts
    trying: Option<(Instant, Instant, bool)>,
    answered: VecDeque<Instant>,
}

struct Relay {
    addr: crate::cert::RelayAddr,
    resolved: Vec<SocketAddr>,
    conn: Option<u32>,
    inits: Vec<PendingInit>,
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
    pub members: HashMap<PublicKey, MemberInfo>,
    conns: HashMap<u32, Conn>,
    peers: HashMap<PublicKey, Peer>,
    relay: Relay,
    /// inits answered lately, by the initiator's ephemeral key
    seen_inits: HashMap<[u8; 32], Instant>,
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
    names: HashMap<PublicKey, String>,
    random: Random,
    /// the wall clock at an instant: unix time is that plus the time since
    clock: (Instant, u64),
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
        // whether its signer is still an admin, the relay and the peers
        // tell (they may know more of the admin chain)
        // port 0: ours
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
        let mut core = Core {
            trust: membership.trust(),
            members: HashMap::new(),
            conns: HashMap::new(),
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
            random: Random::new(seed),
            clock: (now, unix_ms),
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

    pub fn role(&self) -> Role {
        self.cert.role
    }

    pub fn trust(&self) -> &Trust {
        &self.trust
    }

    pub fn key(&self) -> PublicKey {
        self.me.public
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

    // ---- what is kept between runs

    pub fn load_saved(&mut self, now: Instant, saved: Saved) {
        self.trust.load_chain(&saved.admins);
        if let Some(c) = saved
            .crl
            .and_then(|c| Crl::from_base64(&c, &self.trust.collective).ok())
        {
            let _ = self.trust.set_crl(c);
        }
        if let Some(c) = saved.cert.and_then(|c| Cert::from_base64(&c).ok())
            && c.key == self.me.public
            && c.issued_ms > self.cert.issued_ms
            && self.trust.check(&c, self.unix_ms(now)).is_ok()
        {
            self.cert = c.clone();
            self.learn(now, c, Vec::new(), false);
        }
        for m in saved.members {
            let Ok(cert) = Cert::from_base64(&m.cert) else {
                continue;
            };
            if cert.role != Role::Service || self.trust.check(&cert, self.unix_ms(now)).is_err() {
                continue;
            }
            let key = cert.key;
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
            admins: self.trust.chain_base64(),
            crl: self.trust.crl().map(|c| c.to_base64()),
            members: self
                .members
                .values()
                .filter(|m| m.cert.key != self.me.public && m.cert.role == Role::Service)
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

    fn learn(&mut self, now: Instant, cert: Cert, endpoints: Vec<(SocketAddr, Origin)>, online: bool) {
        let key = cert.key;
        self.names.insert(key, cert.name.clone());
        // a name now another key's: that one is gone
        let stale: Vec<PublicKey> = self
            .members
            .values()
            .filter(|m| m.cert.name == cert.name && m.cert.role == cert.role && m.cert.key != key)
            .map(|m| m.cert.key)
            .collect();
        for k in stale {
            if self.members[&k].cert.issued_ms < cert.issued_ms {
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

    /// A service by name or key
    pub fn lookup(&self, who: &str) -> Result<PublicKey> {
        let service = |m: &&MemberInfo| m.cert.role == Role::Service;
        if let Some(m) = self.members.values().filter(service).find(|m| m.cert.name == who) {
            return Ok(m.cert.key);
        }
        if let Ok(k) = who.parse::<PublicKey>()
            && self.members.get(&k).filter(service).is_some()
        {
            return Ok(k);
        }
        Err(Error::Unknown(who.to_string()))
    }

    pub fn member_name(&self, k: &PublicKey) -> Option<&str> {
        self.members
            .get(k)
            .map(|m| m.cert.name.as_str())
            .or_else(|| self.names.get(k).map(String::as_str))
    }

    /// Where to try a peer directly
    fn candidates(&self, key: &PublicKey) -> Vec<(SocketAddr, Origin)> {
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
        // can't reach ourselves: our own addresses are no candidates
        let own = self.endpoints();
        out.retain(|(a, _)| !own.iter().any(|e| e.addr == a.to_string()) && usable(a));
        out
    }

    fn add_candidates(&mut self, key: PublicKey, now: Instant) {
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
        if addrs != self.local {
            self.local = addrs;
            self.endpoints_changed(now);
        }
    }

    pub fn set_mapped(&mut self, now: Instant, a: Option<SocketAddr>) {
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
    pub fn connect(&mut self, now: Instant, who: &str) -> Result<PublicKey> {
        if self.revoked {
            return Err(Error::Refused("this identity was revoked".into()));
        }
        if self.role() == Role::Service {
            return Err(Error::Refused("a service opens no streams".into()));
        }
        let key = self.lookup(who)?;
        if key == self.me.public {
            return Err(Error::Config("that's this identity".into()));
        }
        if self.trust.revoked(&key) {
            return Err(Error::Refused(format!("{who} is revoked")));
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
    pub fn ready(&self, key: &PublicKey) -> Option<u32> {
        let idx = self.peers.get(key)?.session?;
        self.conns
            .get(&idx)
            .filter(|c| c.verified && !c.session.is_closed())?;
        Some(idx)
    }

    fn initiate(&mut self, key: PublicKey) {
        let prologue = noise::prologue(Kind::Peer, &self.trust.collective);
        let Some((msg1, hs)) = Initiating::start(&self.me, &key, &prologue, self.random.bytes()) else {
            return;
        };
        let index = self.random.u32();
        let packet = wire::init(index, &msg1);
        // on every path at once
        if self.relay.registered {
            self.forward(key, packet.clone());
        }
        for (a, _) in self.candidates(&key) {
            self.out.push_back(Transmit::Udp(a, packet.clone()));
        }
        let peer = self.peers.entry(key).or_default();
        peer.inits.push(PendingInit { index, hs, packet });
        if peer.inits.len() > 4 {
            peer.inits.remove(0);
        }
    }

    fn connect_relay(&mut self, now: Instant) {
        if self.relay.replaced {
            return;
        }
        // looked up again at every attempt (the relay may move); an
        // address needs no lookup
        if let Ok(a) = self.relay.addr.addr.parse::<SocketAddr>() {
            self.relay.resolved = vec![canonical(a)];
            self.relay_init(now);
        } else {
            self.out.push_back(Transmit::Resolve(self.relay.addr.addr.clone()));
        }
        // the next attempt (also if the lookup is never answered)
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
            // the attempt stays as set when asked, waiting longer after
            self.relay.backoff = (self.relay.backoff * 2).min(RELAY_BACKOFF_MAX);
            return;
        }
        self.relay.resolved = addrs.into_iter().map(canonical).collect();
        self.relay_init(now);
    }

    fn relay_init(&mut self, now: Instant) {
        let prologue = noise::prologue(Kind::Relay, &self.trust.collective);
        let Some((msg1, hs)) =
            Initiating::start(&self.me, &self.relay.addr.key, &prologue, self.random.bytes())
        else {
            return;
        };
        let index = self.random.u32();
        let hint = noise::relay_hint(&self.relay.addr.key, &self.trust.collective);
        let packet = wire::relay_init(index, &hint, &msg1);
        for a in self.relay.resolved.clone() {
            self.out.push_back(Transmit::Udp(a, packet.clone()));
        }
        if let Some(a) = self.relay.tcp {
            self.out.push_back(Transmit::Tcp(a, packet.clone()));
        }
        self.relay.inits.push(PendingInit { index, hs, packet });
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
                if let Some(c) = self.conns.get_mut(&receiver) {
                    // a relay session only from the relay, not forwarded
                    if c.kind == Kind::Relay && from == PathAddr::Relay {
                        return;
                    }
                    c.session.handle(now, from, counter, header, ciphertext);
                    self.after_session(now, receiver);
                }
            }
            Packet::Init { sender, msg1 } => self.on_init(now, from, sender, msg1),
            Packet::Resp {
                sender,
                receiver,
                msg2,
            } => self.on_resp(now, from, sender, receiver, msg2),
            Packet::ProbeReply { nonce, addr } => {
                if let Some(i) = self.relay.probes.iter().position(|n| *n == nonce) {
                    self.relay.probes.remove(i);
                    if let Some(a) = addr {
                        self.set_reflexive(now, a);
                    }
                }
            }
            // for relays
            Packet::Probe { .. } | Packet::RelayInit { .. } => {}
        }
    }

    fn on_init(&mut self, now: Instant, from: PathAddr, sender: u32, msg1: &[u8; noise::MSG1]) {
        let eph: [u8; 32] = msg1[..32].try_into().unwrap();
        // a client takes no sessions: it opens them
        if self.seen_inits.contains_key(&eph) || self.role() == Role::Client {
            return;
        }
        let prologue = noise::prologue(Kind::Peer, &self.trust.collective);
        let Some((peer, msg2, keys)) = noise::respond(&self.me, &prologue, msg1, self.random.bytes()) else {
            return;
        };
        self.seen_inits.insert(eph, now);
        if peer == self.me.public || self.trust.revoked(&peer) {
            return;
        }
        let p = self.peers.entry(peer).or_default();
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
        // both trying at once: the greater key answers
        if !p.inits.is_empty() && self.me.public.0 < peer.0 {
            return;
        }
        p.inits.clear();
        let index = self.random.u32();
        let mut session = Session::new(
            peer,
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
        session.set_relay_ok(self.relay.registered, now);
        let resp = wire::resp(index, sender, &msg2);
        self.send_to(from, peer, resp);
        self.conns.insert(
            index,
            Conn {
                session,
                kind: Kind::Peer,
                decoder: Decoder::default(),
                verified: false,
                early: Vec::new(),
                deferred: None,
            },
        );
        self.say_hello(index, now);
        self.after_session(now, index);
    }

    fn on_resp(
        &mut self,
        now: Instant,
        from: PathAddr,
        sender: u32,
        receiver: u32,
        msg2: &[u8; noise::MSG2],
    ) {
        // the relay's?
        if let Some(i) = self.relay.inits.iter().position(|p| p.index == receiver) {
            if from == PathAddr::Relay {
                return;
            }
            let Some(keys) = self.relay.inits[i].hs.finish(msg2) else {
                return;
            };
            self.relay.inits.clear();
            self.relay.attempt = None;
            let session = Session::new(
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
            self.conns.insert(
                receiver,
                Conn {
                    session,
                    kind: Kind::Relay,
                    decoder: Decoder::default(),
                    verified: true,
                    early: Vec::new(),
                    deferred: None,
                },
            );
            self.relay.conn = Some(receiver);
            let id = self.relay_id();
            let endpoints = self.endpoints();
            self.sent_endpoints = endpoints.clone();
            self.send_relay(
                &ToRelay::Register {
                    id,
                    cert: self.cert.to_bytes(),
                    admins: self.trust.admins_seq(),
                    endpoints,
                },
                now,
            );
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
        let Some(keys) = peer.inits[i].hs.finish(msg2) else {
            return;
        };
        peer.inits.clear();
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
        session.set_relay_ok(self.relay.registered, now);
        self.conns.insert(
            receiver,
            Conn {
                session,
                kind: Kind::Peer,
                decoder: Decoder::default(),
                verified: false,
                early: Vec::new(),
                deferred: None,
            },
        );
        self.install(key, receiver, now);
        self.say_hello(receiver, now);
        self.after_session(now, receiver);
    }

    /// `index` is now the session with `key`: an older one goes
    fn install(&mut self, key: PublicKey, index: u32, now: Instant) {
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
        let msg = PeerMsg::Hello {
            cert: self.cert.to_bytes(),
            crl: self.trust.crl_seq(),
            admins: self.trust.admins_seq(),
            endpoints: self.endpoints(),
        };
        self.send_peer(index, &msg, now);
    }

    fn send_peer(&mut self, index: u32, msg: &PeerMsg, now: Instant) {
        if let Some(c) = self.conns.get_mut(&index) {
            let _ = c.session.write(CONTROL, &control::encode(msg), now);
        }
    }

    fn relay_id(&mut self) -> u64 {
        self.relay.next_id += 1;
        self.relay.next_id
    }

    fn send_relay(&mut self, msg: &ToRelay, now: Instant) {
        if let Some(c) = self.relay.conn.and_then(|i| self.conns.get_mut(&i)) {
            let _ = c
                .session
                .write(CONTROL, &control::encode(msg), now);
        }
    }

    /// A packet for `to`, through the relay
    fn forward(&mut self, to: PublicKey, packet: Vec<u8>) {
        if let Some(c) = self.relay.conn.and_then(|i| self.conns.get_mut(&i)) {
            let mut d = vec![FORWARD_TO];
            d.extend_from_slice(&to.0);
            d.extend_from_slice(&packet);
            c.session.send_datagram(d);
        }
    }

    fn send_to(&mut self, path: PathAddr, peer: PublicKey, packet: Vec<u8>) {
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
        let kind = c.kind;
        let peer = c.session.peer;
        let mut events = Vec::new();
        while let Some(e) = c.session.poll_event() {
            events.push(e);
        }
        // the control stream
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

    fn session_event(&mut self, now: Instant, index: u32, kind: Kind, peer: PublicKey, e: Event) {
        match e {
            Event::Confirmed => {
                if kind == Kind::Peer {
                    self.install(peer, index, now);
                }
            }
            Event::StreamOpened(id) => {
                if let Some(c) = self.conns.get_mut(&index) {
                    // the relay opens none, nor does a service to a client
                    if kind == Kind::Relay || self.cert.role == Role::Client {
                        c.session.stop(id, 1);
                    } else if c.verified {
                        self.events.push_back(CoreEvent::StreamOpened(index, id));
                    } else {
                        c.early.push(id);
                    }
                }
            }
            Event::Datagram(d) => {
                if kind == Kind::Relay && d.len() > 33 && d[0] == FORWARDED_FROM {
                    let from: [u8; 32] = d[1..33].try_into().unwrap();
                    self.handle_forwarded(now, PublicKey(from), &d[33..]);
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
            Event::Closed(_) => {}
        }
    }

    fn handle_forwarded(&mut self, now: Instant, from: PublicKey, packet: &[u8]) {
        // a forwarded packet is one between members: not the relay's own
        match wire::parse_packet(packet) {
            Some(Packet::Data { receiver, .. }) => {
                if self
                    .conns
                    .get(&receiver)
                    .is_some_and(|c| c.kind == Kind::Peer && c.session.peer == from)
                {
                    self.handle(now, PathAddr::Relay, packet);
                }
            }
            Some(Packet::Init { .. }) | Some(Packet::Resp { .. }) => {
                self.handle(now, PathAddr::Relay, packet)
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
                ref endpoints,
            } => {
                if c.verified {
                    return;
                }
                let cert = match Cert::from_bytes(cert) {
                    Ok(cert) if cert.key == peer => cert,
                    _ => {
                        c.session.close("not a certificate for this key");
                        return;
                    }
                };
                // a client and a service, nothing else
                let wanted = match self.cert.role {
                    Role::Client => Role::Service,
                    Role::Service => Role::Client,
                };
                if cert.role != wanted {
                    c.session.close(&format!("a {} can't talk to a {}", self.cert.role, cert.role));
                    return;
                }
                if let Err(e) = self.trust.check(&cert, unix_ms) {
                    if admins > self.trust.admins_seq() && !self.trust.is_admin(&cert.signer) {
                        // signed by an admin we don't know of yet: the
                        // lists it has come next
                        c.deferred = Some(m);
                        return;
                    }
                    c.session.close(&e.to_string());
                    self.events
                        .push_back(CoreEvent::Log(format!("refused {}: {e}", peer.short())));
                    return;
                }
                c.verified = true;
                let early = std::mem::take(&mut c.early);
                let online = self.members.get(&peer).is_some_and(|m| m.online);
                self.learn(now, cert, parse_endpoints(endpoints), online);
                // the hello is what makes it ready (initiator) or usable
                if self.peers.get(&peer).and_then(|p| p.session) == Some(index) {
                    let p = self.peers.get_mut(&peer).unwrap();
                    p.trying = None;
                    self.events.push_back(CoreEvent::Ready(peer));
                }
                for id in early {
                    self.events.push_back(CoreEvent::StreamOpened(index, id));
                }
                if admins < self.trust.admins_seq() {
                    let lists = self.trust.since(admins).iter().map(|a| a.to_bytes()).collect();
                    self.send_peer(index, &PeerMsg::Admins { lists }, now);
                }
                if crl < self.trust.crl_seq()
                    && let Some(c) = self.trust.crl()
                {
                    let msg = PeerMsg::Crl { crl: c.to_bytes() };
                    self.send_peer(index, &msg, now);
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
            // signed along the chain from the founder: from anyone
            PeerMsg::Admins { lists } => {
                let deferred = c.deferred.take();
                self.new_admins(now, &lists);
                if let Some(h) = deferred {
                    self.peer_msg(now, index, h);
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
                self.events.push_back(CoreEvent::Log(format!("admin lists: {e}")));
                return;
            }
        }
        self.dirty = true;
        self.events.push_back(CoreEvent::Log(format!(
            "admin list {}: {} admins",
            self.trust.admins_seq(),
            self.trust.admins().len()
        )));
        // certificates whose signer is no admin now: those members are
        // gone (until they come again signed anew)
        self.recheck(now);
    }

    /// Drops the members, and the sessions, that the trust refuses now
    fn recheck(&mut self, now: Instant) {
        let me = self.me.public;
        let unix_ms = self.unix_ms(now);
        let refused: Vec<PublicKey> = self
            .members
            .values()
            .filter(|m| m.cert.key != me && self.trust.check(&m.cert, unix_ms).is_err())
            .map(|m| m.cert.key)
            .collect();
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
        let me_out = crl.revoked(&self.me.public);
        match self.trust.set_crl(crl) {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => {
                self.events.push_back(CoreEvent::Log(format!("revocation list: {e}")));
                return;
            }
        }
        self.dirty = true;
        if me_out {
            // this identity is out: it stops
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
                if let Some(a) = observed.and_then(|a| a.parse().ok()) {
                    self.set_reflexive(now, a);
                }
                let id = self.relay_id();
                self.send_relay(&ToRelay::Directory { id, cert: None }, now);
                for c in self.conns.values_mut() {
                    if c.kind == Kind::Peer {
                        c.session.set_relay_ok(true, now);
                    }
                }
                self.events
                    .push_back(CoreEvent::Relay(true, "registered".into()));
                // handshakes waiting: through the relay too, now
                let trying: Vec<PublicKey> = self
                    .peers
                    .iter()
                    .filter(|(_, p)| p.trying.is_some())
                    .map(|(k, _)| *k)
                    .collect();
                for k in trying {
                    self.initiate(k);
                }
            }
            FromRelay::Directory { members, .. } => {
                for m in members {
                    self.relay_member(now, m);
                }
                self.synced = true;
            }
            FromRelay::Member { member } => self.relay_member(now, member),
            FromRelay::Crl { crl } => {
                if let Ok(crl) = Crl::from_bytes(&crl, &self.trust.collective) {
                    self.new_crl(now, crl);
                }
            }
            FromRelay::Admins { lists } => self.new_admins(now, &lists),
            FromRelay::Cert { cert } => {
                if let Ok(c) = Cert::from_bytes(&cert)
                    && c.key == self.me.public
                    && c.role == self.cert.role
                    && c.issued_ms > self.cert.issued_ms
                    && self.trust.check(&c, self.unix_ms(now)).is_ok()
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
            || cert.key == self.me.public
        {
            return;
        }
        let key = cert.key;
        self.learn(now, cert, parse_endpoints(&m.endpoints), m.online);
        self.add_candidates(key, now);
    }

    fn drop_conn(&mut self, now: Instant, index: u32, reason: String) {
        let Some(c) = self.conns.remove(&index) else {
            return;
        };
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
        self.events
            .push_back(CoreEvent::SessionClosed(index, peer, reason));
    }

    // ---- TCP

    pub fn tcp_connected(&mut self, now: Instant, addr: SocketAddr) {
        let addr = canonical(addr);
        if self.relay.resolved.contains(&addr) && self.relay.conn.is_none() {
            self.relay.tcp = Some(addr);
            for p in &self.relay.inits {
                self.out.push_back(Transmit::Tcp(addr, p.packet.clone()));
            }
            return;
        }
        // a peer's: as a path, or for its pending handshake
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
        let inits: Vec<Vec<u8>> = self
            .peers
            .iter()
            .filter(|(k, p)| {
                !p.inits.is_empty() && self.candidates(k).iter().any(|(a, _)| *a == addr)
            })
            .filter_map(|(_, p)| p.inits.last().map(|i| i.packet.clone()))
            .collect();
        for pkt in inits {
            self.out.push_back(Transmit::Tcp(addr, pkt));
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
        self.seen_inits
            .retain(|_, t| now.saturating_duration_since(*t) < SEEN_INIT);
        let idxs: Vec<u32> = self.conns.keys().copied().collect();
        for i in idxs {
            if let Some(c) = self.conns.get_mut(&i) {
                c.session.tick(now);
                // a session must show its certificate in time
                if c.kind == Kind::Peer
                    && !c.verified
                    && now.saturating_duration_since(c.session.started) >= HELLO_WITHIN
                {
                    c.session.close("no certificate");
                }
            }
            self.after_session(now, i);
        }
        // handshakes: again, or give up
        let trying: Vec<(PublicKey, Instant, Instant, bool)> = self
            .peers
            .iter()
            .filter_map(|(k, p)| p.trying.map(|(s, n, t)| (*k, s, n, t)))
            .collect();
        for (k, started, next, tcp) in trying {
            if self.ready(&k).is_some() {
                self.peers.get_mut(&k).unwrap().trying = None;
                continue;
            }
            let has_session = self.peers[&k].session.is_some();
            if now.saturating_duration_since(started) >= HANDSHAKE_GIVE_UP {
                let p = self.peers.get_mut(&k).unwrap();
                p.trying = None;
                p.inits.clear();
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
                let p = self.peers.get_mut(&k).unwrap();
                p.trying = Some((
                    started,
                    now + HANDSHAKE_RETRY * (1 << elapsed.as_secs().min(3)) as u32,
                    tcp || tcp_now,
                ));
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
        // the relay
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
        // the peers' first: what goes through the relay joins its session
        let relay = self.relay.conn;
        let idxs: Vec<u32> = self
            .conns
            .keys()
            .copied()
            .filter(|i| Some(*i) != relay)
            .collect();
        for i in idxs {
            let c = self.conns.get_mut(&i).unwrap();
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

    pub fn peer_sessions(&self) -> Vec<(PublicKey, &Session)> {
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
            // addresses only: a name a peer gives isn't looked up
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
    use crate::random::os;

    /// unix time at the start of these tests
    const NOW: u64 = 1_700_000_000_000;

    fn member(admin: &AdminKey, role: Role, name: &str) -> (Identity, Membership) {
        let id = Identity::generate(crate::random::os());
        let c = admin.collective();
        let cert = Cert::sign(admin, c, role, id.public, name, 0, NOW).unwrap();
        let relay = RelayAddr {
            key: Identity::generate(crate::random::os()).public,
            // nothing there: no relay in this test
            addr: "127.0.0.1:9".into(),
        };
        (id, Membership::new(&cert, relay, &Trust::new(c)))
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

    /// Two machines on a LAN, the relay away: one remembers the other's
    /// local endpoint (from the directory, earlier), and they make a
    /// direct session
    #[test]
    fn lan_without_relay() {
        let admin = AdminKey::generate(crate::random::os());
        let (ia, ma) = member(&admin, Role::Service, "a");
        let (ib, mb) = member(&admin, Role::Client, "b");
        let now = Instant::now();
        let mut a = Core::new(ia, &ma, config(7001), now, NOW, os()).unwrap();
        let mut b = Core::new(ib, &mb, config(7002), now, NOW, os()).unwrap();
        let addr_a: SocketAddr = "10.0.0.1:7001".parse().unwrap();
        let addr_b: SocketAddr = "10.0.0.2:7002".parse().unwrap();
        a.set_local_addrs(now, vec![addr_a.ip()]);
        b.set_local_addrs(now, vec![addr_b.ip()]);
        // b knows a's certificate and local endpoint from an earlier run
        b.load_saved(now, Saved {
            port: None,
            members: vec![SavedMember {
                cert: ma.cert.clone(),
                endpoints: vec![Endpoint {
                    addr: addr_a.to_string(),
                    kind: "local".into(),
                }],
                remembered: Vec::new(),
            }],
            crl: None,
            cert: None,
            admins: Vec::new(),
        });
        let ka = a.key();
        b.connect(now, "a").unwrap();
        assert!(lan(&mut a, &mut b, addr_a, addr_b, now), "no session over the LAN");
        let idx = b.ready(&ka).unwrap();
        assert_eq!(b.session(idx).unwrap().path, PathAddr::Udp(addr_a));
    }

    /// `b` (a client) at `addr_b` and `a` (a service) at `addr_a` on a LAN
    /// with nothing else: whether b's session with a gets ready (and what
    /// follows has gone both ways)
    fn lan(a: &mut Core, b: &mut Core, addr_a: SocketAddr, addr_b: SocketAddr, now: Instant) -> bool {
        let ka = a.key();
        let mut t = now;
        let mut ready = false;
        let mut after = 0;
        for _ in 0..200 {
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
        c.load_saved(Instant::now(), Saved {
            members: vec![SavedMember {
                cert: cert.into(),
                endpoints: vec![Endpoint {
                    addr: at.to_string(),
                    kind: "local".into(),
                }],
                remembered: Vec::new(),
            }],
            ..Saved::default()
        });
    }

    /// The relay given by name: the core asks the runtime to look it up at
    /// every attempt, and sends to what it is; none is tried again later
    #[test]
    fn relay_by_name() {
        let admin = AdminKey::generate(crate::random::os());
        let (id, mut m) = member(&admin, Role::Client, "a");
        m.relay.addr = "relay.example:7700".into();
        let now = Instant::now();
        let mut c = Core::new(id, &m, config(7001), now, NOW, os()).unwrap();
        c.tick(now);
        assert_eq!(drain(&mut c, now), vec![Transmit::Resolve("relay.example:7700".into())]);
        // not found: said, and asked again at the next attempt
        c.relay_resolved(now, "relay.example:7700", Vec::new());
        assert!(std::iter::from_fn(|| c.poll_event())
            .any(|e| matches!(e, CoreEvent::Relay(false, ref m) if m.contains("can't resolve"))));
        assert!(drain(&mut c, now).is_empty());
        let later = c.timeout().unwrap();
        assert!(later > now);
        c.tick(later);
        assert_eq!(drain(&mut c, later), vec![Transmit::Resolve("relay.example:7700".into())]);
        // found (as a v4-mapped v6, as some resolvers give): the handshake goes there
        let at: SocketAddr = "203.0.113.1:7700".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:203.0.113.1]:7700".parse().unwrap();
        c.relay_resolved(later, "relay.example:7700", vec![mapped]);
        let out = drain(&mut c, later);
        assert!(!out.is_empty());
        assert!(out.iter().all(|t| matches!(t, Transmit::Udp(a, _) if *a == at)), "{out:?}");
        // an answer for another name is not the relay's
        c.relay_resolved(later, "elsewhere:7700", vec!["198.51.100.1:7700".parse().unwrap()]);
        assert!(drain(&mut c, later).is_empty());
    }

    /// Endpoints are addresses: a name a peer gives is not looked up
    #[test]
    fn endpoints_are_addresses() {
        let eps = parse_endpoints(&[
            Endpoint { addr: "peer.example:7001".into(), kind: "advertised".into() },
            Endpoint { addr: "10.0.0.1:7001".into(), kind: "local".into() },
        ]);
        assert_eq!(eps, vec![("10.0.0.1:7001".parse().unwrap(), Origin::Local)]);
    }

    /// The client knows an admin the service doesn't yet: the service holds
    /// the client's hello until the client's admin lists come, then takes
    /// it, and knows the lists from then on
    #[test]
    fn newer_admins_in_hello() {
        let founder = AdminKey::generate(crate::random::os());
        let c0 = founder.collective();
        let second = AdminKey::generate(crate::random::os());
        let mut newer = Trust::new(c0);
        let l1 = newer.next(&founder, [founder.public, second.public].into(), NOW).unwrap();
        newer.extend(l1).unwrap();
        let relay = RelayAddr {
            key: Identity::generate(crate::random::os()).public,
            addr: "127.0.0.1:9".into(),
        };
        // a: a service the founder let in, knowing only the founder
        let (ia, ma) = member(&founder, Role::Service, "a");
        // b: a client the second admin let in
        let ib = Identity::generate(crate::random::os());
        let cert_b = Cert::sign(&second, c0, Role::Client, ib.public, "b", 0, NOW).unwrap();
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
        // and took b's hello: b is one a knows
        assert!(a.members.get(&b.key()).is_some_and(|m| m.cert.role == Role::Client));
        assert!(a.take_dirty().unwrap().admins.len() == 1);
    }

    /// Clients open sessions to services, nothing else
    #[test]
    fn roles() {
        let admin = AdminKey::generate(crate::random::os());
        let (is, ms) = member(&admin, Role::Service, "s");
        let (ic, mc) = member(&admin, Role::Client, "c");
        let (ic2, mc2) = member(&admin, Role::Client, "c2");
        let now = Instant::now();
        let at: SocketAddr = "10.0.0.1:7001".parse().unwrap();
        // a service opens nothing
        let mut s = Core::new(is, &ms, config(7001), now, NOW, os()).unwrap();
        knows(&mut s, &ms.cert, at);
        assert!(matches!(s.connect(now, "s"), Err(Error::Refused(_))));
        // a client is no one to reach, by name or key
        let mut c = Core::new(ic, &mc, config(7002), now, NOW, os()).unwrap();
        knows(&mut c, &mc2.cert, at);
        assert!(c.lookup("c2").is_err());
        assert!(c.lookup(&ic2.public.to_string()).is_err());
        // a client answers no init
        let mut c2 = Core::new(ic2, &mc2, config(7003), now, NOW, os()).unwrap();
        let (msg1, _) = Initiating::start(
            &Identity::generate(crate::random::os()),
            &c2.key(),
            &noise::prologue(Kind::Peer, &admin.collective()),
            os(),
        )
        .unwrap();
        c2.handle_udp(now, at, &wire::init(1, &msg1));
        assert!(drain(&mut c2, now).iter().all(|t| !matches!(t, Transmit::Udp(a, _) if *a == at)));
    }

    #[test]
    fn revoked_peer_refused() {
        let admin = AdminKey::generate(crate::random::os());
        let (ia, ma) = member(&admin, Role::Client, "a");
        let now = Instant::now();
        let mut a = Core::new(ia, &ma, config(7001), now, NOW, os()).unwrap();
        let (ib, mb) = member(&admin, Role::Service, "b");
        let kb = ib.public;
        a.load_saved(now, Saved {
            port: None,
            members: vec![SavedMember {
                cert: mb.cert.clone(),
                endpoints: Vec::new(),
                remembered: Vec::new(),
            }],
            crl: None,
            cert: None,
            admins: Vec::new(),
        });
        assert!(a.lookup("b").is_ok());
        let c = admin.collective();
        a.new_crl(now, Crl::sign(&admin, c, 1, [kb].into(), NOW));
        assert!(a.lookup("b").is_err());
        // and this identity itself
        a.new_crl(now, Crl::sign(&admin, c, 2, [kb, a.key()].into(), NOW));
        assert!(matches!(a.connect(now, "x"), Err(Error::Refused(_))));
    }

    /// The relay, faked with the same sessions: register, directory,
    /// pushes, forwarding, probes
    struct FakeRelay {
        me: Identity,
        prologue: Vec<u8>,
        conns: HashMap<u32, (Session, Decoder, Option<PublicKey>, SocketAddr)>,
        online: HashMap<PublicKey, (u32, Vec<u8>, Vec<Endpoint>)>,
        out: Vec<(SocketAddr, Vec<u8>)>,
        random: Random,
    }

    impl FakeRelay {
        fn handle(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
            match wire::parse_packet(data) {
                Some(Packet::RelayInit { sender, msg1, .. }) => {
                    let (peer, msg2, keys) =
                        noise::respond(&self.me, &self.prologue, msg1, self.random.bytes()).unwrap();
                    let idx = self.random.u32();
                    let s = Session::new(
                        peer,
                        false,
                        idx,
                        sender,
                        keys,
                        PathAddr::Udp(from),
                        MAX_RELAY_PACKET,
                        false,
                        now,
                        self.random.fork(),
                    );
                    self.conns.insert(idx, (s, Decoder::default(), None, from));
                    self.out.push((from, wire::resp(idx, sender, &msg2)));
                }
                Some(Packet::Data {
                    receiver,
                    counter,
                    header,
                    ciphertext,
                }) => {
                    let Some((s, ..)) = self.conns.get_mut(&receiver) else {
                        return;
                    };
                    s.handle(now, PathAddr::Udp(from), counter, header, ciphertext);
                    self.process(now, receiver);
                }
                Some(Packet::Probe { nonce }) => {
                    self.out.push((from, wire::probe_reply(nonce, from)))
                }
                _ => {}
            }
        }

        fn send(&mut self, idx: u32, m: &FromRelay, now: Instant) {
            let _ = self
                .conns
                .get_mut(&idx)
                .unwrap()
                .0
                .write(CONTROL, &control::encode(m), now);
        }

        fn member(&self, k: &PublicKey) -> Member {
            let (_, cert, eps) = &self.online[k];
            Member {
                cert: cert.clone(),
                online: true,
                endpoints: eps.clone(),
            }
        }

        fn push(&mut self, k: PublicKey, now: Instant) {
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
            let (s, d, member, from) = self.conns.get_mut(&idx).unwrap();
            let (peer, from, member) = (s.peer, *from, *member);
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
                    let to = PublicKey(x[1..33].try_into().unwrap());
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
                        self.conns.get_mut(&idx).unwrap().2 = Some(peer);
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
                        self.send(idx, &FromRelay::Directory { id, members }, now);
                    }
                    ToRelay::Endpoints { endpoints } => {
                        if let Some(o) = self.online.get_mut(&peer) {
                            o.2 = endpoints;
                        }
                        self.push(peer, now);
                    }
                    _ => {}
                }
            }
        }

        fn transmit(&mut self, now: Instant) {
            for (s, ..) in self.conns.values_mut() {
                s.tick(now);
                while let Some((PathAddr::Udp(a), p)) = s.poll_transmit(now) {
                    self.out.push((a, p));
                }
            }
        }
    }

    /// A NAT that keeps its mapping (one public port for the machine) but
    /// lets in only who the machine sent to (port-restricted cone)
    struct Nat {
        private: SocketAddr,
        public: SocketAddr,
        sent_to: std::collections::HashSet<SocketAddr>,
    }

    /// Both behind NATs: the session starts through the relay, the
    /// endpoints the relay saw go both ways, both ping at once, the NATs
    /// open, and it moves to the direct path
    #[test]
    fn hole_punching() {
        let admin = AdminKey::generate(crate::random::os());
        let relay_id = Identity::generate(crate::random::os());
        let relay_addr: SocketAddr = "203.0.113.1:7700".parse().unwrap();
        let mk = |role: Role, name: &str| {
            let id = Identity::generate(crate::random::os());
            let c = admin.collective();
            let cert = Cert::sign(&admin, c, role, id.public, name, 0, NOW).unwrap();
            let relay = RelayAddr {
                key: relay_id.public,
                addr: relay_addr.to_string(),
            };
            (id, Membership::new(&cert, relay, &Trust::new(c)))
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
        let mut relay = FakeRelay {
            prologue: noise::prologue(Kind::Relay, &admin.collective()),
            me: relay_id,
            conns: HashMap::new(),
            online: HashMap::new(),
            out: Vec::new(),
            random: Random::new(os()),
        };
        // what the NATs refused, and what went to a private address of
        // the other network (nowhere)
        let (mut filtered, mut unroutable) = (0, 0);
        let mut t = now;
        let mut connected = false;
        let mut stream = None;
        for step in 0..4000 {
            // (source, destination, packet) on the internet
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
                // something to say, so the session is in use
                if stream.is_none() {
                    let s = b.session_mut(idx).unwrap();
                    stream = s.open_stream(t);
                }
                let sb = b.session(idx).unwrap().path;
                let sa = a.ready(&b.key()).and_then(|i| a.session(i)).map(|s| s.path);
                if sb == PathAddr::Udp(nat_a.public) && sa == Some(PathAddr::Udp(nat_b.public)) {
                    // the first pings hit closed NATs: it was a punch
                    assert!(filtered > 0, "the NATs refused nothing");
                    eprintln!(
                        "direct both ways after {} ms; NATs refused {filtered}, {unroutable} to private addresses",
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
            "no direct path: b {:?}, a {:?}",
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
}
