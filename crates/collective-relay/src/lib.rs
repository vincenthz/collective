//! The relay of one or more collectives: for each, the directory of its
//! services, the keeper of its admin chain and revocation list, the place
//! where invites are redeemed, and the last-resort forwarder of packets
//! between its clients and services; for anyone, the oracle that tells a
//! member its public address.
//!
//! Supports all cryptographic suites (`Classic25519`, `Classic448`, `Pq768`,
//! `Pq1024`) simultaneously via `XX` / `pqXX` handshakes, handshake
//! fragmentation, stateless cookies, atomic control queues, and paginated
//! directory/state responses.

use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use collective::b64;
use collective::cert::{Admins, Cert, Crl, Invite, Role, Trust};
use collective::codec::canonical;
use collective::control::{
    self, AdminOp, ControlQueue, Decoder, Endpoint, FromRelay, InviteInfo, Member, PAGE_BUDGET,
    Pending, ToRelay,
};
use collective::keys::{AdminPublicKey, CollectiveId, Identity, KeyId, PublicKey, Suite, valid_name};
use collective::noise::{self, Kind, RelayResponder};
use collective::random::Random;
use collective::session::{CONTROL, Event, Session};
use collective::stream::Read as StreamRead;
use collective::wire::{
    self, CookieSecret, FragKey, MAX_RELAY_PACKET, Packet, PathAddr, Reassembler,
};
use collective::{Error, Result};
use collective_node::os::{now_ms, random};
use mio::net::{TcpListener, TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Token, Waker};
use serde::{Deserialize, Serialize};

pub const DEFAULT_PORT: u16 = 7700;
const MAX_SESSIONS: usize = 10_000;
const MAX_PENDING_HS: usize = 2_048;
const MAX_TCP_CONNS: usize = 4_096;
const MAX_SEEN_INITS: usize = 8_192;
const COOKIE_THRESHOLD: usize = 32;
const UNCONFIRMED: Duration = Duration::from_secs(10);
const UNAUTH_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_IDLE: Duration = Duration::from_secs(120);
const RECHECK_EVERY: Duration = Duration::from_secs(30);
const TCP_WBUF: usize = 4 << 20;
const MAX_TCP_RBUF: usize = 128 * 1024;
const MAX_ENDPOINTS: usize = 32;
const MAX_ENDPOINT_STR: usize = 128;
const FORWARD_TO: u8 = 1;
const FORWARDED_FROM: u8 = 2;

const WAKER: Token = Token(0);
const UDP4: Token = Token(1);
const UDP6: Token = Token(2);
const TCP4: Token = Token(3);
const TCP6: Token = Token(4);
const FIRST_CONN: usize = 16;

pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// What the init of a session to the relay names its collective by
type Hint = [u8; 8];

/// The relay's transport keys: one [`Identity`] per supported [`Suite`],
/// derived deterministically from a single 32-byte master seed (or a single
/// identity for one suite).
#[derive(Clone)]
pub struct RelayKeys {
    keys: HashMap<Suite, Identity>,
}

impl RelayKeys {
    /// Generates identities for all 4 suites from a single 32-byte seed
    pub fn generate(seed: [u8; 32]) -> RelayKeys {
        let mut rng = Random::new(seed);
        let mut keys = HashMap::new();
        for suite in Suite::ALL {
            let sub: [u8; 32] = rng.bytes();
            keys.insert(suite, Identity::generate(suite, sub));
        }
        RelayKeys { keys }
    }

    pub fn from_identity(id: Identity) -> RelayKeys {
        let mut keys = HashMap::new();
        keys.insert(id.suite(), id);
        RelayKeys { keys }
    }

    pub fn for_suite(&self, suite: Suite) -> Option<&Identity> {
        self.keys.get(&suite)
    }

    pub fn id(&self, suite: Suite) -> Option<KeyId> {
        self.keys.get(&suite).map(Identity::id)
    }

    pub fn suites(&self) -> impl Iterator<Item = (Suite, &Identity)> {
        self.keys.iter().map(|(&s, id)| (s, id))
    }
}

impl From<Identity> for RelayKeys {
    fn from(id: Identity) -> Self {
        RelayKeys::from_identity(id)
    }
}

pub struct Config {
    pub keys: RelayKeys,
    /// the collectives served (more can be added while it runs)
    pub collectives: Vec<CollectiveId>,
    pub listen: Vec<SocketAddr>,
    /// the directory where each collective's members, invites and requests
    /// are kept, a file each (None: in memory)
    pub state: Option<PathBuf>,
    pub log: Option<Log>,
}

/// A collective's state file
pub fn state_file(dir: &Path, collective: &CollectiveId) -> PathBuf {
    dir.join(format!("{collective}.json"))
}

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    /// the founder's signing public key
    #[serde(default)]
    founder: Option<AdminPublicKey>,
    /// the admin lists after the founder's
    #[serde(default)]
    admins: Vec<String>,
    #[serde(default)]
    crl: Option<B64>,
    /// every client's and service's certificate
    #[serde(default)]
    members: Vec<B64>,
    #[serde(default)]
    invites: Vec<SavedInvite>,
    #[serde(default)]
    pending: Vec<SavedPending>,
}

/// Bytes, as base64 in the state file
#[derive(Clone, PartialEq, Eq)]
struct B64(Vec<u8>);

impl Serialize for B64 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&b64::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for B64 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<B64, D::Error> {
        let s = String::deserialize(d)?;
        b64::decode(&s)
            .map(B64)
            .ok_or_else(|| serde::de::Error::custom("not base64"))
    }
}

#[derive(Serialize, Deserialize)]
struct SavedInvite {
    token_hash: B64,
    role: Role,
    #[serde(default)]
    name: Option<String>,
    expires_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct SavedPending {
    /// tagged PublicKey bytes
    key: B64,
    role: Role,
    name: String,
    at_ms: u64,
    token_hash: B64,
    /// once approved: the certificate
    #[serde(default)]
    approved: Option<B64>,
}

struct PendingHandshake {
    resp: RelayResponder,
    suite: Suite,
    group: CollectiveId,
    remote_index: u32,
    from: PathAddr,
    started: Instant,
}

struct Conn {
    session: Session,
    ctrl_out: ControlQueue,
    decoder: Decoder,
    /// the collective of the session
    group: CollectiveId,
    /// peer's full transport public key from Noise XX/pqXX
    peer_key: PublicKey,
    /// registered as this member
    member: Option<KeyId>,
    /// the id of its join request
    join: Option<u64>,
    /// whether this session has authenticated (registered, joined, or valid admin op)
    authed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TcpFraming {
    /// First bytes not yet inspected (auto-detect raw vs HTTP/1.1 Upgrade)
    Detect,
    /// Reading HTTP/1.1 Upgrade request headers until `\r\n\r\n`
    HttpUpgrade,
    /// Raw u16-BE length-prefixed collective packets
    Raw,
}

struct TcpConn {
    stream: TcpStream,
    addr: SocketAddr,
    framing: TcpFraming,
    rbuf: Vec<u8>,
    wbuf: VecDeque<u8>,
    last: Instant,
}

struct Online {
    index: u32,
    endpoints: Vec<Endpoint>,
    home_relay: Option<KeyId>,
}

enum Command {
    Serve(CollectiveId),
    Unserve(CollectiveId),
}

/// A running relay; dropping it stops it
pub struct Relay {
    stop: Arc<AtomicBool>,
    waker: Arc<Waker>,
    commands: Arc<Mutex<Vec<Command>>>,
    thread: Option<JoinHandle<()>>,
    addrs: Vec<SocketAddr>,
    keys: RelayKeys,
}

impl Relay {
    pub fn start(config: Config) -> Result<Relay> {
        let poll = Poll::new()?;
        let waker = Arc::new(Waker::new(poll.registry(), WAKER)?);
        let mut udp = Vec::new();
        let mut tcp = Vec::new();
        let mut addrs = Vec::new();
        for a in &config.listen {
            let u = bind_udp(*a)?;
            let port = u.local_addr()?.port();
            let a = SocketAddr::new(a.ip(), port);
            let t = bind_tcp(a)?;
            addrs.push(a);
            udp.push(UdpSocket::from_std(u));
            tcp.push(TcpListener::from_std(t));
        }
        if udp.is_empty() || udp.len() > 2 {
            return Err(Error::Config("one or two listen addresses".into()));
        }
        let keys = config.keys.clone();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let mut server = Server::new(config, poll, udp, tcp, commands.clone())?;
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let thread = std::thread::Builder::new()
            .name("collective-relay".into())
            .spawn(move || server.run(&s))
            .map_err(|e| Error::Io(e.to_string()))?;
        Ok(Relay {
            stop,
            waker,
            commands,
            thread: Some(thread),
            addrs,
            keys,
        })
    }

    /// Where it listens (UDP and TCP)
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// The relay's 32-byte key ID for `suite`
    pub fn key(&self, suite: Suite) -> Option<KeyId> {
        self.keys.id(suite)
    }

    /// Serves `collective` too (its state comes back if it was served before)
    pub fn serve(&self, collective: CollectiveId) {
        self.command(Command::Serve(collective));
    }

    /// Stops serving `collective`: its sessions end, its state is kept
    pub fn unserve(&self, collective: CollectiveId) {
        self.command(Command::Unserve(collective));
    }

    fn command(&self, c: Command) {
        self.commands.lock().unwrap().push(c);
        let _ = self.waker.wake();
    }

    /// Still running (it stops on a fatal error)
    pub fn running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Runs until the process ends
    pub fn wait(mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.waker.wake();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn bind_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let s = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    let _ = s.set_recv_buffer_size(8 << 20);
    let _ = s.set_send_buffer_size(8 << 20);
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    collective_node::netif::quiet_udp(&s);
    Ok(s.into())
}

fn bind_tcp(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    let s = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    #[cfg(unix)]
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    s.listen(1024)?;
    Ok(s.into())
}

/// The listen addresses of `--listen`, default: every address, both families
pub fn default_listen(port: u16) -> Vec<SocketAddr> {
    vec![
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port),
        SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port),
    ]
}

struct Ctx<'a> {
    conns: &'a mut HashMap<u32, Conn>,
    log: &'a Option<Log>,
}

impl Ctx<'_> {
    fn send(&mut self, index: u32, m: &FromRelay) {
        if let Some(c) = self.conns.get_mut(&index) {
            if !c.ctrl_out.enqueue(m) {
                c.session.close("control stream backlog");
                return;
            }
            if !c.ctrl_out.flush(&mut c.session, Instant::now()) {
                c.session.close("control stream closed");
            }
        }
    }

    fn error(&mut self, index: u32, id: Option<u64>, message: impl Into<String>) {
        self.send(
            index,
            &FromRelay::Error {
                id,
                message: message.into(),
            },
        );
    }

    fn log(&self, m: &str) {
        if let Some(l) = self.log {
            l(m);
        }
    }
}

fn sanitize_endpoints(mut endpoints: Vec<Endpoint>) -> Vec<Endpoint> {
    endpoints.retain(|e| e.addr.len() <= MAX_ENDPOINT_STR && e.kind.len() <= 32);
    endpoints.truncate(MAX_ENDPOINTS);
    endpoints
}

/// A collective served
struct Group {
    id: CollectiveId,
    /// its file
    path: Option<PathBuf>,
    /// every client and service, registered once or let in
    members: HashMap<KeyId, Cert>,
    online: HashMap<KeyId, Online>,
    trust: Trust,
    invites: Vec<InviteInfo>,
    pending: HashMap<KeyId, SavedPending>,
    dirty: bool,
}

impl Group {
    fn load(id: CollectiveId, dir: Option<&Path>) -> Result<Group> {
        let mut g = Group {
            id,
            path: dir.map(|d| state_file(d, &id)),
            members: HashMap::new(),
            online: HashMap::new(),
            trust: Trust::empty(id),
            invites: Vec::new(),
            pending: HashMap::new(),
            dirty: false,
        };
        let Some(path) = &g.path else {
            return Ok(g);
        };
        let Some(data) = collective_node::fsec::read_private(path).map_err(Error::Config)? else {
            return Ok(g);
        };
        let saved: Saved = serde_json::from_slice(&data)
            .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
        if let Some(f) = saved.founder {
            let _ = g.trust.set_founder(f);
        }
        g.trust.load_chain(&saved.admins);
        if let Some(crl) = saved.crl.and_then(|c| Crl::from_bytes(&c.0, &g.id).ok()) {
            let _ = g.trust.set_crl(crl);
        }
        for c in saved.members {
            if let Ok(cert) = Cert::from_bytes(&c.0)
                && g.trust.check(&cert, now_ms()).is_ok()
            {
                g.members.insert(cert.key_id(), cert);
            }
        }
        g.invites = saved
            .invites
            .into_iter()
            .filter_map(|i| {
                Some(InviteInfo {
                    token_hash: i.token_hash.0.try_into().ok()?,
                    role: i.role,
                    name: i.name,
                    expires_ms: i.expires_ms,
                })
            })
            .collect();
        for p in saved.pending {
            if let Ok(pk) = PublicKey::from_bytes(&p.key.0) {
                g.pending.insert(pk.id(), p);
            }
        }
        Ok(g)
    }

    fn save(&mut self, cx: &Ctx) {
        if !std::mem::take(&mut self.dirty) {
            return;
        }
        let Some(path) = &self.path else {
            return;
        };
        let saved = Saved {
            founder: self.trust.founder().cloned(),
            admins: self.trust.chain_base64(),
            crl: self.trust.crl().map(|c| B64(c.to_bytes())),
            members: self.members.values().map(|c| B64(c.to_bytes())).collect(),
            invites: self
                .invites
                .iter()
                .map(|i| SavedInvite {
                    token_hash: B64(i.token_hash.to_vec()),
                    role: i.role,
                    name: i.name.clone(),
                    expires_ms: i.expires_ms,
                })
                .collect(),
            pending: self.pending.values().cloned().collect(),
        };
        let data = serde_json::to_vec_pretty(&saved).unwrap();
        if let Err(e) = collective_node::fsec::write_private(path, &data, true) {
            cx.log(&format!("saving {}: {e}", path.display()));
        }
    }

    fn label(&self) -> String {
        self.id.short()
    }

    fn log(&self, cx: &Ctx, m: &str) {
        cx.log(&format!("[{}] {m}", self.label()));
    }

    fn maybe_learn_founder(&mut self, founder: Option<&[u8]>) {
        if let Some(fb) = founder
            && let Ok(fpk) = AdminPublicKey::from_bytes(fb)
            && let Ok(true) = self.trust.set_founder(fpk)
        {
            self.dirty = true;
        }
    }

    fn gone(&mut self, cx: &mut Ctx, index: u32, k: KeyId) {
        if self.online.get(&k).is_some_and(|o| o.index == index) {
            self.online.remove(&k);
            self.push_member(cx, k);
        }
    }

    fn directory_entry(&self, k: &KeyId) -> Option<Member> {
        let cert = self.members.get(k)?;
        if cert.role != Role::Service || self.trust.check(cert, now_ms()).is_err() {
            return None;
        }
        let o = self.online.get(k);
        Some(Member {
            cert: cert.to_bytes(),
            online: o.is_some(),
            endpoints: o.map(|o| o.endpoints.clone()).unwrap_or_default(),
            home_relay: o.and_then(|o| o.home_relay),
        })
    }

    fn push_member(&mut self, cx: &mut Ctx, k: KeyId) {
        let Some(member) = self.directory_entry(&k) else {
            return;
        };
        for (o, on) in &self.online {
            if *o != k {
                cx.send(
                    on.index,
                    &FromRelay::Member {
                        member: member.clone(),
                    },
                );
            }
        }
    }

    fn is_member(&self, k: &KeyId) -> bool {
        self.members
            .get(k)
            .is_some_and(|c| self.trust.check(c, now_ms()).is_ok())
    }

    fn role(&self, k: &KeyId) -> Option<Role> {
        self.members.get(k).map(|c| c.role)
    }

    fn lists_since(&self, seq: u64) -> Vec<Vec<u8>> {
        self.trust.since(seq).iter().map(Admins::to_bytes).collect()
    }

    fn drop_refused(&mut self, cx: &mut Ctx) {
        let refused: Vec<KeyId> = self
            .online
            .keys()
            .filter(|k| !self.is_member(k))
            .copied()
            .collect();
        for k in refused {
            if let Some(o) = self.online.remove(&k)
                && let Some(c) = cx.conns.get_mut(&o.index)
            {
                c.member = None;
                c.session.close("its certificate is refused now");
            }
            self.push_member(cx, k);
        }
    }

    fn message(&mut self, cx: &mut Ctx, index: u32, from: KeyId, peer_key: PublicKey, m: ToRelay) {
        let id = m.id();
        match m {
            ToRelay::Register {
                id,
                cert,
                admins,
                founder,
                endpoints,
                home_relay,
            } => {
                self.maybe_learn_founder(founder.as_deref());
                let shown = match Cert::from_bytes(&cert) {
                    Ok(c) if c.key_id() == from && c.key == peer_key && c.collective == self.id => c,
                    _ => return cx.error(index, Some(id), "not a certificate for this key"),
                };
                let now = now_ms();
                let held = self
                    .members
                    .get(&from)
                    .filter(|c| {
                        c.role == shown.role
                            && (c.issued_ms > shown.issued_ms || self.trust.check(&shown, now).is_err())
                            && self.trust.check(c, now).is_ok()
                    })
                    .cloned();
                let cert = match held {
                    Some(c) => c,
                    None => {
                        if let Err(e) = self.trust.check(&shown, now) {
                            return cx.error(index, Some(id), e.to_string());
                        }
                        shown.clone()
                    }
                };
                if let Some(other) = self
                    .members
                    .values()
                    .find(|c| c.name == cert.name && c.role == cert.role && c.key_id() != from)
                    .map(|c| (c.key_id(), c.issued_ms))
                {
                    if other.1 > cert.issued_ms {
                        return cx.error(
                            index,
                            Some(id),
                            format!("{} is another {}'s name", cert.name, cert.role),
                        );
                    }
                    self.members.remove(&other.0);
                    if let Some(o) = self.online.remove(&other.0)
                        && let Some(c) = cx.conns.get_mut(&o.index)
                    {
                        c.member = None;
                        c.session.close("name taken by newer certificate");
                    }
                }
                if let Some(old) = self.online.get(&from).map(|o| o.index)
                    && old != index
                {
                    cx.send(old, &FromRelay::Replaced {});
                    if let Some(c) = cx.conns.get_mut(&old) {
                        c.member = None;
                        c.session.close("replaced");
                    }
                }
                let changed = self.members.get(&from) != Some(&cert) || self.pending.remove(&from).is_some();
                let name = cert.name.clone();
                let role = cert.role;
                let renewed = (cert != shown).then(|| cert.to_bytes());
                self.members.insert(from, cert);
                if changed {
                    self.dirty = true;
                }
                let endpoints = sanitize_endpoints(endpoints);
                self.online.insert(
                    from,
                    Online {
                        index,
                        endpoints,
                        home_relay,
                    },
                );
                let c = cx.conns.get_mut(&index).unwrap();
                c.member = Some(from);
                c.authed = true;
                let observed = c.session.path.udp().map(|a| a.to_string());
                if admins < self.trust.admins_seq() {
                    let lists = self.lists_since(admins);
                    cx.send(index, &FromRelay::Admins { lists });
                }
                if let Some(cert) = renewed {
                    cx.send(index, &FromRelay::Cert { cert });
                }
                cx.send(
                    index,
                    &FromRelay::Registered {
                        id,
                        observed,
                        crl: self.trust.crl_seq(),
                    },
                );
                if let Some(crl) = self.trust.crl().map(|c| c.to_bytes()) {
                    cx.send(index, &FromRelay::Crl { crl });
                }
                self.log(cx, &format!("{role} {name} registered ({})", from.short()));
                self.push_member(cx, from);
            }
            ToRelay::Endpoints {
                endpoints,
                home_relay,
            } => {
                let Some(k) = cx.conns[&index].member else {
                    return;
                };
                let endpoints = sanitize_endpoints(endpoints);
                if let Some(o) = self.online.get_mut(&k) {
                    let hr_changed = home_relay.is_some() && o.home_relay != home_relay;
                    if o.endpoints == endpoints && !hr_changed {
                        return;
                    }
                    o.endpoints = endpoints;
                    if home_relay.is_some() {
                        o.home_relay = home_relay;
                    }
                }
                self.push_member(cx, k);
            }
            ToRelay::Directory {
                id,
                cert,
                founder,
                cursor,
            } => {
                self.maybe_learn_founder(founder.as_deref());
                if let Some(cert) = cert.and_then(|c| Cert::from_bytes(&c).ok())
                    && cert.key_id() == from
                    && cert.key == peer_key
                    && self.trust.check(&cert, now_ms()).is_ok()
                    && !self.members.contains_key(&from)
                {
                    self.members.insert(from, cert);
                    self.dirty = true;
                }
                if !self.is_member(&from) {
                    return cx.error(index, Some(id), "not a member");
                }
                if let Some(c) = cx.conns.get_mut(&index) {
                    c.authed = true;
                }
                let mut keys: Vec<KeyId> = self.members.keys().copied().collect();
                keys.sort();
                let start = (cursor as usize).min(keys.len());
                let mut members = Vec::new();
                let mut budget = 0usize;
                let mut next_idx = start;
                for (offset, k) in keys[start..].iter().enumerate() {
                    next_idx = start + offset + 1;
                    let Some(entry) = self.directory_entry(k) else {
                        continue;
                    };
                    let est = entry.cert.len()
                        + entry.endpoints.iter().map(|e| e.addr.len() + e.kind.len() + 16).sum::<usize>()
                        + 64;
                    if !members.is_empty() && budget + est > PAGE_BUDGET {
                        next_idx = start + offset;
                        break;
                    }
                    budget += est;
                    members.push(entry);
                }
                let more = next_idx < keys.len();
                cx.send(
                    index,
                    &FromRelay::Directory {
                        id,
                        members,
                        more,
                        next_cursor: if more { next_idx as u64 } else { 0 },
                    },
                );
            }
            ToRelay::Join { id, token, name } => {
                self.join(cx, index, from, peer_key, id, &token, &name)
            }
            ToRelay::Admin {
                id,
                op,
                signer,
                founder,
                sig,
            } => {
                self.maybe_learn_founder(founder.as_deref());
                let hash = &cx.conns[&index].session.hash;
                let Some(signer_pk) = self.trust.admin_key(&signer) else {
                    return cx.error(index, Some(id), "not signed by an admin");
                };
                if !signer_pk.verify(&control::admin_signed(hash, &op), &sig) {
                    return cx.error(index, Some(id), "not signed by an admin");
                }
                if let Some(c) = cx.conns.get_mut(&index) {
                    c.authed = true;
                }
                match control::from_bytes::<AdminOp>(&op) {
                    Ok(op) => self.admin(cx, index, id, op),
                    Err(_) => cx.error(index, Some(id), "unknown operation"),
                }
            }
            ToRelay::RekeyInit { .. } => {}
            ToRelay::Unknown { .. } => {
                if id.is_some() {
                    cx.error(index, id, "unknown request");
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn join(
        &mut self,
        cx: &mut Ctx,
        index: u32,
        from: KeyId,
        peer_key: PublicKey,
        id: u64,
        token: &[u8; 16],
        name: &str,
    ) {
        if self.is_member(&from) {
            return cx.error(index, Some(id), "already a member");
        }
        if let Some(p) = self.pending.get(&from)
            && let Some(cert) = p.approved.clone()
        {
            let Some(founder) = self.trust.founder().map(AdminPublicKey::to_bytes) else {
                return cx.error(index, Some(id), "founder key unavailable");
            };
            let admins = self.lists_since(0);
            if let Some(c) = cx.conns.get_mut(&index) {
                c.authed = true;
            }
            return cx.send(
                index,
                &FromRelay::Welcome {
                    id,
                    cert: cert.0,
                    founder,
                    admins,
                },
            );
        }
        let hash = Invite::token_hash(token);
        let now = now_ms();
        self.invites.retain(|i| i.expires_ms > now);
        let Some(inv) = self.invites.iter().find(|i| i.token_hash == hash).cloned() else {
            return cx.error(index, Some(id), "no such invite (used, or expired)");
        };
        let name = inv.name.clone().unwrap_or_else(|| name.to_string());
        if !valid_name(&name) {
            return cx.error(index, Some(id), format!("invalid name '{name}'"));
        }
        if self
            .members
            .values()
            .any(|c| c.name == name && c.role == inv.role)
            || self
                .pending
                .iter()
                .any(|(k, p)| p.name == name && p.role == inv.role && *k != from)
        {
            return cx.error(index, Some(id), format!("{name} is taken"));
        }
        self.pending.insert(
            from,
            SavedPending {
                key: B64(peer_key.to_bytes()),
                role: inv.role,
                name: name.clone(),
                at_ms: now,
                token_hash: B64(hash.to_vec()),
                approved: None,
            },
        );
        self.dirty = true;
        if let Some(c) = cx.conns.get_mut(&index) {
            c.join = Some(id);
            c.authed = true;
        }
        self.log(
            cx,
            &format!("{name} ({}) asks to join, a {}", from.short(), inv.role),
        );
        cx.send(index, &FromRelay::JoinPending { id });
    }

    fn admin_ok(cx: &mut Ctx, index: u32, id: u64) {
        cx.send(index, &ok(id));
    }

    fn admin(&mut self, cx: &mut Ctx, index: u32, id: u64, op: AdminOp) {
        match op {
            AdminOp::Invite {
                token_hash,
                role,
                name,
                expires_ms,
            } => {
                self.invites.push(InviteInfo {
                    token_hash,
                    role,
                    name,
                    expires_ms,
                });
                self.dirty = true;
                Self::admin_ok(cx, index, id);
            }
            AdminOp::Invites => {
                let now = now_ms();
                self.invites.retain(|i| i.expires_ms > now);
                let invites = self.invites.clone();
                cx.send(
                    index,
                    &FromRelay::AdminOk {
                        id,
                        pending: Vec::new(),
                        invites,
                        certs: Vec::new(),
                        crl: None,
                        admins: Vec::new(),
                        founder: None,
                        more: false,
                        next_cursor: 0,
                    },
                );
            }
            AdminOp::Pending => {
                let mut pending: Vec<Pending> = self
                    .pending
                    .values()
                    .filter(|p| p.approved.is_none())
                    .filter_map(|p| {
                        let key = PublicKey::from_bytes(&p.key.0).ok()?;
                        Some(Pending {
                            key,
                            role: p.role,
                            name: p.name.clone(),
                            at_ms: p.at_ms,
                        })
                    })
                    .collect();
                pending.sort_by_key(|p| p.at_ms);
                cx.send(
                    index,
                    &FromRelay::AdminOk {
                        id,
                        pending,
                        invites: Vec::new(),
                        certs: Vec::new(),
                        crl: None,
                        admins: Vec::new(),
                        founder: None,
                        more: false,
                        next_cursor: 0,
                    },
                );
            }
            AdminOp::Approve { cert } => {
                let cert = match Cert::from_bytes(&cert) {
                    Ok(c) => c,
                    Err(e) => return cx.error(index, Some(id), e.to_string()),
                };
                if let Err(e) = self.trust.check(&cert, now_ms()) {
                    return cx.error(index, Some(id), e.to_string());
                }
                let key = cert.key_id();
                let Some(p) = self.pending.get_mut(&key) else {
                    return cx.error(index, Some(id), "no such request");
                };
                if p.role != cert.role || p.name != cert.name {
                    return cx.error(index, Some(id), "not the request's role and name");
                }
                let hash = p.token_hash.clone();
                p.approved = Some(B64(cert.to_bytes()));
                self.invites.retain(|i| hash.0 != i.token_hash);
                self.log(cx, &format!("{} {} approved", cert.role, cert.name));
                self.members.insert(key, cert.clone());
                self.dirty = true;
                let waiting: Vec<(u32, u64)> = cx
                    .conns
                    .iter()
                    .filter(|(_, c)| c.group == self.id && c.session.peer == key)
                    .filter_map(|(i, c)| c.join.map(|j| (*i, j)))
                    .collect();
                let admins = self.lists_since(0);
                if let Some(founder) = self.trust.founder().map(AdminPublicKey::to_bytes) {
                    for (i, j) in waiting {
                        cx.send(
                            i,
                            &FromRelay::Welcome {
                                id: j,
                                cert: cert.to_bytes(),
                                founder: founder.clone(),
                                admins: admins.clone(),
                            },
                        );
                    }
                }
                Self::admin_ok(cx, index, id);
            }
            AdminOp::Deny { key } => {
                self.pending.remove(&key);
                self.dirty = true;
                Self::admin_ok(cx, index, id);
            }
            AdminOp::Revoke { crl } => {
                let crl = match Crl::from_bytes(&crl, &self.id) {
                    Ok(c) => c,
                    Err(e) => return cx.error(index, Some(id), e.to_string()),
                };
                match self.trust.set_crl(crl.clone()) {
                    Ok(true) => {}
                    Ok(false) => {
                        return cx.error(index, Some(id), "not newer than the current list");
                    }
                    Err(e) => return cx.error(index, Some(id), e.to_string()),
                }
                let text = crl.to_bytes();
                for k in &crl.revoked {
                    self.members.remove(k);
                    self.pending.remove(k);
                    if let Some(o) = self.online.remove(k) {
                        cx.send(o.index, &FromRelay::Crl { crl: text.clone() });
                        if let Some(c) = cx.conns.get_mut(&o.index) {
                            c.member = None;
                            c.session.close("revoked");
                        }
                    }
                }
                self.dirty = true;
                for o in self.online.values() {
                    cx.send(o.index, &FromRelay::Crl { crl: text.clone() });
                }
                Self::admin_ok(cx, index, id);
            }
            AdminOp::Remove { key } => {
                self.members.remove(&key);
                if let Some(o) = self.online.remove(&key)
                    && let Some(c) = cx.conns.get_mut(&o.index)
                {
                    c.member = None;
                    c.session.close("removed");
                }
                self.dirty = true;
                Self::admin_ok(cx, index, id);
            }
            AdminOp::State { cursor } => {
                let mut all_certs: Vec<&Cert> = self.members.values().collect();
                all_certs.sort_by_key(|c| c.key_id());
                let start = (cursor as usize).min(all_certs.len());
                let (founder, crl, admins) = if cursor == 0 {
                    (
                        self.trust.founder().map(AdminPublicKey::to_bytes),
                        self.trust.crl().map(Crl::to_bytes),
                        self.lists_since(0),
                    )
                } else {
                    (None, None, Vec::new())
                };
                let mut budget: usize = founder.as_ref().map_or(0, Vec::len)
                    + crl.as_ref().map_or(0, Vec::len)
                    + admins.iter().map(Vec::len).sum::<usize>();
                let mut certs = Vec::new();
                let mut next_idx = start;
                for (offset, c) in all_certs[start..].iter().enumerate() {
                    let b = c.to_bytes();
                    if !certs.is_empty() && budget + b.len() + 16 > PAGE_BUDGET {
                        next_idx = start + offset;
                        break;
                    }
                    budget += b.len() + 16;
                    certs.push(b);
                    next_idx = start + offset + 1;
                }
                let more = next_idx < all_certs.len();
                cx.send(
                    index,
                    &FromRelay::AdminOk {
                        id,
                        pending: Vec::new(),
                        invites: Vec::new(),
                        certs,
                        crl,
                        admins,
                        founder,
                        more,
                        next_cursor: if more { next_idx as u64 } else { 0 },
                    },
                );
            }
            AdminOp::Admins { list, certs, crl } => {
                self.new_admins(cx, index, id, &list, &certs, crl.as_deref())
            }
        }
    }

    fn new_admins(
        &mut self,
        cx: &mut Ctx,
        index: u32,
        id: u64,
        list: &[u8],
        certs: &[Vec<u8>],
        crl: Option<&[u8]>,
    ) {
        let mut trust = self.trust.clone();
        let list = match Admins::from_bytes(list, &self.id).and_then(|a| trust.extend(a)) {
            Ok(true) => trust.since(self.trust.admins_seq()).to_vec(),
            Ok(false) => return cx.error(index, Some(id), "that admin list is known"),
            Err(e) => return cx.error(index, Some(id), e.to_string()),
        };
        if let Some(crl) = crl {
            let crl = match Crl::from_bytes(crl, &self.id) {
                Ok(c) => c,
                Err(e) => return cx.error(index, Some(id), e.to_string()),
            };
            if crl.revoked != trust.crl().map(|c| c.revoked.clone()).unwrap_or_default() {
                return cx.error(index, Some(id), "a revocation list signed again must be the same");
            }
            if let Err(e) = trust.set_crl(crl) {
                return cx.error(index, Some(id), e.to_string());
            }
        }
        if trust.crl().is_some_and(|c| !trust.is_admin(&c.signer)) {
            return cx.error(
                index,
                Some(id),
                "the revocation list's signer goes: sign it again with the list",
            );
        }
        let mut renewed = Vec::new();
        for b in certs {
            let c = match Cert::from_bytes(b) {
                Ok(c) => c,
                Err(e) => return cx.error(index, Some(id), e.to_string()),
            };
            if let Err(e) = trust.check(&c, now_ms()) {
                return cx.error(index, Some(id), e.to_string());
            }
            let Some(old) = self.members.get(&c.key_id()) else {
                return cx.error(index, Some(id), format!("{}: not one known here", c.name));
            };
            if old.role != c.role || old.name != c.name {
                return cx.error(index, Some(id), format!("{}: not the same role and name", c.name));
            }
            renewed.push(c);
        }
        self.trust = trust;
        self.dirty = true;
        self.log(
            cx,
            &format!(
                "admin list {}: {} admins, {} certificates signed again",
                self.trust.admins_seq(),
                self.trust.admins().len(),
                renewed.len()
            ),
        );
        let lists: Vec<Vec<u8>> = list.iter().map(Admins::to_bytes).collect();
        let crl = crl.map(<[u8]>::to_vec);
        for o in self.online.values() {
            cx.send(
                o.index,
                &FromRelay::Admins {
                    lists: lists.clone(),
                },
            );
            if let Some(crl) = &crl {
                cx.send(o.index, &FromRelay::Crl { crl: crl.clone() });
            }
        }
        for c in renewed {
            let k = c.key_id();
            let bytes = c.to_bytes();
            self.members.insert(k, c);
            if let Some(o) = self.online.get(&k) {
                cx.send(o.index, &FromRelay::Cert { cert: bytes });
            }
            self.push_member(cx, k);
        }
        self.drop_refused(cx);
        Self::admin_ok(cx, index, id);
    }
}

fn ok(id: u64) -> FromRelay {
    FromRelay::AdminOk {
        id,
        pending: Vec::new(),
        invites: Vec::new(),
        certs: Vec::new(),
        crl: None,
        admins: Vec::new(),
        founder: None,
        more: false,
        next_cursor: 0,
    }
}

struct Server {
    keys: RelayKeys,
    groups: HashMap<CollectiveId, Group>,
    hints: HashMap<(Suite, Hint), CollectiveId>,
    commands: Arc<Mutex<Vec<Command>>>,
    poll: Poll,
    udp: Vec<UdpSocket>,
    tcp: Vec<TcpListener>,
    tcp_conns: HashMap<Token, TcpConn>,
    tcp_by_addr: HashMap<SocketAddr, Token>,
    next_token: usize,
    pending_hs: HashMap<u32, PendingHandshake>,
    conns: HashMap<u32, Conn>,
    /// wire `receiver` index -> permanent conn id in `conns`
    index_to_conn: HashMap<u32, u32>,
    seen_inits: HashMap<[u8; 32], Instant>,
    reassembler: Reassembler,
    cookies: CookieSecret,
    rng: Random,
    state: Option<PathBuf>,
    log: Option<Log>,
    out: VecDeque<(PathAddr, Vec<u8>)>,
    next_recheck: Instant,
}

impl Server {
    fn new(
        config: Config,
        poll: Poll,
        mut udp: Vec<UdpSocket>,
        mut tcp: Vec<TcpListener>,
        commands: Arc<Mutex<Vec<Command>>>,
    ) -> Result<Server> {
        for (i, u) in udp.iter_mut().enumerate() {
            poll.registry()
                .register(u, if i == 0 { UDP4 } else { UDP6 }, Interest::READABLE)?;
        }
        for (i, t) in tcp.iter_mut().enumerate() {
            poll.registry()
                .register(t, if i == 0 { TCP4 } else { TCP6 }, Interest::READABLE)?;
        }
        let now = Instant::now();
        let mut rng = Random::new(random());
        let cookies = CookieSecret::new(now, &mut rng);
        let mut s = Server {
            keys: config.keys,
            groups: HashMap::new(),
            hints: HashMap::new(),
            commands,
            poll,
            udp,
            tcp,
            tcp_conns: HashMap::new(),
            tcp_by_addr: HashMap::new(),
            next_token: FIRST_CONN,
            pending_hs: HashMap::new(),
            conns: HashMap::new(),
            index_to_conn: HashMap::new(),
            seen_inits: HashMap::new(),
            reassembler: Reassembler::new(),
            cookies,
            rng,
            state: config.state,
            log: config.log,
            out: VecDeque::new(),
            next_recheck: now + RECHECK_EVERY,
        };
        for c in config.collectives {
            s.serve(c)?;
        }
        Ok(s)
    }

    fn log(&self, m: &str) {
        if let Some(l) = &self.log {
            l(m);
        }
    }

    fn alloc_index(&mut self) -> u32 {
        loop {
            let idx = self.rng.u32();
            if idx != 0
                && !self.conns.contains_key(&idx)
                && !self.index_to_conn.contains_key(&idx)
                && !self.pending_hs.contains_key(&idx)
            {
                return idx;
            }
        }
    }

    fn serve(&mut self, id: CollectiveId) -> Result<()> {
        if self.groups.contains_key(&id) {
            return Ok(());
        }
        let g = Group::load(id, self.state.as_deref())?;
        let new_hints: Vec<(Suite, Hint)> = self
            .keys
            .suites()
            .map(|(suite, key)| (suite, noise::relay_hint(&key.id, &id)))
            .collect();
        for &(suite, hint) in &new_hints {
            if let Some(&other) = self.hints.get(&(suite, hint))
                && other != id
            {
                return Err(Error::Config(format!("{id}: the same hint as {other}")));
            }
        }
        for k in new_hints {
            self.hints.insert(k, id);
        }
        self.log(&format!("serving collective {id}"));
        self.groups.insert(id, g);
        Ok(())
    }

    fn unserve(&mut self, id: CollectiveId) {
        let Some(mut g) = self.groups.remove(&id) else {
            return;
        };
        self.hints.retain(|_, v| *v != id);
        self.pending_hs.retain(|_, p| p.group != id);
        for c in self.conns.values_mut().filter(|c| c.group == id) {
            c.member = None;
            c.session.close("collective not served");
        }
        g.dirty = true;
        g.save(&Ctx {
            conns: &mut self.conns,
            log: &self.log,
        });
        self.log(&format!("not serving collective {id}"));
    }

    fn commands(&mut self) {
        let commands = std::mem::take(&mut *self.commands.lock().unwrap());
        for c in commands {
            match c {
                Command::Serve(id) => {
                    if let Err(e) = self.serve(id) {
                        self.log(&format!("serving {id}: {e}"));
                    }
                }
                Command::Unserve(id) => self.unserve(id),
            }
        }
    }

    fn save(&mut self) {
        let cx = Ctx {
            conns: &mut self.conns,
            log: &self.log,
        };
        for g in self.groups.values_mut() {
            g.save(&cx);
        }
    }

    fn run(&mut self, stop: &AtomicBool) {
        let mut events = Events::with_capacity(1024);
        let mut buf = vec![0u8; 65536];
        while !stop.load(Ordering::SeqCst) {
            let now = Instant::now();
            let next = self
                .conns
                .values()
                .filter_map(|c| c.session.timeout())
                .min()
                .unwrap_or(now + Duration::from_secs(1))
                .min(now + Duration::from_secs(1));
            if let Err(e) = self
                .poll
                .poll(&mut events, Some(next.saturating_duration_since(now)))
                && e.kind() != ErrorKind::Interrupted
            {
                self.log(&format!("poll: {e}"));
                return;
            }
            let now = Instant::now();
            self.commands();
            for ev in events.iter() {
                match ev.token() {
                    WAKER => {}
                    UDP4 | UDP6 => {
                        let i = if ev.token() == UDP4 { 0 } else { 1 };
                        loop {
                            match self.udp[i].recv_from(&mut buf) {
                                Ok((n, from)) => {
                                    let p = buf[..n].to_vec();
                                    self.packet(now, PathAddr::Udp(canonical(from)), &p);
                                }
                                Err(e) if collective_node::netif::is_transient(&e) => {}
                                Err(_) => break,
                            }
                        }
                    }
                    TCP4 | TCP6 => {
                        let i = if ev.token() == TCP4 { 0 } else { 1 };
                        while let Ok((s, addr)) = self.tcp[i].accept() {
                            self.add_tcp(s, canonical(addr), now);
                        }
                    }
                    t => self.tcp_event(t, now, ev.is_readable()),
                }
            }
            self.tick(now);
            self.transmit(now);
            self.save();
        }
        for c in self.conns.values_mut() {
            c.session.close("relay stopping");
        }
        self.transmit(Instant::now());
        for g in self.groups.values_mut() {
            g.dirty = true;
        }
        self.save();
    }

    fn add_tcp(&mut self, mut stream: TcpStream, addr: SocketAddr, now: Instant) {
        if self.tcp_conns.len() >= MAX_TCP_CONNS {
            return;
        }
        let token = Token(self.next_token);
        self.next_token += 1;
        if self
            .poll
            .registry()
            .register(&mut stream, token, Interest::READABLE | Interest::WRITABLE)
            .is_err()
        {
            return;
        }
        let _ = stream.set_nodelay(true);
        if let Some(old) = self.tcp_by_addr.insert(addr, token)
            && let Some(mut c) = self.tcp_conns.remove(&old)
        {
            let _ = self.poll.registry().deregister(&mut c.stream);
        }
        self.tcp_conns.insert(
            token,
            TcpConn {
                stream,
                addr,
                framing: TcpFraming::Detect,
                rbuf: Vec::new(),
                wbuf: VecDeque::new(),
                last: now,
            },
        );
    }

    fn tcp_event(&mut self, t: Token, now: Instant, readable: bool) {
        let mut dead = false;
        let mut packets = Vec::new();
        let addr;
        {
            let Some(c) = self.tcp_conns.get_mut(&t) else {
                return;
            };
            addr = c.addr;
            if readable {
                let mut tmp = [0u8; 16384];
                loop {
                    match c.stream.read(&mut tmp) {
                        Ok(0) => {
                            dead = true;
                            break;
                        }
                        Ok(n) => {
                            if c.rbuf.len() + n > MAX_TCP_RBUF {
                                dead = true;
                                break;
                            }
                            c.rbuf.extend_from_slice(&tmp[..n]);
                            c.last = now;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => {}
                        Err(_) => {
                            dead = true;
                            break;
                        }
                    }
                }
                // Auto-detect HTTP/1.1 Upgrade vs raw binary framing on the first bytes.
                // Raw u16-BE packet lengths are <= MAX_RELAY_PACKET (1400, high byte <= 0x05),
                // so ASCII "GET " (0x47...) is unambiguously an HTTP/1.1 upgrade request.
                if !dead && c.framing == TcpFraming::Detect {
                    if c.rbuf.len() >= 4 {
                        if c.rbuf.starts_with(b"GET ") {
                            c.framing = TcpFraming::HttpUpgrade;
                        } else {
                            c.framing = TcpFraming::Raw;
                        }
                    } else if !c.rbuf.is_empty() && !b"GET ".starts_with(&c.rbuf) {
                        c.framing = TcpFraming::Raw;
                    }
                }
                if !dead && c.framing == TcpFraming::HttpUpgrade {
                    if let Some(end) = find_header_end(&c.rbuf) {
                        let ok = valid_http_upgrade(&c.rbuf[..end]);
                        c.rbuf.drain(..end + 4);
                        if ok {
                            c.wbuf.extend(
                                b"HTTP/1.1 101 Switching Protocols\r\n\
                                  Upgrade: collective\r\n\
                                  Connection: Upgrade\r\n\r\n",
                            );
                            c.framing = TcpFraming::Raw;
                        } else {
                            c.wbuf.extend(
                                b"HTTP/1.1 426 Upgrade Required\r\n\
                                  Upgrade: collective\r\n\
                                  Connection: close\r\n\
                                  Content-Length: 0\r\n\r\n",
                            );
                            let _ = flush_tcp(c);
                            dead = true;
                        }
                    } else if c.rbuf.len() > 8192 {
                        dead = true;
                    }
                }
                while !dead && c.framing == TcpFraming::Raw && c.rbuf.len() >= 2 {
                    let len = u16::from_be_bytes([c.rbuf[0], c.rbuf[1]]) as usize;
                    if len > MAX_RELAY_PACKET {
                        dead = true;
                        break;
                    }
                    if c.rbuf.len() < 2 + len {
                        break;
                    }
                    packets.push(c.rbuf[2..2 + len].to_vec());
                    c.rbuf.drain(..2 + len);
                }
            }
            if !dead && flush_tcp(c).is_err() {
                dead = true;
            }
        }
        for p in packets {
            self.packet(now, PathAddr::Tcp(addr), &p);
        }
        if dead {
            self.remove_tcp(t);
        }
    }

    fn remove_tcp(&mut self, t: Token) {
        if let Some(mut c) = self.tcp_conns.remove(&t) {
            let _ = self.poll.registry().deregister(&mut c.stream);
            if self.tcp_by_addr.get(&c.addr) == Some(&t) {
                self.tcp_by_addr.remove(&c.addr);
            }
            let path = PathAddr::Tcp(c.addr);
            for conn in self.conns.values_mut() {
                if conn.session.path == path {
                    conn.session.close("connection lost");
                }
            }
        }
    }

    fn packet(&mut self, now: Instant, from: PathAddr, data: &[u8]) {
        match wire::parse_packet(data) {
            Some(Packet::RelayInit {
                suite,
                sender,
                hint,
                cookie,
                frag_idx,
                frag_cnt,
                payload,
            }) => self.on_init(now, from, suite, sender, hint, cookie, frag_idx, frag_cnt, payload),
            Some(Packet::Resp {
                suite,
                sender,
                receiver,
                step: 3,
                frag_idx,
                frag_cnt,
                payload,
            }) => self.on_msg3(now, from, suite, sender, receiver, frag_idx, frag_cnt, payload),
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
                if let Some(c) = self.conns.get_mut(&conn_id) {
                    c.session
                        .handle(now, from, receiver, counter, header, ciphertext);
                    self.after(now, conn_id);
                }
            }
            Some(Packet::Probe { nonce }) => {
                if let PathAddr::Udp(a) = from {
                    self.out.push_back((from, wire::probe_reply(nonce, a)));
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_init(
        &mut self,
        now: Instant,
        from: PathAddr,
        suite: Suite,
        sender: u32,
        hint: Hint,
        cookie: [u8; 16],
        frag_idx: u8,
        frag_cnt: u8,
        payload: &[u8],
    ) {
        let Some(&group_id) = self.hints.get(&(suite, hint)) else {
            return;
        };
        let Some(me) = self.keys.for_suite(suite).cloned() else {
            return;
        };
        // Stateless cookie gate over UDP for multi-fragment (PQ) inits or under load
        if matches!(from, PathAddr::Udp(_))
            && (frag_cnt > 1 || self.pending_hs.len() >= COOKIE_THRESHOLD)
            && !self.cookies.verify(from, sender, &cookie)
        {
            if frag_idx == 0
                && let Some(c) = self.cookies.make(from, sender)
            {
                self.out.push_back((from, wire::cookie_packet(sender, c)));
            }
            return;
        }
        if self.conns.len() >= MAX_SESSIONS || self.pending_hs.len() >= MAX_PENDING_HS {
            return;
        }
        let Some(msg1) = self.reassembler.push(
            now,
            FragKey {
                from,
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
        let dedup = noise::msg1_dedup_key(&msg1);
        if self.seen_inits.contains_key(&dedup) {
            return;
        }
        let prologue = noise::prologue(Kind::Relay, suite, &group_id);
        let Some((msg2, resp)) = RelayResponder::accept(&me, &prologue, &msg1, self.rng.bytes())
        else {
            return;
        };
        if self.seen_inits.len() < MAX_SEEN_INITS {
            self.seen_inits.insert(dedup, now);
        }
        let index = self.alloc_index();
        for pkt in wire::resp_packets(suite, index, sender, 2, &msg2) {
            self.out.push_back((from, pkt));
        }
        self.pending_hs.insert(
            index,
            PendingHandshake {
                resp,
                suite,
                group: group_id,
                remote_index: sender,
                from,
                started: now,
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn on_msg3(
        &mut self,
        now: Instant,
        from: PathAddr,
        suite: Suite,
        sender: u32,
        receiver: u32,
        frag_idx: u8,
        frag_cnt: u8,
        payload: &[u8],
    ) {
        let Some(p) = self.pending_hs.get(&receiver) else {
            return;
        };
        if p.suite != suite || p.remote_index != sender || p.from != from {
            return;
        }
        let Some(msg3) = self.reassembler.push(
            now,
            FragKey {
                from,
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
        let Some(mut p) = self.pending_hs.remove(&receiver) else {
            return;
        };
        let Some(done) = p.resp.handle_msg3(&msg3) else {
            return;
        };
        let Some(g) = self.groups.get(&p.group) else {
            return;
        };
        let peer_id = done.peer.id();
        if g.trust.revoked(&peer_id) {
            return;
        }
        if let Some(msg4) = done.msg4 {
            for pkt in wire::resp_packets(suite, receiver, p.remote_index, 4, &msg4) {
                self.out.push_back((from, pkt));
            }
        }
        let session = Session::new(
            peer_id,
            false,
            receiver,
            p.remote_index,
            done.keys,
            from,
            MAX_RELAY_PACKET,
            false,
            now,
            self.rng.fork(),
        );
        self.index_to_conn.insert(receiver, receiver);
        self.conns.insert(
            receiver,
            Conn {
                session,
                ctrl_out: ControlQueue::default(),
                decoder: Decoder::default(),
                group: p.group,
                peer_key: done.peer,
                member: None,
                join: None,
                authed: false,
            },
        );
    }

    fn on_rekey_init(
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
        let Some((group, peer_key, prev_hash)) = self.conns.get(&conn_id).and_then(|c| {
            if !c.authed
                || c.session.initiator
                || epoch != c.session.key_epoch() + 1
                || !c.session.can_rekey()
            {
                return None;
            }
            Some((c.group, c.peer_key.clone(), c.session.rekey_hash().to_vec()))
        }) else {
            return;
        };
        let suite = peer_key.suite();
        let Some(me) = self.keys.for_suite(suite).cloned() else {
            return;
        };
        let prologue = noise::rekey_prologue(Kind::Relay, suite, &group, &prev_hash, epoch);
        let Some((claimed_pk, msg2, keys)) =
            noise::peer_respond(&me, &prologue, msg, self.rng.bytes())
        else {
            return;
        };
        if claimed_pk != peer_key {
            return;
        }
        let new_local = self.alloc_index();
        self.index_to_conn.insert(new_local, conn_id);
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.session
                .stage_rekey(epoch, new_local, remote_index, keys, now);
            for r in c.session.take_retired_indices() {
                self.index_to_conn.remove(&r);
            }
        }
        let mut cx = Ctx {
            conns: &mut self.conns,
            log: &self.log,
        };
        cx.send(
            conn_id,
            &FromRelay::RekeyResp {
                epoch,
                index: new_local,
                msg: msg2,
            },
        );
    }

    fn after(&mut self, now: Instant, index: u32) {
        let Some(c) = self.conns.get_mut(&index) else {
            return;
        };
        let retired = c.session.take_retired_indices();
        if !c.ctrl_out.flush(&mut c.session, now) {
            c.session.close("control stream closed");
        }
        let mut events = Vec::new();
        while let Some(e) = c.session.poll_event() {
            events.push(e);
        }
        let mut buf = vec![0; 65536];
        loop {
            match c.session.read(CONTROL, &mut buf, now) {
                StreamRead::Data(n) => c.decoder.push(&buf[..n]),
                StreamRead::Blocked => break,
                _ => {
                    c.session.close("control stream closed");
                    break;
                }
            }
        }
        let from = c.session.peer;
        let peer_key = c.peer_key.clone();
        let member = c.member;
        let group_id = c.group;
        for r in retired {
            self.index_to_conn.remove(&r);
        }
        for e in events {
            match e {
                Event::Datagram(d) => {
                    if let Some(me) = member
                        && d.len() > 33
                        && d[0] == FORWARD_TO
                    {
                        let to = KeyId(d[1..33].try_into().unwrap());
                        let Some(g) = self.groups.get(&group_id) else {
                            continue;
                        };
                        if !g.is_member(&me)
                            || !g.is_member(&to)
                            || g.role(&me).is_none()
                            || g.role(&me) == g.role(&to)
                        {
                            continue;
                        }
                        if let Some(o) = g.online.get(&to)
                            && let Some(dst) = self.conns.get_mut(&o.index)
                        {
                            let mut f = Vec::with_capacity(d.len());
                            f.push(FORWARDED_FROM);
                            f.extend_from_slice(&me.0);
                            f.extend_from_slice(&d[33..]);
                            dst.session.send_datagram(f);
                        }
                    }
                }
                Event::StreamOpened(id) => {
                    if let Some(c) = self.conns.get_mut(&index) {
                        c.session.stop(id, 1);
                    }
                }
                _ => {}
            }
        }
        while let Some(c) = self.conns.get_mut(&index) {
            match c.decoder.pop::<ToRelay>() {
                Ok(Some(ToRelay::RekeyInit {
                    epoch,
                    index: remote_index,
                    msg,
                })) => {
                    self.on_rekey_init(now, index, epoch, remote_index, &msg);
                }
                Ok(Some(m)) => {
                    let mut cx = Ctx {
                        conns: &mut self.conns,
                        log: &self.log,
                    };
                    match self.groups.get_mut(&group_id) {
                        Some(g) => g.message(&mut cx, index, from, peer_key.clone(), m),
                        None => break,
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    c.session.close(&e);
                    break;
                }
            }
        }
        if self
            .conns
            .get(&index)
            .is_some_and(|c| c.session.is_closed())
        {
            self.gone(index);
        }
    }

    fn gone(&mut self, index: u32) {
        let Some(c) = self.conns.remove(&index) else {
            return;
        };
        self.index_to_conn.remove(&index);
        for idx in c.session.local_indices() {
            self.index_to_conn.remove(&idx);
        }
        if let Some(k) = c.member
            && let Some(g) = self.groups.get_mut(&c.group)
        {
            let mut cx = Ctx {
                conns: &mut self.conns,
                log: &self.log,
            };
            g.gone(&mut cx, index, k);
        }
    }

    fn tick(&mut self, now: Instant) {
        self.cookies.maybe_rotate(now, &mut self.rng);
        self.reassembler.prune(now);
        self.seen_inits
            .retain(|_, t| now.saturating_duration_since(*t) < Duration::from_secs(10));
        self.pending_hs
            .retain(|_, p| now.saturating_duration_since(p.started) < UNCONFIRMED);

        let idle_tcp: Vec<Token> = self
            .tcp_conns
            .iter()
            .filter(|(_, c)| now.saturating_duration_since(c.last) >= TCP_IDLE)
            .map(|(t, _)| *t)
            .collect();
        for t in idle_tcp {
            self.remove_tcp(t);
        }

        if self.next_recheck <= now {
            self.next_recheck = now + RECHECK_EVERY;
            let mut cx = Ctx {
                conns: &mut self.conns,
                log: &self.log,
            };
            for g in self.groups.values_mut() {
                g.drop_refused(&mut cx);
            }
        }

        let idxs: Vec<u32> = self.conns.keys().copied().collect();
        for i in idxs {
            if let Some(c) = self.conns.get_mut(&i) {
                c.session.tick(now);
                if !c.session.confirmed
                    && now.saturating_duration_since(c.session.started) >= UNCONFIRMED
                {
                    c.session.close("unconfirmed");
                } else if !c.authed
                    && now.saturating_duration_since(c.session.started) >= UNAUTH_TIMEOUT
                {
                    c.session.close("unauthenticated");
                }
            }
            self.after(now, i);
        }
    }

    fn transmit(&mut self, now: Instant) {
        let idxs: Vec<u32> = self.conns.keys().copied().collect();
        for i in idxs {
            let Some(c) = self.conns.get_mut(&i) else {
                continue;
            };
            let _ = c.ctrl_out.flush(&mut c.session, now);
            while let Some(p) = c.session.poll_transmit(now) {
                self.out.push_back(p);
            }
            if c.session.is_closed() {
                self.gone(i);
            }
        }
        while let Some((to, data)) = self.out.pop_front() {
            match to {
                PathAddr::Udp(a) => {
                    if let Some(u) = self
                        .udp
                        .iter()
                        .find(|u| u.local_addr().is_ok_and(|l| l.is_ipv4() == a.is_ipv4()))
                    {
                        let _ = u.send_to(&data, a);
                    }
                }
                PathAddr::Tcp(a) => {
                    let Some(&t) = self.tcp_by_addr.get(&a) else {
                        continue;
                    };
                    let c = self.tcp_conns.get_mut(&t).unwrap();
                    if c.wbuf.len() + data.len() + 2 > TCP_WBUF {
                        continue;
                    }
                    c.wbuf.extend(&(data.len() as u16).to_be_bytes());
                    c.wbuf.extend(&data);
                    c.last = now;
                    let _ = flush_tcp(c);
                }
                PathAddr::Relay => {}
            }
        }
    }
}

fn flush_tcp(c: &mut TcpConn) -> io::Result<()> {
    while !c.wbuf.is_empty() {
        let (a, _) = c.wbuf.as_slices();
        match c.stream.write(a) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => {
                c.wbuf.drain(..n);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn valid_http_upgrade(head: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(head) else {
        return false;
    };
    let mut lines = text.split("\r\n");
    let Some(req_line) = lines.next() else {
        return false;
    };
    if !req_line.starts_with("GET ") || !req_line.ends_with(" HTTP/1.1") {
        return false;
    }
    let (mut has_upgrade, mut has_conn) = (false, false);
    for l in lines {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        if k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("collective") {
            has_upgrade = true;
        } else if k.eq_ignore_ascii_case("connection")
            && v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        {
            has_conn = true;
        }
    }
    has_upgrade && has_conn
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_upgrade_validation() {
        let ok = b"GET /collective HTTP/1.1\r\nHost: relay.example:443\r\nConnection: keep-alive, Upgrade\r\nUpgrade: collective";
        assert!(valid_http_upgrade(ok));
        let bad_proto = b"GET /collective HTTP/1.1\r\nHost: relay.example\r\nConnection: Upgrade\r\nUpgrade: websocket";
        assert!(!valid_http_upgrade(bad_proto));
        let plain = b"GET / HTTP/1.1\r\nHost: relay.example";
        assert!(!valid_http_upgrade(plain));
    }
}
