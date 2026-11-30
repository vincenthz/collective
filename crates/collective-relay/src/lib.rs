//! The relay of one or more collectives: for each, the directory of its
//! services, the keeper of its admin chain and revocation list, the place
//! where invites are redeemed, and the last-resort forwarder of packets
//! between its clients and services; for anyone, the oracle that tells a
//! member its public address. It only ever sees the members' ciphertext,
//! and keeps the collectives apart: a session is with one, and sees and
//! reaches only its members. See PROTOCOL.md, "The relay".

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
use collective::random::Random;
use collective_node::os::{now_ms, random};
use collective::codec::canonical;
use collective::control::{
    self, AdminOp, Decoder, Endpoint, FromRelay, InviteInfo, Member, Pending, ToRelay,
};
use collective::keys::{CollectiveId, Identity, PublicKey, valid_name};
use collective::noise::{self, Kind};
use collective::session::{CONTROL, Event, Session};
use collective::stream::Read as StreamRead;
use collective::wire::{self, MAX_RELAY_PACKET, Packet, PathAddr};
use collective::{Error, Result};
use mio::net::{TcpListener, TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Token, Waker};
use serde::{Deserialize, Serialize};

pub const DEFAULT_PORT: u16 = 7700;
const MAX_SESSIONS: usize = 10_000;
const UNCONFIRMED: Duration = Duration::from_secs(10);
const TCP_WBUF: usize = 4 << 20;
const MAX_ENDPOINTS: usize = 32;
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

pub struct Config {
    pub key: Identity,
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
    key: PublicKey,
    role: Role,
    name: String,
    at_ms: u64,
    token_hash: B64,
    /// once approved: the certificate
    #[serde(default)]
    approved: Option<B64>,
}

struct Conn {
    session: Session,
    decoder: Decoder,
    /// the collective of the session
    group: Hint,
    /// registered as this member
    member: Option<PublicKey>,
    /// the id of its join request
    join: Option<u64>,
}

struct TcpConn {
    stream: TcpStream,
    addr: SocketAddr,
    rbuf: Vec<u8>,
    wbuf: VecDeque<u8>,
}

struct Online {
    index: u32,
    endpoints: Vec<Endpoint>,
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
    key: PublicKey,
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
        let commands = Arc::new(Mutex::new(Vec::new()));
        let mut server = Server::new(config, poll, udp, tcp, commands.clone())?;
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let key = server.me.public;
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
            key,
        })
    }

    /// Where it listens (UDP and TCP)
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    pub fn key(&self) -> PublicKey {
        self.key
    }

    /// Serves `collective` too (its state comes back if it was served
    /// before)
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
    // a restart while connections are in TIME_WAIT; on Windows it would let
    // another socket take the port, and isn't needed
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

/// What a collective's handling needs of the server: the sessions (to
/// answer on them) and the log
struct Ctx<'a> {
    conns: &'a mut HashMap<u32, Conn>,
    log: &'a Option<Log>,
}

impl Ctx<'_> {
    fn send(&mut self, index: u32, m: &FromRelay) {
        if let Some(c) = self.conns.get_mut(&index) {
            let _ = c
                .session
                .write(CONTROL, &control::encode(m), Instant::now());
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

/// A collective served
struct Group {
    id: CollectiveId,
    hint: Hint,
    prologue: Vec<u8>,
    /// its file
    path: Option<PathBuf>,
    /// every client and service, registered once or let in
    members: HashMap<PublicKey, Cert>,
    online: HashMap<PublicKey, Online>,
    trust: Trust,
    invites: Vec<InviteInfo>,
    pending: HashMap<PublicKey, SavedPending>,
    dirty: bool,
}

impl Group {
    fn load(relay: &PublicKey, id: CollectiveId, dir: Option<&Path>) -> Result<Group> {
        let mut g = Group {
            id,
            hint: noise::relay_hint(relay, &id),
            prologue: noise::prologue(Kind::Relay, &id),
            path: dir.map(|d| state_file(d, &id)),
            members: HashMap::new(),
            online: HashMap::new(),
            trust: Trust::new(id),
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
        g.trust.load_chain(&saved.admins);
        if let Some(crl) = saved.crl.and_then(|c| Crl::from_bytes(&c.0, &g.id).ok()) {
            let _ = g.trust.set_crl(crl);
        }
        for c in saved.members {
            if let Ok(cert) = Cert::from_bytes(&c.0)
                && g.trust.check(&cert, now_ms()).is_ok()
            {
                g.members.insert(cert.key, cert);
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
        g.pending = saved.pending.into_iter().map(|p| (p.key, p)).collect();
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

    /// For the log
    fn label(&self) -> String {
        self.id.short()
    }

    fn log(&self, cx: &Ctx, m: &str) {
        cx.log(&format!("[{}] {m}", self.label()));
    }

    /// The session `index` of member `k` ended
    fn gone(&mut self, cx: &mut Ctx, index: u32, k: PublicKey) {
        if self.online.get(&k).is_some_and(|o| o.index == index) {
            self.online.remove(&k);
            self.push_member(cx, k);
        }
    }

    /// A service's entry (clients aren't in the directory)
    fn directory_entry(&self, k: &PublicKey) -> Option<Member> {
        let cert = self.members.get(k)?;
        if cert.role != Role::Service || self.trust.check(cert, now_ms()).is_err() {
            return None;
        }
        let o = self.online.get(k);
        Some(Member {
            cert: cert.to_bytes(),
            online: o.is_some(),
            endpoints: o.map(|o| o.endpoints.clone()).unwrap_or_default(),
        })
    }

    /// Tells every registered member that `k` changed
    fn push_member(&mut self, cx: &mut Ctx, k: PublicKey) {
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

    fn is_member(&self, k: &PublicKey) -> bool {
        self.members
            .get(k)
            .is_some_and(|c| self.trust.check(c, now_ms()).is_ok())
    }

    fn role(&self, k: &PublicKey) -> Option<Role> {
        self.members.get(k).map(|c| c.role)
    }

    /// The admin lists, for one that knows up to `seq`
    fn lists_since(&self, seq: u64) -> Vec<Vec<u8>> {
        self.trust.since(seq).iter().map(Admins::to_bytes).collect()
    }

    /// Closes the sessions of the members the trust refuses now (their
    /// certificate's signer is no admin)
    fn drop_refused(&mut self, cx: &mut Ctx) {
        let refused: Vec<PublicKey> = self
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

    fn message(&mut self, cx: &mut Ctx, index: u32, from: PublicKey, m: ToRelay) {
        let id = m.id();
        match m {
            ToRelay::Register {
                id,
                cert,
                admins,
                endpoints,
            } => {
                let shown = match Cert::from_bytes(&cert) {
                    Ok(c) if c.key == from && c.collective == self.id => c,
                    _ => return cx.error(index, Some(id), "not a certificate for this key"),
                };
                // the one held here, if it was signed again since
                let held = self
                    .members
                    .get(&from)
                    .filter(|c| {
                        c.role == shown.role
                            && c.issued_ms > shown.issued_ms
                            && self.trust.check(c, now_ms()).is_ok()
                    })
                    .cloned();
                let cert = match held {
                    Some(c) => c,
                    None => {
                        if let Err(e) = self.trust.check(&shown, now_ms()) {
                            return cx.error(index, Some(id), e.to_string());
                        }
                        shown.clone()
                    }
                };
                // a name is one key's, among the clients or the services
                if let Some(other) = self
                    .members
                    .values()
                    .find(|c| c.name == cert.name && c.role == cert.role && c.key != from)
                    .map(|c| (c.key, c.issued_ms))
                {
                    if other.1 > cert.issued_ms {
                        return cx.error(
                            index,
                            Some(id),
                            format!("{} is another {}'s name", cert.name, cert.role),
                        );
                    }
                    self.members.remove(&other.0);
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
                self.pending.remove(&from);
                let name = cert.name.clone();
                let role = cert.role;
                let renewed = (cert != shown).then(|| cert.to_bytes());
                self.members.insert(from, cert);
                self.dirty = true;
                let mut endpoints = endpoints;
                endpoints.truncate(MAX_ENDPOINTS);
                self.online.insert(from, Online { index, endpoints });
                let c = cx.conns.get_mut(&index).unwrap();
                c.member = Some(from);
                let observed = c.session.path.udp().map(|a| a.to_string());
                // what it needs to check the others, before it asks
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
            ToRelay::Endpoints { mut endpoints } => {
                let Some(k) = cx.conns[&index].member else {
                    return;
                };
                endpoints.truncate(MAX_ENDPOINTS);
                if let Some(o) = self.online.get_mut(&k) {
                    o.endpoints = endpoints;
                }
                self.push_member(cx, k);
            }
            ToRelay::Directory { id, cert } => {
                if let Some(cert) = cert.and_then(|c| Cert::from_bytes(&c).ok())
                    && cert.key == from
                    && self.trust.check(&cert, now_ms()).is_ok()
                    && !self.members.contains_key(&from)
                {
                    self.members.insert(from, cert);
                    self.dirty = true;
                }
                if !self.is_member(&from) {
                    return cx.error(index, Some(id), "not a member");
                }
                let mut keys: Vec<PublicKey> = self.members.keys().copied().collect();
                keys.sort();
                let members = keys
                    .iter()
                    .filter_map(|k| self.directory_entry(k))
                    .collect();
                cx.send(index, &FromRelay::Directory { id, members });
            }
            ToRelay::Join { id, token, name } => self.join(cx, index, from, id, &token, &name),
            ToRelay::Admin {
                id,
                op,
                signer,
                sig,
            } => {
                let hash = &cx.conns[&index].session.hash;
                if !self.trust.is_admin(&signer)
                    || !signer.verify(&control::admin_signed(hash, &op), &sig)
                {
                    return cx.error(index, Some(id), "not signed by an admin");
                }
                match control::from_bytes::<AdminOp>(&op) {
                    Ok(op) => self.admin(cx, index, id, op),
                    Err(_) => cx.error(index, Some(id), "unknown operation"),
                }
            }
            ToRelay::Unknown { .. } => {
                if id.is_some() {
                    cx.error(index, id, "unknown request");
                }
            }
        }
    }

    fn join(
        &mut self,
        cx: &mut Ctx,
        index: u32,
        from: PublicKey,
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
            let admins = self.lists_since(0);
            return cx.send(
                index,
                &FromRelay::Welcome {
                    id,
                    cert: cert.0,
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
                .values()
                .any(|p| p.name == name && p.role == inv.role && p.key != from)
        {
            return cx.error(index, Some(id), format!("{name} is taken"));
        }
        self.pending.insert(
            from,
            SavedPending {
                key: from,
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
                    },
                );
            }
            AdminOp::Pending => {
                let mut pending: Vec<Pending> = self
                    .pending
                    .values()
                    .filter(|p| p.approved.is_none())
                    .map(|p| Pending {
                        key: p.key,
                        role: p.role,
                        name: p.name.clone(),
                        at_ms: p.at_ms,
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
                let Some(p) = self.pending.get_mut(&cert.key) else {
                    return cx.error(index, Some(id), "no such request");
                };
                if p.role != cert.role || p.name != cert.name {
                    return cx.error(index, Some(id), "not the request's role and name");
                }
                let hash = p.token_hash.clone();
                p.approved = Some(B64(cert.to_bytes()));
                self.invites.retain(|i| hash.0 != i.token_hash);
                let key = cert.key;
                self.log(cx, &format!("{} {} approved", cert.role, cert.name));
                self.members.insert(key, cert.clone());
                self.dirty = true;
                // the identity waiting: welcome
                let waiting: Vec<(u32, u64)> = cx
                    .conns
                    .iter()
                    .filter(|(_, c)| c.group == self.hint && c.session.peer == key)
                    .filter_map(|(i, c)| c.join.map(|j| (*i, j)))
                    .collect();
                let admins = self.lists_since(0);
                for (i, j) in waiting {
                    cx.send(
                        i,
                        &FromRelay::Welcome {
                            id: j,
                            cert: cert.to_bytes(),
                            admins: admins.clone(),
                        },
                    );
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
                        // it learns why first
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
            AdminOp::State => {
                let mut certs: Vec<&Cert> = self.members.values().collect();
                certs.sort_by_key(|c| c.key);
                cx.send(
                    index,
                    &FromRelay::AdminOk {
                        id,
                        pending: Vec::new(),
                        invites: Vec::new(),
                        certs: certs.iter().map(|c| c.to_bytes()).collect(),
                        crl: self.trust.crl().map(|c| c.to_bytes()),
                        admins: self.lists_since(0),
                    },
                );
            }
            AdminOp::Admins { list, certs, crl } => {
                self.new_admins(cx, index, id, &list, &certs, crl.as_deref())
            }
        }
    }

    /// A new admin list, and what is signed again in place of what the
    /// admins it drops signed: certificates, the revocation list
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
        // what it leaves signed by an admin who goes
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
            let Some(old) = self.members.get(&c.key) else {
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
            let k = c.key;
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

/// An `admin_ok` with nothing in it
fn ok(id: u64) -> FromRelay {
    FromRelay::AdminOk {
        id,
        pending: Vec::new(),
        invites: Vec::new(),
        certs: Vec::new(),
        crl: None,
        admins: Vec::new(),
    }
}

struct Server {
    me: Identity,
    groups: HashMap<Hint, Group>,
    commands: Arc<Mutex<Vec<Command>>>,
    poll: Poll,
    udp: Vec<UdpSocket>,
    tcp: Vec<TcpListener>,
    tcp_conns: HashMap<Token, TcpConn>,
    tcp_by_addr: HashMap<SocketAddr, Token>,
    next_token: usize,
    conns: HashMap<u32, Conn>,
    seen_inits: HashMap<[u8; 32], Instant>,
    state: Option<PathBuf>,
    log: Option<Log>,
    out: VecDeque<(PathAddr, Vec<u8>)>,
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
        let mut s = Server {
            me: config.key,
            groups: HashMap::new(),
            commands,
            poll,
            udp,
            tcp,
            tcp_conns: HashMap::new(),
            tcp_by_addr: HashMap::new(),
            next_token: FIRST_CONN,
            conns: HashMap::new(),
            seen_inits: HashMap::new(),
            state: config.state,
            log: config.log,
            out: VecDeque::new(),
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

    fn serve(&mut self, id: CollectiveId) -> Result<()> {
        let g = Group::load(&self.me.public, id, self.state.as_deref())?;
        if let Some(other) = self.groups.get(&g.hint) {
            if other.id == id {
                return Ok(());
            }
            return Err(Error::Config(format!("{id}: the same hint as {}", other.id)));
        }
        self.log(&format!("serving collective {id}"));
        self.groups.insert(g.hint, g);
        Ok(())
    }

    fn unserve(&mut self, id: CollectiveId) {
        let hint = noise::relay_hint(&self.me.public, &id);
        let Some(mut g) = self.groups.remove(&hint) else {
            return;
        };
        for c in self.conns.values_mut().filter(|c| c.group == hint) {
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
                                // the ICMP error of an earlier datagram (Windows)
                                Err(e) if collective_node::netif::is_transient(&e) => {}
                                Err(_) => break,
                            }
                        }
                    }
                    TCP4 | TCP6 => {
                        let i = if ev.token() == TCP4 { 0 } else { 1 };
                        while let Ok((s, addr)) = self.tcp[i].accept() {
                            self.add_tcp(s, canonical(addr));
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

    fn add_tcp(&mut self, mut stream: TcpStream, addr: SocketAddr) {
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
        self.tcp_by_addr.insert(addr, token);
        self.tcp_conns.insert(
            token,
            TcpConn {
                stream,
                addr,
                rbuf: Vec::new(),
                wbuf: VecDeque::new(),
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
                        Ok(n) => c.rbuf.extend_from_slice(&tmp[..n]),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => {}
                        Err(_) => {
                            dead = true;
                            break;
                        }
                    }
                }
                while c.rbuf.len() >= 2 {
                    let len = u16::from_be_bytes([c.rbuf[0], c.rbuf[1]]) as usize;
                    if c.rbuf.len() < 2 + len {
                        break;
                    }
                    packets.push(c.rbuf[2..2 + len].to_vec());
                    c.rbuf.drain(..2 + len);
                }
            }
            if flush_tcp(c).is_err() {
                dead = true;
            }
        }
        for p in packets {
            self.packet(now, PathAddr::Tcp(addr), &p);
        }
        if dead && let Some(mut c) = self.tcp_conns.remove(&t) {
            let _ = self.poll.registry().deregister(&mut c.stream);
            self.tcp_by_addr.remove(&c.addr);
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
            Some(Packet::RelayInit { sender, hint, msg1 }) => {
                self.on_init(now, from, sender, hint, msg1)
            }
            Some(Packet::Data {
                receiver,
                counter,
                header,
                ciphertext,
            }) => {
                if let Some(c) = self.conns.get_mut(&receiver) {
                    c.session.handle(now, from, counter, header, ciphertext);
                    self.after(now, receiver);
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

    fn on_init(
        &mut self,
        now: Instant,
        from: PathAddr,
        sender: u32,
        hint: Hint,
        msg1: &[u8; noise::MSG1],
    ) {
        let eph: [u8; 32] = msg1[..32].try_into().unwrap();
        if self.seen_inits.contains_key(&eph) || self.conns.len() >= MAX_SESSIONS {
            return;
        }
        // a collective not served here: no answer
        let Some(g) = self.groups.get(&hint) else {
            return;
        };
        let Some((peer, msg2, keys)) = noise::respond(&self.me, &g.prologue, msg1, random()) else {
            return;
        };
        self.seen_inits.insert(eph, now);
        if g.trust.revoked(&peer) {
            return;
        }
        let index = u32::from_le_bytes(random());
        let session = Session::new(
            peer,
            false,
            index,
            sender,
            keys,
            from,
            MAX_RELAY_PACKET,
            false,
            now,
            Random::new(random()),
        );
        self.out.push_back((from, wire::resp(index, sender, &msg2)));
        self.conns.insert(
            index,
            Conn {
                session,
                decoder: Decoder::default(),
                group: hint,
                member: None,
                join: None,
            },
        );
    }

    fn after(&mut self, now: Instant, index: u32) {
        let Some(c) = self.conns.get_mut(&index) else {
            return;
        };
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
        let member = c.member;
        let hint = c.group;
        for e in events {
            match e {
                Event::Datagram(d) => {
                    // only to a member of the same collective, between a
                    // client and a service
                    if let Some(me) = member
                        && d.len() > 33
                        && d[0] == FORWARD_TO
                    {
                        let to = PublicKey(d[1..33].try_into().unwrap());
                        let Some(g) = self.groups.get(&hint) else {
                            continue;
                        };
                        if g.role(&me).is_none() || g.role(&me) == g.role(&to) {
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
                Ok(Some(m)) => {
                    let mut cx = Ctx {
                        conns: &mut self.conns,
                        log: &self.log,
                    };
                    match self.groups.get_mut(&hint) {
                        Some(g) => g.message(&mut cx, index, from, m),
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
        self.seen_inits
            .retain(|_, t| now.saturating_duration_since(*t) < Duration::from_secs(10));
        let idxs: Vec<u32> = self.conns.keys().copied().collect();
        for i in idxs {
            let c = self.conns.get_mut(&i).unwrap();
            c.session.tick(now);
            if !c.session.confirmed
                && now.saturating_duration_since(c.session.started) >= UNCONFIRMED
            {
                c.session.close("unconfirmed");
            }
            self.after(now, i);
        }
    }

    fn transmit(&mut self, now: Instant) {
        let idxs: Vec<u32> = self.conns.keys().copied().collect();
        for i in idxs {
            let c = self.conns.get_mut(&i).unwrap();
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
                    let i = if a.is_ipv4() { 0 } else { 1 };
                    if let Some(u) = self.udp.get(i) {
                        let _ = u.send_to(&data, a);
                    }
                }
                PathAddr::Tcp(a) => {
                    let Some(t) = self.tcp_by_addr.get(&a) else {
                        continue;
                    };
                    let c = self.tcp_conns.get_mut(t).unwrap();
                    if c.wbuf.len() + data.len() + 2 > TCP_WBUF {
                        continue;
                    }
                    c.wbuf.extend(&(data.len() as u16).to_be_bytes());
                    c.wbuf.extend(&data);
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
