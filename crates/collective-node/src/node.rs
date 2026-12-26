//! A member's node: the poll loop that runs the [`Core`] over real sockets
//! (UDP, TCP), and the API the application uses from its threads: a client
//! [`Node::connect`]s to a service, a service [`Node::accept`]s what comes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use mio::net::{TcpListener, TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Token, Waker};

use collective::cert::{Membership, Role};
use collective::codec::canonical;
use collective::core::{self, Core, CoreEvent, Saved, Transmit};
use collective::keys::{Identity, KeyId};
use collective::session::Session;
use collective::stream::Read as StreamRead;
use collective::wire::PathAddr;
use collective::{Error, Result};

use crate::{dns, http, netif, os, portmap};

/// The machine's port, unless told otherwise
pub const DEFAULT_PORT: u16 = 7701;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const NETIF_EVERY: Duration = Duration::from_secs(10);
const ADVERTISE_DNS_EVERY: Duration = Duration::from_secs(5 * 60);
const SAVE_EVERY: Duration = Duration::from_secs(2);
/// What a stream keeps for the application, each way
const APP_BUFFER: usize = 256 * 1024;
const TCP_WBUF: usize = 4 << 20;
const TCP_IDLE: Duration = Duration::from_secs(120);

const WAKER: Token = Token(0);
const UDP4: Token = Token(1);
const UDP6: Token = Token(2);
const TCP4: Token = Token(3);
const TCP6: Token = Token(4);
const FIRST_CONN: usize = 16;

pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// How a node runs: who it is and in which collective, given by the
/// application (which keeps them where it likes)
#[derive(Clone)]
pub struct Config {
    pub identity: Identity,
    pub membership: Membership,
    /// a file where the node keeps what it learns between runs (the
    /// peers, their endpoints, the revocation list, its port); None:
    /// nothing kept
    pub state: Option<PathBuf>,
    /// UDP and TCP; 0: the port of last time, else any
    pub port: u16,
    /// try direct paths (off: only through the relay)
    pub direct: bool,
    /// map the port on the router (PCP, NAT-PMP, UPnP)
    pub portmap: bool,
    /// `HOST:PORT`s where this machine can be reached too
    pub advertise: Vec<String>,
    /// Wrap outbound relay TCP connections in an HTTP/1.1 `Upgrade: collective`
    /// handshake (for traversing HTTP firewalls or nginx/Caddy TLS termination).
    /// Also auto-enabled for ports 80/443 or when an HTTP proxy is used.
    pub http_upgrade: bool,
    /// Optional HTTP `CONNECT` proxy (`http://[user:pass@]host:port`) for
    /// outbound relay TCP connections; None checks `COLLECTIVE_PROXY`/`HTTPS_PROXY`.
    pub http_proxy: Option<String>,
    /// override the ephemeral re-handshake interval (None: protocol default, 1 hour)
    pub rekey_after: Option<Duration>,
    /// a line for each thing that happens
    pub log: Option<Log>,
}

impl Config {
    /// Port 7701 (if it's busy: the port of last time, else any), no
    /// state kept
    pub fn new(identity: Identity, membership: Membership) -> Config {
        Config {
            identity,
            membership,
            state: None,
            port: DEFAULT_PORT,
            direct: true,
            portmap: true,
            advertise: Vec::new(),
            http_upgrade: false,
            http_proxy: None,
            rekey_after: None,
            log: None,
        }
    }
}

/// A member at the other end
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub key: KeyId,
    pub name: String,
}

/// A stream a peer opened to one of our services
pub struct Incoming {
    pub peer: Peer,
    pub service: String,
    pub stream: Stream,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    pub name: String,
    pub key: KeyId,
    /// registered at the relay
    pub online: bool,
    /// the path of the session, if there is one
    pub path: Option<PathAddr>,
    pub rtt: Option<Duration>,
    pub streams: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub name: String,
    pub key: KeyId,
    pub port: u16,
    pub relay: bool,
    /// Currently selected lowest-RTT home relay
    pub home_relay: Option<KeyId>,
    /// Whether this node detected an endpoint-dependent (hard/symmetric) NAT
    pub hard_nat: bool,
    pub endpoints: Vec<String>,
    pub peers: Vec<PeerStatus>,
}

#[derive(Default)]
struct StreamState {
    /// written by the application, not yet given to the session
    out: VecDeque<u8>,
    /// received, for the application
    inn: VecDeque<u8>,
    finish: bool,
    reset: Option<u64>,
    eof: bool,
    error: Option<String>,
    released: bool,
    /// all written was acked
    sent: bool,
    /// the service header, read before the stream is handed over
    header: Option<Vec<u8>>,
}

struct StreamShared {
    m: Mutex<StreamState>,
    cv: Condvar,
}

impl StreamShared {
    fn lock(&self) -> MutexGuard<'_, StreamState> {
        self.m.lock().unwrap_or_else(|e| e.into_inner())
    }
}

type StreamKey = (u32, u64);

enum Cmd {
    Connect {
        who: String,
        service: String,
        reply: mpsc::Sender<Result<Stream>>,
    },
    Status(mpsc::Sender<Status>),
}

struct Shared {
    cmds: Mutex<VecDeque<Cmd>>,
    poked: Mutex<HashSet<StreamKey>>,
    waker: Waker,
    accept: Mutex<VecDeque<Incoming>>,
    accept_cv: Condvar,
    stopping: AtomicBool,
    stopped: AtomicBool,
    net_changed: AtomicBool,
    mapped: Mutex<Option<Option<SocketAddr>>>,
}

impl Shared {
    fn poke(&self, k: StreamKey) {
        self.poked.lock().unwrap().insert(k);
        let _ = self.waker.wake();
    }
}

/// A running node; dropping it stops it
pub struct Node {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
    key: KeyId,
    name: String,
    role: Role,
    port: u16,
}

impl Node {
    /// Starts the node; it runs until dropped
    pub fn start(config: Config) -> Result<Node> {
        let poll = Poll::new()?;
        let waker = Waker::new(poll.registry(), WAKER)?;
        let saved = match &config.state {
            Some(p) => match crate::fsec::read_private(p).map_err(Error::Config)? {
                Some(b) => serde_json::from_slice::<Saved>(&b).ok(),
                None => None,
            },
            None => None,
        };
        // the port asked for, else the one of last time (peers and NATs
        // may still know it), else any
        let last = saved.as_ref().and_then(|s| s.port);
        let sockets = Sockets::bind(&poll, &[config.port, last.unwrap_or(0)])?;
        let port = sockets.port;
        let now = Instant::now();
        let core_config = core::Config {
            port,
            direct: config.direct,
            // IP literals take effect immediately; hostnames resolve asynchronously
            // off the event loop via `dns::Resolver`.
            advertise: config
                .advertise
                .iter()
                .filter_map(|a| a.parse::<SocketAddr>().ok())
                .collect(),
        };
        let mut core = Core::new(
            config.identity.clone(),
            &config.membership,
            core_config,
            now,
            os::now_ms(),
            os::random(),
        )?;
        if let Some(d) = config.rekey_after {
            core.set_rekey_after(d);
        }
        if let Some(saved) = saved {
            core.load_saved(now, saved);
        }
        if last != Some(port) {
            core.mark_dirty();
        }
        core.set_local_addrs(now, local_addrs(config.direct));
        let key = core.key();
        let name = core.name().to_string();
        let role = core.role();
        let shared = Arc::new(Shared {
            cmds: Mutex::new(VecDeque::new()),
            poked: Mutex::new(HashSet::new()),
            waker,
            accept: Mutex::new(VecDeque::new()),
            accept_cv: Condvar::new(),
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            net_changed: AtomicBool::new(false),
            mapped: Mutex::new(None),
        });
        let mapper = (config.portmap && config.direct).then(|| {
            let s = shared.clone();
            portmap::PortMapper::spawn(
                port,
                Box::new(move |a| {
                    *s.mapped.lock().unwrap() = Some(a);
                    let _ = s.waker.wake();
                }),
            )
        });
        let link_watcher = {
            let s = shared.clone();
            Some(netif::LinkWatcher::spawn(Box::new(move || {
                s.net_changed.store(true, Ordering::SeqCst);
                let _ = s.waker.wake();
            })))
        };
        let proxy = config
            .http_proxy
            .as_deref()
            .and_then(http::ProxyConfig::parse)
            .or_else(http::ProxyConfig::from_env);
        let dns = {
            let s = shared.clone();
            dns::Resolver::new(Arc::new(move || {
                let _ = s.waker.wake();
            }))
        };
        let proxy_addrs = proxy
            .as_ref()
            .and_then(|p| p.addr.parse::<SocketAddr>().ok())
            .map(|a| vec![a])
            .unwrap_or_default();
        if let Some(p) = &proxy
            && proxy_addrs.is_empty()
        {
            dns.resolve_proxy(p.addr.clone());
        }
        // Kick off non-blocking NAT64 probe and any non-literal advertised hostnames
        dns.detect_nat64();
        if config.direct
            && config
                .advertise
                .iter()
                .any(|a| a.parse::<SocketAddr>().is_err())
        {
            dns.resolve_advertise(config.advertise.clone());
        }
        let mut rt = Runtime {
            poll,
            sockets,
            core,
            shared: shared.clone(),
            streams: HashMap::new(),
            waiting: HashMap::new(),
            unresolved: Vec::new(),
            proxy,
            proxy_addrs,
            nat64_prefix: None,
            relay_addrs: HashSet::new(),
            dns,
            config,
            next_netif: now + NETIF_EVERY,
            next_advertise_dns: now + ADVERTISE_DNS_EVERY,
            next_save: now,
            mapper,
            link_watcher,
        };
        let thread = std::thread::Builder::new()
            .name("collective".into())
            .spawn(move || rt.run())
            .map_err(|e| Error::Io(e.to_string()))?;
        Ok(Node {
            shared,
            thread: Some(thread),
            key,
            name,
            role,
            port,
        })
    }

    pub fn key(&self) -> KeyId {
        self.key
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// A client [`Node::connect`]s to services; a service
    /// [`Node::accept`]s what clients open
    pub fn role(&self) -> Role {
        self.role
    }

    /// The UDP (and TCP) port it listens on
    pub fn port(&self) -> u16 {
        self.port
    }

    fn send(&self, c: Cmd) -> Result<()> {
        if self.shared.stopped.load(Ordering::SeqCst) {
            return Err(Error::Closed("the node stopped".into()));
        }
        self.shared.cmds.lock().unwrap().push_back(c);
        self.shared.waker.wake()?;
        Ok(())
    }

    /// A stream to the service `who` (its name or its key), the stream
    /// named `service` (what it is for, as the service knows it). Clients
    /// only.
    pub fn connect(&self, who: &str, service: &str) -> Result<Stream> {
        if service.is_empty() || service.len() > 255 {
            return Err(Error::Config("a service name is 1 to 255 bytes".into()));
        }
        let (tx, rx) = mpsc::channel();
        self.send(Cmd::Connect {
            who: who.to_string(),
            service: service.to_string(),
            reply: tx,
        })?;
        rx.recv_timeout(CONNECT_TIMEOUT + Duration::from_secs(5))
            .map_err(|_| Error::Unreachable(format!("{who}: timed out")))?
    }

    /// The next stream a client opened to us (services only: a client
    /// gets none)
    pub fn accept(&self) -> Result<Incoming> {
        self.accept_timeout(None)?
            .ok_or_else(|| Error::Closed("the node stopped".into()))
    }

    /// The next one within `timeout` (None: no limit), Ok(None) if none
    pub fn accept_timeout(&self, timeout: Option<Duration>) -> Result<Option<Incoming>> {
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut q = self.shared.accept.lock().unwrap();
        loop {
            if let Some(i) = q.pop_front() {
                return Ok(Some(i));
            }
            if self.shared.stopped.load(Ordering::SeqCst) {
                return Err(Error::Closed("the node stopped".into()));
            }
            let wait = match deadline {
                Some(d) => {
                    let left = d.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Ok(None);
                    }
                    left.min(Duration::from_millis(500))
                }
                None => Duration::from_millis(500),
            };
            q = self.shared.accept_cv.wait_timeout(q, wait).unwrap().0;
        }
    }

    pub fn status(&self) -> Result<Status> {
        let (tx, rx) = mpsc::channel();
        self.send(Cmd::Status(tx))?;
        rx.recv_timeout(Duration::from_secs(5))
            .map_err(|_| Error::Closed("the node doesn't answer".into()))
    }

    /// Stops it: sessions are closed (the peers are told)
    pub fn stop(mut self) {
        self.stop_now();
    }

    fn stop_now(&mut self) {
        self.shared.stopping.store(true, Ordering::SeqCst);
        let _ = self.shared.waker.wake();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop_now();
    }
}

/// A stream with a peer: `Read` and `Write`, also through `&Stream` so
/// two threads can share it (one reading, one writing)
pub struct Stream {
    shared: Arc<StreamShared>,
    node: Arc<Shared>,
    key: StreamKey,
    peer: Peer,
}

impl Stream {
    pub fn peer(&self) -> &Peer {
        &self.peer
    }

    /// No more writes: the peer reads the end once it has the rest
    pub fn finish(&self) {
        self.shared.lock().finish = true;
        self.node.poke(self.key);
    }

    /// Abandons it both ways
    pub fn reset(&self, code: u64) {
        self.shared.lock().reset = Some(code);
        self.node.poke(self.key);
    }

    /// Finishes it, and waits (at most `timeout`) until the peer acked all
    /// that was written
    pub fn close(self, timeout: Duration) -> Result<()> {
        self.finish();
        let deadline = Instant::now() + timeout;
        let mut s = self.shared.lock();
        loop {
            if let Some(e) = &s.error {
                return Err(Error::Closed(e.clone()));
            }
            if s.sent {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Closed("not all acked in time".into()));
            }
            s = self.shared.cv.wait_timeout(s, left).unwrap().0;
        }
    }

    fn read_into(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut s = self.shared.lock();
        loop {
            if !s.inn.is_empty() {
                let was_full = s.inn.len() >= APP_BUFFER / 2;
                let n = buf.len().min(s.inn.len());
                for (b, x) in buf.iter_mut().zip(s.inn.drain(..n)) {
                    *b = x;
                }
                drop(s);
                if was_full {
                    self.node.poke(self.key);
                }
                return Ok(n);
            }
            if s.eof {
                return Ok(0);
            }
            if let Some(e) = &s.error {
                return Err(io::Error::new(ErrorKind::ConnectionReset, e.clone()));
            }
            s = self.shared.cv.wait(s).unwrap();
        }
    }

    fn write_from(&self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut s = self.shared.lock();
        loop {
            if let Some(e) = &s.error {
                return Err(io::Error::new(ErrorKind::BrokenPipe, e.clone()));
            }
            if s.finish || s.reset.is_some() {
                return Err(io::Error::new(ErrorKind::BrokenPipe, "stream finished"));
            }
            let room = APP_BUFFER.saturating_sub(s.out.len());
            if room > 0 {
                let n = room.min(buf.len());
                s.out.extend(&buf[..n]);
                drop(s);
                self.node.poke(self.key);
                return Ok(n);
            }
            s = self.shared.cv.wait(s).unwrap();
        }
    }

    /// Until all written was given to the session
    fn flush_out(&self) -> io::Result<()> {
        let mut s = self.shared.lock();
        loop {
            if let Some(e) = &s.error {
                return Err(io::Error::new(ErrorKind::BrokenPipe, e.clone()));
            }
            if s.out.is_empty() {
                return Ok(());
            }
            s = self.shared.cv.wait(s).unwrap();
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_into(buf)
    }
}

impl Read for &Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_into(buf)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_from(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_out()
    }
}

impl Write for &Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_from(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_out()
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.shared.lock().released = true;
        self.node.poke(self.key);
    }
}

// ---- the poll loop

#[derive(Clone, Copy, PartialEq, Eq)]
enum TcpPhase {
    Connecting,
    ProxyConnect,
    HttpUpgrade,
    Ready,
}

struct TcpConn {
    stream: TcpStream,
    /// Logical peer/relay address as known to `Core` (even when dialed via a proxy)
    addr: SocketAddr,
    phase: TcpPhase,
    /// Whether to perform HTTP/1.1 `Upgrade: collective` once TCP (and any proxy CONNECT) completes
    upgrade: bool,
    proxy_auth: Option<String>,
    rbuf: Vec<u8>,
    wbuf: VecDeque<u8>,
    last: Instant,
}

struct Sockets {
    port: u16,
    udp4: Option<UdpSocket>,
    udp6: Option<UdpSocket>,
    tcp4: Option<TcpListener>,
    tcp6: Option<TcpListener>,
    conns: HashMap<Token, TcpConn>,
    by_addr: HashMap<SocketAddr, Token>,
    birthday_udp: HashMap<u16, (Token, UdpSocket)>,
    birthday_by_token: HashMap<Token, u16>,
    next_token: usize,
}

fn bind_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let domain = socket2::Domain::for_address(addr);
    let s = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    let _ = s.set_recv_buffer_size(4 << 20);
    let _ = s.set_send_buffer_size(4 << 20);
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    crate::netif::quiet_udp(&s);
    crate::netif::set_dont_frag(&s, addr.is_ipv6());
    Ok(s.into())
}

fn bind_tcp(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    let domain = socket2::Domain::for_address(addr);
    let s = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    // for a restart while connections are in TIME_WAIT; on Windows it would
    // let another socket take the port, and isn't needed
    #[cfg(unix)]
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    s.listen(64)?;
    Ok(s.into())
}

impl Sockets {
    /// On the first of `ports` free (0: any); any if none is
    fn bind(poll: &Poll, ports: &[u16]) -> Result<Sockets> {
        let mut udp4 = None;
        for &p in ports.iter().filter(|p| **p != 0).chain(&[0]) {
            match bind_udp(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), p)) {
                Ok(s) => {
                    udp4 = Some(s);
                    break;
                }
                Err(e) if e.kind() == ErrorKind::AddrInUse && p != 0 => {}
                Err(e) => return Err(e.into()),
            }
        }
        let udp4 = udp4.expect("port 0 binds or fails");
        let port = udp4.local_addr()?.port();
        let udp6 = bind_udp(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)).ok();
        let tcp4 = bind_tcp(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port)).ok();
        let tcp6 = bind_tcp(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)).ok();
        let mut s = Sockets {
            port,
            udp4: Some(UdpSocket::from_std(udp4)),
            udp6: udp6.map(UdpSocket::from_std),
            tcp4: tcp4.map(TcpListener::from_std),
            tcp6: tcp6.map(TcpListener::from_std),
            conns: HashMap::new(),
            by_addr: HashMap::new(),
            birthday_udp: HashMap::new(),
            birthday_by_token: HashMap::new(),
            next_token: FIRST_CONN,
        };
        let r = poll.registry();
        if let Some(u) = s.udp4.as_mut() {
            r.register(u, UDP4, Interest::READABLE)?;
        }
        if let Some(u) = s.udp6.as_mut() {
            r.register(u, UDP6, Interest::READABLE)?;
        }
        if let Some(t) = s.tcp4.as_mut() {
            r.register(t, TCP4, Interest::READABLE)?;
        }
        if let Some(t) = s.tcp6.as_mut() {
            r.register(t, TCP6, Interest::READABLE)?;
        }
        Ok(s)
    }

    fn send_udp(&self, to: SocketAddr, data: &[u8], nat64: Option<[u8; 12]>) {
        if let SocketAddr::V4(v4) = to {
            if let Some(s) = &self.udp4 {
                match s.send_to(data, to) {
                    Ok(_) => return,
                    Err(_) if nat64.is_some() => {}
                    Err(_) => return,
                }
            }
            // IPv6-only host with NAT64 prefix: synthesize IPv6 destination
            if let (Some(prefix), Some(s6)) = (nat64, &self.udp6) {
                let synth = SocketAddr::new(
                    IpAddr::V6(netif::synthesize_nat64(&prefix, *v4.ip())),
                    v4.port(),
                );
                let _ = s6.send_to(data, synth);
            }
        } else if let Some(s) = &self.udp6 {
            let _ = s.send_to(data, to);
        }
    }

    fn send_udp_from(&mut self, poll: &Poll, sock_id: u16, to: SocketAddr, data: &[u8]) {
        if let Some((_, s)) = self.birthday_udp.get(&sock_id) {
            let _ = s.send_to(data, to);
            return;
        }
        let bind_addr: SocketAddr = if to.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let Ok(std_sock) = bind_udp(bind_addr) else {
            return;
        };
        let mut s = UdpSocket::from_std(std_sock);
        let token = Token(self.next_token);
        self.next_token += 1;
        if poll.registry().register(&mut s, token, Interest::READABLE).is_err() {
            return;
        }
        let _ = s.send_to(data, to);
        self.birthday_by_token.insert(token, sock_id);
        self.birthday_udp.insert(sock_id, (token, s));
    }

    fn close_udp_sockets(&mut self, poll: &Poll, ids: &[u16]) {
        for id in ids {
            if let Some((tok, mut s)) = self.birthday_udp.remove(id) {
                self.birthday_by_token.remove(&tok);
                let _ = poll.registry().deregister(&mut s);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_conn(
        &mut self,
        poll: &Poll,
        mut stream: TcpStream,
        addr: SocketAddr,
        connecting: bool,
        via_proxy: bool,
        proxy_auth: Option<String>,
        upgrade: bool,
    ) -> io::Result<()> {
        let token = Token(self.next_token);
        self.next_token += 1;
        poll.registry()
            .register(&mut stream, token, Interest::READABLE | Interest::WRITABLE)?;
        let _ = stream.set_nodelay(true);
        if let Some(old) = self.by_addr.insert(addr, token)
            && let Some(mut c) = self.conns.remove(&old)
        {
            let _ = poll.registry().deregister(&mut c.stream);
        }
        let phase = if connecting {
            TcpPhase::Connecting
        } else {
            TcpPhase::Ready
        };
        let mut conn = TcpConn {
            stream,
            addr,
            phase,
            upgrade,
            proxy_auth: if via_proxy { proxy_auth } else { None },
            rbuf: Vec::new(),
            wbuf: VecDeque::new(),
            last: Instant::now(),
        };
        if via_proxy && connecting {
            // Remember we need ProxyConnect after TCP connect completes by encoding
            // `Some("")` in `proxy_auth` when auth is absent.
            conn.proxy_auth.get_or_insert_with(String::new);
        }
        self.conns.insert(token, conn);
        Ok(())
    }

    fn remove_conn(&mut self, poll: &Poll, token: Token) -> Option<SocketAddr> {
        let mut c = self.conns.remove(&token)?;
        let _ = poll.registry().deregister(&mut c.stream);
        if self.by_addr.get(&c.addr) == Some(&token) {
            self.by_addr.remove(&c.addr);
        }
        Some(c.addr)
    }
}

/// What the application waits for
struct Waiter {
    service: String,
    reply: mpsc::Sender<Result<Stream>>,
    deadline: Instant,
}

struct Runtime {
    poll: Poll,
    sockets: Sockets,
    core: Core,
    shared: Arc<Shared>,
    streams: HashMap<StreamKey, Arc<StreamShared>>,
    waiting: HashMap<KeyId, Vec<Waiter>>,
    unresolved: Vec<(String, String, mpsc::Sender<Result<Stream>>, Instant)>,
    proxy: Option<http::ProxyConfig>,
    proxy_addrs: Vec<SocketAddr>,
    nat64_prefix: Option<[u8; 12]>,
    /// Resolved socket addresses known to belong to relays (eligible for HTTP proxy / Upgrade)
    relay_addrs: HashSet<SocketAddr>,
    dns: dns::Resolver,
    config: Config,
    next_netif: Instant,
    next_advertise_dns: Instant,
    next_save: Instant,
    mapper: Option<portmap::PortMapper>,
    link_watcher: Option<netif::LinkWatcher>,
}

fn local_addrs(direct: bool) -> Vec<IpAddr> {
    if direct {
        netif::endpoint_addrs()
    } else {
        Vec::new()
    }
}

impl Runtime {
    fn log(&self, s: &str) {
        if let Some(l) = &self.config.log {
            l(s);
        }
    }

    fn run(&mut self) {
        let mut events = Events::with_capacity(256);
        let mut buf = vec![0u8; 65536];
        let mut stop_at: Option<Instant> = None;
        loop {
            let now = Instant::now();
            if self.shared.stopping.load(Ordering::SeqCst) && stop_at.is_none() {
                self.core.shutdown();
                stop_at = Some(now + Duration::from_millis(100));
            }
            if stop_at.is_some_and(|t| t <= now) {
                break;
            }
            let mut next = self.core.timeout().unwrap_or(now + Duration::from_secs(1));
            next = next.min(self.next_netif).min(now + Duration::from_secs(1));
            if let Some(t) = stop_at {
                next = next.min(t);
            }
            for w in self.waiting.values().flatten() {
                next = next.min(w.deadline);
            }
            let timeout = next.saturating_duration_since(now);
            if let Err(e) = self.poll.poll(&mut events, Some(timeout))
                && e.kind() != ErrorKind::Interrupted
            {
                self.log(&format!("poll: {e}"));
                break;
            }
            let now = Instant::now();
            for ev in events.iter() {
                match ev.token() {
                    WAKER => {}
                    UDP4 | UDP6 => self.read_udp(ev.token(), now, &mut buf),
                    TCP4 | TCP6 => self.accept_tcp(ev.token()),
                    t if self.sockets.birthday_by_token.contains_key(&t) => {
                        self.read_birthday_udp(t, now, &mut buf);
                    }
                    t => self.tcp_event(t, ev.is_readable(), ev.is_writable(), now),
                }
            }
            self.commands(now);
            self.drain_dns(now);
            if let Some(m) = self.shared.mapped.lock().unwrap().take() {
                if let Some(a) = m {
                    self.log(&format!("port mapped: {a}"));
                }
                self.core.set_mapped(now, m);
            }
            if self.shared.net_changed.swap(false, Ordering::SeqCst) {
                self.next_netif = now + NETIF_EVERY;
                self.core
                    .set_local_addrs(now, local_addrs(self.config.direct));
                self.dns.detect_nat64();
                if let Some(p) = &self.proxy {
                    self.dns.resolve_proxy(p.addr.clone());
                }
                if self.config.direct && !self.config.advertise.is_empty() {
                    self.dns.resolve_advertise(self.config.advertise.clone());
                }
                if let Some(m) = &self.mapper {
                    m.refresh();
                }
                self.core.network_changed(now);
            }
            if self.next_netif <= now {
                self.next_netif = now + NETIF_EVERY;
                self.core
                    .set_local_addrs(now, local_addrs(self.config.direct));
            }
            if self.next_advertise_dns <= now {
                self.next_advertise_dns = now + ADVERTISE_DNS_EVERY;
                if self.config.direct
                    && self
                        .config
                        .advertise
                        .iter()
                        .any(|a| a.parse::<SocketAddr>().is_err())
                {
                    self.dns.resolve_advertise(self.config.advertise.clone());
                }
            }
            // the wall clock, for certificates' expiry, as it is now
            self.core.set_clock(now, os::now_ms());
            self.core.tick(now);
            self.pump_all(now);
            self.core_events(now);
            self.retry_unresolved(now);
            self.expire_waiters(now);
            self.transmit(now);
            self.tcp_idle(now);
            if self.next_save <= now {
                self.next_save = now + SAVE_EVERY;
                self.save();
            }
        }
        self.transmit(Instant::now());
        self.save();
        if let Some(m) = self.mapper.take() {
            m.stop();
        }
        self.link_watcher = None;
        self.shared.stopped.store(true, Ordering::SeqCst);
        for s in self.streams.values() {
            let mut st = s.lock();
            st.error.get_or_insert_with(|| "the node stopped".into());
            s.cv.notify_all();
        }
        for (_, ws) in self.waiting.drain() {
            for w in ws {
                let _ = w.reply.send(Err(Error::Closed("the node stopped".into())));
            }
        }
        self.shared.accept_cv.notify_all();
    }

    fn drain_dns(&mut self, now: Instant) {
        for res in self.dns.drain() {
            match res {
                dns::Resolution::Relay(host, addrs) => {
                    for a in &addrs {
                        self.relay_addrs.insert(canonical(*a));
                    }
                    self.core.relay_resolved(now, &host, addrs);
                }
                dns::Resolution::Proxy(addrs) => {
                    self.proxy_addrs = addrs;
                }
                dns::Resolution::Advertise(addrs) => {
                    self.core.set_advertised(now, addrs);
                }
                dns::Resolution::Nat64(prefix) => {
                    self.nat64_prefix = prefix;
                }
            }
        }
    }

    fn save(&mut self) {
        let Some(saved) = self.core.take_dirty() else {
            return;
        };
        if let Some(path) = &self.config.state {
            let data = serde_json::to_vec_pretty(&saved).unwrap();
            if let Err(e) = crate::fsec::write_private(path, &data, true) {
                self.log(&format!("saving the state: {e}"));
            }
        }
    }

    fn read_udp(&mut self, t: Token, now: Instant, buf: &mut [u8]) {
        loop {
            let sock = if t == UDP4 {
                &self.sockets.udp4
            } else {
                &self.sockets.udp6
            };
            let Some(sock) = sock else { return };
            match sock.recv_from(buf) {
                Ok((n, from)) => {
                    let from = self.unsynthesize_nat64(from);
                    self.core.handle_udp(now, from, &buf[..n]);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                // an ICMP error about an earlier datagram (Windows): more may follow
                Err(e) if crate::netif::is_transient(&e) => {}
                Err(_) => return,
            }
        }
    }

    fn read_birthday_udp(&mut self, t: Token, now: Instant, buf: &mut [u8]) {
        let Some(&sock_id) = self.sockets.birthday_by_token.get(&t) else {
            return;
        };
        loop {
            let Some((_, sock)) = self.sockets.birthday_udp.get(&sock_id) else {
                return;
            };
            match sock.recv_from(buf) {
                Ok((n, from)) => {
                    let from = self.unsynthesize_nat64(from);
                    self.core.handle_udp_on(now, sock_id, from, &buf[..n]);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                Err(e) if crate::netif::is_transient(&e) => {}
                Err(_) => return,
            }
        }
    }

    /// Maps an incoming NAT64 IPv6 source address (`prefix || v4`) back to its
    /// IPv4 address so `Core` matches it with the original IPv4 candidate/relay.
    fn unsynthesize_nat64(&self, addr: SocketAddr) -> SocketAddr {
        if let (Some(prefix), SocketAddr::V6(v6)) = (self.nat64_prefix, addr) {
            let o = v6.ip().octets();
            if o[..12] == prefix {
                return SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15])),
                    v6.port(),
                );
            }
        }
        addr
    }

    fn accept_tcp(&mut self, t: Token) {
        loop {
            let l = if t == TCP4 {
                &self.sockets.tcp4
            } else {
                &self.sockets.tcp6
            };
            let Some(l) = l else { return };
            match l.accept() {
                Ok((s, addr)) => {
                    let _ = self.sockets.add_conn(
                        &self.poll,
                        s,
                        canonical(addr),
                        false,
                        false,
                        None,
                        false,
                    );
                }
                Err(_) => return,
            }
        }
    }

    fn tcp_event(&mut self, t: Token, readable: bool, writable: bool, now: Instant) {
        let Some(c) = self.sockets.conns.get_mut(&t) else {
            return;
        };
        let mut dead = false;
        let mut became_ready = None;
        if c.phase == TcpPhase::Connecting && (writable || readable) {
            match c.stream.peer_addr() {
                Ok(_) => {
                    if let Some(auth) = c.proxy_auth.take() {
                        let auth_opt = (!auth.is_empty()).then_some(auth);
                        let req = http::connect_request(
                            &c.addr.to_string(),
                            auth_opt.as_deref(),
                        );
                        c.wbuf.extend(req);
                        c.phase = TcpPhase::ProxyConnect;
                    } else if c.upgrade {
                        let req = http::upgrade_request(&c.addr.to_string());
                        c.wbuf.extend(req);
                        c.phase = TcpPhase::HttpUpgrade;
                    } else {
                        c.phase = TcpPhase::Ready;
                        became_ready = Some(c.addr);
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotConnected => {
                    if let Ok(Some(_)) | Err(_) = c.stream.take_error() {
                        dead = true;
                    }
                }
                Err(_) => dead = true,
            }
        }
        if let Some(addr) = became_ready {
            self.core.tcp_connected(now, addr);
            self.transmit(now);
        }
        if !dead && let Some(c) = self.sockets.conns.get_mut(&t) {
            if c.phase != TcpPhase::Connecting && flush_tcp(c).is_err() {
                dead = true;
            }
            if !dead && readable && c.phase != TcpPhase::Connecting {
                let mut buf = [0u8; 16384];
                loop {
                    match c.stream.read(&mut buf) {
                        Ok(0) => {
                            dead = true;
                            break;
                        }
                        Ok(n) => {
                            c.rbuf.extend_from_slice(&buf[..n]);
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
                if !dead && c.phase == TcpPhase::ProxyConnect {
                    if let Some(end) = http::find_header_end(&c.rbuf) {
                        let ok = http::parse_status(&c.rbuf[..end])
                            .is_some_and(|s| (200..300).contains(&s));
                        c.rbuf.drain(..end + 4);
                        if !ok {
                            dead = true;
                        } else if c.upgrade {
                            let req = http::upgrade_request(&c.addr.to_string());
                            c.wbuf.extend(req);
                            c.phase = TcpPhase::HttpUpgrade;
                            if flush_tcp(c).is_err() {
                                dead = true;
                            }
                        } else {
                            c.phase = TcpPhase::Ready;
                            let addr = c.addr;
                            self.core.tcp_connected(now, addr);
                            self.transmit(now);
                        }
                    } else if c.rbuf.len() > 8192 {
                        dead = true;
                    }
                }
            }
            if !dead
                && let Some(c) = self.sockets.conns.get_mut(&t)
                && c.phase == TcpPhase::HttpUpgrade
            {
                if let Some(end) = http::find_header_end(&c.rbuf) {
                    let ok = http::parse_status(&c.rbuf[..end]) == Some(101);
                    c.rbuf.drain(..end + 4);
                    if !ok {
                        dead = true;
                    } else {
                        c.phase = TcpPhase::Ready;
                        let addr = c.addr;
                        self.core.tcp_connected(now, addr);
                        self.transmit(now);
                    }
                } else if c.rbuf.len() > 8192 {
                    dead = true;
                }
            }
            if !dead
                && let Some(c) = self.sockets.conns.get_mut(&t)
                && c.phase == TcpPhase::Ready
            {
                let addr = c.addr;
                let mut packets = Vec::new();
                while c.rbuf.len() >= 2 {
                    let len = u16::from_be_bytes([c.rbuf[0], c.rbuf[1]]) as usize;
                    if c.rbuf.len() < 2 + len {
                        break;
                    }
                    packets.push(c.rbuf[2..2 + len].to_vec());
                    c.rbuf.drain(..2 + len);
                }
                for p in packets {
                    self.core.handle_tcp(now, addr, &p);
                }
            }
            if !dead
                && let Some(c) = self.sockets.conns.get_mut(&t)
                && c.phase != TcpPhase::Connecting
                && flush_tcp(c).is_err()
            {
                dead = true;
            }
        }
        if dead && let Some(addr) = self.sockets.remove_conn(&self.poll, t) {
            self.core.tcp_closed(now, addr);
        }
    }

    fn tcp_idle(&mut self, now: Instant) {
        let idle: Vec<Token> = self
            .sockets
            .conns
            .iter()
            .filter(|(_, c)| now.saturating_duration_since(c.last) >= TCP_IDLE)
            .map(|(t, _)| *t)
            .collect();
        for t in idle {
            if let Some(a) = self.sockets.remove_conn(&self.poll, t) {
                self.core.tcp_closed(now, a);
            }
        }
    }

    fn is_relay_addr(&self, addr: &SocketAddr) -> bool {
        if self.relay_addrs.contains(addr) {
            return true;
        }
        self.config
            .membership
            .all_relays()
            .iter()
            .any(|r| r.addr.parse::<SocketAddr>().ok().map(canonical) == Some(*addr))
    }

    fn transmit(&mut self, now: Instant) {
        while let Some(t) = self.core.poll_transmit(now) {
            match t {
                Transmit::Udp(to, data) => self.sockets.send_udp(to, &data, self.nat64_prefix),
                Transmit::UdpFrom(sock_id, to, data) => {
                    self.sockets.send_udp_from(&self.poll, sock_id, to, &data);
                }
                Transmit::CloseUdpSockets(ids) => {
                    self.sockets.close_udp_sockets(&self.poll, &ids);
                }
                Transmit::Tcp(to, data) => {
                    let Some(&tok) = self.sockets.by_addr.get(&to) else {
                        continue;
                    };
                    let c = self.sockets.conns.get_mut(&tok).unwrap();
                    if c.wbuf.len() + data.len() + 2 > TCP_WBUF {
                        continue;
                    }
                    c.wbuf.extend(&(data.len() as u16).to_be_bytes());
                    c.wbuf.extend(&data);
                    c.last = now;
                    if c.phase == TcpPhase::Ready && flush_tcp(c).is_err() {
                        self.sockets.remove_conn(&self.poll, tok);
                        self.core.tcp_closed(now, to);
                    }
                }
                Transmit::ConnectTcp(to) => {
                    if self.sockets.by_addr.contains_key(&to) {
                        continue;
                    }
                    let is_relay = self.is_relay_addr(&to);
                    let use_proxy = is_relay
                        && !to.ip().is_loopback()
                        && self.proxy.is_some();
                    let use_upgrade = is_relay
                        && (self.config.http_upgrade
                            || use_proxy
                            || to.port() == 80
                            || to.port() == 443);
                    let dial_target = if use_proxy {
                        match self.proxy_addrs.first().copied() {
                            Some(a) => a,
                            None => {
                                if let Some(p) = &self.proxy {
                                    self.dns.resolve_proxy(p.addr.clone());
                                }
                                continue;
                            }
                        }
                    } else if let (Some(prefix), SocketAddr::V4(v4)) = (self.nat64_prefix, to) {
                        // On IPv6-only NAT64 networks, try direct IPv4 first, else NAT64
                        if self.sockets.udp4.is_none() {
                            SocketAddr::new(
                                IpAddr::V6(netif::synthesize_nat64(&prefix, *v4.ip())),
                                v4.port(),
                            )
                        } else {
                            to
                        }
                    } else {
                        to
                    };
                    let proxy_auth = use_proxy
                        .then(|| self.proxy.as_ref().and_then(|p| p.auth_b64.clone()))
                        .flatten();
                    if let Ok(s) = TcpStream::connect(dial_target) {
                        let _ = self.sockets.add_conn(
                            &self.poll,
                            s,
                            to,
                            true,
                            use_proxy,
                            proxy_auth,
                            use_upgrade,
                        );
                    }
                }
                // Non-blocking background DNS lookup (wakes poll loop on completion)
                Transmit::Resolve(host) => {
                    self.dns.resolve_relay(host);
                }
            }
        }
    }

    fn commands(&mut self, now: Instant) {
        let cmds: Vec<Cmd> = self.shared.cmds.lock().unwrap().drain(..).collect();
        for c in cmds {
            match c {
                Cmd::Connect {
                    who,
                    service,
                    reply,
                } => self.connect(now, who, service, reply, now + CONNECT_TIMEOUT),
                Cmd::Status(reply) => {
                    let _ = reply.send(self.status());
                }
            }
        }
    }

    fn connect(
        &mut self,
        now: Instant,
        who: String,
        service: String,
        reply: mpsc::Sender<Result<Stream>>,
        deadline: Instant,
    ) {
        match self.core.connect(now, &who) {
            Ok(key) => self.waiting.entry(key).or_default().push(Waiter {
                service,
                reply,
                deadline,
            }),
            // not in the directory yet: maybe once it comes
            Err(Error::Unknown(_)) if self.core.may_learn() && deadline > now => {
                self.unresolved.push((who, service, reply, deadline));
            }
            Err(e) => {
                let _ = reply.send(Err(e));
            }
        }
    }

    fn retry_unresolved(&mut self, now: Instant) {
        if self.unresolved.is_empty() {
            return;
        }
        let ready = !self.core.may_learn();
        let list = std::mem::take(&mut self.unresolved);
        for (who, service, reply, deadline) in list {
            if ready || self.core.lookup(&who).is_ok() || deadline <= now {
                let d = if deadline <= now { now } else { deadline };
                self.connect(now, who, service, reply, d);
            } else {
                self.unresolved.push((who, service, reply, deadline));
            }
        }
    }

    fn status(&self) -> Status {
        let sessions: HashMap<KeyId, &Session> =
            self.core.peer_sessions().into_iter().collect();
        let mut peers: Vec<PeerStatus> = self
            .core
            .members
            .values()
            .filter(|m| m.cert.key_id() != self.core.key())
            .map(|m| {
                let key = m.cert.key_id();
                let s = sessions.get(&key);
                PeerStatus {
                    name: m.cert.name.clone(),
                    key,
                    online: m.online,
                    path: s.map(|s| s.path),
                    rtt: s.and_then(|s| {
                        s.paths()
                            .iter()
                            .find(|p| p.addr == s.path)
                            .and_then(|p| p.rtt)
                            .or(s.rtt.sampled().then_some(s.rtt.srtt))
                    }),
                    streams: s.map_or(0, |s| s.stream_count()),
                }
            })
            .collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name));
        Status {
            name: self.core.name().to_string(),
            key: self.core.key(),
            port: self.sockets.port,
            relay: self.core.relay_up(),
            home_relay: self.core.home_relay(),
            hard_nat: self.core.hard_nat(),
            endpoints: self
                .core
                .endpoints()
                .into_iter()
                .map(|e| format!("{} ({})", e.addr, e.kind))
                .collect(),
            peers,
        }
    }

    fn core_events(&mut self, now: Instant) {
        while let Some(e) = self.core.poll_event() {
            match e {
                CoreEvent::Ready(key) => {
                    let Some(ws) = self.waiting.remove(&key) else {
                        continue;
                    };
                    for w in ws {
                        let r = self.open(now, key, &w.service);
                        let _ = w.reply.send(r);
                    }
                }
                CoreEvent::Unreachable(key, why) => {
                    let name = self.core.member_name(&key).unwrap_or("?").to_string();
                    self.log(&format!("{name}: unreachable: {why}"));
                    if let Some(ws) = self.waiting.remove(&key) {
                        for w in ws {
                            let _ = w
                                .reply
                                .send(Err(Error::Unreachable(format!("{name}: {why}"))));
                        }
                    }
                }
                CoreEvent::SessionClosed(idx, key, why) => {
                    let name = self.core.member_name(&key).unwrap_or("?").to_string();
                    self.log(&format!("{name}: session closed: {why}"));
                    let gone: Vec<StreamKey> = self
                        .streams
                        .keys()
                        .filter(|k| k.0 == idx)
                        .copied()
                        .collect();
                    for k in gone {
                        let s = self.streams.remove(&k).unwrap();
                        let mut st = s.lock();
                        if !st.eof || !st.sent {
                            st.error
                                .get_or_insert_with(|| format!("session closed: {why}"));
                        }
                        s.cv.notify_all();
                    }
                }
                CoreEvent::StreamOpened(idx, id) => {
                    let shared = Arc::new(StreamShared {
                        m: Mutex::new(StreamState {
                            header: Some(Vec::new()),
                            ..Default::default()
                        }),
                        cv: Condvar::new(),
                    });
                    self.streams.insert((idx, id), shared);
                    self.pump(now, (idx, id));
                }
                CoreEvent::Relay(up, why) => {
                    self.log(&format!("relay: {}: {why}", if up { "up" } else { "down" }));
                }
                CoreEvent::Path(key, p) => {
                    let name = self.core.member_name(&key).unwrap_or("?").to_string();
                    self.log(&format!("{name}: path {p}"));
                }
                CoreEvent::Log(s) => self.log(&s),
            }
        }
    }

    fn expire_waiters(&mut self, now: Instant) {
        for ws in self.waiting.values_mut() {
            ws.retain(|w| {
                if w.deadline <= now {
                    let _ = w.reply.send(Err(Error::Unreachable("timed out".into())));
                    false
                } else {
                    true
                }
            });
        }
        self.waiting.retain(|_, ws| !ws.is_empty());
    }

    fn peer_of(&self, key: &KeyId) -> Peer {
        Peer {
            key: *key,
            name: self.core.member_name(key).unwrap_or("?").to_string(),
        }
    }

    fn open(&mut self, now: Instant, key: KeyId, service: &str) -> Result<Stream> {
        let idx = self
            .core
            .ready(&key)
            .ok_or_else(|| Error::Unreachable("no session".into()))?;
        let s = self.core.session_mut(idx).unwrap();
        let id = s
            .open_stream(now)
            .ok_or_else(|| Error::Closed("session closing".into()))?;
        let mut header = vec![service.len() as u8];
        header.extend_from_slice(service.as_bytes());
        let _ = s.write(id, &header, now);
        let shared = Arc::new(StreamShared {
            m: Mutex::new(StreamState::default()),
            cv: Condvar::new(),
        });
        self.streams.insert((idx, id), shared.clone());
        self.core.poke(now, idx);
        Ok(Stream {
            shared,
            node: self.shared.clone(),
            key: (idx, id),
            peer: self.peer_of(&key),
        })
    }

    fn pump_all(&mut self, now: Instant) {
        let mut keys: HashSet<StreamKey> = self.shared.poked.lock().unwrap().drain().collect();
        for idx in self.core.touched() {
            if let Some(s) = self.core.session_mut(idx) {
                for id in std::mem::take(&mut s.touched) {
                    keys.insert((idx, id));
                }
            }
        }
        // streams waiting to write: room may have come with acks
        for (k, s) in &self.streams {
            let st = s.lock();
            if !st.out.is_empty() || (!st.sent && st.finish) {
                keys.insert(*k);
            }
        }
        let mut sessions = HashSet::new();
        for k in keys {
            self.pump(now, k);
            sessions.insert(k.0);
        }
        for idx in sessions {
            self.core.poke(now, idx);
            if let Some(s) = self.core.session_mut(idx) {
                s.cleanup();
            }
        }
    }

    /// Moves what's waiting between the session and the application
    fn pump(&mut self, now: Instant, k: StreamKey) {
        let Some(shared) = self.streams.get(&k).cloned() else {
            return;
        };
        let (idx, id) = k;
        let Some(s) = self.core.session_mut(idx) else {
            let mut st = shared.lock();
            st.error.get_or_insert_with(|| "session closed".into());
            shared.cv.notify_all();
            drop(st);
            self.streams.remove(&k);
            return;
        };
        let mut st = shared.lock();
        let mut changed = false;
        if let Some(code) = st.reset.take() {
            s.reset(id, code);
            s.stop(id, code);
            st.error.get_or_insert_with(|| "reset".into());
            changed = true;
        }
        // out
        while !st.out.is_empty() {
            let (a, b) = st.out.as_slices();
            let chunk = if a.is_empty() { b } else { a };
            match s.write(id, chunk, now) {
                Ok(0) => break,
                Ok(n) => {
                    st.out.drain(..n);
                    changed = true;
                }
                Err(_) => {
                    st.out.clear();
                    st.error
                        .get_or_insert_with(|| "the peer stopped reading".into());
                    changed = true;
                    break;
                }
            }
        }
        if st.finish && st.out.is_empty() {
            s.finish(id);
        }
        if let Some(code) = s.stopped(id)
            && st.error.is_none()
            && !st.released
        {
            if !st.out.is_empty() || !st.finish {
                st.error = Some(format!("the peer stopped reading ({code})"));
            }
            changed = true;
        }
        let sent = s.send_done(id) && st.out.is_empty() && st.finish;
        if sent != st.sent {
            st.sent = sent;
            changed = true;
        }
        // in
        let mut buf = [0u8; 16384];
        while st.inn.len() < APP_BUFFER && !st.eof && st.error.is_none() {
            let want = (APP_BUFFER - st.inn.len()).min(buf.len());
            match s.read(id, &mut buf[..want], now) {
                StreamRead::Data(n) => {
                    st.inn.extend(&buf[..n]);
                    changed = true;
                }
                StreamRead::Blocked => break,
                StreamRead::End => {
                    st.eof = true;
                    changed = true;
                }
                StreamRead::Reset(code) => {
                    st.error = Some(if code == u64::MAX {
                        "session closed".into()
                    } else {
                        format!("reset by the peer ({code})")
                    });
                    changed = true;
                }
            }
        }
        // a stream from the peer: its service first
        let mut incoming = None;
        if st.header.is_some() {
            loop {
                let h = st.header.as_ref().unwrap();
                if !h.is_empty() && h.len() == 1 + h[0] as usize {
                    break;
                }
                let Some(b) = st.inn.pop_front() else { break };
                st.header.as_mut().unwrap().push(b);
            }
            let h = st.header.as_ref().unwrap();
            if !h.is_empty() && h.len() == 1 + h[0] as usize {
                if h[0] == 0 {
                    st.released = true;
                } else {
                    incoming = Some(String::from_utf8_lossy(&h[1..]).into_owned());
                }
                st.header = None;
            } else if st.eof || st.error.is_some() {
                // gone before it said what for
                st.released = true;
            }
        }
        let released = st.released;
        if changed {
            shared.cv.notify_all();
        }
        drop(st);
        if released {
            // the session sends the rest on its own
            s.release(id);
            self.streams.remove(&k);
        }
        if let Some(service) = incoming {
            let key = self.core.session(idx).map(|s| s.peer).unwrap();
            let stream = Stream {
                shared,
                node: self.shared.clone(),
                key: k,
                peer: self.peer_of(&key),
            };
            self.shared.accept.lock().unwrap().push_back(Incoming {
                peer: stream.peer.clone(),
                service,
                stream,
            });
            self.shared.accept_cv.notify_all();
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
