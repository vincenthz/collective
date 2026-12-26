//! Port mapping on the home router, for the machine's UDP port: PCP, then
//! NAT-PMP, then UPnP IGD, on the default gateway.
//!
//! The router then forwards what reaches its public address at the mapped
//! port to us, and that address becomes a `mapped` endpoint. All of it is
//! blocking, with short timeouts, and runs on its own thread
//! ([`PortMapper`]) beside the poll loop.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::OnceLock;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// How long a mapping is asked for; it is renewed after half of it
pub const LIFETIME: Duration = Duration::from_secs(2 * 3600);
/// After a failure, the next attempt
pub const RETRY: Duration = Duration::from_secs(5 * 60);
/// The port PCP and NAT-PMP servers listen at, on the gateway
pub const PCP_PORT: u16 = 5351;
/// The time given to PCP, then to NAT-PMP
const UDP_BUDGET: Duration = Duration::from_secs(1);
/// The time given to UPnP, all of it
const UPNP_BUDGET: Duration = Duration::from_secs(3);
const SSDP_GROUP: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900);
/// The UPnP services that map ports, the preferred first
pub const UPNP_SERVICES: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];
const UDP: u8 = 17;
const DESCRIPTION: &str = "collective";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Pcp,
    NatPmp,
    Upnp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    /// Where the rest of the internet reaches us
    pub external: SocketAddr,
    pub method: Method,
    pub lifetime: Duration,
}

/// Why a PCP or NAT-PMP exchange didn't map
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Nothing (that made sense) came back in time
    NoAnswer,
    /// The server speaks another version: PCP to a NAT-PMP server
    Unsupported,
    /// The server answered with this result code
    Refused(u16),
}

// ---------------------------------------------------------------------------
// The gateway

/// The IPv4 default gateway: Linux parses /proc/net/route; macOS runs
/// `route -n get default` and parses `gateway:` (numeric only); Windows
/// asks for the best route to a public address (route and interface
/// metrics counted) and takes its next hop
pub fn default_gateway() -> Option<Ipv4Addr> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/net/route").ok()?;
        parse_proc_net_route(&text)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetBestRoute2, MIB_IPFORWARD_ROW2,
        };
        use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};
        // SAFETY: plain C data, all zeros is valid
        let mut dest: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        dest.Ipv4.sin_family = AF_INET;
        // 192.0.2.1 (TEST-NET-1): never on a LAN, so it takes the default
        // route; nothing is sent
        dest.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 0, 2, 1]);
        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: as above
        let mut src: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        // SAFETY: valid pointers for the call; no interface given
        let r = unsafe {
            GetBestRoute2(
                std::ptr::null(),
                0,
                std::ptr::null(),
                &dest,
                0,
                &mut row,
                &mut src,
            )
        };
        if r != ERROR_SUCCESS {
            return None;
        }
        // SAFETY: an IPv4 route's next hop is an IPv4 address
        let (family, hop) = unsafe { (row.NextHop.si_family, row.NextHop.Ipv4.sin_addr.S_un.S_addr) };
        let gw = Ipv4Addr::from(hop.to_ne_bytes());
        (family == AF_INET && !gw.is_unspecified()).then_some(gw)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let out = std::process::Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        parse_route_get(&String::from_utf8_lossy(&out.stdout))
    }
}

/// The default route of /proc/net/route: its destination is 0 and it has a
/// gateway (flag 2); addresses are the kernel's bytes, printed in hex as a
/// native u32
pub fn parse_proc_net_route(text: &str) -> Option<Ipv4Addr> {
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || f[1] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(f[3], 16).ok()?;
        if flags & 2 == 0 {
            continue;
        }
        let gw = u32::from_str_radix(f[2], 16).ok()?;
        let gw = Ipv4Addr::from(gw.to_ne_bytes());
        if !gw.is_unspecified() {
            return Some(gw);
        }
    }
    None
}

/// The `gateway:` line of `route -n get default`, when it's an address
pub fn parse_route_get(text: &str) -> Option<Ipv4Addr> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("gateway:"))
        .find_map(|g| g.trim().parse().ok())
}

/// The local IPv4 address used to reach `gw` (connect a UDP socket, read
/// local_addr)
pub fn local_addr_to(gw: Ipv4Addr) -> Option<Ipv4Addr> {
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    s.connect((gw, PCP_PORT)).ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(a) if !a.is_unspecified() => Some(a),
        _ => None,
    }
}

/// The IPv6 default gateway, if any (for IPv6 PCP firewall pinholes).
pub fn default_gateway_v6() -> Option<Ipv6Addr> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/net/ipv6_route").ok()?;
        parse_proc_net_ipv6_route(&text)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let out = std::process::Command::new("/sbin/route")
            .args(["-n", "get", "-inet6", "default"])
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        parse_route_get_v6(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(windows)]
    {
        None
    }
}

/// Parses default IPv6 route from `/proc/net/ipv6_route`
#[cfg(any(target_os = "linux", test))]
pub fn parse_proc_net_ipv6_route(text: &str) -> Option<Ipv6Addr> {
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 9 || f[0] != "00000000000000000000000000000000" || f[1] != "00" {
            continue;
        }
        let flags = u32::from_str_radix(f[8], 16).ok()?;
        if flags & 2 == 0 {
            continue;
        }
        if f[4].len() != 32 {
            continue;
        }
        let mut bytes = [0u8; 16];
        for i in 0..16 {
            bytes[i] = u8::from_str_radix(&f[4][i * 2..i * 2 + 2], 16).ok()?;
        }
        let gw = Ipv6Addr::from(bytes);
        if !gw.is_unspecified() {
            return Some(gw);
        }
    }
    None
}

/// Parses `gateway:` from macOS/BSD `route -n get -inet6 default`
#[cfg(any(not(any(target_os = "linux", windows)), test))]
pub fn parse_route_get_v6(text: &str) -> Option<Ipv6Addr> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("gateway:"))
        .find_map(|g| {
            let g = g.trim();
            let ip_part = g.split('%').next().unwrap_or(g);
            ip_part.parse().ok()
        })
}

/// Global local IPv6 address used toward external destinations
pub fn local_addr_v6() -> Option<Ipv6Addr> {
    crate::netif::endpoint_addrs().into_iter().find_map(|ip| match ip {
        IpAddr::V6(v6) if crate::netif::is_public_ip(IpAddr::V6(v6)) => Some(v6),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// One attempt, and undoing it

/// One attempt: probes PCP/NAT-PMP and UPnP IGD concurrently on the IPv4
/// default gateway, preferring PCP -> NAT-PMP -> UPnP, and rejects private or
/// CGNAT external IPs (double NAT).
pub fn map_once(internal_port: u16, lifetime: Duration) -> Option<Mapping> {
    let gw = default_gateway()?;
    let local = local_addr_to(gw)?;
    let m = map_via(
        SocketAddr::new(gw.into(), PCP_PORT),
        local,
        internal_port,
        lifetime,
        true,
    )?;
    // Reject RFC 1918 / CGNAT external IPs returned behind double NAT
    crate::netif::is_public_ip(m.external.ip()).then_some(m)
}

/// Best-effort IPv6 PCP firewall pinhole on the IPv6 default gateway (if any).
pub fn map_once_v6(internal_port: u16, lifetime: Duration) -> Option<Mapping> {
    let gw = default_gateway_v6()?;
    // Link-local gateways need a scope id which SocketAddr::V6 requires; only
    // attempt PCP over routable/ULA IPv6 gateways directly.
    if (gw.segments()[0] & 0xffc0) == 0xfe80 {
        return None;
    }
    let local = local_addr_v6()?;
    let m = pcp_map_v6(
        SocketAddr::new(gw.into(), PCP_PORT),
        local,
        internal_port,
        lifetime,
    )
    .ok()?;
    crate::netif::is_public_ip(m.external.ip()).then_some(m)
}

/// [`map_once`] at a given PCP/NAT-PMP server, UPnP optional (tests).
/// Probes PCP/NAT-PMP and UPnP concurrently so worst-case latency is bounded
/// by `max(PCP+NAT-PMP, UPnP)` rather than their sum.
fn map_via(
    gw: SocketAddr,
    local: Ipv4Addr,
    internal_port: u16,
    lifetime: Duration,
    upnp: bool,
) -> Option<Mapping> {
    let IpAddr::V4(gw_ip) = gw.ip() else {
        return None;
    };
    if !upnp {
        return match pcp_map(gw, local, internal_port, lifetime) {
            Ok(m) => Some(m),
            Err(Failure::NoAnswer | Failure::Unsupported) => {
                natpmp_map(gw, internal_port, lifetime).ok()
            }
            Err(Failure::Refused(_)) => None,
        };
    }
    thread::scope(|s| {
        let upnp_h = s.spawn(move || {
            upnp_map(
                gw_ip,
                local,
                internal_port,
                lifetime,
                Instant::now() + UPNP_BUDGET,
            )
        });
        let pcp_res = match pcp_map(gw, local, internal_port, lifetime) {
            Ok(m) => Some(m),
            Err(Failure::NoAnswer | Failure::Unsupported) => {
                natpmp_map(gw, internal_port, lifetime).ok()
            }
            Err(Failure::Refused(_)) => None,
        };
        if let Some(m) = pcp_res {
            return Some(m);
        }
        upnp_h.join().ok().flatten()
    })
}

/// Best effort: delete the mapping (PCP/NAT-PMP lifetime 0, UPnP
/// DeletePortMapping)
pub fn unmap(m: &Mapping, internal_port: u16) {
    let Some(gw) = default_gateway() else { return };
    let pcp = SocketAddr::new(gw.into(), PCP_PORT);
    match m.method {
        Method::Pcp => {
            if let Some(local) = local_addr_to(gw) {
                let _ = pcp_map(pcp, local, internal_port, Duration::ZERO);
            }
        }
        Method::NatPmp => {
            let _ = natpmp_unmap(pcp, internal_port);
        }
        Method::Upnp => {
            if let Some(local) = local_addr_to(gw) {
                upnp_unmap(gw, local, m.external.port(), Instant::now() + UPNP_BUDGET);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The background thread

/// Best effort: delete an IPv6 PCP pinhole
pub fn unmap_v6(internal_port: u16) {
    let Some(gw) = default_gateway_v6() else {
        return;
    };
    if (gw.segments()[0] & 0xffc0) == 0xfe80 {
        return;
    }
    if let Some(local) = local_addr_v6() {
        let _ = pcp_map_v6(
            SocketAddr::new(gw.into(), PCP_PORT),
            local,
            internal_port,
            Duration::ZERO,
        );
    }
}

enum MapperCmd {
    Refresh,
    Stop,
}

/// A background thread keeping a mapping: it maps at once, renews after
/// half the lifetime, tries again every 5 min after a failure, immediately
/// re-maps when [`PortMapper::refresh`] is called (e.g. after a Wi-Fi roam or
/// gateway change), and says when the external address changes (`Some`) or the
/// mapping is lost (`None`). Stopping it (or dropping it) unmaps.
pub struct PortMapper {
    cmd: Option<mpsc::Sender<MapperCmd>>,
    thread: Option<JoinHandle<()>>,
}

impl PortMapper {
    pub fn spawn(internal_port: u16, notify: Box<dyn Fn(Option<SocketAddr>) + Send>) -> PortMapper {
        let (tx, rx) = mpsc::channel::<MapperCmd>();
        let thread = thread::spawn(move || {
            let mut current: Option<Mapping> = None;
            let mut has_v6;
            loop {
                // Best-effort IPv6 PCP firewall pinhole alongside IPv4 mapping
                has_v6 = map_once_v6(internal_port, LIFETIME).is_some();
                let wait = match map_once(internal_port, LIFETIME) {
                    Some(m) => {
                        if current.as_ref().map(|c| c.external) != Some(m.external) {
                            notify(Some(m.external));
                        }
                        let wait = (m.lifetime / 2).max(Duration::from_secs(30));
                        current = Some(m);
                        wait
                    }
                    None => {
                        if current.take().is_some() {
                            notify(None);
                        }
                        RETRY
                    }
                };
                match rx.recv_timeout(wait) {
                    Err(RecvTimeoutError::Timeout) | Ok(MapperCmd::Refresh) => {
                        // Drain any burst of refresh signals
                        while let Ok(c) = rx.try_recv() {
                            if matches!(c, MapperCmd::Stop) {
                                if let Some(m) = current {
                                    unmap(&m, internal_port);
                                }
                                if has_v6 {
                                    unmap_v6(internal_port);
                                }
                                return;
                            }
                        }
                    }
                    Ok(MapperCmd::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            if let Some(m) = current {
                unmap(&m, internal_port);
            }
            if has_v6 {
                unmap_v6(internal_port);
            }
        });
        PortMapper {
            cmd: Some(tx),
            thread: Some(thread),
        }
    }

    /// Wakes the mapper immediately (e.g. on OS network/gateway change)
    pub fn refresh(&self) {
        if let Some(tx) = &self.cmd {
            let _ = tx.send(MapperCmd::Refresh);
        }
    }

    /// Ends the thread, which unmaps first
    pub fn stop(self) {}
}

impl Drop for PortMapper {
    fn drop(&mut self) {
        if let Some(tx) = self.cmd.take() {
            let _ = tx.send(MapperCmd::Stop);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

// ---------------------------------------------------------------------------
// UDP request/response, retransmitted

/// Sends `req` to `gw` at 0, 250, 750 ms... until `accept` takes an answer
/// or `budget` is spent
fn exchange<T>(
    gw: SocketAddr,
    req: &[u8],
    budget: Duration,
    accept: impl Fn(&[u8]) -> Option<T>,
) -> Option<T> {
    let bind: SocketAddr = match gw {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let s = UdpSocket::bind(bind).ok()?;
    s.connect(gw).ok()?;
    let deadline = Instant::now() + budget;
    let mut interval = Duration::from_millis(250);
    let mut buf = [0u8; 1100];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        s.send(req).ok()?;
        let resend = (now + interval).min(deadline);
        interval *= 2;
        loop {
            let left = resend.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            s.set_read_timeout(Some(left)).ok()?;
            match s.recv(&mut buf) {
                Ok(n) => {
                    if let Some(t) = accept(&buf[..n]) {
                        return Some(t);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // nothing listens there (ICMP port unreachable)
                Err(_) => return None,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PCP (RFC 6887)

/// The nonce of our PCP mappings: the same for the life of the process, so
/// renewing and deleting match the mapping
fn pcp_nonce() -> [u8; 12] {
    static NONCE: OnceLock<[u8; 12]> = OnceLock::new();
    *NONCE.get_or_init(crate::os::random)
}

fn mapped_v6(a: Ipv4Addr) -> [u8; 16] {
    a.to_ipv6_mapped().octets()
}

/// A MAP request for UDP `internal_port` over IPv4 or native IPv6 (firewall pinhole).
pub fn pcp_map_request_ip(
    client: IpAddr,
    nonce: &[u8; 12],
    internal_port: u16,
    lifetime: u32,
) -> [u8; 60] {
    let mut r = [0u8; 60];
    r[0] = 2; // version
    r[1] = 1; // MAP, a request
    r[4..8].copy_from_slice(&lifetime.to_be_bytes());
    let (client_bytes, ext_bytes) = match client {
        IpAddr::V4(v4) => (mapped_v6(v4), mapped_v6(Ipv4Addr::UNSPECIFIED)),
        IpAddr::V6(v6) => (v6.octets(), v6.octets()),
    };
    r[8..24].copy_from_slice(&client_bytes);
    r[24..36].copy_from_slice(nonce);
    r[36] = UDP;
    r[40..42].copy_from_slice(&internal_port.to_be_bytes());
    r[42..44].copy_from_slice(&internal_port.to_be_bytes());
    r[44..60].copy_from_slice(&ext_bytes);
    r
}

/// A MAP request for UDP `internal_port`, asking for the same external
/// port, from `client` (our address towards the gateway)
pub fn pcp_map_request(
    client: Ipv4Addr,
    nonce: &[u8; 12],
    internal_port: u16,
    lifetime: u32,
) -> [u8; 60] {
    pcp_map_request_ip(IpAddr::V4(client), nonce, internal_port, lifetime)
}

/// A MAP response to our request: the external address and the lifetime
/// granted, or why not; `None` when it isn't an answer to it
pub fn parse_pcp_response(
    resp: &[u8],
    nonce: &[u8; 12],
    internal_port: u16,
) -> Option<Result<(SocketAddr, Duration), Failure>> {
    // a NAT-PMP server answers any other version with its own version 0
    if resp.len() >= 4 && resp[0] == 0 {
        return Some(Err(Failure::Unsupported));
    }
    if resp.len() < 24 || resp[0] != 2 || resp[1] != 0x81 {
        return None;
    }
    let code = resp[3];
    if code == 1 {
        return Some(Err(Failure::Unsupported));
    }
    if code != 0 {
        return Some(Err(Failure::Refused(code as u16)));
    }
    if resp.len() < 60 || &resp[24..36] != nonce || resp[36] != UDP {
        return None;
    }
    if u16::from_be_bytes([resp[40], resp[41]]) != internal_port {
        return None;
    }
    let lifetime = u32::from_be_bytes(resp[4..8].try_into().ok()?);
    let port = u16::from_be_bytes([resp[42], resp[43]]);
    let ip6 = Ipv6Addr::from(<[u8; 16]>::try_from(&resp[44..60]).ok()?);
    let ip = match ip6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(ip6),
    };
    Some(Ok((
        SocketAddr::new(ip, port),
        Duration::from_secs(lifetime.into()),
    )))
}

/// A PCP MAP exchange with the server at `gw`; a zero `lifetime` deletes
pub fn pcp_map(
    gw: SocketAddr,
    client: Ipv4Addr,
    internal_port: u16,
    lifetime: Duration,
) -> Result<Mapping, Failure> {
    let nonce = pcp_nonce();
    let secs = lifetime.as_secs().min(u32::MAX as u64) as u32;
    let req = pcp_map_request(client, &nonce, internal_port, secs);
    match exchange(gw, &req, UDP_BUDGET, |r| {
        parse_pcp_response(r, &nonce, internal_port)
    }) {
        None => Err(Failure::NoAnswer),
        Some(Err(f)) => Err(f),
        Some(Ok((external, lifetime))) => Ok(Mapping {
            external,
            method: Method::Pcp,
            lifetime,
        }),
    }
}

/// An IPv6 PCP MAP exchange (opens a firewall pinhole on IPv6 CPEs).
pub fn pcp_map_v6(
    gw: SocketAddr,
    client: Ipv6Addr,
    internal_port: u16,
    lifetime: Duration,
) -> Result<Mapping, Failure> {
    let nonce = pcp_nonce();
    let secs = lifetime.as_secs().min(u32::MAX as u64) as u32;
    let req = pcp_map_request_ip(IpAddr::V6(client), &nonce, internal_port, secs);
    match exchange(gw, &req, UDP_BUDGET, |r| {
        parse_pcp_response(r, &nonce, internal_port)
    }) {
        None => Err(Failure::NoAnswer),
        Some(Err(f)) => Err(f),
        Some(Ok((external, lifetime))) => Ok(Mapping {
            external,
            method: Method::Pcp,
            lifetime,
        }),
    }
}

// ---------------------------------------------------------------------------
// NAT-PMP (RFC 6886)

/// Asks for the external address
pub fn natpmp_address_request() -> [u8; 2] {
    [0, 0]
}

/// The external address, or why not
pub fn parse_natpmp_address(resp: &[u8]) -> Option<Result<Ipv4Addr, Failure>> {
    if resp.len() < 8 || resp[0] != 0 || resp[1] != 128 {
        return None;
    }
    let code = u16::from_be_bytes([resp[2], resp[3]]);
    if code != 0 {
        return Some(Err(Failure::Refused(code)));
    }
    if resp.len() < 12 {
        return None;
    }
    Some(Ok(Ipv4Addr::new(resp[8], resp[9], resp[10], resp[11])))
}

/// Maps UDP `internal_port` to `external_port` (0 to delete, with a zero
/// lifetime)
pub fn natpmp_map_request(internal_port: u16, external_port: u16, lifetime: u32) -> [u8; 12] {
    let mut r = [0u8; 12];
    r[1] = 1; // UDP
    r[4..6].copy_from_slice(&internal_port.to_be_bytes());
    r[6..8].copy_from_slice(&external_port.to_be_bytes());
    r[8..12].copy_from_slice(&lifetime.to_be_bytes());
    r
}

/// The external port and the lifetime granted, or why not
pub fn parse_natpmp_map(
    resp: &[u8],
    internal_port: u16,
) -> Option<Result<(u16, Duration), Failure>> {
    if resp.len() < 8 || resp[0] != 0 || resp[1] != 129 {
        return None;
    }
    let code = u16::from_be_bytes([resp[2], resp[3]]);
    if code != 0 {
        return Some(Err(Failure::Refused(code)));
    }
    if resp.len() < 16 || u16::from_be_bytes([resp[8], resp[9]]) != internal_port {
        return None;
    }
    let port = u16::from_be_bytes([resp[10], resp[11]]);
    let lifetime = u32::from_be_bytes(resp[12..16].try_into().ok()?);
    Some(Ok((port, Duration::from_secs(lifetime.into()))))
}

/// The external address, then the mapping, from the server at `gw`
pub fn natpmp_map(
    gw: SocketAddr,
    internal_port: u16,
    lifetime: Duration,
) -> Result<Mapping, Failure> {
    let ip = exchange(
        gw,
        &natpmp_address_request(),
        UDP_BUDGET,
        parse_natpmp_address,
    )
    .ok_or(Failure::NoAnswer)??;
    let secs = lifetime.as_secs().min(u32::MAX as u64) as u32;
    let req = natpmp_map_request(internal_port, internal_port, secs);
    let (port, lifetime) = exchange(gw, &req, UDP_BUDGET, |r| parse_natpmp_map(r, internal_port))
        .ok_or(Failure::NoAnswer)??;
    Ok(Mapping {
        external: SocketAddr::new(ip.into(), port),
        method: Method::NatPmp,
        lifetime,
    })
}

/// Deletes our mapping of `internal_port`
pub fn natpmp_unmap(gw: SocketAddr, internal_port: u16) -> Result<(), Failure> {
    let req = natpmp_map_request(internal_port, 0, 0);
    exchange(gw, &req, UDP_BUDGET, |r| parse_natpmp_map(r, internal_port))
        .ok_or(Failure::NoAnswer)?
        .map(|_| ())
}

// ---------------------------------------------------------------------------
// UPnP IGD

/// An SSDP M-SEARCH for `st`
pub fn ssdp_search(st: &str) -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n"
    )
}

/// The LOCATION of an SSDP answer
pub fn parse_ssdp_location(resp: &str) -> Option<String> {
    if !resp.starts_with("HTTP/1.") && !resp.starts_with("NOTIFY") {
        return None;
    }
    resp.lines().find_map(|l| {
        let (name, value) = l.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("location")
            .then(|| value.trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

/// The description URLs of the gateways that answer, those at `gw` first
fn ssdp_discover(gw: Ipv4Addr, local: Ipv4Addr, deadline: Instant) -> Vec<String> {
    let Ok(s) = UdpSocket::bind((local, 0)) else {
        return Vec::new();
    };
    let _ = s.set_multicast_ttl_v4(2);
    for st in UPNP_SERVICES {
        let _ = s.send_to(ssdp_search(st).as_bytes(), SSDP_GROUP);
    }
    // a gateway that ignores multicast may still answer to itself
    let _ = s.send_to(ssdp_search(UPNP_SERVICES[1]).as_bytes(), (gw, 1900));
    let wait = (deadline - UPNP_BUDGET / 3).max(Instant::now() + Duration::from_millis(200));
    let (mut ours, mut others) = (Vec::new(), Vec::new());
    let mut buf = [0u8; 2048];
    loop {
        let left = wait.min(deadline).saturating_duration_since(Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            break;
        }
        let Ok((n, from)) = s.recv_from(&mut buf) else {
            break;
        };
        let Some(loc) = parse_ssdp_location(&String::from_utf8_lossy(&buf[..n])) else {
            continue;
        };
        let list = if from.ip() == IpAddr::V4(gw) {
            &mut ours
        } else {
            &mut others
        };
        if !list.contains(&loc) {
            list.push(loc);
        }
        // the gateway answered: no need to wait for the others
        if !ours.is_empty() {
            break;
        }
    }
    ours.extend(others);
    ours
}

/// `http://host[:port]/path` as (host, port, path)
pub fn parse_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !hostport.ends_with(']') => (h, p.parse().ok()?),
        _ => (hostport, 80),
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port, path.to_string()))
}

/// `rel` against `base`: absolute, rooted, or relative to its directory
pub fn resolve_url(base: &str, rel: &str) -> Option<String> {
    if rel.starts_with("http://") {
        return Some(rel.to_string());
    }
    let (host, port, path) = parse_url(base)?;
    let root = format!("http://{host}:{port}");
    if rel.starts_with('/') {
        return Some(format!("{root}{rel}"));
    }
    let dir = &path[..path.rfind('/').map_or(0, |i| i + 1)];
    let dir = if dir.is_empty() { "/" } else { dir };
    Some(format!("{root}{dir}{rel}"))
}

/// A tag of an XML text: (start, end past '>', closing, local name)
fn xml_tags(xml: &str) -> Vec<(usize, usize, bool, &str)> {
    let mut tags = Vec::new();
    let mut i = 0;
    while let Some(lt) = xml[i..].find('<').map(|p| p + i) {
        let Some(gt) = xml[lt..].find('>').map(|p| p + lt) else {
            break;
        };
        let inner = &xml[lt + 1..gt];
        i = gt + 1;
        if inner.starts_with('?') || inner.starts_with('!') {
            continue;
        }
        let (closing, inner) = match inner.strip_prefix('/') {
            Some(r) => (true, r),
            None => (false, inner),
        };
        let name = inner
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let local = name.rsplit(':').next().unwrap_or(name);
        tags.push((lt, gt + 1, closing, local));
    }
    tags
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// What is inside each `<name>...</name>` (any namespace prefix)
fn xml_blocks<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut start = None;
    for (lt, end, closing, local) in xml_tags(xml) {
        if !local.eq_ignore_ascii_case(name) {
            continue;
        }
        match (closing, start) {
            (false, _) => start = Some(end),
            (true, Some(s)) => {
                out.push(&xml[s..lt]);
                start = None;
            }
            (true, None) => {}
        }
    }
    out
}

/// The text of the first `<name>` element
pub fn xml_text(xml: &str, name: &str) -> Option<String> {
    xml_blocks(xml, name).first().map(|t| unescape(t.trim()))
}

/// The service and the absolute control URL of the first of `services`
/// (in their order) that the description has, resolved against its
/// URLBase or else `location`
pub fn find_control_url(xml: &str, location: &str, services: &[&str]) -> Option<(String, String)> {
    let base = xml_text(xml, "URLBase")
        .filter(|b| b.starts_with("http://"))
        .unwrap_or_else(|| location.to_string());
    let found: Vec<(String, String)> = xml_blocks(xml, "service")
        .into_iter()
        .filter_map(|s| Some((xml_text(s, "serviceType")?, xml_text(s, "controlURL")?)))
        .collect();
    services.iter().find_map(|want| {
        let (st, url) = found.iter().find(|(st, _)| st.eq_ignore_ascii_case(want))?;
        Some((st.clone(), resolve_url(&base, url)?))
    })
}

/// A SOAP request body for `action` of `service`, its arguments in order
pub fn soap_envelope(service: &str, action: &str, args: &[(&str, &str)]) -> String {
    let mut body = String::new();
    for (k, v) in args {
        body.push_str(&format!("<{k}>{v}</{k}>"));
    }
    format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:{action} xmlns:u=\"{service}\">{body}</u:{action}></s:Body></s:Envelope>\r\n"
    )
}

/// The address of a GetExternalIPAddress answer
pub fn parse_soap_external_ip(body: &str) -> Option<Ipv4Addr> {
    xml_text(body, "NewExternalIPAddress")?.parse().ok()
}

/// The UPnP error code of a SOAP fault
pub fn parse_soap_error_code(body: &str) -> Option<u16> {
    xml_text(body, "errorCode")?.parse().ok()
}

/// An HTTP response: its status, headers and (decoded) body
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A whole response as read until the connection closed: chunked,
/// Content-Length, or all that came
pub fn parse_http_response(data: &[u8]) -> Option<HttpResponse> {
    let head_end = find(data, b"\r\n\r\n")?;
    let head = std::str::from_utf8(&data[..head_end]).ok()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    if !status_line.starts_with("HTTP/1.") {
        return None;
    }
    let status = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let mut resp = HttpResponse {
        status,
        headers,
        body: Vec::new(),
    };
    let rest = &data[head_end + 4..];
    let chunked = resp
        .header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        let mut r = rest;
        loop {
            let eol = find(r, b"\r\n")?;
            let size = std::str::from_utf8(&r[..eol]).ok()?;
            let size = size.split(';').next()?.trim();
            let size = usize::from_str_radix(size, 16).ok()?;
            r = &r[eol + 2..];
            if size == 0 {
                break;
            }
            if r.len() < size {
                return None;
            }
            resp.body.extend_from_slice(&r[..size]);
            r = &r[size..];
            r = r.strip_prefix(b"\r\n").unwrap_or(r);
        }
    } else if let Some(len) = resp
        .header("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        resp.body = rest.get(..len)?.to_vec();
    } else {
        resp.body = rest.to_vec();
    }
    Some(resp)
}

/// One HTTP/1.1 request, `Connection: close`, done by `deadline`
fn http_request(
    url: &str,
    method: &str,
    headers: &[(&str, &str)],
    body: &str,
    deadline: Instant,
) -> Option<HttpResponse> {
    let (host, port, path) = parse_url(url)?;
    let left = || deadline.saturating_duration_since(Instant::now());
    let addr: SocketAddr = (
        host.trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
            .ok()?,
        port,
    )
        .into();
    let mut s = TcpStream::connect_timeout(&addr, left().max(Duration::from_millis(1))).ok()?;
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    req.push_str(body);
    s.set_write_timeout(Some(left().max(Duration::from_millis(1))))
        .ok()?;
    s.write_all(req.as_bytes()).ok()?;
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let l = left();
        if l.is_zero() || data.len() > 1 << 20 {
            break;
        }
        s.set_read_timeout(Some(l)).ok()?;
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    parse_http_response(&data)
}

/// A SOAP action: Ok(body) on 200, Err(UPnP error code, 0 if none)
fn soap(
    control: &str,
    service: &str,
    action: &str,
    args: &[(&str, &str)],
    deadline: Instant,
) -> Result<String, u16> {
    let body = soap_envelope(service, action, args);
    let soap_action = format!("\"{service}#{action}\"");
    let resp = http_request(
        control,
        "POST",
        &[
            ("Content-Type", "text/xml; charset=\"utf-8\""),
            ("SOAPAction", &soap_action),
        ],
        &body,
        deadline,
    )
    .ok_or(0u16)?;
    let text = String::from_utf8_lossy(&resp.body).into_owned();
    if resp.status == 200 {
        Ok(text)
    } else {
        Err(parse_soap_error_code(&text).unwrap_or(0))
    }
}

/// The gateway's port mapping service: (service type, control URL)
fn upnp_service(gw: Ipv4Addr, local: Ipv4Addr, deadline: Instant) -> Option<(String, String)> {
    ssdp_discover(gw, local, deadline)
        .into_iter()
        .find_map(|loc| {
            let desc = http_request(&loc, "GET", &[], "", deadline)?;
            if desc.status != 200 {
                return None;
            }
            find_control_url(&String::from_utf8_lossy(&desc.body), &loc, &UPNP_SERVICES)
        })
}

/// UPnP error: the external port is taken by another client
const UPNP_CONFLICT: u16 = 718;
/// UPnP error: only permanent (lease 0) mappings
const UPNP_ONLY_PERMANENT: u16 = 725;

fn upnp_map(
    gw: Ipv4Addr,
    local: Ipv4Addr,
    internal_port: u16,
    lifetime: Duration,
    deadline: Instant,
) -> Option<Mapping> {
    let (service, control) = upnp_service(gw, local, deadline)?;
    let body = soap(&control, &service, "GetExternalIPAddress", &[], deadline).ok()?;
    let ip = parse_soap_external_ip(&body).filter(|ip| !ip.is_unspecified())?;
    let mut external = internal_port;
    let mut lease = lifetime.as_secs().min(u32::MAX as u64);
    let (mut retried_port, mut retried_lease) = (false, false);
    let (local_s, internal_s) = (local.to_string(), internal_port.to_string());
    loop {
        let (ext_s, lease_s) = (external.to_string(), lease.to_string());
        let args = [
            ("NewRemoteHost", ""),
            ("NewExternalPort", ext_s.as_str()),
            ("NewProtocol", "UDP"),
            ("NewInternalPort", internal_s.as_str()),
            ("NewInternalClient", local_s.as_str()),
            ("NewEnabled", "1"),
            ("NewPortMappingDescription", DESCRIPTION),
            ("NewLeaseDuration", lease_s.as_str()),
        ];
        match soap(&control, &service, "AddPortMapping", &args, deadline) {
            Ok(_) => {
                return Some(Mapping {
                    external: SocketAddr::new(ip.into(), external),
                    method: Method::Upnp,
                    // a permanent mapping is renewed as if it weren't
                    lifetime,
                });
            }
            Err(UPNP_CONFLICT) if !retried_port => {
                retried_port = true;
                external = 10000 + (u32::from_le_bytes(crate::os::random()) % 55000) as u16;
            }
            Err(UPNP_ONLY_PERMANENT) if !retried_lease => {
                retried_lease = true;
                lease = 0;
            }
            Err(_) => return None,
        }
    }
}

fn upnp_unmap(gw: Ipv4Addr, local: Ipv4Addr, external_port: u16, deadline: Instant) {
    let Some((service, control)) = upnp_service(gw, local, deadline) else {
        return;
    };
    let port = external_port.to_string();
    let args = [
        ("NewRemoteHost", ""),
        ("NewExternalPort", port.as_str()),
        ("NewProtocol", "UDP"),
    ];
    let _ = soap(&control, &service, "DeletePortMapping", &args, deadline);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_endian = "little")]
    fn proc_net_route() {
        let text = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                    eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
                    eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
        assert_eq!(
            parse_proc_net_route(text),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(parse_proc_net_route("Iface\tDestination\n"), None);
    }

    #[test]
    fn route_get() {
        let text = "   route to: default\ndestination: default\n       mask: default\n    gateway: 10.0.0.1\n  interface: en0\n";
        assert_eq!(parse_route_get(text), Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(parse_route_get("    gateway: link#5\n"), None);
    }

    #[test]
    fn pcp_request_layout() {
        let nonce = [7u8; 12];
        let r = pcp_map_request(Ipv4Addr::new(192, 168, 1, 20), &nonce, 7701, 7200);
        assert_eq!(&r[..4], &[2, 1, 0, 0]);
        assert_eq!(&r[4..8], &7200u32.to_be_bytes());
        assert_eq!(
            &r[8..24],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 20]
        );
        assert_eq!(&r[24..36], &nonce);
        assert_eq!(r[36], 17);
        assert_eq!(&r[40..44], &[0x1e, 0x15, 0x1e, 0x15]);
        assert_eq!(
            &r[44..60],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0]
        );
    }

    fn pcp_response(
        nonce: &[u8; 12],
        code: u8,
        port: u16,
        ext: Ipv4Addr,
        lifetime: u32,
    ) -> Vec<u8> {
        let mut r = vec![0u8; 60];
        r[0] = 2;
        r[1] = 0x81;
        r[3] = code;
        r[4..8].copy_from_slice(&lifetime.to_be_bytes());
        r[24..36].copy_from_slice(nonce);
        r[36] = 17;
        r[40..42].copy_from_slice(&port.to_be_bytes());
        r[42..44].copy_from_slice(&41641u16.to_be_bytes());
        r[44..60].copy_from_slice(&ext.to_ipv6_mapped().octets());
        r
    }

    #[test]
    fn pcp_response_parse() {
        let nonce = [3u8; 12];
        let ext = Ipv4Addr::new(81, 2, 3, 4);
        let r = pcp_response(&nonce, 0, 7701, ext, 3600);
        assert_eq!(
            parse_pcp_response(&r, &nonce, 7701),
            Some(Ok((
                "81.2.3.4:41641".parse().unwrap(),
                Duration::from_secs(3600)
            )))
        );
        // not ours: another nonce, another port
        assert_eq!(parse_pcp_response(&r, &[4; 12], 7701), None);
        assert_eq!(parse_pcp_response(&r, &nonce, 7702), None);
        let r = pcp_response(&nonce, 2, 7701, ext, 0);
        assert_eq!(
            parse_pcp_response(&r, &nonce, 7701),
            Some(Err(Failure::Refused(2)))
        );
        let r = pcp_response(&nonce, 1, 7701, ext, 0);
        assert_eq!(
            parse_pcp_response(&r, &nonce, 7701),
            Some(Err(Failure::Unsupported))
        );
        // a NAT-PMP server's answer to version 2
        assert_eq!(
            parse_pcp_response(&[0, 0x81, 0, 1, 0, 0, 0, 0], &nonce, 7701),
            Some(Err(Failure::Unsupported))
        );
        assert_eq!(parse_pcp_response(&[2, 0x81], &nonce, 7701), None);
    }

    #[test]
    fn natpmp_parse() {
        assert_eq!(natpmp_address_request(), [0, 0]);
        let r = [0, 128, 0, 0, 0, 0, 1, 0, 81, 2, 3, 4];
        assert_eq!(
            parse_natpmp_address(&r),
            Some(Ok(Ipv4Addr::new(81, 2, 3, 4)))
        );
        assert_eq!(
            parse_natpmp_address(&[0, 128, 0, 3, 0, 0, 0, 0]),
            Some(Err(Failure::Refused(3)))
        );
        assert_eq!(parse_natpmp_address(&[0, 129, 0, 0]), None);

        assert_eq!(
            natpmp_map_request(7701, 7701, 7200),
            [0, 1, 0, 0, 0x1e, 0x15, 0x1e, 0x15, 0, 0, 0x1c, 0x20]
        );
        let r = [
            0, 129, 0, 0, 0, 0, 0, 9, 0x1e, 0x15, 0xa2, 0xa9, 0, 0, 0x0e, 0x10,
        ];
        assert_eq!(
            parse_natpmp_map(&r, 7701),
            Some(Ok((41641, Duration::from_secs(3600))))
        );
        assert_eq!(parse_natpmp_map(&r, 7702), None);
        assert_eq!(
            parse_natpmp_map(&[0, 129, 0, 2, 0, 0, 0, 0], 7701),
            Some(Err(Failure::Refused(2)))
        );
    }

    /// A gateway on 127.0.0.1 answering each request with `answer`
    fn fake_gateway(answer: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static) -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = s.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 1100];
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            while let Ok((n, from)) = s.recv_from(&mut buf) {
                if let Some(r) = answer(&buf[..n]) {
                    let _ = s.send_to(&r, from);
                }
            }
        });
        addr
    }

    #[test]
    fn pcp_exchange() {
        let gw = fake_gateway(|req| {
            assert_eq!(req.len(), 60);
            let nonce: [u8; 12] = req[24..36].try_into().unwrap();
            let lifetime = u32::from_be_bytes(req[4..8].try_into().unwrap());
            Some(pcp_response(
                &nonce,
                0,
                7701,
                Ipv4Addr::new(81, 2, 3, 4),
                lifetime,
            ))
        });
        let m = pcp_map(gw, Ipv4Addr::LOCALHOST, 7701, LIFETIME).unwrap();
        assert_eq!(m.external, "81.2.3.4:41641".parse().unwrap());
        assert_eq!(m.method, Method::Pcp);
        assert_eq!(m.lifetime, LIFETIME);
    }

    /// A NAT-PMP only gateway: PCP gets "unsupported version"
    fn natpmp_gateway() -> SocketAddr {
        fake_gateway(|req| match req.first()? {
            2 => Some(vec![0, 0x81, 0, 1, 0, 0, 0, 0]),
            0 if req.get(1) == Some(&0) => Some(vec![0, 128, 0, 0, 0, 0, 0, 1, 81, 2, 3, 4]),
            0 if req.get(1) == Some(&1) => {
                let mut r = vec![0, 129, 0, 0, 0, 0, 0, 1];
                r.extend_from_slice(&req[4..6]);
                r.extend_from_slice(&41641u16.to_be_bytes());
                r.extend_from_slice(&req[8..12]);
                Some(r)
            }
            _ => None,
        })
    }

    #[test]
    fn natpmp_fallback() {
        let gw = natpmp_gateway();
        assert_eq!(
            pcp_map(gw, Ipv4Addr::LOCALHOST, 7701, LIFETIME),
            Err(Failure::Unsupported)
        );
        let m = map_via(gw, Ipv4Addr::LOCALHOST, 7701, LIFETIME, false).unwrap();
        assert_eq!(m.method, Method::NatPmp);
        assert_eq!(m.external, "81.2.3.4:41641".parse().unwrap());
        assert_eq!(m.lifetime, LIFETIME);
        assert_eq!(natpmp_unmap(gw, 7701), Ok(()));
    }

    #[test]
    fn no_gateway_no_answer() {
        // a socket that never answers
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let gw = silent.local_addr().unwrap();
        let t = Instant::now();
        assert_eq!(
            pcp_map(gw, Ipv4Addr::LOCALHOST, 7701, LIFETIME),
            Err(Failure::NoAnswer)
        );
        assert!(t.elapsed() < Duration::from_secs(3));
        drop(silent);
    }

    #[test]
    fn ssdp() {
        let s = ssdp_search(UPNP_SERVICES[0]);
        assert!(s.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(s.contains("ST: urn:schemas-upnp-org:service:WANIPConnection:2\r\n"));
        assert!(s.ends_with("\r\n\r\n"));
        let resp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: urn:schemas-upnp-org:service:WANIPConnection:1\r\nlocation: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        assert_eq!(
            parse_ssdp_location(resp).as_deref(),
            Some("http://192.168.1.1:5000/rootDesc.xml")
        );
        assert_eq!(
            parse_ssdp_location("M-SEARCH * HTTP/1.1\r\nLOCATION: x\r\n"),
            None
        );
    }

    #[test]
    fn urls() {
        assert_eq!(
            parse_url("http://192.168.1.1:5000/rootDesc.xml"),
            Some(("192.168.1.1".into(), 5000, "/rootDesc.xml".into()))
        );
        assert_eq!(
            parse_url("http://10.0.0.1"),
            Some(("10.0.0.1".into(), 80, "/".into()))
        );
        assert_eq!(parse_url("https://x/"), None);
        let base = "http://192.168.1.1:5000/desc/root.xml";
        assert_eq!(
            resolve_url(base, "/ctl/IPConn").as_deref(),
            Some("http://192.168.1.1:5000/ctl/IPConn")
        );
        assert_eq!(
            resolve_url(base, "ctl").as_deref(),
            Some("http://192.168.1.1:5000/desc/ctl")
        );
        assert_eq!(
            resolve_url(base, "http://10.0.0.1:1/x").as_deref(),
            Some("http://10.0.0.1:1/x")
        );
    }

    const DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <URLBase>http://192.168.1.1:49152/</URLBase>
 <device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <serviceList><service>
   <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
   <controlURL>/ctl/L3F</controlURL></service></serviceList>
  <deviceList><device><deviceList><device><serviceList>
   <service>
    <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
    <controlURL>/ctl/PPP</controlURL>
   </service>
   <service>
    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
    <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
    <controlURL>upnp/control?a=1&amp;b=2</controlURL>
   </service>
  </serviceList></device></deviceList></device></deviceList>
 </device>
</root>"#;

    #[test]
    fn control_url() {
        let (st, url) =
            find_control_url(DESC, "http://192.168.1.1:5000/rootDesc.xml", &UPNP_SERVICES).unwrap();
        assert_eq!(st, UPNP_SERVICES[1]);
        assert_eq!(url, "http://192.168.1.1:49152/upnp/control?a=1&b=2");
        // without URLBase: against the location
        let no_base = DESC.replace("<URLBase>http://192.168.1.1:49152/</URLBase>", "");
        let (_, url) = find_control_url(
            &no_base,
            "http://192.168.1.1:5000/rootDesc.xml",
            &["urn:schemas-upnp-org:service:WANPPPConnection:1"],
        )
        .unwrap();
        assert_eq!(url, "http://192.168.1.1:5000/ctl/PPP");
        assert_eq!(
            find_control_url("<root/>", "http://a/", &UPNP_SERVICES),
            None
        );
    }

    #[test]
    fn soap_messages() {
        let e = soap_envelope(
            UPNP_SERVICES[1],
            "AddPortMapping",
            &[("NewExternalPort", "7701"), ("NewProtocol", "UDP")],
        );
        assert!(e.contains("<u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"><NewExternalPort>7701</NewExternalPort><NewProtocol>UDP</NewProtocol></u:AddPortMapping>"));
        let ok = r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalIPAddress>81.2.3.4</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>"#;
        assert_eq!(parse_soap_external_ip(ok), Some(Ipv4Addr::new(81, 2, 3, 4)));
        let fault = r#"<s:Envelope><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#;
        assert_eq!(parse_soap_error_code(fault), Some(718));
        assert_eq!(parse_soap_error_code(ok), None);
    }

    #[test]
    fn http_responses() {
        let r = parse_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nServer: x\r\n\r\nhelloEXTRA",
        )
        .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.header("server"), Some("x"));
        assert_eq!(r.body, b"hello");
        let r = parse_http_response(b"HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n6;ext=1\r\npedia \r\nE\r\nin \r\n\r\nchunks.\r\n0\r\n\r\n").unwrap();
        assert_eq!(r.status, 500);
        assert_eq!(r.body, b"Wikipedia in \r\n\r\nchunks.");
        let r = parse_http_response(b"HTTP/1.0 200 OK\r\n\r\nuntil close").unwrap();
        assert_eq!(r.body, b"until close");
        assert_eq!(
            parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort"),
            None
        );
        assert_eq!(parse_http_response(b"garbage"), None);
    }

    #[test]
    fn http_and_soap_against_a_local_server() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut c in l.incoming().flatten().take(1) {
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                // headers, then the declared body
                while find(&req, b"\r\n\r\n").is_none() {
                    let n = c.read(&mut buf).unwrap();
                    req.extend_from_slice(&buf[..n]);
                }
                let text = String::from_utf8_lossy(&req).into_owned();
                assert!(text.starts_with("POST /ctl HTTP/1.1\r\n"));
                assert!(text.contains("SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#GetExternalIPAddress\""));
                let body = "<x><NewExternalIPAddress>81.2.3.4</NewExternalIPAddress></x>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                    body.len()
                );
                c.write_all(resp.as_bytes()).unwrap();
            }
        });
        let url = format!("http://127.0.0.1:{port}/ctl");
        let body = soap(
            &url,
            UPNP_SERVICES[1],
            "GetExternalIPAddress",
            &[],
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(
            parse_soap_external_ip(&body),
            Some(Ipv4Addr::new(81, 2, 3, 4))
        );
    }

    #[test]
    #[ignore = "talks to the real router"]
    fn mapper_stops_promptly() {
        // whatever the network here, stop() returns (after one attempt)
        let m = PortMapper::spawn(7701, Box::new(|_| {}));
        let t = Instant::now();
        m.stop();
        assert!(t.elapsed() < Duration::from_secs(15));
    }
}
