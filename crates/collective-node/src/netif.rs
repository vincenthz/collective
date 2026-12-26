//! The addresses of the machine's network interfaces: what it advertises
//! as `local` endpoints.

#[cfg(unix)]
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// One address of one interface (an interface with several addresses
/// appears once for each)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub addr: IpAddr,
    pub up: bool,
    pub loopback: bool,
    pub multicast: bool,
}

/// The addresses of all the interfaces, as `getifaddrs` gives them
#[cfg(unix)]
pub fn interfaces() -> io::Result<Vec<Interface>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list we free below
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list getifaddrs made, not freed yet
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
            continue;
        }
        // SAFETY: a non-null ifa_addr points to a sockaddr of its family
        let addr = match unsafe { sockaddr_ip(ifa.ifa_addr) } {
            Some(a) => a,
            None => continue,
        };
        // SAFETY: ifa_name is a NUL-terminated string
        let cname = unsafe { CStr::from_ptr(ifa.ifa_name) };
        // SAFETY: same string, NUL-terminated
        let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        let flags = ifa.ifa_flags as libc::c_int;
        out.push(Interface {
            name: cname.to_string_lossy().into_owned(),
            index,
            addr,
            up: flags & libc::IFF_UP != 0,
            loopback: flags & libc::IFF_LOOPBACK != 0,
            multicast: flags & libc::IFF_MULTICAST != 0,
        });
    }
    // SAFETY: the list from getifaddrs, freed once
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

/// The IP of an AF_INET or AF_INET6 sockaddr, None for other families
///
/// # Safety
/// `sa` must point to a valid sockaddr, as large as its family says.
#[cfg(unix)]
unsafe fn sockaddr_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    // SAFETY: the caller's promise; the family tells the size behind it
    unsafe {
        match (*sa).sa_family as libc::c_int {
            libc::AF_INET => {
                let sin = &*(sa as *const libc::sockaddr_in);
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    sin.sin_addr.s_addr,
                ))))
            }
            libc::AF_INET6 => {
                let sin6 = &*(sa as *const libc::sockaddr_in6);
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
            }
            _ => None,
        }
    }
}

/// The addresses of all the interfaces, as `GetAdaptersAddresses` gives
/// them; `index` is the interface's IPv4 index for an IPv4 address, its
/// IPv6 index for an IPv6 one
#[cfg(windows)]
pub fn interfaces() -> io::Result<Vec<Interface>> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
        IP_ADAPTER_NO_MULTICAST,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    // 15 KB is what Microsoft suggests to start with; u64 for alignment
    let mut size = 15 * 1024u32;
    let mut buf: Vec<u64>;
    loop {
        buf = vec![0; (size as usize).div_ceil(8)];
        // SAFETY: a buffer of `size` bytes, 8-aligned
        let r = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        match r {
            ERROR_SUCCESS => break,
            ERROR_BUFFER_OVERFLOW => continue,
            // ERROR_NO_DATA: no interfaces at all
            232 => return Ok(Vec::new()),
            e => return Err(io::Error::from_raw_os_error(e as i32)),
        }
    }
    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        // SAFETY: a node of the list GetAdaptersAddresses wrote into `buf`
        let a = unsafe { &*cur };
        cur = a.Next;
        // SAFETY: FriendlyName is a NUL-terminated wide string (or null)
        let name = unsafe { wide_str(a.FriendlyName) };
        // SAFETY: the union's IfIndex is what the call fills
        let index4 = unsafe { a.Anonymous1.Anonymous.IfIndex };
        // SAFETY: both members of the union are a u32 of flags
        let aflags = unsafe { a.Anonymous2.Flags };
        let mut u = a.FirstUnicastAddress;
        while !u.is_null() {
            // SAFETY: a node of the adapter's unicast list
            let ua = unsafe { &*u };
            u = ua.Next;
            let sa = ua.Address.lpSockaddr;
            if sa.is_null() {
                continue;
            }
            // SAFETY: a sockaddr of iSockaddrLength bytes, as its family says
            let Some(addr) = (unsafe { sockaddr_ip(sa, ua.Address.iSockaddrLength) }) else {
                continue;
            };
            out.push(Interface {
                name: name.clone(),
                index: if addr.is_ipv4() { index4 } else { a.Ipv6IfIndex },
                addr,
                up: a.OperStatus == IfOperStatusUp,
                loopback: a.IfType == IF_TYPE_SOFTWARE_LOOPBACK,
                multicast: aflags & IP_ADAPTER_NO_MULTICAST == 0,
            });
        }
    }
    Ok(out)
}

/// # Safety
/// `p` null or a NUL-terminated UTF-16 string
#[cfg(windows)]
unsafe fn wide_str(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    // SAFETY: the caller's promise: there is a NUL
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: `n` characters before the NUL
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
}

/// The IP of an AF_INET or AF_INET6 sockaddr of `len` bytes
///
/// # Safety
/// `sa` must point to `len` readable bytes.
#[cfg(windows)]
unsafe fn sockaddr_ip(
    sa: *const windows_sys::Win32::Networking::WinSock::SOCKADDR,
    len: i32,
) -> Option<IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};
    let len = usize::try_from(len).ok()?;
    // SAFETY: the caller's promise; each read is within `len`
    unsafe {
        match (*sa).sa_family {
            AF_INET if len >= size_of::<SOCKADDR_IN>() => {
                let sin = &*(sa as *const SOCKADDR_IN);
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr))))
            }
            AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
                let sin6 = &*(sa as *const SOCKADDR_IN6);
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

/// Windows tells a UDP socket that a datagram it sent met an ICMP port
/// unreachable by failing its next receive (WSAECONNRESET), and some
/// receive loops stop there. Hole punching and stale endpoints make many
/// of those: turn it off. Nothing to do elsewhere.
pub fn quiet_udp(s: &socket2::Socket) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, WSAIoctl};
        let off: u32 = 0;
        let mut n = 0u32;
        // SAFETY: an open socket; a 4-byte input, no output, no overlapped
        unsafe {
            WSAIoctl(
                s.as_raw_socket() as usize,
                SIO_UDP_CONNRESET,
                (&off as *const u32).cast(),
                4,
                std::ptr::null_mut(),
                0,
                &mut n,
                std::ptr::null_mut(),
                None,
            )
        };
    }
    #[cfg(not(windows))]
    let _ = s;
}

/// A receive error that says nothing about the socket: the ICMP error of
/// an earlier datagram (Windows reports them, [`quiet_udp`] aside), a signal
pub fn is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::Interrupted
    )
}

/// Enables Don't-Fragment on a UDP socket so DPLPMTUD probes detect path MTU
/// limits rather than being silently fragmented by intermediate routers.
pub fn set_dont_frag(s: &socket2::Socket, ipv6: bool) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = s.as_raw_fd();
        let val: libc::c_int = if ipv6 {
            libc::IPV6_PMTUDISC_DO
        } else {
            libc::IP_PMTUDISC_DO
        };
        let (level, opt) = if ipv6 {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
        } else {
            (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
        };
        // SAFETY: valid fd and c_int option value
        unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                (&val as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let fd = s.as_raw_fd();
        let val: libc::c_int = 1;
        let (level, opt) = if ipv6 {
            (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG)
        } else {
            (libc::IPPROTO_IP, libc::IP_DONTFRAG)
        };
        // SAFETY: valid fd and c_int option value
        unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                (&val as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (s, ipv6);
    }
}

/// True for virtual, container, tunnel, or Apple peer-to-peer interfaces whose
/// addresses are noise when advertised to remote peers.
pub fn is_virtual_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "lo",
        "docker",
        "br-",
        "veth",
        "cni",
        "flannel",
        "cali",
        "virbr",
        "vmnet",
        "vboxnet",
        "utun",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "zt",
        "awdl",
        "llw",
        "anpi",
        "bridge",
    ];
    if PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    const SUBSTRS: &[&str] = &[
        "vethernet",
        "tailscale",
        "wireguard",
        "docker",
        "wsl",
        "virtualbox",
        "vmware",
        "loopback",
    ];
    SUBSTRS.iter().any(|s| lower.contains(s))
}

/// True if `ip` is globally routable (rejects RFC 1918 private space, CGNAT
/// 100.64.0.0/10, loopback, link-local, ULA fc00::/7, multicast, unspecified).
/// Used to avoid advertising double-NAT private/CGNAT addresses from port mapping.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [o0, o1, ..] = a.octets();
            let cgnat = o0 == 100 && (64..=127).contains(&o1);
            !a.is_private()
                && !cgnat
                && !a.is_loopback()
                && !a.is_link_local()
                && !a.is_unspecified()
                && !a.is_multicast()
                && !a.is_broadcast()
        }
        IpAddr::V6(a) => {
            let s0 = a.segments()[0];
            let ula = (s0 & 0xfe00) == 0xfc00;
            let link_local = (s0 & 0xffc0) == 0xfe80;
            !ula && !link_local && !a.is_loopback() && !a.is_unspecified() && !a.is_multicast()
        }
    }
}

/// RFC 7050 NAT64/DNS64 prefix detection: resolves `ipv4only.arpa` and extracts
/// the 96-bit prefix if the network synthesizes AAAA records for 192.0.0.170/171.
pub fn detect_nat64_prefix() -> Option<[u8; 12]> {
    let addrs = ("ipv4only.arpa", 80).to_socket_addrs().ok()?;
    for a in addrs {
        if let IpAddr::V6(v6) = a.ip() {
            let o = v6.octets();
            if o[12..16] == [192, 0, 0, 170] || o[12..16] == [192, 0, 0, 171] {
                let mut prefix = [0u8; 12];
                prefix.copy_from_slice(&o[..12]);
                return Some(prefix);
            }
        }
    }
    None
}

/// Synthesizes a NAT64 IPv6 address from a `/96` prefix and an IPv4 address.
pub fn synthesize_nat64(prefix: &[u8; 12], v4: Ipv4Addr) -> Ipv6Addr {
    let mut o = [0u8; 16];
    o[..12].copy_from_slice(prefix);
    o[12..16].copy_from_slice(&v4.octets());
    Ipv6Addr::from(o)
}

/// Worth telling peers about: not loopback, not link-local
fn advertisable(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => !a.is_loopback() && !a.is_link_local() && !a.is_unspecified(),
        IpAddr::V6(a) => {
            !a.is_loopback() && !a.is_unspecified() && (a.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// Addresses worth advertising as `local` endpoints: of physical/non-virtual
/// interfaces that are up and not loopback, IPv4 but 169.254/16, IPv6 but
/// fe80::/10; sorted, each once
pub fn endpoint_addrs() -> Vec<IpAddr> {
    let mut addrs: Vec<IpAddr> = interfaces()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| i.up && !i.loopback && !is_virtual_interface(&i.name) && advertisable(&i.addr))
        .map(|i| i.addr)
        .collect();
    addrs.sort();
    addrs.dedup();
    addrs
}

/// Watches OS network link/address/route change events (PF_ROUTE on macOS/BSD,
/// AF_NETLINK on Linux, fast fingerprint fallback elsewhere) and invokes `notify`
/// immediately when the host's network changes (e.g. Wi-Fi roam, DHCP renewal).
pub struct LinkWatcher {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl LinkWatcher {
    pub fn spawn(notify: Box<dyn Fn() + Send>) -> LinkWatcher {
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let thread = thread::Builder::new()
            .name("collective-link".into())
            .spawn(move || watch_links(&s, notify))
            .ok();
        LinkWatcher { stop, thread }
    }
}

impl Drop for LinkWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn watch_links(stop: &AtomicBool, notify: Box<dyn Fn() + Send>) {
    #[cfg(target_os = "linux")]
    {
        if watch_netlink(stop, &*notify) {
            return;
        }
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        if watch_pf_route(stop, &*notify) {
            return;
        }
    }
    // Fallback (Windows or restricted sandbox): fast 1s interface fingerprint check
    let mut prev = endpoint_addrs();
    while !stop.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_secs(1));
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let cur = endpoint_addrs();
        if cur != prev {
            prev = cur;
            notify();
        }
    }
}

#[cfg(target_os = "linux")]
fn watch_netlink(stop: &AtomicBool, notify: &dyn Fn()) -> bool {
    const RTMGRP_LINK: u32 = 1;
    const RTMGRP_IPV4_IFADDR: u32 = 0x10;
    const RTMGRP_IPV4_ROUTE: u32 = 0x40;
    const RTMGRP_IPV6_IFADDR: u32 = 0x100;
    const RTMGRP_IPV6_ROUTE: u32 = 0x400;
    // SAFETY: standard Linux netlink socket creation and bind
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return false;
    }
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 500_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as u16;
        sa.nl_groups =
            RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE;
        if libc::bind(
            fd,
            (&sa as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        ) != 0
        {
            libc::close(fd);
            return false;
        }
    }
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::SeqCst) {
        // SAFETY: valid fd and buffer
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n > 0 {
            notify();
        }
    }
    // SAFETY: valid open fd
    unsafe { libc::close(fd) };
    true
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
fn watch_pf_route(stop: &AtomicBool, notify: &dyn Fn()) -> bool {
    // SAFETY: standard BSD PF_ROUTE socket for kernel routing/interface events
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if fd < 0 {
        return false;
    }
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 500_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::SeqCst) {
        // SAFETY: valid fd and buffer
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        // rt_msghdr: [len: u16, version: u8, rtm_type: u8, ...]
        if n >= 4 {
            let rtm_type = buf[3] as libc::c_int;
            if matches!(
                rtm_type,
                libc::RTM_NEWADDR
                    | libc::RTM_DELADDR
                    | libc::RTM_IFINFO
                    | libc::RTM_ADD
                    | libc::RTM_DELETE
                    | libc::RTM_CHANGE
            ) {
                notify();
            }
        }
    }
    // SAFETY: valid open fd
    unsafe { libc::close(fd) };
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_loopback() {
        let all = interfaces().unwrap();
        assert!(
            all.iter()
                .any(|i| i.loopback && i.addr == IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "{all:?}"
        );
        assert!(all.iter().all(|i| !i.name.is_empty()));
    }

    #[test]
    fn endpoints_filtered() {
        for a in endpoint_addrs() {
            assert!(advertisable(&a), "{a}");
        }
        assert!(!advertisable(&"169.254.1.2".parse().unwrap()));
        assert!(!advertisable(&"fe80::1".parse().unwrap()));
        assert!(!advertisable(&"::1".parse().unwrap()));
        assert!(advertisable(&"192.168.1.20".parse().unwrap()));
        assert!(advertisable(&"2001:db8::1".parse().unwrap()));
        assert!(advertisable(&"fd00::1".parse().unwrap()));
    }

    #[test]
    fn virtual_and_public_filters() {
        assert!(is_virtual_interface("docker0"));
        assert!(is_virtual_interface("br-1234abcd"));
        assert!(is_virtual_interface("utun3"));
        assert!(is_virtual_interface("tailscale0"));
        assert!(is_virtual_interface("awdl0"));
        assert!(is_virtual_interface("vEthernet (WSL)"));
        assert!(!is_virtual_interface("en0"));
        assert!(!is_virtual_interface("eth0"));
        assert!(!is_virtual_interface("wlan0"));

        assert!(is_public_ip("81.2.3.4".parse().unwrap()));
        assert!(is_public_ip("2001:db8::1".parse().unwrap()));
        assert!(!is_public_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_public_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("100.64.0.1".parse().unwrap())); // CGNAT
        assert!(!is_public_ip("100.127.255.254".parse().unwrap())); // CGNAT
        assert!(is_public_ip("100.128.0.1".parse().unwrap())); // outside CGNAT
        assert!(!is_public_ip("fd00::1".parse().unwrap())); // ULA
    }

    #[test]
    fn nat64_synthesis() {
        // Well-known NAT64 prefix 64:ff9b::/96
        let prefix = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];
        let v6 = synthesize_nat64(&prefix, Ipv4Addr::new(203, 0, 113, 5));
        assert_eq!(v6, "64:ff9b::cb00:7105".parse::<Ipv6Addr>().unwrap());
    }
}
