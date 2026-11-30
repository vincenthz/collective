//! The addresses of the machine's network interfaces: what it advertises
//! as `local` endpoints.

#[cfg(unix)]
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

/// Worth telling peers about: not loopback, not link-local
fn advertisable(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => !a.is_loopback() && !a.is_link_local() && !a.is_unspecified(),
        IpAddr::V6(a) => {
            !a.is_loopback() && !a.is_unspecified() && (a.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// Addresses worth advertising as `local` endpoints: of interfaces that
/// are up and not loopback, IPv4 but 169.254/16, IPv6 but fe80::/10;
/// sorted, each once
pub fn endpoint_addrs() -> Vec<IpAddr> {
    let mut addrs: Vec<IpAddr> = interfaces()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| i.up && !i.loopback && advertisable(&i.addr))
        .map(|i| i.addr)
        .collect();
    addrs.sort();
    addrs.dedup();
    addrs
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
}
