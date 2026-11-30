//! Reading and writing the binary formats: big-endian integers, QUIC
//! varints, addresses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Bytes to read from; every read fails cleanly past the end
pub struct Reader<'a> {
    buf: &'a [u8],
}

/// Past the end, or malformed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Short;

pub type R<T> = std::result::Result<T, Short>;

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf }
    }

    pub fn left(&self) -> usize {
        self.buf.len()
    }

    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.buf)
    }

    pub fn bytes(&mut self, n: usize) -> R<&'a [u8]> {
        if self.buf.len() < n {
            return Err(Short);
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }

    pub fn array<const N: usize>(&mut self) -> R<[u8; N]> {
        Ok(self.bytes(N)?.try_into().unwrap())
    }

    pub fn u8(&mut self) -> R<u8> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u16(&mut self) -> R<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> R<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> R<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub fn varint(&mut self) -> R<u64> {
        let first = self.u8()?;
        let len = 1usize << (first >> 6);
        let mut v = (first & 0x3f) as u64;
        for &b in self.bytes(len - 1)? {
            v = (v << 8) | b as u64;
        }
        Ok(v)
    }

    /// A varint that must fit a usize no larger than `max`
    pub fn len(&mut self, max: usize) -> R<usize> {
        let v = self.varint()?;
        if v > max as u64 {
            return Err(Short);
        }
        Ok(v as usize)
    }

    /// family u8 (4, 6, 0 for none), the IP, the port
    pub fn addr(&mut self) -> R<Option<SocketAddr>> {
        let ip: IpAddr = match self.u8()? {
            0 => return Ok(None),
            4 => Ipv4Addr::from(self.array::<4>()?).into(),
            6 => Ipv6Addr::from(self.array::<16>()?).into(),
            _ => return Err(Short),
        };
        Ok(Some(SocketAddr::new(ip, self.u16()?)))
    }
}

pub fn put_varint(out: &mut Vec<u8>, v: u64) {
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1 << 30 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        assert!(v < 1 << 62, "varint too large");
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

pub fn varint_len(v: u64) -> usize {
    match v {
        0..0x40 => 1,
        0x40..0x4000 => 2,
        0x4000..0x4000_0000 => 4,
        _ => 8,
    }
}

pub fn put_addr(out: &mut Vec<u8>, a: Option<SocketAddr>) {
    match a {
        None => out.push(0),
        Some(SocketAddr::V4(a)) => {
            out.push(4);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        Some(SocketAddr::V6(a)) => {
            // an IPv4-mapped address is written as the IPv4 one
            if let Some(v4) = a.ip().to_ipv4_mapped() {
                return put_addr(out, Some(SocketAddr::new(v4.into(), a.port())));
            }
            out.push(6);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
    }
}

/// An address as a dual-stack socket gives it, made plain: IPv4-mapped
/// IPv6 addresses back to IPv4
pub fn canonical(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(v4.into(), v6.port()),
            None => SocketAddr::new((*v6.ip()).into(), v6.port()),
        },
        a => a,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        for v in [
            0,
            1,
            63,
            64,
            16383,
            16384,
            (1 << 30) - 1,
            1 << 30,
            (1 << 62) - 1,
        ] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            assert_eq!(b.len(), varint_len(v));
            let mut r = Reader::new(&b);
            assert_eq!(r.varint().unwrap(), v);
            assert_eq!(r.left(), 0);
        }
        assert_eq!(Reader::new(&[0x40]).varint(), Err(Short));
    }

    #[test]
    fn addrs() {
        for a in [
            None,
            Some("1.2.3.4:5".parse().unwrap()),
            Some("[2001:db8::1]:7701".parse().unwrap()),
        ] {
            let mut b = Vec::new();
            put_addr(&mut b, a);
            assert_eq!(Reader::new(&b).addr().unwrap(), a);
        }
        let mapped: SocketAddr = "[::ffff:10.0.0.1]:80".parse().unwrap();
        let mut b = Vec::new();
        put_addr(&mut b, Some(mapped));
        assert_eq!(
            Reader::new(&b).addr().unwrap(),
            Some("10.0.0.1:80".parse().unwrap())
        );
        assert_eq!(canonical(mapped), "10.0.0.1:80".parse().unwrap());
    }
}
