//! Minimal, zero-dependency HTTP/1.1 `CONNECT` proxy and `Upgrade: collective`
//! helpers for firewall-friendly relay TCP connections.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use collective::b64;

/// Parsed HTTP proxy endpoint (`host:port` + optional base64 Basic credentials)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub addr: String,
    pub auth_b64: Option<String>,
}

impl ProxyConfig {
    /// Parses `[http://][user:pass@]host:port[/]`
    pub fn parse(raw: &str) -> Option<ProxyConfig> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        let s = s
            .strip_prefix("http://")
            .or_else(|| s.strip_prefix("HTTP://"))
            .unwrap_or(s);
        // Reject https:// proxies (no TLS crate)
        if s.contains("://") {
            return None;
        }
        let authority = s.split('/').next()?.trim();
        let (auth_b64, hostport) = match authority.rsplit_once('@') {
            Some((creds, hp)) if !creds.is_empty() => {
                (Some(b64::encode(creds.as_bytes())), hp)
            }
            _ => (None, authority),
        };
        if hostport.is_empty() || !hostport.contains(':') {
            return None;
        }
        Some(ProxyConfig {
            addr: hostport.to_string(),
            auth_b64,
        })
    }

    /// Reads `COLLECTIVE_PROXY`, `HTTPS_PROXY`, or `HTTP_PROXY` from the environment
    pub fn from_env() -> Option<ProxyConfig> {
        for var in [
            "COLLECTIVE_PROXY",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ] {
            if let Ok(v) = std::env::var(var)
                && let Some(p) = ProxyConfig::parse(&v)
            {
                return Some(p);
            }
        }
        None
    }
}

/// Builds an HTTP/1.1 `CONNECT target HTTP/1.1` request
pub fn connect_request(target: &str, auth_b64: Option<&str>) -> Vec<u8> {
    let mut req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(a) = auth_b64 {
        req.push_str(&format!("Proxy-Authorization: Basic {a}\r\n"));
    }
    req.push_str("\r\n");
    req.into_bytes()
}

/// Builds an HTTP/1.1 `Upgrade: collective` request
pub fn upgrade_request(host: &str) -> Vec<u8> {
    format!(
        "GET /collective HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: collective\r\n\r\n"
    )
    .into_bytes()
}

/// Index of `\r\n\r\n` terminating an HTTP response header block
pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Status code of an HTTP/1.x response header block (e.g. 200 or 101)
pub fn parse_status(head: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(head).ok()?;
    let line = text.split("\r\n").next()?;
    if !line.starts_with("HTTP/1.") {
        return None;
    }
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Blocking TCP dial with optional HTTP `CONNECT` proxy and HTTP/1.1 `Upgrade: collective`.
/// Returns the upgraded `TcpStream` plus any trailing bytes already read past `\r\n\r\n`.
pub fn dial_blocking(
    target: SocketAddr,
    host_header: &str,
    proxy: Option<&ProxyConfig>,
    http_upgrade: bool,
    timeout: Duration,
) -> io::Result<(TcpStream, Vec<u8>)> {
    let deadline = Instant::now() + timeout;
    let use_proxy = proxy.filter(|_| !target.ip().is_loopback());
    let mut stream = if let Some(p) = use_proxy {
        let paddr = p
            .addr
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "proxy has no address"))?;
        let mut s = TcpStream::connect_timeout(&paddr, timeout)?;
        s.set_nodelay(true)?;
        let req = connect_request(&target.to_string(), p.auth_b64.as_deref());
        s.set_write_timeout(Some(left(deadline)))?;
        s.write_all(&req)?;
        let mut buf = Vec::new();
        let status = read_http_status(&mut s, &mut buf, deadline)?;
        if !(200..300).contains(&status) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("HTTP CONNECT rejected with {status}"),
            ));
        }
        s
    } else {
        let s = TcpStream::connect_timeout(&target, timeout)?;
        s.set_nodelay(true)?;
        s
    };

    let mut leftover = Vec::new();
    if http_upgrade {
        let req = upgrade_request(host_header);
        stream.set_write_timeout(Some(left(deadline)))?;
        stream.write_all(&req)?;
        let status = read_http_status(&mut stream, &mut leftover, deadline)?;
        if status != 101 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("HTTP Upgrade rejected with {status}"),
            ));
        }
    }
    Ok((stream, leftover))
}

fn left(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1))
}

fn read_http_status(s: &mut TcpStream, buf: &mut Vec<u8>, deadline: Instant) -> io::Result<u16> {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(end) = find_header_end(buf) {
            let status = parse_status(&buf[..end]).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response")
            })?;
            buf.drain(..end + 4);
            return Ok(status);
        }
        if buf.len() > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response header too large",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP handshake timed out",
            ));
        }
        s.set_read_timeout(Some(left(deadline)))?;
        match s.read(&mut tmp) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed during HTTP handshake",
                ));
            }
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proxy() {
        let p = ProxyConfig::parse("http://proxy.corp:8080/").unwrap();
        assert_eq!(p.addr, "proxy.corp:8080");
        assert_eq!(p.auth_b64, None);

        let p = ProxyConfig::parse("http://alice:secret@10.0.0.1:3128").unwrap();
        assert_eq!(p.addr, "10.0.0.1:3128");
        assert_eq!(p.auth_b64.as_deref(), Some("YWxpY2U6c2VjcmV0"));

        assert_eq!(ProxyConfig::parse("https://proxy:443"), None);
        assert_eq!(ProxyConfig::parse("no-port"), None);
    }

    #[test]
    fn status_and_requests() {
        assert_eq!(
            parse_status(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: collective"),
            Some(101)
        );
        assert_eq!(parse_status(b"HTTP/1.0 200 Connection Established"), Some(200));
        assert_eq!(parse_status(b"garbage"), None);
        let req = String::from_utf8(connect_request("1.2.3.4:443", Some("abc"))).unwrap();
        assert!(req.starts_with("CONNECT 1.2.3.4:443 HTTP/1.1\r\n"));
        assert!(req.contains("Proxy-Authorization: Basic abc\r\n"));
        let up = String::from_utf8(upgrade_request("relay.example:443")).unwrap();
        assert!(up.contains("Upgrade: collective\r\n"));
    }
}
