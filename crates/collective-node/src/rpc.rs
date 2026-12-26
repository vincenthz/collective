//! A call to the relay over TCP, blocking: the sans-IO
//! [`RelayCall`](collective::call::RelayCall) driven on a socket, for
//! joining, the directory and the admins' operations.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use collective::call::{CallEvent, RelayCall};
use collective::cert::RelayAddr;
use collective::control::{AdminOp, FromRelay, ToRelay};
use collective::keys::{AdminKey, AdminPublicKey, CollectiveId, Identity};
use collective::wire::PathAddr;
use collective::{Error, Result};

/// How long a request waits for its reply
pub const TIMEOUT: Duration = Duration::from_secs(10);

pub struct RelayClient {
    tcp: TcpStream,
    call: RelayCall,
    rbuf: Vec<u8>,
    addr: String,
}

impl RelayClient {
    /// A call from `me` to `relay`, for `collective`: once the handshake is
    /// done (automatically honours `COLLECTIVE_PROXY`/`HTTPS_PROXY` for
    /// non-loopback relays and uses HTTP/1.1 Upgrade on ports 80/443).
    pub fn connect(me: &Identity, relay: &RelayAddr, collective: &CollectiveId) -> Result<RelayClient> {
        let proxy = crate::http::ProxyConfig::from_env();
        let http_upgrade = proxy.is_some()
            || relay.addr.ends_with(":80")
            || relay.addr.ends_with(":443");
        Self::connect_with(me, relay, collective, proxy.as_ref(), http_upgrade)
    }

    /// Connects to `relay` with explicit HTTP `CONNECT` proxy and HTTP/1.1 `Upgrade` settings.
    pub fn connect_with(
        me: &Identity,
        relay: &RelayAddr,
        collective: &CollectiveId,
        proxy: Option<&crate::http::ProxyConfig>,
        http_upgrade: bool,
    ) -> Result<RelayClient> {
        let addrs: Vec<_> = relay
            .addr
            .to_socket_addrs()
            .map_err(|e| Error::Unreachable(format!("{}: {e}", relay.addr)))?
            .collect();
        let mut last = Error::Unreachable(format!("{}: no address", relay.addr));
        let mut connected = None;
        for a in addrs {
            match crate::http::dial_blocking(
                a,
                &relay.addr,
                proxy,
                http_upgrade,
                Duration::from_secs(5),
            ) {
                Ok((s, leftover)) => {
                    connected = Some((s, a, leftover));
                    break;
                }
                Err(_) => last = Error::Unreachable(format!("{}: connect failed", relay.addr)),
            }
        }
        let (tcp, remote, rbuf) = connected.ok_or(last)?;
        let path = PathAddr::Tcp(remote);
        let call = RelayCall::new(me, relay, collective, path, Instant::now(), crate::os::random())?;
        let mut c = RelayClient {
            tcp,
            call,
            rbuf,
            addr: relay.addr.clone(),
        };
        loop {
            match c.step(None)? {
                Some(CallEvent::Ready) => return Ok(c),
                Some(CallEvent::Closed(r)) => return Err(Error::Refused(format!("{}: {r}", c.addr))),
                _ => {}
            }
        }
    }

    /// Sends what is to be sent, then waits for the next event (until
    /// `deadline`, if given; past it, None)
    fn step(&mut self, deadline: Option<Instant>) -> Result<Option<CallEvent>> {
        loop {
            let now = Instant::now();
            while let Some(p) = self.call.poll_transmit(now) {
                write_frame(&mut self.tcp, &p)?;
            }
            if let Some(e) = self.call.poll_event() {
                return Ok(Some(e));
            }
            let wake = match (self.call.timeout(), deadline) {
                (Some(t), Some(d)) => t.min(d),
                (t, d) => t.or(d).unwrap_or(now + TIMEOUT),
            };
            if deadline.is_some_and(|d| now >= d) {
                return Ok(None);
            }
            match read_frame(&mut self.tcp, &mut self.rbuf, wake.max(now + Duration::from_millis(1))) {
                Ok(Some(p)) => self.call.handle(Instant::now(), &p),
                Ok(None) => self.call.tick(Instant::now()),
                Err(e) => {
                    self.call.close();
                    return Err(e);
                }
            }
        }
    }

    /// Sends a request (made from its id); its id
    pub fn send(&mut self, make: impl FnOnce(u64) -> ToRelay) -> Result<u64> {
        self.call.request(Instant::now(), make)
    }

    /// The reply to request `id`, within `timeout`
    pub fn wait(&mut self, id: u64, timeout: Duration) -> Result<FromRelay> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.step(Some(deadline))? {
                Some(CallEvent::Reply(i, r)) if i == id => return r,
                Some(CallEvent::Closed(r)) => return Err(Error::Closed(r)),
                Some(_) => {}
                None => return Err(Error::Unreachable("the relay didn't answer in time".into())),
            }
        }
    }

    pub fn request(&mut self, make: impl FnOnce(u64) -> ToRelay) -> Result<FromRelay> {
        let id = self.send(make)?;
        self.wait(id, TIMEOUT)
    }

    pub fn admin(
        &mut self,
        admin: &AdminKey,
        founder: Option<&AdminPublicKey>,
        op: &AdminOp,
    ) -> Result<FromRelay> {
        let id = self.call.admin(Instant::now(), admin, founder, op)?;
        self.wait(id, TIMEOUT)
    }
}

impl Drop for RelayClient {
    fn drop(&mut self) {
        self.call.close();
        while let Some(p) = self.call.poll_transmit(Instant::now()) {
            if write_frame(&mut self.tcp, &p).is_err() {
                break;
            }
        }
    }
}

fn write_frame(w: &mut TcpStream, p: &[u8]) -> Result<()> {
    let _ = w.set_write_timeout(Some(TIMEOUT));
    let mut f = (p.len() as u16).to_be_bytes().to_vec();
    f.extend_from_slice(p);
    w.write_all(&f)
        .map_err(|e| Error::Closed(format!("relay: {e}")))
}

/// A frame before `deadline`, None when the time is up
fn read_frame(r: &mut TcpStream, buf: &mut Vec<u8>, deadline: Instant) -> Result<Option<Vec<u8>>> {
    loop {
        if buf.len() >= 2 {
            let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            if buf.len() >= 2 + len {
                let p = buf[2..2 + len].to_vec();
                buf.drain(..2 + len);
                return Ok(Some(p));
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        r.set_read_timeout(Some(left))?;
        let mut tmp = [0u8; 16384];
        match r.read(&mut tmp) {
            Ok(0) => return Err(Error::Closed("the relay closed the connection".into())),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Ok(None);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::Closed(format!("relay: {e}"))),
        }
    }
}
