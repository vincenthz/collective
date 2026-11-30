//! A short session with the relay, sans-IO: what joining, the directory
//! and the admins' operations go over. It doesn't register, so it doesn't
//! disturb a running node of the same identity.
//!
//! The caller carries the packets: it sends what `poll_transmit` gives and
//! hands what comes back to `handle`, over a reliable transport (TCP,
//! each packet after its u16 big-endian length), and calls `tick` at
//! `timeout`. Nothing before the handshake's answer is sent again.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::cert::RelayAddr;
use crate::control::{self, AdminOp, Decoder, FromRelay, ToRelay};
use crate::keys::{AdminKey, CollectiveId, Identity, PublicKey};
use crate::noise::{self, Initiating, Kind};
use crate::random::{Random, SEED};
use crate::session::{CONTROL, Session};
use crate::stream::Read as StreamRead;
use crate::wire::{self, MAX_RELAY_PACKET, Packet, PathAddr};
use crate::{Error, Result};

/// How long the relay has to answer the handshake
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// What happened on a call
#[derive(Debug)]
pub enum CallEvent {
    /// the handshake is done: requests may go
    Ready,
    /// the reply to request `id` (an `error` from the relay is `Refused`)
    Reply(u64, Result<FromRelay>),
    /// the call is over, and why
    Closed(String),
}

pub struct RelayCall {
    relay: PublicKey,
    index: u32,
    path: PathAddr,
    /// the handshake, until the relay answers it
    handshake: Option<(Initiating, Instant)>,
    init: Option<Vec<u8>>,
    session: Option<Session>,
    decoder: Decoder,
    next_id: u64,
    events: VecDeque<CallEvent>,
    closed: bool,
    random: Random,
}

impl RelayCall {
    /// A call from `me` to `relay`, for `collective`, over `path` (where the
    /// packets go: it only names it); `seed`: random bytes
    pub fn new(
        me: &Identity,
        relay: &RelayAddr,
        collective: &CollectiveId,
        path: PathAddr,
        now: Instant,
        seed: [u8; SEED],
    ) -> Result<RelayCall> {
        let mut random = Random::new(seed);
        let prologue = noise::prologue(Kind::Relay, collective);
        let (msg1, hs) = Initiating::start(me, &relay.key, &prologue, random.bytes())
            .ok_or_else(|| Error::Config("bad relay key".into()))?;
        let index = random.u32();
        let init = wire::relay_init(index, &noise::relay_hint(&relay.key, collective), &msg1);
        Ok(RelayCall {
            relay: relay.key,
            index,
            path,
            handshake: Some((hs, now + HANDSHAKE_TIMEOUT)),
            init: Some(init),
            session: None,
            decoder: Decoder::default(),
            next_id: 0,
            events: VecDeque::new(),
            closed: false,
            random,
        })
    }

    pub fn is_ready(&self) -> bool {
        self.session.is_some() && !self.closed
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    fn close_with(&mut self, reason: String) {
        if !self.closed {
            self.closed = true;
            self.events.push_back(CallEvent::Closed(reason));
        }
    }

    /// A packet from the relay
    pub fn handle(&mut self, now: Instant, packet: &[u8]) {
        if self.closed {
            return;
        }
        match wire::parse_packet(packet) {
            Some(Packet::Resp {
                sender,
                receiver,
                msg2,
            }) if receiver == self.index => {
                let Some((mut hs, _)) = self.handshake.take() else {
                    return;
                };
                let Some(keys) = hs.finish(msg2) else {
                    return self.close_with("not the relay's key".into());
                };
                self.session = Some(Session::new(
                    self.relay,
                    true,
                    self.index,
                    sender,
                    keys,
                    self.path,
                    MAX_RELAY_PACKET,
                    false,
                    now,
                    self.random.fork(),
                ));
                self.events.push_back(CallEvent::Ready);
            }
            Some(Packet::Data {
                counter,
                header,
                ciphertext,
                ..
            }) => {
                let Some(s) = &mut self.session else {
                    return;
                };
                s.handle(now, self.path, counter, header, ciphertext);
                self.read(now);
            }
            _ => {}
        }
    }

    fn read(&mut self, now: Instant) {
        let Some(s) = &mut self.session else {
            return;
        };
        let mut buf = vec![0; 65536];
        loop {
            match s.read(CONTROL, &mut buf, now) {
                StreamRead::Data(n) => self.decoder.push(&buf[..n]),
                StreamRead::Blocked => break,
                _ => return self.close_with("the relay ended the control stream".into()),
            }
        }
        loop {
            match self.decoder.pop::<FromRelay>() {
                Ok(Some(m)) => {
                    // pushes aren't asked for: skipped
                    let Some(id) = m.id() else { continue };
                    let r = match m {
                        FromRelay::Error { message, .. } => Err(Error::Refused(message)),
                        m => Ok(m),
                    };
                    self.events.push_back(CallEvent::Reply(id, r));
                }
                Ok(None) => break,
                Err(e) => return self.close_with(format!("the relay: {e}")),
            }
        }
        if let Some(r) = s.closed_reason() {
            let r = format!("the relay: {r}");
            self.close_with(r);
        }
    }

    /// Sends a request (made from its id); its id
    pub fn request(&mut self, now: Instant, make: impl FnOnce(u64) -> ToRelay) -> Result<u64> {
        let Some(s) = self.session.as_mut().filter(|_| !self.closed) else {
            return Err(Error::Closed("the call to the relay isn't ready".into()));
        };
        self.next_id += 1;
        let id = self.next_id;
        s.write(CONTROL, &control::encode(&make(id)), now)
            .map_err(|_| Error::Closed("relay session".into()))?;
        Ok(id)
    }

    /// Sends an admin's operation, signed with `admin` (bound to this
    /// session's handshake); its id
    pub fn admin(&mut self, now: Instant, admin: &AdminKey, op: &AdminOp) -> Result<u64> {
        let Some(hash) = self.session.as_ref().map(|s| s.hash.clone()) else {
            return Err(Error::Closed("the call to the relay isn't ready".into()));
        };
        let op = control::to_bytes(op);
        let sig = admin.sign(&control::admin_signed(&hash, &op));
        let signer = admin.public;
        self.request(now, |id| ToRelay::Admin {
            id,
            op,
            signer,
            sig,
        })
    }

    /// The next packet to send
    pub fn poll_transmit(&mut self, now: Instant) -> Option<Vec<u8>> {
        if let Some(p) = self.init.take() {
            return Some(p);
        }
        self.session.as_mut()?.poll_transmit(now).map(|(_, p)| p)
    }

    pub fn poll_event(&mut self) -> Option<CallEvent> {
        self.events.pop_front()
    }

    /// When `tick` is due
    pub fn timeout(&self) -> Option<Instant> {
        if self.closed {
            return None;
        }
        match (&self.handshake, &self.session) {
            (Some((_, deadline)), _) => Some(*deadline),
            (_, Some(s)) => s.timeout(),
            _ => None,
        }
    }

    pub fn tick(&mut self, now: Instant) {
        if self.closed {
            return;
        }
        if self.handshake.as_ref().is_some_and(|(_, d)| now >= *d) {
            self.handshake = None;
            return self.close_with(
                "no answer to the handshake: is that the relay's key, and does it serve this collective?"
                    .into(),
            );
        }
        if let Some(s) = &mut self.session {
            s.tick(now);
            if let Some(r) = s.closed_reason() {
                let r = format!("the relay: {r}");
                self.close_with(r);
            }
        }
    }

    /// Ends the call: what `poll_transmit` gives next tells the relay
    pub fn close(&mut self) {
        if let Some(s) = &mut self.session {
            s.close("done");
        }
        self.closed = true;
    }
}
