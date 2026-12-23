//! A short session with the relay, sans-IO: what joining, the directory
//! and the admins' operations go over. It doesn't register, so it doesn't
//! disturb a running node of the same identity.
//!
//! Uses `XX` (X25519/X448) or `pqXX` (ML-KEM-768/1024) pinning the relay by
//! its compact 32-byte [`KeyId`](crate::keys::KeyId), with fragmented
//! handshake packets, stateless cookie retries, and an atomic control queue.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::cert::RelayAddr;
use crate::control::{self, AdminOp, ControlQueue, Decoder, FromRelay, ToRelay};
use crate::keys::{AdminKey, AdminPublicKey, CollectiveId, Identity, KeyId, Suite};
use crate::noise::{self, Kind, RelayInitStep, RelayInitiator};
use crate::random::{Random, SEED};
use crate::session::{CONTROL, Session};
use crate::stream::Read as StreamRead;
use crate::wire::{self, FragKey, MAX_RELAY_PACKET, Packet, PathAddr, Reassembler};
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

struct PendingHandshake {
    hs: RelayInitiator,
    hint: [u8; 8],
    msg1: Vec<u8>,
    deadline: Instant,
}

pub struct RelayCall {
    suite: Suite,
    collective: CollectiveId,
    relay: KeyId,
    index: u32,
    path: PathAddr,
    handshake: Option<PendingHandshake>,
    out: VecDeque<Vec<u8>>,
    reassembler: Reassembler,
    session: Option<Session>,
    ctrl_out: ControlQueue,
    decoder: Decoder,
    next_id: u64,
    events: VecDeque<CallEvent>,
    closed: bool,
    random: Random,
}

impl RelayCall {
    /// A call from `me` to `relay`, for `collective`, over `path`; `seed`: random bytes
    pub fn new(
        me: &Identity,
        relay: &RelayAddr,
        collective: &CollectiveId,
        path: PathAddr,
        now: Instant,
        seed: [u8; SEED],
    ) -> Result<RelayCall> {
        let suite = me.suite();
        let mut random = Random::new(seed);
        let prologue = noise::prologue(Kind::Relay, suite, collective);
        let (msg1, hs) = RelayInitiator::start(me, relay.key, &prologue, random.bytes())
            .ok_or_else(|| Error::Config("bad relay handshake setup".into()))?;
        let index = random.u32().max(1);
        let hint = noise::relay_hint(&relay.key, collective);
        let out: VecDeque<Vec<u8>> =
            wire::relay_init_packets(suite, index, &hint, [0; 16], &msg1).into();
        Ok(RelayCall {
            suite,
            collective: *collective,
            relay: relay.key,
            index,
            path,
            handshake: Some(PendingHandshake {
                hs,
                hint,
                msg1,
                deadline: now + HANDSHAKE_TIMEOUT,
            }),
            out,
            reassembler: Reassembler::new(),
            session: None,
            ctrl_out: ControlQueue::default(),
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
            Some(Packet::Cookie { receiver, cookie }) if receiver == self.index => {
                if let Some(p) = &self.handshake {
                    for pkt in wire::relay_init_packets(self.suite, self.index, &p.hint, cookie, &p.msg1) {
                        self.out.push_back(pkt);
                    }
                }
            }
            Some(Packet::Resp {
                suite,
                sender,
                receiver,
                step,
                frag_idx,
                frag_cnt,
                payload,
            }) if receiver == self.index && suite == self.suite => {
                let Some(full) = self.reassembler.push(
                    now,
                    FragKey {
                        from: self.path,
                        kind: wire::RESP,
                        suite,
                        sender,
                        receiver,
                        step,
                    },
                    frag_idx,
                    frag_cnt,
                    payload,
                ) else {
                    return;
                };
                match step {
                    2 => {
                        let Some(p) = self.handshake.as_mut() else {
                            return;
                        };
                        if p.hs.awaiting_msg4() {
                            return;
                        }
                        match p.hs.handle_msg2(&full) {
                            Some(RelayInitStep::Done { msg3, keys }) => {
                                self.handshake = None;
                                for pkt in wire::resp_packets(suite, self.index, sender, 3, &msg3) {
                                    self.out.push_back(pkt);
                                }
                                self.finish_handshake(sender, keys, now);
                            }
                            Some(RelayInitStep::NeedMsg4 { msg3 }) => {
                                for pkt in wire::resp_packets(suite, self.index, sender, 3, &msg3) {
                                    self.out.push_back(pkt);
                                }
                            }
                            None => self.close_with("not the relay's key".into()),
                        }
                    }
                    4 => {
                        let Some(mut p) = self.handshake.take() else {
                            return;
                        };
                        let Some(keys) = p.hs.handle_msg4(&full) else {
                            return self.close_with("relay handshake failed".into());
                        };
                        self.finish_handshake(sender, keys, now);
                    }
                    _ => {}
                }
            }
            Some(Packet::Data {
                receiver,
                counter,
                header,
                ciphertext,
            }) if receiver == self.index => {
                let Some(s) = &mut self.session else {
                    return;
                };
                s.handle(now, self.path, receiver, counter, header, ciphertext);
                self.flush_control(now);
                self.read(now);
            }
            _ => {}
        }
    }

    fn finish_handshake(&mut self, remote_index: u32, keys: noise::Keys, now: Instant) {
        self.session = Some(Session::new(
            self.relay,
            true,
            self.index,
            remote_index,
            keys,
            self.path,
            MAX_RELAY_PACKET,
            false,
            now,
            self.random.fork(),
        ));
        self.events.push_back(CallEvent::Ready);
    }

    fn flush_control(&mut self, now: Instant) {
        if let Some(s) = &mut self.session
            && !self.ctrl_out.flush(s, now)
        {
            self.close_with("relay control stream closed".into());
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
        if self.session.is_none() || self.closed {
            return Err(Error::Closed("the call to the relay isn't ready".into()));
        }
        self.next_id += 1;
        let id = self.next_id;
        if !self.ctrl_out.enqueue(&make(id)) {
            return Err(Error::Closed("control message too large".into()));
        }
        self.flush_control(now);
        Ok(id)
    }

    /// Sends an admin's operation, signed with `admin` (bound to this
    /// session's handshake); its id
    pub fn admin(
        &mut self,
        now: Instant,
        admin: &AdminKey,
        founder: Option<&AdminPublicKey>,
        op: &AdminOp,
    ) -> Result<u64> {
        let Some(hash) = self.session.as_ref().map(|s| s.hash.clone()) else {
            return Err(Error::Closed("the call to the relay isn't ready".into()));
        };
        let op = control::to_bytes(op);
        let sig = admin.sign(&control::admin_signed(&hash, &op));
        let signer = admin.id;
        let founder = founder
            .or_else(|| (admin.id == self.collective.founder()).then_some(&admin.public))
            .map(AdminPublicKey::to_bytes);
        self.request(now, |id| ToRelay::Admin {
            id,
            op,
            signer,
            founder,
            sig,
        })
    }

    /// The next packet to send
    pub fn poll_transmit(&mut self, now: Instant) -> Option<Vec<u8>> {
        if let Some(p) = self.out.pop_front() {
            return Some(p);
        }
        self.flush_control(now);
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
            (Some(p), _) => Some(p.deadline),
            (_, Some(s)) => s.timeout(),
            _ => None,
        }
    }

    pub fn tick(&mut self, now: Instant) {
        if self.closed {
            return;
        }
        self.reassembler.prune(now);
        if self.handshake.as_ref().is_some_and(|p| now >= p.deadline) {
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
