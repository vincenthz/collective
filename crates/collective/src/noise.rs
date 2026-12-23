//! Multi-suite Noise handshakes:
//! - Between members (client <-> service): `IK` (X25519/X448) and `pqIK` (ML-KEM-768/1024)
//! - With the relay (member <-> relay): `XX` (X25519/X448) and `pqXX` (ML-KEM-768/1024),
//!   so `RelayAddr` and `Invite` only need a compact 32-byte [`KeyId`].

use cryptoxide::hashing::blake2b::ContextDyn as Blake2b;
use hiss::curve::mlkem::{MlKem768PublicKey, MlKem1024PublicKey};
use hiss::curve::x25519::X25519PublicKey;
use hiss::curve::x448::X448PublicKey;
use hiss::noise::{
    Blake2b as NoiseBlake2b, Blake2s as NoiseBlake2s, ChaChaPoly, DatagramRecv, DatagramSend,
    HandshakeError, MlKem768, MlKem1024, Protocol, Transport, X448, X25519,
};
use hiss::provider::{EphemeralOnly, Hedged, HedgedKem, HedgedSeed};
use hiss::zeroize::zeroize_array;

use crate::keys::{CollectiveId, Identity, KeyId, PublicKey, Suite};
use crate::random::{Random, RandomRng};

// ---- Peer-to-peer patterns (IK / pqIK)

hiss::noise! {
    /// Noise_IK_25519_ChaChaPoly_BLAKE2s
    pub Ik25519 as "IK"<X25519, ChaChaPoly, NoiseBlake2s> {
        <- s
        ...
        -> e, es, s, ss
        <- e, ee, se
    }
}

hiss::noise! {
    /// Noise_IK_448_ChaChaPoly_BLAKE2b
    pub Ik448 as "IK"<X448, ChaChaPoly, NoiseBlake2b> {
        <- s
        ...
        -> e, es, s, ss
        <- e, ee, se
    }
}

hiss::noise! {
    /// Noise_pqIK_MLKEM768_ChaChaPoly_BLAKE2b
    pub PqIk768 as "pqIK"<MlKem768, ChaChaPoly, NoiseBlake2b> {
        <- s
        ...
        -> skem, e, s
        <- ekem, skem
    }
}

hiss::noise! {
    /// Noise_pqIK_MLKEM1024_ChaChaPoly_BLAKE2b
    pub PqIk1024 as "pqIK"<MlKem1024, ChaChaPoly, NoiseBlake2b> {
        <- s
        ...
        -> skem, e, s
        <- ekem, skem
    }
}

// ---- Member-to-relay patterns (XX / pqXX)

hiss::noise! {
    /// Noise_XX_25519_ChaChaPoly_BLAKE2s
    pub Xx25519 as "XX"<X25519, ChaChaPoly, NoiseBlake2s> {
        -> e
        <- e, ee, s, es
        -> s, se
    }
}

hiss::noise! {
    /// Noise_XX_448_ChaChaPoly_BLAKE2b
    pub Xx448 as "XX"<X448, ChaChaPoly, NoiseBlake2b> {
        -> e
        <- e, ee, s, es
        -> s, se
    }
}

hiss::noise! {
    /// Noise_pqXX_MLKEM768_ChaChaPoly_BLAKE2b
    pub PqXx768 as "pqXX"<MlKem768, ChaChaPoly, NoiseBlake2b> {
        -> e
        <- ekem, s
        -> skem, s
        <- skem
    }
}

hiss::noise! {
    /// Noise_pqXX_MLKEM1024_ChaChaPoly_BLAKE2b
    pub PqXx1024 as "pqXX"<MlKem1024, ChaChaPoly, NoiseBlake2b> {
        -> e
        <- ekem, s
        -> skem, s
        <- skem
    }
}

/// The AEAD tag of a transport message
pub const TAG: usize = 16;

/// Keys ratchet every this many packets, in each direction
const EPOCH: u64 = 1 << 20;

/// Which kind of session: they can't be taken for one another
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Peer,
    Relay,
}

/// Domain-separated Noise prologue binding kind, suite, and collective
pub fn prologue(kind: Kind, suite: Suite, collective: &CollectiveId) -> Vec<u8> {
    let mut p = match kind {
        Kind::Peer => b"collective peer 1".to_vec(),
        Kind::Relay => b"collective relay 1".to_vec(),
    };
    p.push(suite.code());
    p.extend_from_slice(&collective.0);
    p
}

/// Domain-separated Noise prologue for an in-session ephemeral re-handshake,
/// chaining the previous handshake hash and strictly increasing key epoch.
pub fn rekey_prologue(
    kind: Kind,
    suite: Suite,
    collective: &CollectiveId,
    prev_hash: &[u8],
    epoch: u64,
) -> Vec<u8> {
    let mut p = b"collective rekey 1".to_vec();
    p.push(match kind {
        Kind::Peer => 1,
        Kind::Relay => 2,
    });
    p.push(suite.code());
    p.extend_from_slice(&collective.0);
    p.extend_from_slice(prev_hash);
    p.extend_from_slice(&epoch.to_be_bytes());
    p
}

/// Which collective an init to a relay is for: a relay serves several, and
/// must know the prologue before it can read the init. Bound to the relay's
/// 32-byte KeyId so observers don't learn the collective id or link relays.
pub fn relay_hint(relay: &KeyId, collective: &CollectiveId) -> [u8; 8] {
    let mut full = [0; 32];
    Blake2b::new(32)
        .update(b"collective relay hint 1")
        .update(&relay.0)
        .update(&collective.0)
        .finalize_at(&mut full);
    let mut out = [0; 8];
    out.copy_from_slice(&full[..8]);
    out
}

/// Expected message sizes for peer handshakes (IK / pqIK)
pub fn peer_msg1_size(suite: Suite) -> usize {
    match suite {
        Suite::Classic25519 => Ik25519::MSG1_SIZE,
        Suite::Classic448 => Ik448::MSG1_SIZE,
        Suite::Pq768 => PqIk768::MSG1_SIZE,
        Suite::Pq1024 => PqIk1024::MSG1_SIZE,
    }
}

pub fn peer_msg2_size(suite: Suite) -> usize {
    match suite {
        Suite::Classic25519 => Ik25519::MSG2_SIZE,
        Suite::Classic448 => Ik448::MSG2_SIZE,
        Suite::Pq768 => PqIk768::MSG2_SIZE,
        Suite::Pq1024 => PqIk1024::MSG2_SIZE,
    }
}

/// Expected message sizes for relay handshakes (XX / pqXX)
pub fn relay_msg1_size(suite: Suite) -> usize {
    match suite {
        Suite::Classic25519 => Xx25519::MSG1_SIZE,
        Suite::Classic448 => Xx448::MSG1_SIZE,
        Suite::Pq768 => PqXx768::MSG1_SIZE,
        Suite::Pq1024 => PqXx1024::MSG1_SIZE,
    }
}

pub fn relay_msg2_size(suite: Suite) -> usize {
    match suite {
        Suite::Classic25519 => Xx25519::MSG2_SIZE,
        Suite::Classic448 => Xx448::MSG2_SIZE,
        Suite::Pq768 => PqXx768::MSG2_SIZE,
        Suite::Pq1024 => PqXx1024::MSG2_SIZE,
    }
}

pub fn relay_msg3_size(suite: Suite) -> usize {
    match suite {
        Suite::Classic25519 => Xx25519::MSG3_SIZE,
        Suite::Classic448 => Xx448::MSG3_SIZE,
        Suite::Pq768 => PqXx768::MSG3_SIZE,
        Suite::Pq1024 => PqXx1024::MSG3_SIZE,
    }
}

pub fn relay_msg4_size(suite: Suite) -> Option<usize> {
    match suite {
        Suite::Classic25519 | Suite::Classic448 => None,
        Suite::Pq768 => Some(PqXx768::MSG4_SIZE),
        Suite::Pq1024 => Some(PqXx1024::MSG4_SIZE),
    }
}

// ---- Suite-erased datagram transport

pub enum TransportSend {
    Ik25519(DatagramSend<Ik25519>),
    Ik448(DatagramSend<Ik448>),
    PqIk768(DatagramSend<PqIk768>),
    PqIk1024(DatagramSend<PqIk1024>),
    Xx25519(DatagramSend<Xx25519>),
    Xx448(DatagramSend<Xx448>),
    PqXx768(DatagramSend<PqXx768>),
    PqXx1024(DatagramSend<PqXx1024>),
}

pub enum TransportRecv {
    Ik25519(DatagramRecv<Ik25519>),
    Ik448(DatagramRecv<Ik448>),
    PqIk768(DatagramRecv<PqIk768>),
    PqIk1024(DatagramRecv<PqIk1024>),
    Xx25519(DatagramRecv<Xx25519>),
    Xx448(DatagramRecv<Xx448>),
    PqXx768(DatagramRecv<PqXx768>),
    PqXx1024(DatagramRecv<PqXx1024>),
}

impl TransportSend {
    pub fn next_counter(&self) -> u64 {
        match self {
            Self::Ik25519(s) => s.next_counter(),
            Self::Ik448(s) => s.next_counter(),
            Self::PqIk768(s) => s.next_counter(),
            Self::PqIk1024(s) => s.next_counter(),
            Self::Xx25519(s) => s.next_counter(),
            Self::Xx448(s) => s.next_counter(),
            Self::PqXx768(s) => s.next_counter(),
            Self::PqXx1024(s) => s.next_counter(),
        }
    }

    pub fn encrypt_next(
        &mut self,
        ad: &[u8],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(u64, usize), HandshakeError> {
        match self {
            Self::Ik25519(s) => s.encrypt_next(ad, plaintext, out),
            Self::Ik448(s) => s.encrypt_next(ad, plaintext, out),
            Self::PqIk768(s) => s.encrypt_next(ad, plaintext, out),
            Self::PqIk1024(s) => s.encrypt_next(ad, plaintext, out),
            Self::Xx25519(s) => s.encrypt_next(ad, plaintext, out),
            Self::Xx448(s) => s.encrypt_next(ad, plaintext, out),
            Self::PqXx768(s) => s.encrypt_next(ad, plaintext, out),
            Self::PqXx1024(s) => s.encrypt_next(ad, plaintext, out),
        }
    }
}

impl TransportRecv {
    pub fn decrypt_at(
        &mut self,
        counter: u64,
        ad: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HandshakeError> {
        match self {
            Self::Ik25519(r) => r.decrypt_at(counter, ad, ciphertext, out),
            Self::Ik448(r) => r.decrypt_at(counter, ad, ciphertext, out),
            Self::PqIk768(r) => r.decrypt_at(counter, ad, ciphertext, out),
            Self::PqIk1024(r) => r.decrypt_at(counter, ad, ciphertext, out),
            Self::Xx25519(r) => r.decrypt_at(counter, ad, ciphertext, out),
            Self::Xx448(r) => r.decrypt_at(counter, ad, ciphertext, out),
            Self::PqXx768(r) => r.decrypt_at(counter, ad, ciphertext, out),
            Self::PqXx1024(r) => r.decrypt_at(counter, ad, ciphertext, out),
        }
    }
}

/// The keys of an established session
pub struct Keys {
    pub send: TransportSend,
    pub recv: TransportRecv,
    /// the handshake hash, the same at both ends
    pub hash: Vec<u8>,
}

fn epoch() -> std::num::NonZeroU64 {
    std::num::NonZeroU64::new(EPOCH).unwrap()
}

fn wrap_keys<P: Protocol>(
    t: Transport<P>,
    mk_send: fn(DatagramSend<P>) -> TransportSend,
    mk_recv: fn(DatagramRecv<P>) -> TransportRecv,
) -> Keys {
    let hash = t.session_id().as_bytes().to_vec();
    let (send, recv) = t.into_datagram_with_epoch(epoch());
    Keys {
        send: mk_send(send),
        recv: mk_recv(recv),
        hash,
    }
}

fn dh_provider(seed: [u8; 32]) -> EphemeralOnly<RandomRng> {
    EphemeralOnly::new(RandomRng(Random::new(seed)))
}

fn kem_provider(seed: [u8; 32]) -> HedgedKem<EphemeralOnly<Hedged<RandomRng>>> {
    let mut rng = Random::new(seed);
    let mut hedge_bytes: [u8; 32] = rng.bytes();
    let hedge_seed = HedgedSeed::from_bytes(&hedge_bytes).unwrap_or_else(|_| {
        hedge_bytes[0] |= 1;
        HedgedSeed::from_bytes(&hedge_bytes).expect("non-zero hedge seed")
    });
    zeroize_array(&mut hedge_bytes);
    HedgedKem::new(Hedged::new(&hedge_seed, RandomRng(rng)), EphemeralOnly::new)
}

/// Deterministic provider for initiator-side replay after a forged `Resp`.
/// The seed itself is mixed through `Hedged` once at handshake start.
fn initiator_provider(seed: [u8; 32]) -> EphemeralOnly<RandomRng> {
    EphemeralOnly::new(RandomRng(Random::new(seed)))
}

fn hedge_init_seed(seed: [u8; 32]) -> [u8; 32] {
    use hiss::rand_core::TryRng;
    let mut rng = Random::new(seed);
    let mut hedge_bytes: [u8; 32] = rng.bytes();
    let hedge_seed = HedgedSeed::from_bytes(&hedge_bytes).unwrap_or_else(|_| {
        hedge_bytes[0] |= 1;
        HedgedSeed::from_bytes(&hedge_bytes).expect("non-zero hedge seed")
    });
    zeroize_array(&mut hedge_bytes);
    let mut hedged = Hedged::new(&hedge_seed, RandomRng(rng));
    let mut out = [0u8; 32];
    let _ = hedged.try_fill_bytes(&mut out);
    out
}

// ---- Peer-to-peer handshakes (IK / pqIK)

type ReadMsg2 = Box<dyn FnOnce(&[u8]) -> Option<Keys> + Send>;

/// A peer init sent, its answer awaited. Non-destructive on invalid `msg2`:
/// a forged response cannot kill the handshake state.
pub struct PeerInitiator {
    suite: Suite,
    me: Identity,
    peer: PublicKey,
    prologue: Vec<u8>,
    seed: [u8; 32],
    state: Option<ReadMsg2>,
    bad_attempts: u8,
}

impl Drop for PeerInitiator {
    fn drop(&mut self) {
        zeroize_array(&mut self.seed);
    }
}

impl PeerInitiator {
    /// Message 1 to `peer`, and the state that reads its answer; `seed`: random bytes
    pub fn start(
        me: &Identity,
        peer: &PublicKey,
        prologue: &[u8],
        seed: [u8; 32],
    ) -> Option<(Vec<u8>, PeerInitiator)> {
        if me.suite() != peer.suite() {
            return None;
        }
        let seed = hedge_init_seed(seed);
        let (msg1, state) = peer_start_once(me, peer, prologue, seed)?;
        Some((
            msg1,
            PeerInitiator {
                suite: me.suite(),
                me: me.clone(),
                peer: peer.clone(),
                prologue: prologue.to_vec(),
                seed,
                state: Some(state),
                bad_attempts: 0,
            },
        ))
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Reads msg2: returns `Some(Keys)` on success. On an invalid `msg2`,
    /// preserves the ability to accept the real `msg2` (up to a small cap).
    pub fn finish(&mut self, msg2: &[u8]) -> Option<Keys> {
        if msg2.len() != peer_msg2_size(self.suite) {
            return None;
        }
        let f = match self.state.take() {
            Some(f) => f,
            None => {
                if self.bad_attempts >= 4 {
                    return None;
                }
                peer_start_once(&self.me, &self.peer, &self.prologue, self.seed)?.1
            }
        };
        match f(msg2) {
            Some(k) => Some(k),
            None => {
                self.bad_attempts = self.bad_attempts.saturating_add(1);
                None
            }
        }
    }
}

fn peer_start_once(
    me: &Identity,
    peer: &PublicKey,
    prologue: &[u8],
    seed: [u8; 32],
) -> Option<(Vec<u8>, ReadMsg2)> {
    match peer {
        PublicKey::X25519(pk) => {
            let key = X25519PublicKey::from_bytes(pk).ok()?;
            let (msg1, hs) = Ik25519::initiator(dh_provider(seed), prologue, key)
                .write_message_1(me.x25519_key()?)
                .ok()?;
            let read: ReadMsg2 = Box::new(move |msg2: &[u8]| {
                let arr: &[u8; Ik25519::MSG2_SIZE] = msg2.try_into().ok()?;
                let t = hs.read_message_2(arr).ok()?;
                Some(wrap_keys(t, TransportSend::Ik25519, TransportRecv::Ik25519))
            });
            Some((msg1.to_vec(), read))
        }
        PublicKey::X448(pk) => {
            let key = X448PublicKey::from_bytes(pk).ok()?;
            let (msg1, hs) = Ik448::initiator(dh_provider(seed), prologue, key)
                .write_message_1(me.x448_key()?)
                .ok()?;
            let read: ReadMsg2 = Box::new(move |msg2: &[u8]| {
                let arr: &[u8; Ik448::MSG2_SIZE] = msg2.try_into().ok()?;
                let t = hs.read_message_2(arr).ok()?;
                Some(wrap_keys(t, TransportSend::Ik448, TransportRecv::Ik448))
            });
            Some((msg1.to_vec(), read))
        }
        PublicKey::MlKem768(pk) => {
            let key = MlKem768PublicKey::from_bytes(&pk[..]).ok()?;
            let (msg1, hs) = PqIk768::initiator(initiator_provider(seed), prologue, key)
                .write_message_1(me.mlkem768_key()?)
                .ok()?;
            let read: ReadMsg2 = Box::new(move |msg2: &[u8]| {
                let arr: &[u8; PqIk768::MSG2_SIZE] = msg2.try_into().ok()?;
                let t = hs.read_message_2(arr).ok()?;
                Some(wrap_keys(t, TransportSend::PqIk768, TransportRecv::PqIk768))
            });
            Some((msg1.to_vec(), read))
        }
        PublicKey::MlKem1024(pk) => {
            let key = MlKem1024PublicKey::from_bytes(&pk[..]).ok()?;
            let (msg1, hs) = PqIk1024::initiator(initiator_provider(seed), prologue, key)
                .write_message_1(me.mlkem1024_key()?)
                .ok()?;
            let read: ReadMsg2 = Box::new(move |msg2: &[u8]| {
                let arr: &[u8; PqIk1024::MSG2_SIZE] = msg2.try_into().ok()?;
                let t = hs.read_message_2(arr).ok()?;
                Some(wrap_keys(t, TransportSend::PqIk1024, TransportRecv::PqIk1024))
            });
            Some((msg1.to_vec(), read))
        }
    }
}

/// A peer init read: who sent it (unconfirmed until first transport packet on PQ),
/// the answer to send, and the transport keys.
pub fn peer_respond(
    me: &Identity,
    prologue: &[u8],
    msg1: &[u8],
    seed: [u8; 32],
) -> Option<(PublicKey, Vec<u8>, Keys)> {
    match me.suite() {
        Suite::Classic25519 => {
            let arr: &[u8; Ik25519::MSG1_SIZE] = msg1.try_into().ok()?;
            let hs = Ik25519::responder(dh_provider(seed), prologue, me.x25519_key()?)
                .ok()?
                .read_message_1(arr)
                .ok()?;
            let peer =
                PublicKey::from_suite_raw(Suite::Classic25519, hs.remote_static().as_bytes())
                    .ok()?;
            let (msg2, t) = hs.write_message_2().ok()?;
            Some((
                peer,
                msg2.to_vec(),
                wrap_keys(t, TransportSend::Ik25519, TransportRecv::Ik25519),
            ))
        }
        Suite::Classic448 => {
            let arr: &[u8; Ik448::MSG1_SIZE] = msg1.try_into().ok()?;
            let hs = Ik448::responder(dh_provider(seed), prologue, me.x448_key()?)
                .ok()?
                .read_message_1(arr)
                .ok()?;
            let peer =
                PublicKey::from_suite_raw(Suite::Classic448, hs.remote_static().as_bytes()).ok()?;
            let (msg2, t) = hs.write_message_2().ok()?;
            Some((
                peer,
                msg2.to_vec(),
                wrap_keys(t, TransportSend::Ik448, TransportRecv::Ik448),
            ))
        }
        Suite::Pq768 => {
            let arr: &[u8; PqIk768::MSG1_SIZE] = msg1.try_into().ok()?;
            let hs = PqIk768::responder(kem_provider(seed), prologue, me.mlkem768_key()?)
                .ok()?
                .read_message_1(arr)
                .ok()?;
            // Confirmed once the initiator's first transport datagram decrypts (`Event::Confirmed`)
            let peer = PublicKey::from_suite_raw(
                Suite::Pq768,
                hs.claimed_static().unverified().to_bytes(),
            )
            .ok()?;
            let (msg2, pending) = hs.write_message_2().ok()?;
            let t = pending.into_unverified();
            Some((
                peer,
                msg2.to_vec(),
                wrap_keys(t, TransportSend::PqIk768, TransportRecv::PqIk768),
            ))
        }
        Suite::Pq1024 => {
            let arr: &[u8; PqIk1024::MSG1_SIZE] = msg1.try_into().ok()?;
            let hs = PqIk1024::responder(kem_provider(seed), prologue, me.mlkem1024_key()?)
                .ok()?
                .read_message_1(arr)
                .ok()?;
            let peer = PublicKey::from_suite_raw(
                Suite::Pq1024,
                hs.claimed_static().unverified().to_bytes(),
            )
            .ok()?;
            let (msg2, pending) = hs.write_message_2().ok()?;
            let t = pending.into_unverified();
            Some((
                peer,
                msg2.to_vec(),
                wrap_keys(t, TransportSend::PqIk1024, TransportRecv::PqIk1024),
            ))
        }
    }
}

// ---- Member-to-relay handshakes (XX / pqXX)

/// Outcome of processing relay msg2 on the initiator side
#[allow(clippy::large_enum_variant)]
pub enum RelayInitStep {
    /// Classical XX finished on msg3: send `msg3`, transport is ready
    Done { msg3: Vec<u8>, keys: Keys },
    /// PQ pqXX needs msg4: send `msg3` and wait for msg4
    NeedMsg4 { msg3: Vec<u8> },
}

type ReadRelayMsg2 =
    Box<dyn FnOnce(&[u8]) -> Option<(PublicKey, RelayInitStep, Option<ReadRelayMsg4>)> + Send>;
type ReadRelayMsg4 = Box<dyn FnOnce(&[u8]) -> Option<Keys> + Send>;

/// Initiator side of a member-to-relay `XX` / `pqXX` handshake.
/// Pins the relay by its 32-byte [`KeyId`].
pub struct RelayInitiator {
    suite: Suite,
    me: Identity,
    expected_relay: KeyId,
    relay_key: Option<PublicKey>,
    prologue: Vec<u8>,
    seed: [u8; 32],
    on_msg2: Option<ReadRelayMsg2>,
    on_msg4: Option<ReadRelayMsg4>,
    bad_attempts: u8,
}

impl Drop for RelayInitiator {
    fn drop(&mut self) {
        zeroize_array(&mut self.seed);
    }
}

impl RelayInitiator {
    pub fn start(
        me: &Identity,
        expected_relay: KeyId,
        prologue: &[u8],
        seed: [u8; 32],
    ) -> Option<(Vec<u8>, RelayInitiator)> {
        let seed = hedge_init_seed(seed);
        let (msg1, on_msg2) = relay_start_once(me, expected_relay, prologue, seed)?;
        Some((
            msg1,
            RelayInitiator {
                suite: me.suite(),
                me: me.clone(),
                expected_relay,
                relay_key: None,
                prologue: prologue.to_vec(),
                seed,
                on_msg2: Some(on_msg2),
                on_msg4: None,
                bad_attempts: 0,
            },
        ))
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    pub fn awaiting_msg4(&self) -> bool {
        self.on_msg4.is_some()
    }

    /// The relay's verified static public key, learned upon processing msg2
    pub fn relay_key(&self) -> Option<&PublicKey> {
        self.relay_key.as_ref()
    }

    /// Processes msg2 from the relay, verifies `relay_static.id() == expected_relay`,
    /// and produces msg3 (and `Keys` for classical XX, or moves to awaiting msg4 for pqXX).
    pub fn handle_msg2(&mut self, msg2: &[u8]) -> Option<RelayInitStep> {
        if msg2.len() != relay_msg2_size(self.suite) || self.on_msg4.is_some() {
            return None;
        }
        let f = match self.on_msg2.take() {
            Some(f) => f,
            None => {
                if self.bad_attempts >= 4 {
                    return None;
                }
                relay_start_once(&self.me, self.expected_relay, &self.prologue, self.seed)?.1
            }
        };
        match f(msg2) {
            Some((pk, step, next4)) => {
                self.relay_key = Some(pk);
                self.on_msg4 = next4;
                Some(step)
            }
            None => {
                self.bad_attempts = self.bad_attempts.saturating_add(1);
                None
            }
        }
    }

    /// Processes msg4 from the relay (for `pqXX`), completing the handshake.
    pub fn handle_msg4(&mut self, msg4: &[u8]) -> Option<Keys> {
        if Some(msg4.len()) != relay_msg4_size(self.suite) {
            return None;
        }
        let f = self.on_msg4.take()?;
        f(msg4)
    }
}

fn relay_start_once(
    me: &Identity,
    expected_relay: KeyId,
    prologue: &[u8],
    seed: [u8; 32],
) -> Option<(Vec<u8>, ReadRelayMsg2)> {
    match me.suite() {
        Suite::Classic25519 => {
            let static_key = me.x25519_key()?;
            let (msg1, hs) = Xx25519::initiator(dh_provider(seed), prologue)
                .write_message_1()
                .ok()?;
            let f: ReadRelayMsg2 = Box::new(move |msg2: &[u8]| {
                let arr: &[u8; Xx25519::MSG2_SIZE] = msg2.try_into().ok()?;
                let hs = hs.read_message_2(arr).ok()?;
                let pk = PublicKey::from_suite_raw(
                    Suite::Classic25519,
                    hs.remote_static().as_bytes(),
                )
                .ok()?;
                if pk.id() != expected_relay {
                    return None;
                }
                let (msg3, t) = hs.write_message_3(static_key).ok()?;
                let keys = wrap_keys(t, TransportSend::Xx25519, TransportRecv::Xx25519);
                Some((
                    pk,
                    RelayInitStep::Done {
                        msg3: msg3.to_vec(),
                        keys,
                    },
                    None,
                ))
            });
            Some((msg1.to_vec(), f))
        }
        Suite::Classic448 => {
            let static_key = me.x448_key()?;
            let (msg1, hs) = Xx448::initiator(dh_provider(seed), prologue)
                .write_message_1()
                .ok()?;
            let f: ReadRelayMsg2 = Box::new(move |msg2: &[u8]| {
                let arr: &[u8; Xx448::MSG2_SIZE] = msg2.try_into().ok()?;
                let hs = hs.read_message_2(arr).ok()?;
                let pk =
                    PublicKey::from_suite_raw(Suite::Classic448, hs.remote_static().as_bytes())
                        .ok()?;
                if pk.id() != expected_relay {
                    return None;
                }
                let (msg3, t) = hs.write_message_3(static_key).ok()?;
                let keys = wrap_keys(t, TransportSend::Xx448, TransportRecv::Xx448);
                Some((
                    pk,
                    RelayInitStep::Done {
                        msg3: msg3.to_vec(),
                        keys,
                    },
                    None,
                ))
            });
            Some((msg1.to_vec(), f))
        }
        Suite::Pq768 => {
            let static_key = me.mlkem768_key()?;
            let (msg1, hs) = PqXx768::initiator(initiator_provider(seed), prologue)
                .write_message_1()
                .ok()?;
            let f: ReadRelayMsg2 = Box::new(move |msg2: &[u8]| {
                let arr: &[u8; PqXx768::MSG2_SIZE] = msg2.try_into().ok()?;
                let hs = hs.read_message_2(arr).ok()?;
                let pk = PublicKey::from_suite_raw(
                    Suite::Pq768,
                    hs.claimed_static().unverified().to_bytes(),
                )
                .ok()?;
                if pk.id() != expected_relay {
                    return None;
                }
                let (msg3, hs) = hs.write_message_3(static_key).ok()?;
                let on4: ReadRelayMsg4 = Box::new(move |msg4: &[u8]| {
                    let arr4: &[u8; PqXx768::MSG4_SIZE] = msg4.try_into().ok()?;
                    let t = hs.read_message_4(arr4).ok()?;
                    Some(wrap_keys(t, TransportSend::PqXx768, TransportRecv::PqXx768))
                });
                Some((
                    pk,
                    RelayInitStep::NeedMsg4 {
                        msg3: msg3.to_vec(),
                    },
                    Some(on4),
                ))
            });
            Some((msg1.to_vec(), f))
        }
        Suite::Pq1024 => {
            let static_key = me.mlkem1024_key()?;
            let (msg1, hs) = PqXx1024::initiator(initiator_provider(seed), prologue)
                .write_message_1()
                .ok()?;
            let f: ReadRelayMsg2 = Box::new(move |msg2: &[u8]| {
                let arr: &[u8; PqXx1024::MSG2_SIZE] = msg2.try_into().ok()?;
                let hs = hs.read_message_2(arr).ok()?;
                let pk = PublicKey::from_suite_raw(
                    Suite::Pq1024,
                    hs.claimed_static().unverified().to_bytes(),
                )
                .ok()?;
                if pk.id() != expected_relay {
                    return None;
                }
                let (msg3, hs) = hs.write_message_3(static_key).ok()?;
                let on4: ReadRelayMsg4 = Box::new(move |msg4: &[u8]| {
                    let arr4: &[u8; PqXx1024::MSG4_SIZE] = msg4.try_into().ok()?;
                    let t = hs.read_message_4(arr4).ok()?;
                    Some(wrap_keys(t, TransportSend::PqXx1024, TransportRecv::PqXx1024))
                });
                Some((
                    pk,
                    RelayInitStep::NeedMsg4 {
                        msg3: msg3.to_vec(),
                    },
                    Some(on4),
                ))
            });
            Some((msg1.to_vec(), f))
        }
    }
}

/// Result of completing msg3 on the relay responder side
pub struct RelayRespDone {
    pub peer: PublicKey,
    /// `Some(msg4)` for `pqXX`, `None` for classical `XX`
    pub msg4: Option<Vec<u8>>,
    pub keys: Keys,
}

type ReadRelayMsg3 = Box<dyn FnOnce(&[u8]) -> Option<RelayRespDone> + Send>;

/// Responder side of a member-to-relay `XX` / `pqXX` handshake.
pub struct RelayResponder {
    suite: Suite,
    on_msg3: Option<ReadRelayMsg3>,
}

impl RelayResponder {
    pub fn accept(
        me: &Identity,
        prologue: &[u8],
        msg1: &[u8],
        seed: [u8; 32],
    ) -> Option<(Vec<u8>, RelayResponder)> {
        let suite = me.suite();
        let (msg2, on_msg3): (Vec<u8>, ReadRelayMsg3) = match suite {
            Suite::Classic25519 => {
                let arr: &[u8; Xx25519::MSG1_SIZE] = msg1.try_into().ok()?;
                let hs = Xx25519::responder(dh_provider(seed), prologue)
                    .read_message_1(arr)
                    .ok()?;
                let (msg2, hs) = hs.write_message_2(me.x25519_key()?).ok()?;
                let f: ReadRelayMsg3 = Box::new(move |msg3: &[u8]| {
                    let arr3: &[u8; Xx25519::MSG3_SIZE] = msg3.try_into().ok()?;
                    let t = hs.read_message_3(arr3).ok()?;
                    let peer = PublicKey::from_suite_raw(
                        Suite::Classic25519,
                        t.remote_static()?.as_bytes(),
                    )
                    .ok()?;
                    let keys = wrap_keys(t, TransportSend::Xx25519, TransportRecv::Xx25519);
                    Some(RelayRespDone {
                        peer,
                        msg4: None,
                        keys,
                    })
                });
                (msg2.to_vec(), f)
            }
            Suite::Classic448 => {
                let arr: &[u8; Xx448::MSG1_SIZE] = msg1.try_into().ok()?;
                let hs = Xx448::responder(dh_provider(seed), prologue)
                    .read_message_1(arr)
                    .ok()?;
                let (msg2, hs) = hs.write_message_2(me.x448_key()?).ok()?;
                let f: ReadRelayMsg3 = Box::new(move |msg3: &[u8]| {
                    let arr3: &[u8; Xx448::MSG3_SIZE] = msg3.try_into().ok()?;
                    let t = hs.read_message_3(arr3).ok()?;
                    let peer = PublicKey::from_suite_raw(
                        Suite::Classic448,
                        t.remote_static()?.as_bytes(),
                    )
                    .ok()?;
                    let keys = wrap_keys(t, TransportSend::Xx448, TransportRecv::Xx448);
                    Some(RelayRespDone {
                        peer,
                        msg4: None,
                        keys,
                    })
                });
                (msg2.to_vec(), f)
            }
            Suite::Pq768 => {
                let arr: &[u8; PqXx768::MSG1_SIZE] = msg1.try_into().ok()?;
                let hs = PqXx768::responder(kem_provider(seed), prologue)
                    .read_message_1(arr)
                    .ok()?;
                let (msg2, hs) = hs.write_message_2(me.mlkem768_key()?).ok()?;
                let f: ReadRelayMsg3 = Box::new(move |msg3: &[u8]| {
                    let arr3: &[u8; PqXx768::MSG3_SIZE] = msg3.try_into().ok()?;
                    let hs = hs.read_message_3(arr3).ok()?;
                    let peer = PublicKey::from_suite_raw(
                        Suite::Pq768,
                        hs.claimed_static().unverified().to_bytes(),
                    )
                    .ok()?;
                    let (msg4, pending) = hs.write_message_4().ok()?;
                    let t = pending.into_unverified();
                    let keys = wrap_keys(t, TransportSend::PqXx768, TransportRecv::PqXx768);
                    Some(RelayRespDone {
                        peer,
                        msg4: Some(msg4.to_vec()),
                        keys,
                    })
                });
                (msg2.to_vec(), f)
            }
            Suite::Pq1024 => {
                let arr: &[u8; PqXx1024::MSG1_SIZE] = msg1.try_into().ok()?;
                let hs = PqXx1024::responder(kem_provider(seed), prologue)
                    .read_message_1(arr)
                    .ok()?;
                let (msg2, hs) = hs.write_message_2(me.mlkem1024_key()?).ok()?;
                let f: ReadRelayMsg3 = Box::new(move |msg3: &[u8]| {
                    let arr3: &[u8; PqXx1024::MSG3_SIZE] = msg3.try_into().ok()?;
                    let hs = hs.read_message_3(arr3).ok()?;
                    let peer = PublicKey::from_suite_raw(
                        Suite::Pq1024,
                        hs.claimed_static().unverified().to_bytes(),
                    )
                    .ok()?;
                    let (msg4, pending) = hs.write_message_4().ok()?;
                    let t = pending.into_unverified();
                    let keys = wrap_keys(t, TransportSend::PqXx1024, TransportRecv::PqXx1024);
                    Some(RelayRespDone {
                        peer,
                        msg4: Some(msg4.to_vec()),
                        keys,
                    })
                });
                (msg2.to_vec(), f)
            }
        };
        Some((
            msg2,
            RelayResponder {
                suite,
                on_msg3: Some(on_msg3),
            },
        ))
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    pub fn handle_msg3(&mut self, msg3: &[u8]) -> Option<RelayRespDone> {
        if msg3.len() != relay_msg3_size(self.suite) {
            return None;
        }
        let f = self.on_msg3.take()?;
        f(msg3)
    }
}

/// First 32 bytes of a handshake message 1, used to deduplicate retransmitted inits
pub fn msg1_dedup_key(msg1: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Blake2b::new(32)
        .update(b"collective init dedup 1")
        .update(msg1)
        .finalize_at(&mut out);
    out
}

/// Stateless anti-amplification cookie over `(secret, from_ip, sender)`
pub fn cookie(secret: &[u8; 32], from_ip: &[u8], sender: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    Blake2b::new_keyed(16, secret)
        .update(b"collective cookie 1")
        .update(from_ip)
        .update(&sender.to_be_bytes())
        .finalize_at(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::AdminKey;

    #[test]
    fn peer_handshakes_all_suites() {
        for suite in Suite::ALL {
            let a = Identity::generate(suite, crate::random::os());
            let b = Identity::generate(suite, crate::random::os());
            let c = AdminKey::generate(suite, crate::random::os()).collective();
            let p = prologue(Kind::Peer, suite, &c);

            let (msg1, mut init) =
                PeerInitiator::start(&a, &b.public, &p, crate::random::os()).unwrap();
            assert_eq!(msg1.len(), peer_msg1_size(suite));
            let (who, msg2, mut kb) =
                peer_respond(&b, &p, &msg1, crate::random::os()).unwrap();
            assert_eq!(who, a.public);
            assert_eq!(msg2.len(), peer_msg2_size(suite));

            // Forged msg2 must NOT destroy the initiator handshake state
            let mut garbage = vec![0xaa; msg2.len()];
            garbage[0] ^= 0xff;
            assert!(init.finish(&garbage).is_none());

            // Real msg2 still succeeds!
            let mut ka = init.finish(&msg2).unwrap();
            assert_eq!(ka.hash, kb.hash);

            let mut ct = [0; 64];
            let (n0, len) = ka.send.encrypt_next(b"hdr", b"hello", &mut ct).unwrap();
            let mut pt = [0; 64];
            let m = kb.recv.decrypt_at(n0, b"hdr", &ct[..len], &mut pt).unwrap();
            assert_eq!(&pt[..m], b"hello");
            assert!(kb.recv.decrypt_at(n0, b"hdx", &ct[..len], &mut pt).is_err());

            let (n1, len) = kb.send.encrypt_next(b"", b"back", &mut ct).unwrap();
            let m = ka.recv.decrypt_at(n1, b"", &ct[..len], &mut pt).unwrap();
            assert_eq!(&pt[..m], b"back");
        }
    }

    #[test]
    fn relay_handshakes_all_suites() {
        for suite in Suite::ALL {
            let member = Identity::generate(suite, crate::random::os());
            let relay = Identity::generate(suite, crate::random::os());
            let wrong_relay = Identity::generate(suite, crate::random::os());
            let c = AdminKey::generate(suite, crate::random::os()).collective();
            let p = prologue(Kind::Relay, suite, &c);

            // Wrong relay KeyId is rejected on msg2
            let (msg1_bad, mut init_bad) =
                RelayInitiator::start(&member, wrong_relay.id, &p, crate::random::os()).unwrap();
            let (msg2_bad, _) =
                RelayResponder::accept(&relay, &p, &msg1_bad, crate::random::os()).unwrap();
            assert!(init_bad.handle_msg2(&msg2_bad).is_none());

            // Valid relay handshake
            let (msg1, mut init) =
                RelayInitiator::start(&member, relay.id, &p, crate::random::os()).unwrap();
            let (msg2, mut resp) =
                RelayResponder::accept(&relay, &p, &msg1, crate::random::os()).unwrap();

            let (mut km, mut kr) = match init.handle_msg2(&msg2).unwrap() {
                RelayInitStep::Done { msg3, keys } => {
                    let done = resp.handle_msg3(&msg3).unwrap();
                    assert_eq!(done.peer, member.public);
                    assert!(done.msg4.is_none());
                    (keys, done.keys)
                }
                RelayInitStep::NeedMsg4 { msg3 } => {
                    let done = resp.handle_msg3(&msg3).unwrap();
                    assert_eq!(done.peer, member.public);
                    let msg4 = done.msg4.unwrap();
                    let km = init.handle_msg4(&msg4).unwrap();
                    (km, done.keys)
                }
            };
            assert_eq!(km.hash, kr.hash);

            let mut ct = [0; 64];
            let (n0, len) = km.send.encrypt_next(b"h", b"ping", &mut ct).unwrap();
            let mut pt = [0; 64];
            let m = kr.recv.decrypt_at(n0, b"h", &ct[..len], &mut pt).unwrap();
            assert_eq!(&pt[..m], b"ping");
        }
    }

    #[test]
    fn wrong_prologue_fails() {
        for suite in Suite::ALL {
            let a = Identity::generate(suite, crate::random::os());
            let b = Identity::generate(suite, crate::random::os());
            let c = AdminKey::generate(suite, crate::random::os()).collective();
            let (msg1, _) = PeerInitiator::start(
                &a,
                &b.public,
                &prologue(Kind::Peer, suite, &c),
                crate::random::os(),
            )
            .unwrap();
            assert!(peer_respond(
                &b,
                &prologue(Kind::Relay, suite, &c),
                &msg1,
                crate::random::os()
            )
            .is_none());
        }
    }
}
