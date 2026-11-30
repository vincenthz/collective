//! The Noise IK handshakes, between members and with the relay. hiss does
//! the cryptography; this module only frames it as PROTOCOL.md says.

use hiss::curve::x25519::X25519PublicKey;
use hiss::noise::{Blake2s, ChaChaPoly, DatagramRecv, DatagramSend, X25519};
use hiss::provider::EphemeralOnly;

use crate::keys::{CollectiveId, Identity, PublicKey};
use crate::random::Given;

hiss::noise! {
    /// Noise_IK_25519_ChaChaPoly_BLAKE2s
    pub IK<X25519, ChaChaPoly, Blake2s> {
        <- s
        ...
        -> e, es, s, ss
        <- e, ee, se
    }
}

pub const MSG1: usize = IK::MSG1_SIZE;
pub const MSG2: usize = IK::MSG2_SIZE;
const _: () = assert!(MSG1 == 96 && MSG2 == 48);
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

pub fn prologue(kind: Kind, collective: &CollectiveId) -> Vec<u8> {
    let mut p = match kind {
        Kind::Peer => b"collective peer 1".to_vec(),
        Kind::Relay => b"collective relay 1".to_vec(),
    };
    p.extend_from_slice(&collective.0);
    p
}

/// Which collective an init to a relay is for: a relay serves several,
/// and must know the prologue before it can read the init. It doesn't show
/// the collective's id to whoever watches.
pub fn relay_hint(relay: &PublicKey, collective: &CollectiveId) -> [u8; 8] {
    let mut full = [0; 32];
    cryptoxide::hashing::blake2s::ContextDyn::new(32)
        .update(b"collective relay hint 1")
        .update(&relay.0)
        .update(&collective.0)
        .finalize_at(&mut full);
    let mut out = [0; 8];
    out.copy_from_slice(&full[..8]);
    out
}

/// The size of the random bytes a handshake takes: its ephemeral key
pub const EPHEMERAL: usize = 32;

fn provider(ephemeral: [u8; EPHEMERAL]) -> EphemeralOnly<Given<EPHEMERAL>> {
    EphemeralOnly::new(Given::new(ephemeral))
}

/// The keys of an established session
pub struct Keys {
    pub send: DatagramSend<IK>,
    pub recv: DatagramRecv<IK>,
    /// the handshake hash, the same at both ends
    pub hash: Vec<u8>,
}

fn keys(t: hiss::noise::Transport<IK>) -> Keys {
    let hash = t.session_id().as_bytes().to_vec();
    let (send, recv) = t.into_datagram_with_epoch(std::num::NonZeroU64::new(EPOCH).unwrap());
    Keys { send, recv, hash }
}

/// An init sent, its answer awaited
pub struct Initiating {
    state: Option<IkInitiator>,
}

type ReadMsg2 = Box<dyn FnOnce(&[u8; MSG2]) -> Option<Keys> + Send>;

/// What hiss gives after writing message 1, boxed so the type stays ours
struct IkInitiator(ReadMsg2);

impl Initiating {
    /// Message 1 to `peer`, and the state that reads its answer;
    /// `ephemeral`: random bytes
    pub fn start(
        me: &Identity,
        peer: &PublicKey,
        prologue: &[u8],
        ephemeral: [u8; EPHEMERAL],
    ) -> Option<([u8; MSG1], Initiating)> {
        let key = X25519PublicKey::from_bytes(&peer.0).ok()?;
        let (msg1, hs) = IK::initiator(provider(ephemeral), prologue, key)
            .write_message_1(me.noise_key())
            .ok()?;
        let read = move |msg2: &[u8; MSG2]| hs.read_message_2(msg2).ok().map(keys);
        Some((
            msg1,
            Initiating {
                state: Some(IkInitiator(Box::new(read))),
            },
        ))
    }

    /// The answer: the session's keys, or None if it isn't one
    pub fn finish(&mut self, msg2: &[u8; MSG2]) -> Option<Keys> {
        let f = self.state.take()?;
        (f.0)(msg2)
    }
}

/// An init read: who sent it, the answer to send, and the keys;
/// `ephemeral`: random bytes
pub fn respond(
    me: &Identity,
    prologue: &[u8],
    msg1: &[u8; MSG1],
    ephemeral: [u8; EPHEMERAL],
) -> Option<(PublicKey, [u8; MSG2], Keys)> {
    let hs = IK::responder(provider(ephemeral), prologue, me.noise_key())
        .ok()?
        .read_message_1(msg1)
        .ok()?;
    let peer = PublicKey::from_bytes(hs.remote_static().as_bytes()).ok()?;
    let (msg2, t) = hs.write_message_2().ok()?;
    Some((peer, msg2, keys(t)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::AdminKey;

    #[test]
    fn handshake_and_transport() {
        let a = Identity::generate(crate::random::os());
        let b = Identity::generate(crate::random::os());
        let p = prologue(Kind::Peer, &AdminKey::generate(crate::random::os()).collective());
        let (msg1, mut init) = Initiating::start(&a, &b.public, &p, crate::random::os()).unwrap();
        let (who, msg2, mut kb) = respond(&b, &p, &msg1, crate::random::os()).unwrap();
        assert_eq!(who, a.public);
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

    #[test]
    fn wrong_prologue_fails() {
        let a = Identity::generate(crate::random::os());
        let b = Identity::generate(crate::random::os());
        let c = AdminKey::generate(crate::random::os()).collective();
        let (msg1, _) = Initiating::start(&a, &b.public, &prologue(Kind::Peer, &c), crate::random::os()).unwrap();
        assert!(respond(&b, &prologue(Kind::Relay, &c), &msg1, crate::random::os()).is_none());
    }
}
