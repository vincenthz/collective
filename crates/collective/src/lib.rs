//! Collective, sans-IO: clients reaching the services of a collective by
//! their keys, directly or through a relay. See PROTOCOL.md.
//!
//! Nothing here opens a socket, reads or writes a file, looks a name up,
//! starts a thread or sleeps: the application (or `collective-node`, a runtime for it) carries
//! the packets, keeps the time and stores what is to be kept. [`core::Core`]
//! is a client or a service: packets in (`handle_udp`, `handle_tcp`),
//! packets out (`poll_transmit`), timers (`timeout`, `tick`), events
//! (`poll_event`), streams (`session_mut`). [`call::RelayCall`] is a short
//! session with the relay, for joining and the admins' operations
//! ([`admin`]).
//!
//! Nor does it ask the system for the time or for random bytes. Time is
//! given: an `Instant` for timers, unix time in ms (`now_ms`) for what is
//! signed and for certificates' expiry (a [`core::Core`] takes it with its
//! first `Instant`, and counts from there; `set_clock` sets it again).
//! Random bytes are given as arrays: one for what is made once (a key, an
//! invite's token, a handshake's ephemeral key), a 32-byte seed for what
//! keeps running ([`random::Random`]).

pub mod admin;
pub mod b32;
pub mod b64;
pub mod call;
pub mod cert;
pub mod codec;
pub mod control;
pub mod core;
pub mod ed448;
pub mod error;
pub mod keys;
pub mod msgpack;
pub mod noise;
pub mod random;
pub mod ranges;
pub mod recovery;
pub mod session;
pub mod stream;
pub mod wire;

pub use cert::{Cert, Crl, Invite, Membership, RelayAddr};
pub use error::{Error, Result};
pub use keys::{
    AdminId, AdminKey, AdminPublicKey, CollectiveId, Identity, KeyId, PublicKey, Suite,
};
