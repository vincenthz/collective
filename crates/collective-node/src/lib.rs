//! A runtime for collective: the sans-IO protocol ([`collective`]) on
//! sockets and threads. [`Node`] runs a client or a service (its UDP and
//! TCP sockets on a poll loop, streams handed to the application's
//! threads, port mapping on the router, the interfaces' addresses);
//! [`admin`] does the admins' operations and joining over short calls to
//! the relay; [`files`] keeps keys and memberships in private files, for an
//! application that wants them there.

pub mod admin;
pub mod dns;
pub mod files;
pub mod fsec;
pub mod http;
pub mod netif;
pub mod node;
pub mod os;
pub mod portmap;
pub mod rpc;

pub use node::{Config, Incoming, Log, Node, Peer, PeerStatus, Status, Stream};
