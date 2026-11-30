//! The messages of the control stream: between a client and a service, and
//! between a member and the relay. On the stream, a message is a u32 big-endian
//! length, then a MessagePack map ([`crate::msgpack`]) whose `t` names it.
//! Unknown fields, and unknown messages, are ignored.

use serde::{Deserialize, Serialize};

use crate::cert::Role;
use crate::keys::{AdminId, PublicKey};
use crate::msgpack::{Bad, Fields, Map, R, Read, Reader, Write, Writer};

/// Messages larger are refused
pub const MAX_MESSAGE: usize = 1 << 20;

/// Where a member can be reached (also kept in the node's state file)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    /// `IP:PORT` (or `HOST:PORT` when advertised)
    pub addr: String,
    pub kind: String,
}

/// A service, as the relay's directory has it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub cert: Vec<u8>,
    pub online: bool,
    pub endpoints: Vec<Endpoint>,
}

/// A join request, as the admin sees it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub key: PublicKey,
    pub role: Role,
    pub name: String,
    pub at_ms: u64,
}

/// An invite, as the admin sees it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteInfo {
    pub token_hash: [u8; 32],
    pub role: Role,
    pub name: Option<String>,
    pub expires_ms: u64,
}

/// Between members
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerMsg {
    Hello {
        cert: Vec<u8>,
        /// the `seq` of the sender's revocation list (0: none)
        crl: u64,
        /// the `seq` of the sender's admin list (0: the founder's)
        admins: u64,
        endpoints: Vec<Endpoint>,
    },
    Endpoints {
        endpoints: Vec<Endpoint>,
    },
    Crl {
        crl: Vec<u8>,
    },
    /// admin lists the other side lacks, in order
    Admins {
        lists: Vec<Vec<u8>>,
    },
    Unknown,
}

/// From a member to the relay
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToRelay {
    Register {
        id: u64,
        cert: Vec<u8>,
        /// the `seq` of its admin list: the relay sends the lists after
        admins: u64,
        endpoints: Vec<Endpoint>,
    },
    Endpoints {
        endpoints: Vec<Endpoint>,
    },
    Directory {
        id: u64,
        /// shown by one that doesn't register
        cert: Option<Vec<u8>>,
    },
    Join {
        id: u64,
        token: [u8; 16],
        name: String,
    },
    Admin {
        id: u64,
        /// the MessagePack of an [`AdminOp`], as signed
        op: Vec<u8>,
        signer: AdminId,
        sig: [u8; 64],
    },
    /// a message this side doesn't know (its `id`, when it has one)
    Unknown {
        id: Option<u64>,
    },
}

impl ToRelay {
    pub fn id(&self) -> Option<u64> {
        match self {
            ToRelay::Register { id, .. }
            | ToRelay::Directory { id, .. }
            | ToRelay::Join { id, .. }
            | ToRelay::Admin { id, .. } => Some(*id),
            ToRelay::Unknown { id } => *id,
            ToRelay::Endpoints { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminOp {
    Invite {
        token_hash: [u8; 32],
        role: Role,
        name: Option<String>,
        expires_ms: u64,
    },
    Invites,
    Pending,
    Approve {
        cert: Vec<u8>,
    },
    Deny {
        key: PublicKey,
    },
    Revoke {
        crl: Vec<u8>,
    },
    Remove {
        key: PublicKey,
    },
    /// the certificates the relay holds, the revocation list, the admin
    /// chain
    State,
    /// a new admin list, and what is signed again in place of what the
    /// admins it drops signed: certificates, the revocation list
    Admins {
        list: Vec<u8>,
        certs: Vec<Vec<u8>>,
        crl: Option<Vec<u8>>,
    },
}

/// What the admin signs: bound to the session, so it can't be replayed
pub fn admin_signed(hash: &[u8], op: &[u8]) -> Vec<u8> {
    let mut m = b"collective admin 1".to_vec();
    m.extend_from_slice(hash);
    m.extend_from_slice(op);
    m
}

/// From the relay to a member
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FromRelay {
    Registered {
        id: u64,
        observed: Option<String>,
        crl: u64,
    },
    Directory {
        id: u64,
        members: Vec<Member>,
    },
    JoinPending {
        id: u64,
    },
    Welcome {
        id: u64,
        cert: Vec<u8>,
        /// the admin chain, to check it with
        admins: Vec<Vec<u8>>,
    },
    AdminOk {
        id: u64,
        pending: Vec<Pending>,
        invites: Vec<InviteInfo>,
        certs: Vec<Vec<u8>>,
        crl: Option<Vec<u8>>,
        admins: Vec<Vec<u8>>,
    },
    Error {
        id: Option<u64>,
        message: String,
    },
    // pushes
    Member {
        member: Member,
    },
    Crl {
        crl: Vec<u8>,
    },
    /// admin lists the member lacks, in order
    Admins {
        lists: Vec<Vec<u8>>,
    },
    /// the member's certificate, signed again (its signer is no admin now)
    Cert {
        cert: Vec<u8>,
    },
    Observed {
        addr: String,
    },
    Replaced {},
    Unknown,
}

impl FromRelay {
    pub fn id(&self) -> Option<u64> {
        match self {
            FromRelay::Registered { id, .. }
            | FromRelay::Directory { id, .. }
            | FromRelay::JoinPending { id }
            | FromRelay::Welcome { id, .. }
            | FromRelay::AdminOk { id, .. } => Some(*id),
            FromRelay::Error { id, .. } => *id,
            _ => None,
        }
    }
}

// ---- in MessagePack

impl Write for PublicKey {
    fn write(&self, w: &mut Writer) {
        w.bin(&self.0)
    }
}

impl Read<'_> for PublicKey {
    fn read(r: &mut Reader<'_>) -> R<PublicKey> {
        PublicKey::from_bytes(r.bin()?).map_err(|_| Bad)
    }
}

impl Write for AdminId {
    fn write(&self, w: &mut Writer) {
        w.bin(&self.0)
    }
}

impl Read<'_> for AdminId {
    fn read(r: &mut Reader<'_>) -> R<AdminId> {
        r.bin()?.try_into().map(AdminId).map_err(|_| Bad)
    }
}

/// `"client"` or `"service"`
impl Write for Role {
    fn write(&self, w: &mut Writer) {
        w.str(self.name())
    }
}

impl Read<'_> for Role {
    fn read(r: &mut Reader<'_>) -> R<Role> {
        String::read(r)?.parse().map_err(|_| Bad)
    }
}

impl Write for Endpoint {
    fn write(&self, w: &mut Writer) {
        Fields::new(w)
            .field("addr", &self.addr)
            .field("kind", &self.kind);
    }
}

impl Read<'_> for Endpoint {
    fn read(r: &mut Reader<'_>) -> R<Endpoint> {
        let m = Map::read(r)?;
        Ok(Endpoint {
            addr: m.req("addr")?,
            kind: m.req("kind")?,
        })
    }
}

impl Write for Member {
    fn write(&self, w: &mut Writer) {
        Fields::new(w)
            .field("cert", &self.cert)
            .field("online", &self.online)
            .field("endpoints", &self.endpoints);
    }
}

impl Read<'_> for Member {
    fn read(r: &mut Reader<'_>) -> R<Member> {
        let m = Map::read(r)?;
        Ok(Member {
            cert: m.req("cert")?,
            online: m.or_default("online")?,
            endpoints: m.or_default("endpoints")?,
        })
    }
}

impl Write for Pending {
    fn write(&self, w: &mut Writer) {
        Fields::new(w)
            .field("key", &self.key)
            .field("role", &self.role)
            .field("name", &self.name)
            .field("at_ms", &self.at_ms);
    }
}

impl Read<'_> for Pending {
    fn read(r: &mut Reader<'_>) -> R<Pending> {
        let m = Map::read(r)?;
        Ok(Pending {
            key: m.req("key")?,
            role: m.req("role")?,
            name: m.req("name")?,
            at_ms: m.req("at_ms")?,
        })
    }
}

impl Write for InviteInfo {
    fn write(&self, w: &mut Writer) {
        Fields::new(w)
            .field("token_hash", &self.token_hash)
            .field("role", &self.role)
            .opt("name", &self.name)
            .field("expires_ms", &self.expires_ms);
    }
}

impl Read<'_> for InviteInfo {
    fn read(r: &mut Reader<'_>) -> R<InviteInfo> {
        let m = Map::read(r)?;
        Ok(InviteInfo {
            token_hash: m.req("token_hash")?,
            role: m.req("role")?,
            name: m.opt("name")?,
            expires_ms: m.req("expires_ms")?,
        })
    }
}

/// A message: a map tagged by its kind
pub trait Message: Sized {
    fn write(&self, w: &mut Writer);
    fn read(m: &Map<'_>) -> R<Self>;
}

impl Message for PeerMsg {
    fn write(&self, w: &mut Writer) {
        match self {
            PeerMsg::Hello {
                cert,
                crl,
                admins,
                endpoints,
            } => {
                Fields::tagged(w, "t", "hello")
                    .field("cert", cert)
                    .field("crl", crl)
                    .field("admins", admins)
                    .field("endpoints", endpoints);
            }
            PeerMsg::Endpoints { endpoints } => {
                Fields::tagged(w, "t", "endpoints").field("endpoints", endpoints);
            }
            PeerMsg::Crl { crl } => {
                Fields::tagged(w, "t", "crl").field("crl", crl);
            }
            PeerMsg::Admins { lists } => {
                Fields::tagged(w, "t", "admins").field("lists", lists);
            }
            PeerMsg::Unknown => {
                Fields::tagged(w, "t", "unknown");
            }
        }
    }

    fn read(m: &Map<'_>) -> R<PeerMsg> {
        Ok(match m.tag("t")? {
            "hello" => PeerMsg::Hello {
                cert: m.req("cert")?,
                crl: m.or_default("crl")?,
                admins: m.or_default("admins")?,
                endpoints: m.or_default("endpoints")?,
            },
            "endpoints" => PeerMsg::Endpoints {
                endpoints: m.req("endpoints")?,
            },
            "crl" => PeerMsg::Crl { crl: m.req("crl")? },
            "admins" => PeerMsg::Admins {
                lists: m.req("lists")?,
            },
            _ => PeerMsg::Unknown,
        })
    }
}

impl Message for ToRelay {
    fn write(&self, w: &mut Writer) {
        match self {
            ToRelay::Register {
                id,
                cert,
                admins,
                endpoints,
            } => {
                Fields::tagged(w, "t", "register")
                    .field("id", id)
                    .field("cert", cert)
                    .field("admins", admins)
                    .field("endpoints", endpoints);
            }
            ToRelay::Endpoints { endpoints } => {
                Fields::tagged(w, "t", "endpoints").field("endpoints", endpoints);
            }
            ToRelay::Directory { id, cert } => {
                Fields::tagged(w, "t", "directory")
                    .field("id", id)
                    .opt("cert", cert);
            }
            ToRelay::Join { id, token, name } => {
                Fields::tagged(w, "t", "join")
                    .field("id", id)
                    .field("token", token)
                    .field("name", name);
            }
            ToRelay::Admin {
                id,
                op,
                signer,
                sig,
            } => {
                Fields::tagged(w, "t", "admin")
                    .field("id", id)
                    .field("op", op)
                    .field("signer", signer)
                    .field("sig", sig);
            }
            ToRelay::Unknown { id } => {
                Fields::tagged(w, "t", "unknown").opt("id", id);
            }
        }
    }

    fn read(m: &Map<'_>) -> R<ToRelay> {
        Ok(match m.tag("t")? {
            "register" => ToRelay::Register {
                id: m.req("id")?,
                cert: m.req("cert")?,
                admins: m.or_default("admins")?,
                endpoints: m.or_default("endpoints")?,
            },
            "endpoints" => ToRelay::Endpoints {
                endpoints: m.req("endpoints")?,
            },
            "directory" => ToRelay::Directory {
                id: m.req("id")?,
                cert: m.opt("cert")?,
            },
            "join" => ToRelay::Join {
                id: m.req("id")?,
                token: m.req("token")?,
                name: m.req("name")?,
            },
            "admin" => ToRelay::Admin {
                id: m.req("id")?,
                op: m.req("op")?,
                signer: m.req("signer")?,
                sig: m.req("sig")?,
            },
            // its id, if it reads as one, to answer it
            _ => ToRelay::Unknown {
                id: m.opt("id").ok().flatten(),
            },
        })
    }
}

impl Message for AdminOp {
    fn write(&self, w: &mut Writer) {
        match self {
            AdminOp::Invite {
                token_hash,
                role,
                name,
                expires_ms,
            } => {
                Fields::tagged(w, "op", "invite")
                    .field("token_hash", token_hash)
                    .field("role", role)
                    .opt("name", name)
                    .field("expires_ms", expires_ms);
            }
            AdminOp::Invites => {
                Fields::tagged(w, "op", "invites");
            }
            AdminOp::Pending => {
                Fields::tagged(w, "op", "pending");
            }
            AdminOp::Approve { cert } => {
                Fields::tagged(w, "op", "approve").field("cert", cert);
            }
            AdminOp::Deny { key } => {
                Fields::tagged(w, "op", "deny").field("key", key);
            }
            AdminOp::Revoke { crl } => {
                Fields::tagged(w, "op", "revoke").field("crl", crl);
            }
            AdminOp::Remove { key } => {
                Fields::tagged(w, "op", "remove").field("key", key);
            }
            AdminOp::State => {
                Fields::tagged(w, "op", "state");
            }
            AdminOp::Admins { list, certs, crl } => {
                Fields::tagged(w, "op", "admins")
                    .field("list", list)
                    .field("certs", certs)
                    .opt("crl", crl);
            }
        }
    }

    /// An unknown operation is an error: it is a request, which must be
    /// answered
    fn read(m: &Map<'_>) -> R<AdminOp> {
        Ok(match m.tag("op")? {
            "invite" => AdminOp::Invite {
                token_hash: m.req("token_hash")?,
                role: m.req("role")?,
                name: m.opt("name")?,
                expires_ms: m.req("expires_ms")?,
            },
            "invites" => AdminOp::Invites,
            "pending" => AdminOp::Pending,
            "approve" => AdminOp::Approve {
                cert: m.req("cert")?,
            },
            "deny" => AdminOp::Deny { key: m.req("key")? },
            "revoke" => AdminOp::Revoke { crl: m.req("crl")? },
            "remove" => AdminOp::Remove { key: m.req("key")? },
            "state" => AdminOp::State,
            "admins" => AdminOp::Admins {
                list: m.req("list")?,
                certs: m.or_default("certs")?,
                crl: m.opt("crl")?,
            },
            _ => return Err(Bad),
        })
    }
}

impl Message for FromRelay {
    fn write(&self, w: &mut Writer) {
        match self {
            FromRelay::Registered { id, observed, crl } => {
                Fields::tagged(w, "t", "registered")
                    .field("id", id)
                    .opt("observed", observed)
                    .field("crl", crl);
            }
            FromRelay::Directory { id, members } => {
                Fields::tagged(w, "t", "directory")
                    .field("id", id)
                    .field("members", members);
            }
            FromRelay::JoinPending { id } => {
                Fields::tagged(w, "t", "join_pending").field("id", id);
            }
            FromRelay::Welcome { id, cert, admins } => {
                Fields::tagged(w, "t", "welcome")
                    .field("id", id)
                    .field("cert", cert)
                    .field("admins", admins);
            }
            FromRelay::AdminOk {
                id,
                pending,
                invites,
                certs,
                crl,
                admins,
            } => {
                Fields::tagged(w, "t", "admin_ok")
                    .field("id", id)
                    .field("pending", pending)
                    .field("invites", invites)
                    .field("certs", certs)
                    .opt("crl", crl)
                    .field("admins", admins);
            }
            FromRelay::Error { id, message } => {
                Fields::tagged(w, "t", "error")
                    .opt("id", id)
                    .field("message", message);
            }
            FromRelay::Member { member } => {
                Fields::tagged(w, "t", "member").field("member", member);
            }
            FromRelay::Crl { crl } => {
                Fields::tagged(w, "t", "crl").field("crl", crl);
            }
            FromRelay::Admins { lists } => {
                Fields::tagged(w, "t", "admins").field("lists", lists);
            }
            FromRelay::Cert { cert } => {
                Fields::tagged(w, "t", "cert").field("cert", cert);
            }
            FromRelay::Observed { addr } => {
                Fields::tagged(w, "t", "observed").field("addr", addr);
            }
            FromRelay::Replaced {} => {
                Fields::tagged(w, "t", "replaced");
            }
            FromRelay::Unknown => {
                Fields::tagged(w, "t", "unknown");
            }
        }
    }

    fn read(m: &Map<'_>) -> R<FromRelay> {
        Ok(match m.tag("t")? {
            "registered" => FromRelay::Registered {
                id: m.req("id")?,
                observed: m.opt("observed")?,
                crl: m.or_default("crl")?,
            },
            "directory" => FromRelay::Directory {
                id: m.req("id")?,
                members: m.req("members")?,
            },
            "join_pending" => FromRelay::JoinPending { id: m.req("id")? },
            "welcome" => FromRelay::Welcome {
                id: m.req("id")?,
                cert: m.req("cert")?,
                admins: m.or_default("admins")?,
            },
            "admin_ok" => FromRelay::AdminOk {
                id: m.req("id")?,
                pending: m.or_default("pending")?,
                invites: m.or_default("invites")?,
                certs: m.or_default("certs")?,
                crl: m.opt("crl")?,
                admins: m.or_default("admins")?,
            },
            "error" => FromRelay::Error {
                id: m.opt("id")?,
                message: m.req("message")?,
            },
            "member" => FromRelay::Member {
                member: m.req("member")?,
            },
            "crl" => FromRelay::Crl { crl: m.req("crl")? },
            "admins" => FromRelay::Admins {
                lists: m.req("lists")?,
            },
            "cert" => FromRelay::Cert {
                cert: m.req("cert")?,
            },
            "observed" => FromRelay::Observed {
                addr: m.req("addr")?,
            },
            "replaced" => FromRelay::Replaced {},
            _ => FromRelay::Unknown,
        })
    }
}

/// A message's MessagePack
pub fn to_bytes<T: Message>(m: &T) -> Vec<u8> {
    let mut w = Writer::default();
    m.write(&mut w);
    w.buf
}

/// A message from its MessagePack: one map, nothing after it
pub fn from_bytes<T: Message>(b: &[u8]) -> R<T> {
    T::read(&Reader::whole::<Map>(b)?)
}

/// A message as it goes on the control stream: its length, then it
pub fn encode<T: Message>(m: &T) -> Vec<u8> {
    let body = to_bytes(m);
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

/// Splits the bytes of a control stream into messages
#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// The next message: Ok(None) when it isn't all there, Err when it
    /// can't be one (too large: the stream is broken)
    pub fn pop<T: Message>(&mut self) -> Result<Option<T>, String> {
        loop {
            if self.buf.len() < 4 {
                return Ok(None);
            }
            let len = u32::from_be_bytes(self.buf[..4].try_into().unwrap()) as usize;
            if len > MAX_MESSAGE {
                return Err(format!("control message of {len} bytes"));
            }
            if self.buf.len() < 4 + len {
                return Ok(None);
            }
            let m = from_bytes::<T>(&self.buf[4..4 + len]);
            self.buf.drain(..4 + len);
            match m {
                Ok(m) => return Ok(Some(m)),
                // not one we know: skipped
                Err(_) => continue,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{AdminKey, Identity};

    fn framed(body: Vec<u8>) -> Vec<u8> {
        let mut out = (body.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn framing() {
        let mut d = Decoder::default();
        let a = encode(&PeerMsg::Endpoints {
            endpoints: vec![Endpoint {
                addr: "1.2.3.4:5".into(),
                kind: "local".into(),
            }],
        });
        let mut w = Writer::default();
        Fields::tagged(&mut w, "t", "something_new").field("x", &1u64);
        let b = framed(w.buf);
        // a known message, malformed: skipped
        let mut w = Writer::default();
        Fields::tagged(&mut w, "t", "crl").field("crl", "not binary");
        let bad = framed(w.buf);
        // not a message at all: skipped
        let junk = framed(vec![0xc1, 0xff]);
        let c = encode(&PeerMsg::Crl { crl: vec![1, 2] });
        let all = [a, b, bad, junk, c].concat();
        d.push(&all[..3]);
        assert_eq!(d.pop::<PeerMsg>().unwrap(), None);
        d.push(&all[3..]);
        assert!(matches!(
            d.pop::<PeerMsg>().unwrap(),
            Some(PeerMsg::Endpoints { .. })
        ));
        assert_eq!(d.pop::<PeerMsg>().unwrap(), Some(PeerMsg::Unknown));
        assert_eq!(
            d.pop::<PeerMsg>().unwrap(),
            Some(PeerMsg::Crl { crl: vec![1, 2] })
        );
        assert_eq!(d.pop::<PeerMsg>().unwrap(), None);
        let mut d = Decoder::default();
        d.push(&u32::MAX.to_be_bytes());
        assert!(d.pop::<PeerMsg>().is_err());
    }

    fn round<T: Message + PartialEq + std::fmt::Debug>(m: T) {
        assert_eq!(from_bytes::<T>(&to_bytes(&m)).unwrap(), m);
    }

    #[test]
    fn messages() {
        let key = Identity::generate(crate::random::os()).public;
        let ep = Endpoint {
            addr: "[2001:db8::1]:7701".into(),
            kind: "reflexive".into(),
        };
        let member = Member {
            cert: vec![1; 150],
            online: true,
            endpoints: vec![ep.clone(), ep.clone()],
        };
        round(PeerMsg::Hello {
            cert: vec![9; 160],
            crl: 7,
            admins: 2,
            endpoints: vec![ep.clone()],
        });
        round(PeerMsg::Endpoints { endpoints: vec![] });
        round(PeerMsg::Admins {
            lists: vec![vec![1; 200], vec![2; 3]],
        });
        round(ToRelay::Register {
            id: 1,
            cert: vec![2; 3],
            admins: 1,
            endpoints: vec![ep.clone()],
        });
        round(ToRelay::Directory { id: 2, cert: None });
        round(ToRelay::Directory {
            id: 2,
            cert: Some(vec![3]),
        });
        round(ToRelay::Join {
            id: 3,
            token: [4; 16],
            name: "box".into(),
        });
        round(ToRelay::Admin {
            id: u64::MAX,
            op: to_bytes(&AdminOp::Pending),
            signer: AdminKey::generate(crate::random::os()).public,
            sig: [5; 64],
        });
        round(ToRelay::Unknown { id: Some(8) });
        for op in [
            AdminOp::Invite {
                token_hash: [6; 32],
                role: Role::Client,
                name: None,
                expires_ms: 1 << 40,
            },
            AdminOp::Invite {
                token_hash: [6; 32],
                role: Role::Service,
                name: Some("x".into()),
                expires_ms: 0,
            },
            AdminOp::Invites,
            AdminOp::Pending,
            AdminOp::Approve { cert: vec![1] },
            AdminOp::Deny { key },
            AdminOp::Revoke { crl: vec![3] },
            AdminOp::Remove { key },
            AdminOp::State,
            AdminOp::Admins {
                list: vec![7; 100],
                certs: vec![vec![8; 150]],
                crl: Some(vec![9]),
            },
        ] {
            round(op);
        }
        round(FromRelay::Registered {
            id: 1,
            observed: Some("1.2.3.4:5".into()),
            crl: 0,
        });
        round(FromRelay::Directory {
            id: 1,
            members: vec![member.clone()],
        });
        round(FromRelay::JoinPending { id: 1 });
        round(FromRelay::Welcome {
            id: 1,
            cert: vec![1],
            admins: vec![vec![2]],
        });
        round(FromRelay::AdminOk {
            id: 1,
            pending: vec![Pending {
                key,
                role: Role::Service,
                name: "b".into(),
                at_ms: 5,
            }],
            invites: vec![InviteInfo {
                token_hash: [1; 32],
                role: Role::Client,
                name: None,
                expires_ms: 9,
            }],
            certs: vec![vec![3; 9]],
            crl: Some(vec![4]),
            admins: vec![],
        });
        round(FromRelay::Error {
            id: None,
            message: "no".into(),
        });
        round(FromRelay::Member { member });
        round(FromRelay::Crl { crl: vec![] });
        round(FromRelay::Admins { lists: vec![] });
        round(FromRelay::Cert { cert: vec![5; 10] });
        round(FromRelay::Observed { addr: "x:1".into() });
        round(FromRelay::Replaced {});
    }

    #[test]
    fn relay_messages() {
        assert_eq!(to_bytes(&FromRelay::Replaced {}), b"\x81\xa1t\xa8replaced");
        // unknown fields are ignored, wherever they are
        let mut w = Writer::default();
        Fields::new(&mut w)
            .field("extra", &true)
            .field("id", &4u64)
            .field("t", "directory");
        let r: ToRelay = from_bytes(&w.buf).unwrap();
        assert_eq!(r, ToRelay::Directory { id: 4, cert: None });
        // an unknown request keeps its id, to be answered
        let mut w = Writer::default();
        Fields::tagged(&mut w, "t", "frobnicate").field("id", &6u64);
        assert_eq!(from_bytes::<ToRelay>(&w.buf).unwrap().id(), Some(6));
        let op: AdminOp = from_bytes(b"\x81\xa2op\xa7pending").unwrap();
        assert_eq!(op, AdminOp::Pending);
        assert!(from_bytes::<AdminOp>(b"\x81\xa2op\xa4nope").is_err());
        // a key that isn't one
        assert!(
            from_bytes::<AdminOp>(&to_bytes(&AdminOp::Deny {
                key: PublicKey([0; 32])
            }))
            .is_err()
        );
        // no tag
        assert!(from_bytes::<PeerMsg>(b"\x80").is_err());
        // trailing bytes
        let mut b = to_bytes(&FromRelay::Replaced {});
        b.push(0);
        assert!(from_bytes::<FromRelay>(&b).is_err());
    }
}
