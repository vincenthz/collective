//! The messages of the control stream: between a client and a service, and
//! between a member and the relay. On the stream, a message is a u32 big-endian
//! length, then a MessagePack map ([`crate::msgpack`]) whose `t` names it.
//! Unknown fields, and unknown messages, are ignored.

use std::collections::VecDeque;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::cert::Role;
use crate::keys::{AdminId, KeyId, PublicKey};
use crate::msgpack::{Bad, Fields, Map, R, Read, Reader, Write, Writer};
use crate::session::{CONTROL, Session};

/// Messages larger are refused
pub const MAX_MESSAGE: usize = 1 << 20;
/// Target payload budget per paginated response page (comfortably under MAX_MESSAGE)
pub const PAGE_BUDGET: usize = 512 * 1024;
/// Maximum buffered unsent control bytes before a stalled session is closed
pub const MAX_CONTROL_BACKLOG: usize = 4 << 20;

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
    /// The relay this service prefers to receive forwarded packets through
    pub home_relay: Option<KeyId>,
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
        /// founder's signing public key (optional, for bootstrapping)
        founder: Option<Vec<u8>>,
        endpoints: Vec<Endpoint>,
        /// sender's current home relay (lowest-RTT relay)
        home_relay: Option<KeyId>,
        /// true if sender detected endpoint-dependent (hard/symmetric) NAT
        hard_nat: bool,
    },
    /// Responder asks initiator for admin lists after `since` before sending Hello
    NeedAdmins {
        since: u64,
    },
    Endpoints {
        endpoints: Vec<Endpoint>,
    },
    /// Synchronized hole-punching trigger ("CallMeMaybe"): asks the peer to
    /// immediately probe our endpoints while we probe theirs. If `birthday` is
    /// set (or one side has `hard_nat`), both sides run a birthday-paradox round.
    Punch {
        endpoints: Vec<Endpoint>,
        hard_nat: bool,
        birthday: bool,
    },
    Crl {
        crl: Vec<u8>,
    },
    /// admin lists the other side lacks, in order
    Admins {
        lists: Vec<Vec<u8>>,
    },
    /// Initiator starts an ephemeral re-handshake for key `epoch`
    RekeyInit {
        epoch: u64,
        index: u32,
        msg: Vec<u8>,
    },
    /// Responder answers an ephemeral re-handshake for key `epoch`
    RekeyResp {
        epoch: u64,
        index: u32,
        msg: Vec<u8>,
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
        /// founder's signing public key (matches collective id)
        founder: Option<Vec<u8>>,
        endpoints: Vec<Endpoint>,
        /// member's chosen lowest-RTT home relay (None: this relay)
        home_relay: Option<KeyId>,
    },
    Endpoints {
        endpoints: Vec<Endpoint>,
        /// updated home relay, if changed
        home_relay: Option<KeyId>,
    },
    Directory {
        id: u64,
        /// shown by one that doesn't register
        cert: Option<Vec<u8>>,
        /// founder's signing public key (when not registered)
        founder: Option<Vec<u8>>,
        /// pagination offset (0 for the first page)
        cursor: u64,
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
        /// founder's signing public key (needed if relay has not learned it yet)
        founder: Option<Vec<u8>>,
        sig: Vec<u8>,
    },
    /// Initiator starts an ephemeral re-handshake for key `epoch`
    RekeyInit {
        epoch: u64,
        index: u32,
        msg: Vec<u8>,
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
            ToRelay::Endpoints { .. } | ToRelay::RekeyInit { .. } => None,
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
        key: KeyId,
    },
    Revoke {
        crl: Vec<u8>,
    },
    Remove {
        key: KeyId,
    },
    /// the certificates the relay holds (paginated from `cursor`), the
    /// revocation list, the admin chain, and the founder's key
    State {
        cursor: u64,
    },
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
        more: bool,
        next_cursor: u64,
    },
    JoinPending {
        id: u64,
    },
    Welcome {
        id: u64,
        cert: Vec<u8>,
        /// founder's signing public key
        founder: Vec<u8>,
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
        founder: Option<Vec<u8>>,
        more: bool,
        next_cursor: u64,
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
    /// Responder answers an ephemeral re-handshake for key `epoch`
    RekeyResp {
        epoch: u64,
        index: u32,
        msg: Vec<u8>,
    },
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

impl Write for KeyId {
    fn write(&self, w: &mut Writer) {
        w.bin(&self.0)
    }
}

impl Read<'_> for KeyId {
    fn read(r: &mut Reader<'_>) -> R<KeyId> {
        KeyId::from_slice(r.bin()?).map_err(|_| Bad)
    }
}

impl Write for PublicKey {
    fn write(&self, w: &mut Writer) {
        w.bin(&self.to_bytes())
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
        AdminId::from_slice(r.bin()?).map_err(|_| Bad)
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
            .field("endpoints", &self.endpoints)
            .opt("home_relay", &self.home_relay);
    }
}

impl Read<'_> for Member {
    fn read(r: &mut Reader<'_>) -> R<Member> {
        let m = Map::read(r)?;
        Ok(Member {
            cert: m.req("cert")?,
            online: m.or_default("online")?,
            endpoints: m.or_default("endpoints")?,
            home_relay: m.opt("home_relay")?,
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
                founder,
                endpoints,
                home_relay,
                hard_nat,
            } => {
                Fields::tagged(w, "t", "hello")
                    .field("cert", cert)
                    .field("crl", crl)
                    .field("admins", admins)
                    .opt("founder", founder)
                    .field("endpoints", endpoints)
                    .opt("home_relay", home_relay)
                    .field("hard_nat", hard_nat);
            }
            PeerMsg::NeedAdmins { since } => {
                Fields::tagged(w, "t", "need_admins").field("since", since);
            }
            PeerMsg::Endpoints { endpoints } => {
                Fields::tagged(w, "t", "endpoints").field("endpoints", endpoints);
            }
            PeerMsg::Punch {
                endpoints,
                hard_nat,
                birthday,
            } => {
                Fields::tagged(w, "t", "punch")
                    .field("endpoints", endpoints)
                    .field("hard_nat", hard_nat)
                    .field("birthday", birthday);
            }
            PeerMsg::Crl { crl } => {
                Fields::tagged(w, "t", "crl").field("crl", crl);
            }
            PeerMsg::Admins { lists } => {
                Fields::tagged(w, "t", "admins").field("lists", lists);
            }
            PeerMsg::RekeyInit { epoch, index, msg } => {
                Fields::tagged(w, "t", "rekey_init")
                    .field("epoch", epoch)
                    .field("index", &(*index as u64))
                    .field("msg", msg);
            }
            PeerMsg::RekeyResp { epoch, index, msg } => {
                Fields::tagged(w, "t", "rekey_resp")
                    .field("epoch", epoch)
                    .field("index", &(*index as u64))
                    .field("msg", msg);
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
                founder: m.opt("founder")?,
                endpoints: m.or_default("endpoints")?,
                home_relay: m.opt("home_relay")?,
                hard_nat: m.or_default("hard_nat")?,
            },
            "need_admins" => PeerMsg::NeedAdmins {
                since: m.or_default("since")?,
            },
            "endpoints" => PeerMsg::Endpoints {
                endpoints: m.req("endpoints")?,
            },
            "punch" => PeerMsg::Punch {
                endpoints: m.or_default("endpoints")?,
                hard_nat: m.or_default("hard_nat")?,
                birthday: m.or_default("birthday")?,
            },
            "crl" => PeerMsg::Crl { crl: m.req("crl")? },
            "admins" => PeerMsg::Admins {
                lists: m.req("lists")?,
            },
            "rekey_init" => PeerMsg::RekeyInit {
                epoch: m.req("epoch")?,
                index: u32::try_from(m.req::<u64>("index")?).map_err(|_| Bad)?,
                msg: m.req("msg")?,
            },
            "rekey_resp" => PeerMsg::RekeyResp {
                epoch: m.req("epoch")?,
                index: u32::try_from(m.req::<u64>("index")?).map_err(|_| Bad)?,
                msg: m.req("msg")?,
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
                founder,
                endpoints,
                home_relay,
            } => {
                Fields::tagged(w, "t", "register")
                    .field("id", id)
                    .field("cert", cert)
                    .field("admins", admins)
                    .opt("founder", founder)
                    .field("endpoints", endpoints)
                    .opt("home_relay", home_relay);
            }
            ToRelay::Endpoints {
                endpoints,
                home_relay,
            } => {
                Fields::tagged(w, "t", "endpoints")
                    .field("endpoints", endpoints)
                    .opt("home_relay", home_relay);
            }
            ToRelay::Directory {
                id,
                cert,
                founder,
                cursor,
            } => {
                Fields::tagged(w, "t", "directory")
                    .field("id", id)
                    .opt("cert", cert)
                    .opt("founder", founder)
                    .field("cursor", cursor);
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
                founder,
                sig,
            } => {
                Fields::tagged(w, "t", "admin")
                    .field("id", id)
                    .field("op", op)
                    .field("signer", signer)
                    .opt("founder", founder)
                    .field("sig", sig);
            }
            ToRelay::RekeyInit { epoch, index, msg } => {
                Fields::tagged(w, "t", "rekey_init")
                    .field("epoch", epoch)
                    .field("index", &(*index as u64))
                    .field("msg", msg);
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
                founder: m.opt("founder")?,
                endpoints: m.or_default("endpoints")?,
                home_relay: m.opt("home_relay")?,
            },
            "endpoints" => ToRelay::Endpoints {
                endpoints: m.req("endpoints")?,
                home_relay: m.opt("home_relay")?,
            },
            "directory" => ToRelay::Directory {
                id: m.req("id")?,
                cert: m.opt("cert")?,
                founder: m.opt("founder")?,
                cursor: m.or_default("cursor")?,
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
                founder: m.opt("founder")?,
                sig: m.req("sig")?,
            },
            "rekey_init" => ToRelay::RekeyInit {
                epoch: m.req("epoch")?,
                index: u32::try_from(m.req::<u64>("index")?).map_err(|_| Bad)?,
                msg: m.req("msg")?,
            },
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
            AdminOp::State { cursor } => {
                Fields::tagged(w, "op", "state").field("cursor", cursor);
            }
            AdminOp::Admins { list, certs, crl } => {
                Fields::tagged(w, "op", "admins")
                    .field("list", list)
                    .field("certs", certs)
                    .opt("crl", crl);
            }
        }
    }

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
            "state" => AdminOp::State {
                cursor: m.or_default("cursor")?,
            },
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
            FromRelay::Directory {
                id,
                members,
                more,
                next_cursor,
            } => {
                Fields::tagged(w, "t", "directory")
                    .field("id", id)
                    .field("members", members)
                    .field("more", more)
                    .field("next_cursor", next_cursor);
            }
            FromRelay::JoinPending { id } => {
                Fields::tagged(w, "t", "join_pending").field("id", id);
            }
            FromRelay::Welcome {
                id,
                cert,
                founder,
                admins,
            } => {
                Fields::tagged(w, "t", "welcome")
                    .field("id", id)
                    .field("cert", cert)
                    .field("founder", founder)
                    .field("admins", admins);
            }
            FromRelay::AdminOk {
                id,
                pending,
                invites,
                certs,
                crl,
                admins,
                founder,
                more,
                next_cursor,
            } => {
                Fields::tagged(w, "t", "admin_ok")
                    .field("id", id)
                    .field("pending", pending)
                    .field("invites", invites)
                    .field("certs", certs)
                    .opt("crl", crl)
                    .field("admins", admins)
                    .opt("founder", founder)
                    .field("more", more)
                    .field("next_cursor", next_cursor);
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
            FromRelay::RekeyResp { epoch, index, msg } => {
                Fields::tagged(w, "t", "rekey_resp")
                    .field("epoch", epoch)
                    .field("index", &(*index as u64))
                    .field("msg", msg);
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
                more: m.or_default("more")?,
                next_cursor: m.or_default("next_cursor")?,
            },
            "join_pending" => FromRelay::JoinPending { id: m.req("id")? },
            "welcome" => FromRelay::Welcome {
                id: m.req("id")?,
                cert: m.req("cert")?,
                founder: m.req("founder")?,
                admins: m.or_default("admins")?,
            },
            "admin_ok" => FromRelay::AdminOk {
                id: m.req("id")?,
                pending: m.or_default("pending")?,
                invites: m.or_default("invites")?,
                certs: m.or_default("certs")?,
                crl: m.opt("crl")?,
                admins: m.or_default("admins")?,
                founder: m.opt("founder")?,
                more: m.or_default("more")?,
                next_cursor: m.or_default("next_cursor")?,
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
            "rekey_resp" => FromRelay::RekeyResp {
                epoch: m.req("epoch")?,
                index: u32::try_from(m.req::<u64>("index")?).map_err(|_| Bad)?,
                msg: m.req("msg")?,
            },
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

/// Atomic outbound queue for stream 0 (CONTROL): guarantees that a full
/// control message is never partially dropped when `SendHalf` is temporarily
/// full, preventing framing corruption on stream 0.
#[derive(Default)]
pub struct ControlQueue {
    buf: VecDeque<u8>,
}

impl ControlQueue {
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Enqueues an entire framed control message; returns `false` if the
    /// message exceeds `MAX_MESSAGE` or would exceed `MAX_CONTROL_BACKLOG`.
    pub fn enqueue<T: Message>(&mut self, m: &T) -> bool {
        let framed = encode(m);
        if framed.len() - 4 > MAX_MESSAGE || self.buf.len() + framed.len() > MAX_CONTROL_BACKLOG {
            return false;
        }
        self.buf.extend(framed);
        true
    }

    /// Flushes queued bytes into stream 0 of `session`. Returns `false` if
    /// the control stream is closed/errored.
    pub fn flush(&mut self, session: &mut Session, now: Instant) -> bool {
        while !self.buf.is_empty() {
            let (a, b) = self.buf.as_slices();
            let chunk = if a.is_empty() { b } else { a };
            match session.write(CONTROL, chunk, now) {
                Ok(0) => break,
                Ok(n) => {
                    self.buf.drain(..n);
                }
                Err(_) => return false,
            }
        }
        true
    }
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
                Err(_) => continue,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{AdminKey, Identity, Suite};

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
        let mut w = Writer::default();
        Fields::tagged(&mut w, "t", "crl").field("crl", "not binary");
        let bad = framed(w.buf);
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
        let id_pq = Identity::generate(Suite::Pq768, crate::random::os());
        let key = id_pq.id;
        let admin = AdminKey::generate(Suite::Pq1024, crate::random::os());
        let ep = Endpoint {
            addr: "[2001:db8::1]:7701".into(),
            kind: "reflexive".into(),
        };
        let member = Member {
            cert: vec![1; 150],
            online: true,
            endpoints: vec![ep.clone()],
            home_relay: Some(key),
        };
        round(PeerMsg::Hello {
            cert: vec![1; 200],
            crl: 3,
            admins: 1,
            founder: Some(admin.public.to_bytes()),
            endpoints: vec![ep.clone()],
            home_relay: Some(key),
            hard_nat: true,
        });
        round(PeerMsg::Punch {
            endpoints: vec![ep.clone()],
            hard_nat: true,
            birthday: true,
        });
        round(PeerMsg::NeedAdmins { since: 2 });
        round(PeerMsg::RekeyInit {
            epoch: 1,
            index: 42,
            msg: vec![9; 96],
        });
        round(PeerMsg::RekeyResp {
            epoch: 1,
            index: 99,
            msg: vec![8; 48],
        });
        round(ToRelay::RekeyInit {
            epoch: 2,
            index: 123,
            msg: vec![7; 3200],
        });
        round(FromRelay::RekeyResp {
            epoch: 2,
            index: 456,
            msg: vec![6; 2100],
        });
        round(ToRelay::Register {
            id: 1,
            cert: vec![2; 100],
            admins: 0,
            founder: Some(admin.public.to_bytes()),
            endpoints: vec![ep],
            home_relay: Some(key),
        });
        round(ToRelay::Directory {
            id: 2,
            cert: Some(vec![3; 50]),
            founder: None,
            cursor: 10,
        });
        round(ToRelay::Admin {
            id: 3,
            op: vec![4; 40],
            signer: admin.id,
            founder: Some(admin.public.to_bytes()),
            sig: vec![5; 4627],
        });
        round(AdminOp::State { cursor: 5 });
        round(AdminOp::Deny { key });
        round(FromRelay::Directory {
            id: 2,
            members: vec![member],
            more: true,
            next_cursor: 11,
        });
        round(FromRelay::Welcome {
            id: 4,
            cert: vec![6; 200],
            founder: admin.public.to_bytes(),
            admins: vec![vec![7; 300]],
        });
        round(FromRelay::AdminOk {
            id: 3,
            pending: vec![Pending {
                key: id_pq.public,
                role: Role::Service,
                name: "files".into(),
                at_ms: 99,
            }],
            invites: vec![],
            certs: vec![vec![1; 100]],
            crl: None,
            admins: vec![],
            founder: Some(admin.public.to_bytes()),
            more: false,
            next_cursor: 0,
        });
    }
}
