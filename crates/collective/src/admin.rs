//! What admins do, and joining, sans-IO. Each operation is an [`AdminOp`]
//! made here and sent over a [`RelayCall`](crate::call::RelayCall)
//! (`RelayCall::admin`), and the reply is read back here; one that depends
//! on what the relay holds takes the [`State`] (the reply to
//! `AdminOp::State`) or the pending requests (to `AdminOp::Pending`).

use std::collections::BTreeSet;
use std::time::Duration;

use crate::cert::{Admins, Cert, Crl, Invite, Membership, RelayAddr, Role, Trust};
use crate::control::{AdminOp, FromRelay, InviteInfo, Member, Pending, ToRelay};
use crate::keys::{
    AdminId, AdminKey, AdminPublicKey, CollectiveId, Identity, KeyId, PublicKey, Suite,
};
use crate::{Error, Result};

/// How long an invite is good for, unless told
pub const INVITE_TTL: Duration = Duration::from_secs(24 * 3600);

fn unexpected() -> Error {
    Error::Protocol("unexpected answer".into())
}

/// What the relay holds of a collective, as an admin sees it
pub struct State {
    /// the verified certificates of every client and service it knows
    pub certs: Vec<Cert>,
    /// the admin chain and the revocation list
    pub trust: Trust,
}

/// An admin of a collective: its key, and what it signs
pub struct Admin {
    pub key: AdminKey,
    pub collective: CollectiveId,
}

impl Admin {
    pub fn new(key: AdminKey, collective: CollectiveId) -> Admin {
        Admin { key, collective }
    }

    /// The founder of the collective `key` makes
    pub fn founder(key: AdminKey) -> Admin {
        let collective = key.collective();
        Admin { key, collective }
    }

    /// The founder's public key if this admin IS the founder
    pub fn founder_key(&self) -> Option<&AdminPublicKey> {
        (self.key.id == self.collective.founder()).then_some(&self.key.public)
    }

    /// A client certificate for the admin's own identity `me` (an admin
    /// needs no one to let it in): its membership, with the chain of
    /// `trust` (the founder alone, for a new collective)
    pub fn own_client(
        &self,
        me: PublicKey,
        name: &str,
        relay: RelayAddr,
        trust: &Trust,
        now_ms: u64,
    ) -> Result<Membership> {
        let cert = self.certify(Role::Client, me, name, 0, now_ms)?;
        trust.check(&cert, now_ms)?;
        Ok(Membership::new(&cert, relay, trust))
    }

    /// A certificate for `key`, given by its application: it is a member
    /// once it has it (nothing goes to the relay)
    pub fn certify(
        &self,
        role: Role,
        key: PublicKey,
        name: &str,
        expires_ms: u64,
        now_ms: u64,
    ) -> Result<Cert> {
        Cert::sign(
            &self.key,
            self.collective,
            role,
            key,
            name,
            expires_ms,
            now_ms,
        )
    }

    /// An invite for a new client or service of `suite` (named `name`, or as it
    /// asks), good for `ttl` from `now_ms`, and the operation that tells
    /// the relay; `token`: random bytes
    #[allow(clippy::too_many_arguments)]
    pub fn invite(
        &self,
        suite: Suite,
        role: Role,
        name: Option<&str>,
        ttl: Duration,
        relay: RelayAddr,
        token: [u8; 16],
        now_ms: u64,
    ) -> Result<(AdminOp, Invite)> {
        if let Some(n) = name
            && !crate::keys::valid_name(n)
        {
            return Err(Error::Config(format!("invalid name '{n}'")));
        }
        let op = AdminOp::Invite {
            token_hash: Invite::token_hash(&token),
            role,
            name: name.map(String::from),
            expires_ms: now_ms + ttl.as_millis() as u64,
        };
        let invite = Invite {
            suite,
            token,
            collective: self.collective,
            relay,
        };
        Ok((op, invite))
    }

    /// Approves the request of `who` (its name or key id), among `pending`: it
    /// becomes a member, in the role of its invite
    pub fn approve(&self, pending: &[Pending], who: &str, now_ms: u64) -> Result<(AdminOp, Cert)> {
        let p = find(pending, who)?;
        let cert = self.certify(p.role, p.key.clone(), &p.name, 0, now_ms)?;
        let op = AdminOp::Approve {
            cert: cert.to_bytes(),
        };
        Ok((op, cert))
    }

    /// Parses one or more paginated replies to `AdminOp::State` into a verified
    /// [`State`]; verifies every certificate against `trust`.
    pub fn state_pages(&self, replies: Vec<FromRelay>, now_ms: u64) -> Result<State> {
        let mut trust = Trust::empty(self.collective);
        if let Some(f) = self.founder_key() {
            trust.set_founder(f.clone())?;
        }
        let mut raw_certs: Vec<Vec<u8>> = Vec::new();
        let mut raw_crl: Option<Vec<u8>> = None;
        let mut raw_admins: Vec<Vec<u8>> = Vec::new();
        for reply in replies {
            let FromRelay::AdminOk {
                certs,
                crl,
                admins,
                founder,
                ..
            } = reply
            else {
                return Err(unexpected());
            };
            if let Some(fb) = founder {
                let fpk = AdminPublicKey::from_bytes(&fb).map_err(Error::Config)?;
                trust.set_founder(fpk)?;
            }
            if !admins.is_empty() {
                raw_admins = admins;
            }
            if crl.is_some() {
                raw_crl = crl;
            }
            raw_certs.extend(certs);
        }
        trust.extend_all(&raw_admins)?;
        if let Some(crl) = raw_crl {
            trust.set_crl(Crl::from_bytes(&crl, &self.collective)?)?;
        }
        if !trust.is_admin(&self.key.id) {
            return Err(Error::Refused("this key is not an admin".into()));
        }
        // Only retain certificates belonging to this collective that verify under trust
        let certs = raw_certs
            .iter()
            .filter_map(|c| {
                let cert = Cert::from_bytes(c).ok()?;
                trust.check(&cert, now_ms).ok()?;
                Some(cert)
            })
            .collect();
        Ok(State { certs, trust })
    }

    /// Single-page convenience wrapper around [`Admin::state_pages`]
    pub fn state(&self, reply: FromRelay, now_ms: u64) -> Result<State> {
        self.state_pages(vec![reply], now_ms)
    }

    /// Revokes `who` (a client's or service's key id, or a name only one of
    /// them has): a new revocation list
    pub fn revoke(&self, st: &State, who: &str, now_ms: u64) -> Result<(AdminOp, Crl)> {
        let key = resolve(st, who)?;
        let previous = st.trust.crl();
        let mut revoked: BTreeSet<KeyId> =
            previous.map(|c| c.revoked.clone()).unwrap_or_default();
        revoked.insert(key);
        let crl = Crl::sign(
            &self.key,
            self.collective,
            previous.map_or(1, |c| c.seq + 1),
            revoked,
            now_ms,
        );
        let op = AdminOp::Revoke {
            crl: crl.to_bytes(),
        };
        Ok((op, crl))
    }

    /// Makes `admin` (of any suite!) an admin too
    pub fn add_admin(
        &self,
        st: &State,
        admin: AdminPublicKey,
        now_ms: u64,
    ) -> Result<(AdminOp, Admins)> {
        let mut set = st.trust.admins().clone();
        let id = admin.id();
        if set.insert(id, admin).is_some() {
            return Err(Error::Config(format!("{id} is an admin already")));
        }
        let list = st.trust.next(&self.key, set, now_ms)?;
        let op = AdminOp::Admins {
            list: list.to_bytes(),
            certs: Vec::new(),
            crl: None,
        };
        Ok((op, list))
    }

    /// Takes another admin, `admin`, off the list. The certificates it
    /// signed are signed again by this admin, so their holders stay
    /// members, and so is the revocation list if it signed the current
    /// one.
    pub fn remove_admin(
        &self,
        st: &State,
        admin: AdminId,
        now_ms: u64,
    ) -> Result<(AdminOp, Admins)> {
        if admin == self.key.id {
            return Err(Error::Config(
                "another admin removes this one (it signs again what this one signed)".into(),
            ));
        }
        let mut set = st.trust.admins().clone();
        if set.remove(&admin).is_none() {
            return Err(Error::Unknown(format!("{admin} is not an admin")));
        }
        let certs = st
            .certs
            .iter()
            .filter(|c| c.signer == admin && st.trust.check(c, now_ms).is_ok())
            .map(|c| c.resign(&self.key, now_ms).map(|c| c.to_bytes()))
            .collect::<Result<Vec<_>>>()?;
        let crl = st
            .trust
            .crl()
            .filter(|c| c.signer == admin)
            .map(|c| {
                Crl::sign(
                    &self.key,
                    self.collective,
                    c.seq + 1,
                    c.revoked.clone(),
                    now_ms,
                )
                .to_bytes()
            });
        let list = st.trust.next(&self.key, set, now_ms)?;
        let op = AdminOp::Admins {
            list: list.to_bytes(),
            certs,
            crl,
        };
        Ok((op, list))
    }
}

/// The key id of `who`: a key id, or a name only one member has
pub fn resolve(st: &State, who: &str) -> Result<KeyId> {
    if let Ok(k) = who.parse::<KeyId>() {
        return Ok(k);
    }
    let named: Vec<&Cert> = st.certs.iter().filter(|c| c.name == who).collect();
    match named[..] {
        [c] => Ok(c.key_id()),
        [] => Err(Error::Unknown(who.to_string())),
        _ => Err(Error::Config(format!(
            "{who} is a client's and a service's name: give the key"
        ))),
    }
}

/// The request of `who` (a name or a key id) among `pending`
pub fn find<'a>(pending: &'a [Pending], who: &str) -> Result<&'a Pending> {
    pending
        .iter()
        .find(|p| p.name == who || who.parse::<KeyId>().is_ok_and(|k| k == p.key.id()))
        .ok_or_else(|| Error::Unknown(format!("no join request from {who}")))
}

/// Drops the request of `who` (a name or a key id) among `pending`
pub fn deny(pending: &[Pending], who: &str) -> Result<AdminOp> {
    Ok(AdminOp::Deny {
        key: find(pending, who)?.key.id(),
    })
}

/// The join requests, from the reply to `AdminOp::Pending`
pub fn pending(reply: FromRelay) -> Result<Vec<Pending>> {
    match reply {
        FromRelay::AdminOk { pending, .. } => Ok(pending),
        _ => Err(unexpected()),
    }
}

/// The invites, from the reply to `AdminOp::Invites`
pub fn invites(reply: FromRelay) -> Result<Vec<InviteInfo>> {
    match reply {
        FromRelay::AdminOk { invites, .. } => Ok(invites),
        _ => Err(unexpected()),
    }
}

/// The request for one page of the relay's directory, from a member that
/// doesn't register (its certificate and founder key shown on page 0)
pub fn directory(id: u64, cert: &Cert, founder: Option<&AdminPublicKey>, cursor: u64) -> ToRelay {
    ToRelay::Directory {
        id,
        cert: (cursor == 0).then(|| cert.to_bytes()),
        founder: (cursor == 0).then(|| founder.map(AdminPublicKey::to_bytes)).flatten(),
        cursor,
    }
}

/// Verified services from one or more paginated replies to [`directory`].
/// Every certificate is checked against `membership.trust()` and `Role::Service`.
pub fn services_pages(
    membership: &Membership,
    replies: Vec<FromRelay>,
    now_ms: u64,
) -> Result<Vec<(Cert, Member)>> {
    let trust = membership.trust();
    let mut out = Vec::new();
    for reply in replies {
        let FromRelay::Directory { members, .. } = reply else {
            return Err(unexpected());
        };
        for m in members {
            let Ok(cert) = Cert::from_bytes(&m.cert) else {
                continue;
            };
            if cert.role == Role::Service && trust.check(&cert, now_ms).is_ok() {
                out.push((cert, m));
            }
        }
    }
    Ok(out)
}

/// Single-page convenience wrapper around [`services_pages`]
pub fn services(
    membership: &Membership,
    reply: FromRelay,
    now_ms: u64,
) -> Result<Vec<(Cert, Member)>> {
    services_pages(membership, vec![reply], now_ms)
}

/// Asking to join with `invite`, as `name`
pub fn join(id: u64, invite: &Invite, name: &str) -> ToRelay {
    ToRelay::Join {
        id,
        token: invite.token,
        name: name.to_string(),
    }
}

#[allow(clippy::large_enum_variant)]
pub enum Joined {
    /// the request is in, waiting for an admin
    Pending,
    /// approved
    Member(Membership),
}

/// The reply to [`join`], for `me`, at `now_ms`
pub fn joined(me: &Identity, invite: &Invite, reply: FromRelay, now_ms: u64) -> Result<Joined> {
    match reply {
        FromRelay::JoinPending { .. } => Ok(Joined::Pending),
        FromRelay::Welcome {
            cert,
            founder,
            admins,
            ..
        } => {
            let cert = Cert::from_bytes(&cert)?;
            if cert.key != me.public {
                return Err(Error::Protocol("a certificate for another key".into()));
            }
            let founder_pk = AdminPublicKey::from_bytes(&founder).map_err(Error::Config)?;
            let mut trust = Trust::empty(invite.collective);
            trust.set_founder(founder_pk)?;
            trust.extend_all(&admins)?;
            trust.check(&cert, now_ms)?;
            Ok(Joined::Member(Membership::new(
                &cert,
                invite.relay.clone(),
                &trust,
            )))
        }
        _ => Err(unexpected()),
    }
}
