//! The admins' operations and joining, blocking: each over a short call
//! to the relay ([`rpc`](crate::rpc)), with what
//! [`collective::admin`] makes and reads.

use std::ops::Deref;
use std::time::{Duration, Instant};

use collective::admin::{self as ops, Joined};
pub use collective::admin::{INVITE_TTL, State};
use collective::cert::{Admins, Cert, Crl, Invite, Membership, RelayAddr, Role};
use collective::control::{AdminOp, InviteInfo, Member, Pending};
use collective::keys::{AdminId, AdminKey, CollectiveId, Identity, PublicKey};
use collective::{Error, Result};

use crate::os::{now_ms, random};
use crate::rpc::RelayClient;

/// An admin ([`collective::admin::Admin`], which it derefs to: its key,
/// its collective, what it signs) and the relay it talks to
pub struct Admin {
    pub admin: ops::Admin,
    pub relay: RelayAddr,
    /// the identity its calls to the relay are made with
    pub me: Identity,
}

impl Deref for Admin {
    type Target = ops::Admin;

    fn deref(&self) -> &ops::Admin {
        &self.admin
    }
}

impl Admin {
    pub fn new(key: AdminKey, collective: CollectiveId, relay: RelayAddr, me: Identity) -> Admin {
        Admin {
            admin: ops::Admin::new(key, collective),
            relay,
            me,
        }
    }

    fn client(&self) -> Result<RelayClient> {
        RelayClient::connect(&self.me, &self.relay, &self.collective)
    }

    fn op(&self, op: &AdminOp) -> Result<collective::control::FromRelay> {
        self.client()?.admin(&self.key, op)
    }

    /// This admin's own client, `me`, signed by itself
    pub fn own_client(&self, name: &str) -> Result<Membership> {
        let trust = self.state()?.trust;
        self.admin.own_client(self.me.public, name, self.relay.clone(), &trust, now_ms())
    }

    /// A certificate for `key`, signed now
    pub fn certify(&self, role: Role, key: PublicKey, name: &str, expires_ms: u64) -> Result<Cert> {
        self.admin.certify(role, key, name, expires_ms, now_ms())
    }

    pub fn invite(&self, role: Role, name: Option<&str>, ttl: Duration) -> Result<Invite> {
        let (op, invite) = self.admin.invite(role, name, ttl, self.relay.clone(), random(), now_ms())?;
        self.op(&op)?;
        Ok(invite)
    }

    pub fn invites(&self) -> Result<Vec<InviteInfo>> {
        ops::invites(self.op(&AdminOp::Invites)?)
    }

    pub fn pending(&self) -> Result<Vec<Pending>> {
        ops::pending(self.op(&AdminOp::Pending)?)
    }

    /// Approves the request of `who` (its name or key)
    pub fn approve(&self, who: &str) -> Result<Cert> {
        let mut c = self.client()?;
        let pending = ops::pending(c.admin(&self.key, &AdminOp::Pending)?)?;
        let (op, cert) = self.admin.approve(&pending, who, now_ms())?;
        c.admin(&self.key, &op)?;
        Ok(cert)
    }

    pub fn deny(&self, who: &str) -> Result<()> {
        let mut c = self.client()?;
        let pending = ops::pending(c.admin(&self.key, &AdminOp::Pending)?)?;
        c.admin(&self.key, &ops::deny(&pending, who)?)?;
        Ok(())
    }

    pub fn state(&self) -> Result<State> {
        self.admin.state(self.op(&AdminOp::State)?)
    }

    /// Revokes `who` (a key, or a name only one member has); not this
    /// admin's own identity
    pub fn revoke(&self, who: &str) -> Result<Crl> {
        let mut c = self.client()?;
        let st = self.admin.state(c.admin(&self.key, &AdminOp::State)?)?;
        if ops::resolve(&st, who)? == self.me.public {
            return Err(Error::Config("that's this admin's own identity".into()));
        }
        let (op, crl) = self.admin.revoke(&st, who, now_ms())?;
        c.admin(&self.key, &op)?;
        Ok(crl)
    }

    pub fn add_admin(&self, admin: AdminId) -> Result<Admins> {
        let mut c = self.client()?;
        let st = self.admin.state(c.admin(&self.key, &AdminOp::State)?)?;
        let (op, list) = self.admin.add_admin(&st, admin, now_ms())?;
        c.admin(&self.key, &op)?;
        Ok(list)
    }

    /// Takes `admin` off the list, signing again what it signed
    pub fn remove_admin(&self, admin: AdminId) -> Result<Admins> {
        let mut c = self.client()?;
        let st = self.admin.state(c.admin(&self.key, &AdminOp::State)?)?;
        let (op, list) = self.admin.remove_admin(&st, admin, now_ms())?;
        c.admin(&self.key, &op)?;
        Ok(list)
    }
}

/// The services, as the relay's directory has them
pub fn services(me: &Identity, membership: &Membership) -> Result<Vec<(Cert, Member)>> {
    let mut c = RelayClient::connect(me, &membership.relay, &membership.collective)?;
    let cert = membership.cert()?;
    let reply = c.request(|id| ops::directory(id, &cert))?;
    ops::services(membership, reply)
}

/// `me` asks to join with `invite`, as `name`; `waiting` is called once
/// the request is in, and this returns the membership once an admin
/// approved it (or fails when `timeout` passed)
pub fn join(
    me: &Identity,
    invite: &Invite,
    name: &str,
    waiting: &dyn Fn(&PublicKey),
    timeout: Duration,
) -> Result<Membership> {
    let deadline = Instant::now() + timeout;
    let mut told = false;
    loop {
        let mut c = RelayClient::connect(me, &invite.relay, &invite.collective)?;
        let id = c.send(|id| ops::join(id, invite, name))?;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Unreachable("not approved in time".into()));
            }
            match c.wait(id, left.min(Duration::from_secs(30))) {
                Ok(reply) => match ops::joined(me, invite, reply, now_ms())? {
                    Joined::Pending => {
                        if !told {
                            waiting(&me.public);
                            told = true;
                        }
                    }
                    Joined::Member(m) => return Ok(m),
                },
                // waited long: ask again (a new call)
                Err(Error::Unreachable(_)) => break,
                Err(e) => return Err(e),
            }
        }
    }
}
