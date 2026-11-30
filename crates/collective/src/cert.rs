//! Who is in a collective: certificates (a client's or a service's key and
//! name, signed by an admin), the admin list (a chain from the founder,
//! each list signed by an admin of the one before), the revocation list,
//! invites, and a member's membership. [`Trust`] holds what a member knows
//! and checks certificates against it.

use std::collections::BTreeSet;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::codec::Reader;
use crate::keys::{AdminId, AdminKey, CollectiveId, PublicKey, valid_name};
use crate::{Error, Result};

const CERT_CONTEXT: &[u8] = b"collective cert 2";
const CRL_CONTEXT: &[u8] = b"collective crl 2";
const ADMINS_CONTEXT: &[u8] = b"collective admins 1";
/// Admins in a list, at most
pub const MAX_ADMINS: usize = 64;


/// What an identity is in its collective: a client opens streams to
/// services; a service accepts them (and opens none)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Client,
    Service,
}

impl Role {
    pub fn code(self) -> u8 {
        match self {
            Role::Client => 1,
            Role::Service => 2,
        }
    }

    pub fn from_code(c: u8) -> Option<Role> {
        match c {
            1 => Some(Role::Client),
            2 => Some(Role::Service),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Role::Client => "client",
            Role::Service => "service",
        }
    }
}

impl FromStr for Role {
    type Err = Error;

    fn from_str(s: &str) -> Result<Role> {
        match s {
            "client" => Ok(Role::Client),
            "service" => Ok(Role::Service),
            _ => Err(Error::Config(format!("'{s}': client or service"))),
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// An identity's certificate: its key, role and name, signed by an admin
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    pub collective: CollectiveId,
    pub role: Role,
    pub key: PublicKey,
    pub issued_ms: u64,
    /// 0: never
    pub expires_ms: u64,
    pub name: String,
    pub signer: AdminId,
    pub sig: [u8; 64],
}

impl Cert {
    /// Signed by `admin` at `now_ms` (unix time), good until `expires_ms`
    /// (0: always)
    pub fn sign(
        admin: &AdminKey,
        collective: CollectiveId,
        role: Role,
        key: PublicKey,
        name: &str,
        expires_ms: u64,
        now_ms: u64,
    ) -> Result<Cert> {
        if !valid_name(name) {
            return Err(Error::Config(format!("invalid name '{name}'")));
        }
        let mut c = Cert {
            collective,
            role,
            key,
            issued_ms: now_ms,
            expires_ms,
            name: name.to_string(),
            signer: admin.public,
            sig: [0; 64],
        };
        c.sig = admin.sign(&c.signed());
        Ok(c)
    }

    /// The same, signed again by `admin` at `now_ms`
    pub fn resign(&self, admin: &AdminKey, now_ms: u64) -> Result<Cert> {
        Cert::sign(
            admin,
            self.collective,
            self.role,
            self.key,
            &self.name,
            self.expires_ms,
            now_ms,
        )
    }

    fn body(&self) -> Vec<u8> {
        let mut b = vec![2];
        b.extend_from_slice(&self.collective.0);
        b.push(self.role.code());
        b.extend_from_slice(&self.key.0);
        b.extend_from_slice(&self.issued_ms.to_be_bytes());
        b.extend_from_slice(&self.expires_ms.to_be_bytes());
        b.push(self.name.len() as u8);
        b.extend_from_slice(self.name.as_bytes());
        b.extend_from_slice(&self.signer.0);
        b
    }

    fn signed(&self) -> Vec<u8> {
        let mut m = CERT_CONTEXT.to_vec();
        m.extend_from_slice(&self.body());
        m
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&self.sig);
        b
    }

    /// Parsed, its signature checked against its signer (whether the
    /// signer is an admin is [`Trust::check`]'s)
    pub fn from_bytes(b: &[u8]) -> Result<Cert> {
        let bad = |_| Error::Config("malformed certificate".into());
        let mut r = Reader::new(b);
        if r.u8().map_err(bad)? != 2 {
            return Err(Error::Config("unknown certificate version".into()));
        }
        let collective = CollectiveId(r.array().map_err(bad)?);
        let role = Role::from_code(r.u8().map_err(bad)?)
            .ok_or_else(|| Error::Config("unknown role in a certificate".into()))?;
        let key = PublicKey::from_bytes(&r.array::<32>().map_err(bad)?).map_err(Error::Config)?;
        let issued_ms = r.u64().map_err(bad)?;
        let expires_ms = r.u64().map_err(bad)?;
        let n = r.u8().map_err(bad)? as usize;
        let name = String::from_utf8(r.bytes(n).map_err(bad)?.to_vec())
            .map_err(|_| Error::Config("malformed certificate".into()))?;
        let signer = AdminId(r.array().map_err(bad)?);
        let sig = r.array().map_err(bad)?;
        if r.left() != 0 || !valid_name(&name) {
            return Err(Error::Config("malformed certificate".into()));
        }
        let c = Cert {
            collective,
            role,
            key,
            issued_ms,
            expires_ms,
            name,
            signer,
            sig,
        };
        if !c.signer.verify(&c.signed(), &c.sig) {
            return Err(Error::Refused(format!("{}: bad signature", c.name)));
        }
        Ok(c)
    }

    pub fn to_base64(&self) -> String {
        crate::b64::encode(&self.to_bytes())
    }

    pub fn from_base64(s: &str) -> Result<Cert> {
        let b = crate::b64::decode(s)
            .ok_or_else(|| Error::Config("malformed certificate".into()))?;
        Cert::from_bytes(&b)
    }
}

/// The identities revoked, signed by an admin; the highest `seq` wins
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crl {
    pub collective: CollectiveId,
    pub seq: u64,
    pub issued_ms: u64,
    pub revoked: BTreeSet<PublicKey>,
    pub signer: AdminId,
    pub sig: [u8; 64],
}

impl Crl {
    /// Signed by `admin` at `now_ms`
    pub fn sign(
        admin: &AdminKey,
        collective: CollectiveId,
        seq: u64,
        revoked: BTreeSet<PublicKey>,
        now_ms: u64,
    ) -> Crl {
        let mut c = Crl {
            collective,
            seq,
            issued_ms: now_ms,
            revoked,
            signer: admin.public,
            sig: [0; 64],
        };
        c.sig = admin.sign(&c.signed());
        c
    }

    fn body(&self) -> Vec<u8> {
        let mut b = vec![2];
        b.extend_from_slice(&self.collective.0);
        b.extend_from_slice(&self.seq.to_be_bytes());
        b.extend_from_slice(&self.issued_ms.to_be_bytes());
        b.extend_from_slice(&(self.revoked.len() as u32).to_be_bytes());
        for k in &self.revoked {
            b.extend_from_slice(&k.0);
        }
        b.extend_from_slice(&self.signer.0);
        b
    }

    fn signed(&self) -> Vec<u8> {
        let mut m = CRL_CONTEXT.to_vec();
        m.extend_from_slice(&self.body());
        m
    }

    pub fn revoked(&self, k: &PublicKey) -> bool {
        self.revoked.contains(k)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&self.sig);
        b
    }

    /// Parsed, for `collective`, its signature checked against its signer
    pub fn from_bytes(b: &[u8], collective: &CollectiveId) -> Result<Crl> {
        let bad = |_| Error::Config("malformed revocation list".into());
        let mut r = Reader::new(b);
        if r.u8().map_err(bad)? != 2 {
            return Err(Error::Config("unknown revocation list version".into()));
        }
        let c = CollectiveId(r.array().map_err(bad)?);
        let seq = r.u64().map_err(bad)?;
        let issued_ms = r.u64().map_err(bad)?;
        let n = r.u32().map_err(bad)? as usize;
        if n > r.left() / 32 {
            return Err(Error::Config("malformed revocation list".into()));
        }
        let mut revoked = BTreeSet::new();
        for _ in 0..n {
            revoked.insert(PublicKey(r.array().map_err(bad)?));
        }
        let signer = AdminId(r.array().map_err(bad)?);
        let sig = r.array().map_err(bad)?;
        let crl = Crl {
            collective: c,
            seq,
            issued_ms,
            revoked,
            signer,
            sig,
        };
        if r.left() != 0 || &c != collective || !signer.verify(&crl.signed(), &crl.sig) {
            return Err(Error::Refused("revocation list badly signed".into()));
        }
        Ok(crl)
    }

    pub fn to_base64(&self) -> String {
        crate::b64::encode(&self.to_bytes())
    }

    pub fn from_base64(s: &str, collective: &CollectiveId) -> Result<Crl> {
        let b = crate::b64::decode(s)
            .ok_or_else(|| Error::Config("malformed revocation list".into()))?;
        Crl::from_bytes(&b, collective)
    }
}

/// One link of the admin chain: the admins from now on, signed by an admin
/// of the list before (list 0 is the founder alone, and isn't written)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admins {
    pub collective: CollectiveId,
    pub seq: u64,
    /// the hash of list `seq - 1` (zeros after list 0)
    pub prev: [u8; 32],
    pub issued_ms: u64,
    pub admins: BTreeSet<AdminId>,
    pub signer: AdminId,
    pub sig: [u8; 64],
}

impl Admins {
    fn body(&self) -> Vec<u8> {
        let mut b = vec![1];
        b.extend_from_slice(&self.collective.0);
        b.extend_from_slice(&self.seq.to_be_bytes());
        b.extend_from_slice(&self.prev);
        b.extend_from_slice(&self.issued_ms.to_be_bytes());
        b.push(self.admins.len() as u8);
        for a in &self.admins {
            b.extend_from_slice(&a.0);
        }
        b.extend_from_slice(&self.signer.0);
        b
    }

    fn signed(&self) -> Vec<u8> {
        let mut m = ADMINS_CONTEXT.to_vec();
        m.extend_from_slice(&self.body());
        m
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&self.sig);
        b
    }

    /// What the next list links to
    pub fn hash(&self) -> [u8; 32] {
        let mut out = [0; 32];
        cryptoxide::hashing::blake2s::ContextDyn::new(32)
            .update(ADMINS_CONTEXT)
            .update(&self.to_bytes())
            .finalize_at(&mut out);
        out
    }

    /// Parsed, for `collective`, its signature checked against its signer
    /// (whether it follows on is [`Trust::extend`]'s)
    pub fn from_bytes(b: &[u8], collective: &CollectiveId) -> Result<Admins> {
        let bad = |_| Error::Config("malformed admin list".into());
        let mut r = Reader::new(b);
        if r.u8().map_err(bad)? != 1 {
            return Err(Error::Config("unknown admin list version".into()));
        }
        let c = CollectiveId(r.array().map_err(bad)?);
        let seq = r.u64().map_err(bad)?;
        let prev = r.array().map_err(bad)?;
        let issued_ms = r.u64().map_err(bad)?;
        let n = r.u8().map_err(bad)? as usize;
        let mut admins = BTreeSet::new();
        for _ in 0..n {
            admins.insert(AdminId(r.array().map_err(bad)?));
        }
        let signer = AdminId(r.array().map_err(bad)?);
        let sig = r.array().map_err(bad)?;
        let a = Admins {
            collective: c,
            seq,
            prev,
            issued_ms,
            admins,
            signer,
            sig,
        };
        if r.left() != 0 || a.admins.len() != n || &c != collective {
            return Err(Error::Config("malformed admin list".into()));
        }
        if !signer.verify(&a.signed(), &a.sig) {
            return Err(Error::Refused("admin list badly signed".into()));
        }
        Ok(a)
    }
}

/// What a member (or the relay) knows of who's in its collective: the
/// admin chain and the revocation list. Certificates are checked against
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trust {
    pub collective: CollectiveId,
    chain: Vec<Admins>,
    admins: BTreeSet<AdminId>,
    crl: Option<Crl>,
}

impl Trust {
    /// Knowing nothing yet: the founder is the only admin
    pub fn new(collective: CollectiveId) -> Trust {
        Trust {
            collective,
            chain: Vec::new(),
            admins: [collective.founder()].into(),
            crl: None,
        }
    }

    /// The `seq` of the current admin list (0: the founder's)
    pub fn admins_seq(&self) -> u64 {
        self.chain.len() as u64
    }

    pub fn admins(&self) -> &BTreeSet<AdminId> {
        &self.admins
    }

    pub fn is_admin(&self, a: &AdminId) -> bool {
        self.admins.contains(a)
    }

    /// The lists after `seq`, for one that knows only up to it
    pub fn since(&self, seq: u64) -> &[Admins] {
        &self.chain[(seq as usize).min(self.chain.len())..]
    }

    fn head(&self) -> [u8; 32] {
        self.chain.last().map_or([0; 32], |a| a.hash())
    }

    /// The list after the current one: `admins`, signed by `by` at `now_ms`
    pub fn next(&self, by: &AdminKey, admins: BTreeSet<AdminId>, now_ms: u64) -> Result<Admins> {
        let mut a = Admins {
            collective: self.collective,
            seq: self.admins_seq() + 1,
            prev: self.head(),
            issued_ms: now_ms,
            admins,
            signer: by.public,
            sig: [0; 64],
        };
        a.sig = by.sign(&a.signed());
        Ok(a)
    }

    /// Takes `a` if it is the next list: signed by an admin of the current
    /// one, linked to it, not empty. Ok(false): one already known.
    pub fn extend(&mut self, a: Admins) -> Result<bool> {
        if a.collective != self.collective {
            return Err(Error::Refused("an admin list of another collective".into()));
        }
        if a.seq == 0 {
            return Err(Error::Refused("admin list 0 is the founder's".into()));
        }
        if a.seq <= self.admins_seq() {
            return if self.chain[a.seq as usize - 1] == a {
                Ok(false)
            } else {
                Err(Error::Refused(format!("another admin list {}", a.seq)))
            };
        }
        if a.seq != self.admins_seq() + 1 {
            return Err(Error::Refused(format!(
                "admin list {} after {}: a gap",
                a.seq,
                self.admins_seq()
            )));
        }
        if a.prev != self.head() {
            return Err(Error::Refused("admin list not linked to the current one".into()));
        }
        if !self.is_admin(&a.signer) {
            return Err(Error::Refused("admin list not signed by an admin".into()));
        }
        if a.admins.is_empty() || a.admins.len() > MAX_ADMINS {
            return Err(Error::Refused("an admin list must have 1 to 64 admins".into()));
        }
        self.admins = a.admins.clone();
        self.chain.push(a);
        Ok(true)
    }

    /// [`Trust::extend`] with each of `lists`, in order (those known are
    /// skipped). Ok(true): something new.
    pub fn extend_all(&mut self, lists: &[Vec<u8>]) -> Result<bool> {
        let mut new = false;
        for b in lists {
            new |= self.extend(Admins::from_bytes(b, &self.collective)?)?;
        }
        Ok(new)
    }

    pub fn crl(&self) -> Option<&Crl> {
        self.crl.as_ref()
    }

    pub fn crl_seq(&self) -> u64 {
        self.crl.as_ref().map_or(0, |c| c.seq)
    }

    /// Takes `crl` if it is newer and signed by an admin. Ok(false): not
    /// newer.
    pub fn set_crl(&mut self, crl: Crl) -> Result<bool> {
        if crl.collective != self.collective {
            return Err(Error::Refused("a revocation list of another collective".into()));
        }
        if crl.seq <= self.crl_seq() {
            return Ok(false);
        }
        if !self.is_admin(&crl.signer) {
            return Err(Error::Refused("revocation list not signed by an admin".into()));
        }
        self.crl = Some(crl);
        Ok(true)
    }

    pub fn revoked(&self, k: &PublicKey) -> bool {
        self.crl.as_ref().is_some_and(|c| c.revoked(k))
    }

    /// Of this collective, signed by a current admin, not expired at
    /// `now_ms`, not revoked
    pub fn check(&self, cert: &Cert, now_ms: u64) -> Result<()> {
        if cert.collective != self.collective {
            return Err(Error::Refused(format!(
                "{}: not a certificate of this collective",
                cert.name
            )));
        }
        if !self.is_admin(&cert.signer) {
            return Err(Error::Refused(format!(
                "{}: not signed by an admin",
                cert.name
            )));
        }
        if cert.expires_ms != 0 && cert.expires_ms < now_ms {
            return Err(Error::Refused(format!(
                "{}: certificate expired",
                cert.name
            )));
        }
        if self.revoked(&cert.key) {
            return Err(Error::Refused(format!("{}: revoked", cert.name)));
        }
        Ok(())
    }

    /// The chain, for a state file
    pub fn chain_base64(&self) -> Vec<String> {
        self.chain
            .iter()
            .map(|a| crate::b64::encode(&a.to_bytes()))
            .collect()
    }

    /// The lists of a state file, as far as they follow on
    pub fn load_chain(&mut self, lists: &[String]) {
        for s in lists {
            let Some(b) = crate::b64::decode(s) else { return };
            let Ok(a) = Admins::from_bytes(&b, &self.collective) else {
                return;
            };
            if self.extend(a).is_err() {
                return;
            }
        }
    }
}

/// Where the relay is: its key and its address (`KEY@HOST:PORT`)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAddr {
    pub key: PublicKey,
    /// `HOST:PORT`: a name is looked up by the runtime at every attempt
    /// ([`crate::core::Transmit::Resolve`])
    pub addr: String,
}

impl FromStr for RelayAddr {
    type Err = Error;

    fn from_str(s: &str) -> Result<RelayAddr> {
        let (key, addr) = s
            .split_once('@')
            .ok_or_else(|| Error::Config(format!("'{s}': KEY@HOST:PORT expected")))?;
        if !addr.contains(':') {
            return Err(Error::Config(format!("'{s}': KEY@HOST:PORT expected")));
        }
        Ok(RelayAddr {
            key: key.parse()?,
            addr: addr.to_string(),
        })
    }
}

impl std::fmt::Display for RelayAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.key, self.addr)
    }
}

/// What a new client or service is given to join: `cv1:<token, collective, relay
/// key>@HOST:PORT`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub token: [u8; 16],
    pub collective: CollectiveId,
    pub relay: RelayAddr,
}

impl Invite {
    pub fn token_hash(token: &[u8; 16]) -> [u8; 32] {
        let mut out = [0; 32];
        cryptoxide::hashing::blake2s::ContextDyn::new_keyed(32, b"collective invite 1")
            .update(token)
            .finalize_at(&mut out);
        out
    }
}

impl std::fmt::Display for Invite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut b = self.token.to_vec();
        b.extend_from_slice(&self.collective.0);
        b.extend_from_slice(&self.relay.key.0);
        write!(f, "cv1:{}@{}", crate::b32::grouped(&b), self.relay.addr)
    }
}

impl FromStr for Invite {
    type Err = Error;

    fn from_str(s: &str) -> Result<Invite> {
        let bad = || Error::Config("not an invite (cv1:...@HOST:PORT)".into());
        let rest = s.trim().strip_prefix("cv1:").ok_or_else(bad)?;
        let (b, addr) = rest.split_once('@').ok_or_else(bad)?;
        let b = crate::b32::decode(b).ok_or_else(bad)?;
        if b.len() != 80 || !addr.contains(':') {
            return Err(bad());
        }
        Ok(Invite {
            token: b[..16].try_into().unwrap(),
            collective: CollectiveId(b[16..48].try_into().unwrap()),
            relay: RelayAddr {
                key: PublicKey::from_bytes(&b[48..]).map_err(Error::Config)?,
                addr: addr.to_string(),
            },
        })
    }
}

/// What makes an identity a member: its collective, the relay, its
/// certificate, and the admin chain as it was given (more of it comes from
/// the relay). The application keeps it, e.g. as JSON (it is `Serialize`;
/// `collective_node::files::save_membership` writes it so).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Membership {
    pub collective: CollectiveId,
    pub relay: RelayAddr,
    /// base64 of the certificate
    pub cert: String,
    /// base64 of the admin lists after the founder's
    #[serde(default)]
    pub admins: Vec<String>,
}

impl Membership {
    pub fn new(cert: &Cert, relay: RelayAddr, trust: &Trust) -> Membership {
        Membership {
            collective: cert.collective,
            relay,
            cert: cert.to_base64(),
            admins: trust.chain_base64(),
        }
    }

    pub fn cert(&self) -> Result<Cert> {
        Cert::from_base64(&self.cert)
    }

    /// The admin chain it holds (no revocation list)
    pub fn trust(&self) -> Trust {
        let mut t = Trust::new(self.collective);
        t.load_chain(&self.admins);
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Identity;

    /// the time in these tests
    const NOW: u64 = 1_700_000_000_000;

    #[test]
    fn certs() {
        let admin = AdminKey::generate(crate::random::os());
        let c0 = admin.collective();
        let t = Trust::new(c0);
        let m = Identity::generate(crate::random::os());
        let c = Cert::sign(&admin, c0, Role::Service, m.public, "box-a", 0, NOW).unwrap();
        let back = Cert::from_base64(&c.to_base64()).unwrap();
        assert_eq!(back, c);
        t.check(&back, NOW).unwrap();
        assert!(Trust::new(AdminKey::generate(crate::random::os()).collective()).check(&back, NOW).is_err());
        let mut forged = c.clone();
        forged.name = "box-b".into();
        assert!(Cert::from_bytes(&forged.to_bytes()).is_err());
        let mut forged = c.clone();
        forged.role = Role::Client;
        assert!(Cert::from_bytes(&forged.to_bytes()).is_err());
        let expired = Cert::sign(&admin, c0, Role::Client, m.public, "box-a", 1, NOW).unwrap();
        assert!(t.check(&expired, NOW).is_err());
        // good until it expires, at the time given
        let soon = Cert::sign(&admin, c0, Role::Client, m.public, "box-a", NOW + 10, NOW).unwrap();
        t.check(&soon, NOW + 10).unwrap();
        assert!(t.check(&soon, NOW + 11).is_err());
        assert!(Cert::sign(&admin, c0, Role::Client, m.public, "Bad Name", 0, NOW).is_err());
        // signed by someone who isn't an admin
        let other = AdminKey::generate(crate::random::os());
        let c2 = Cert::sign(&other, c0, Role::Client, m.public, "x", 0, NOW).unwrap();
        assert!(t.check(&c2, NOW).is_err());

        let crl = Crl::sign(&admin, c0, 3, [m.public].into(), NOW);
        let crl = Crl::from_base64(&crl.to_base64(), &c0).unwrap();
        assert_eq!(crl.seq, 3);
        let mut t2 = t.clone();
        assert!(t2.set_crl(crl.clone()).unwrap());
        assert!(!t2.set_crl(crl.clone()).unwrap());
        assert!(t2.check(&c, NOW).is_err());
        assert!(Crl::from_base64(&crl.to_base64(), &other.collective()).is_err());
        // not by an admin
        assert!(t.clone().set_crl(Crl::sign(&other, c0, 4, BTreeSet::new(), NOW)).is_err());
    }

    #[test]
    fn admin_chain() {
        let founder = AdminKey::generate(crate::random::os());
        let c0 = founder.collective();
        let (b, c) = (AdminKey::generate(crate::random::os()), AdminKey::generate(crate::random::os()));
        let mut t = Trust::new(c0);
        // the founder adds b
        let l1 = t.next(&founder, [founder.public, b.public].into(), NOW).unwrap();
        let back = Admins::from_bytes(&l1.to_bytes(), &c0).unwrap();
        assert!(t.extend(back).unwrap());
        assert!(!t.extend(l1.clone()).unwrap());
        // b removes the founder, adds c
        let l2 = t.next(&b, [b.public, c.public].into(), NOW).unwrap();
        // not yet: c isn't an admin of list 1
        let mut wrong = t.clone();
        assert!(wrong.extend(wrong.next(&c, [c.public].into(), NOW).unwrap()).is_err());
        let mut fresh = Trust::new(c0);
        assert!(t.extend(l2.clone()).unwrap());
        assert_eq!(t.admins_seq(), 2);
        assert!(!t.is_admin(&founder.public));
        // the founder's signatures don't count any more
        let m = Identity::generate(crate::random::os()).public;
        let old = Cert::sign(&founder, c0, Role::Service, m, "s", 0, NOW).unwrap();
        assert!(t.check(&old, NOW).is_err());
        t.check(&old.resign(&c, NOW).unwrap(), NOW).unwrap();
        // one that knew nothing follows the chain, in order only
        assert!(fresh.extend(l2.clone()).is_err());
        let lists: Vec<Vec<u8>> = t.since(0).iter().map(|a| a.to_bytes()).collect();
        assert!(fresh.extend_all(&lists).unwrap());
        assert_eq!(fresh, t);
        let mut loaded = Trust::new(c0);
        loaded.load_chain(&t.chain_base64());
        assert_eq!(loaded, t);
        // a fork: another list 2 is refused
        let mut fork = Trust::new(c0);
        fork.extend(l1).unwrap();
        let other2 = fork.next(&founder, [founder.public].into(), NOW).unwrap();
        assert!(t.extend(other2).is_err());
        // empty: refused
        assert!(t.clone().extend(t.next(&b, BTreeSet::new(), NOW).unwrap()).is_err());
        // the removed founder can't sign a list
        assert!(t.clone().extend(t.next(&founder, [founder.public].into(), NOW).unwrap()).is_err());
    }

    #[test]
    fn invites() {
        let inv = Invite {
            token: [9; 16],
            collective: AdminKey::generate(crate::random::os()).collective(),
            relay: RelayAddr {
                key: Identity::generate(crate::random::os()).public,
                addr: "relay.example:7700".into(),
            },
        };
        let s = inv.to_string();
        assert!(s.starts_with("cv1:"));
        assert_eq!(s.parse::<Invite>().unwrap(), inv);
        assert!("cv1:abc@x:1".parse::<Invite>().is_err());
        let r: RelayAddr = format!("{}@h:7700", inv.relay.key).parse().unwrap();
        assert_eq!(r.addr, "h:7700");
    }
}
