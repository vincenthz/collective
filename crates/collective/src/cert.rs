//! Who is in a collective: certificates (a client's or a service's key and
//! name, signed by an admin), the admin list (a chain from the founder,
//! each list signed by an admin of the one before), the revocation list,
//! invites, and a member's membership. [`Trust`] holds what a member knows
//! and checks certificates against it.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use cryptoxide::hashing::blake2b::ContextDyn as Blake2b;
use serde::{Deserialize, Serialize};

use crate::codec::Reader;
use crate::keys::{
    AdminId, AdminKey, AdminPublicKey, CollectiveId, KeyId, PublicKey, Suite, valid_name,
};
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

/// An identity's certificate: its tagged transport key, role and name,
/// signed by an admin (identified by its 32-byte [`AdminId`]).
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
    pub sig: Vec<u8>,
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
        if expires_ms != 0 && expires_ms < now_ms {
            return Err(Error::Config("certificate expires before it is issued".into()));
        }
        let mut c = Cert {
            collective,
            role,
            key,
            issued_ms: now_ms,
            expires_ms,
            name: name.to_string(),
            signer: admin.id,
            sig: Vec::new(),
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
            self.key.clone(),
            &self.name,
            self.expires_ms,
            now_ms,
        )
    }

    /// The 32-byte identifier of this certificate's identity key
    pub fn key_id(&self) -> KeyId {
        self.key.id()
    }

    fn body(&self) -> Vec<u8> {
        let kb = self.key.to_bytes();
        let mut b = Vec::with_capacity(96 + kb.len() + self.name.len());
        b.push(2);
        b.extend_from_slice(&self.collective.0);
        b.push(self.role.code());
        b.extend_from_slice(&(kb.len() as u16).to_be_bytes());
        b.extend_from_slice(&kb);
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

    pub fn verify_with(&self, pk: &AdminPublicKey) -> bool {
        pk.id() == self.signer && pk.verify(&self.signed(), &self.sig)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&(self.sig.len() as u16).to_be_bytes());
        b.extend_from_slice(&self.sig);
        b
    }

    /// Parsed structurally (its signature is verified against the signer's
    /// public key in [`Trust::check`])
    pub fn from_bytes(b: &[u8]) -> Result<Cert> {
        let bad = |_| Error::Config("malformed certificate".into());
        let mut r = Reader::new(b);
        if r.u8().map_err(bad)? != 2 {
            return Err(Error::Config("unknown certificate version".into()));
        }
        let collective = CollectiveId(r.array().map_err(bad)?);
        let role = Role::from_code(r.u8().map_err(bad)?)
            .ok_or_else(|| Error::Config("unknown role in a certificate".into()))?;
        let klen = r.u16().map_err(bad)? as usize;
        let key = PublicKey::from_bytes(r.bytes(klen).map_err(bad)?).map_err(Error::Config)?;
        let issued_ms = r.u64().map_err(bad)?;
        let expires_ms = r.u64().map_err(bad)?;
        let n = r.u8().map_err(bad)? as usize;
        let name = String::from_utf8(r.bytes(n).map_err(bad)?.to_vec())
            .map_err(|_| Error::Config("malformed certificate".into()))?;
        let signer = AdminId(r.array().map_err(bad)?);
        let slen = r.u16().map_err(bad)? as usize;
        let sig = r.bytes(slen).map_err(bad)?.to_vec();
        if r.left() != 0 || !valid_name(&name) || sig.is_empty() {
            return Err(Error::Config("malformed certificate".into()));
        }
        Ok(Cert {
            collective,
            role,
            key,
            issued_ms,
            expires_ms,
            name,
            signer,
            sig,
        })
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

/// The identities revoked (by 32-byte [`KeyId`]), signed by an admin; the
/// highest `seq` wins
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crl {
    pub collective: CollectiveId,
    pub seq: u64,
    pub issued_ms: u64,
    pub revoked: BTreeSet<KeyId>,
    pub signer: AdminId,
    pub sig: Vec<u8>,
}

impl Crl {
    /// Signed by `admin` at `now_ms`
    pub fn sign(
        admin: &AdminKey,
        collective: CollectiveId,
        seq: u64,
        revoked: BTreeSet<KeyId>,
        now_ms: u64,
    ) -> Crl {
        let mut c = Crl {
            collective,
            seq,
            issued_ms: now_ms,
            revoked,
            signer: admin.id,
            sig: Vec::new(),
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

    pub fn verify_with(&self, pk: &AdminPublicKey) -> bool {
        pk.id() == self.signer && pk.verify(&self.signed(), &self.sig)
    }

    pub fn revoked(&self, k: &KeyId) -> bool {
        self.revoked.contains(k)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&(self.sig.len() as u16).to_be_bytes());
        b.extend_from_slice(&self.sig);
        b
    }

    /// Parsed structurally for `collective` (its signature is checked against
    /// the signer's key in [`Trust::set_crl`])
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
            revoked.insert(KeyId(r.array().map_err(bad)?));
        }
        let signer = AdminId(r.array().map_err(bad)?);
        let slen = r.u16().map_err(bad)? as usize;
        let sig = r.bytes(slen).map_err(bad)?.to_vec();
        if r.left() != 0 || revoked.len() != n || &c != collective || sig.is_empty() {
            return Err(Error::Refused("malformed revocation list".into()));
        }
        Ok(Crl {
            collective: c,
            seq,
            issued_ms,
            revoked,
            signer,
            sig,
        })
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

/// One link of the admin chain: the admins from now on (their full signing
/// public keys, keyed by [`AdminId`]), signed by an admin of the list before
/// (list 0 is the founder alone, and isn't written)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admins {
    pub collective: CollectiveId,
    pub seq: u64,
    /// the hash of list `seq - 1` (zeros after list 0)
    pub prev: [u8; 32],
    pub issued_ms: u64,
    pub admins: BTreeMap<AdminId, AdminPublicKey>,
    pub signer: AdminId,
    pub sig: Vec<u8>,
}

impl Admins {
    fn body(&self) -> Vec<u8> {
        let mut b = vec![1];
        b.extend_from_slice(&self.collective.0);
        b.extend_from_slice(&self.seq.to_be_bytes());
        b.extend_from_slice(&self.prev);
        b.extend_from_slice(&self.issued_ms.to_be_bytes());
        b.push(self.admins.len() as u8);
        for pk in self.admins.values() {
            let kb = pk.to_bytes();
            b.extend_from_slice(&(kb.len() as u16).to_be_bytes());
            b.extend_from_slice(&kb);
        }
        b.extend_from_slice(&self.signer.0);
        b
    }

    fn signed(&self) -> Vec<u8> {
        let mut m = ADMINS_CONTEXT.to_vec();
        m.extend_from_slice(&self.body());
        m
    }

    pub fn verify_with(&self, pk: &AdminPublicKey) -> bool {
        pk.id() == self.signer && pk.verify(&self.signed(), &self.sig)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&(self.sig.len() as u16).to_be_bytes());
        b.extend_from_slice(&self.sig);
        b
    }

    /// What the next list links to: BLAKE2b-256
    pub fn hash(&self) -> [u8; 32] {
        let mut out = [0; 32];
        Blake2b::new(32)
            .update(ADMINS_CONTEXT)
            .update(&self.to_bytes())
            .finalize_at(&mut out);
        out
    }

    /// Parsed structurally for `collective` (its signature and chain linkage
    /// are verified in [`Trust::extend`])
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
        if n > MAX_ADMINS {
            return Err(Error::Config("too many admins in list".into()));
        }
        let mut admins = BTreeMap::new();
        for _ in 0..n {
            let klen = r.u16().map_err(bad)? as usize;
            let pk = AdminPublicKey::from_bytes(r.bytes(klen).map_err(bad)?)
                .map_err(Error::Config)?;
            admins.insert(pk.id(), pk);
        }
        let signer = AdminId(r.array().map_err(bad)?);
        let slen = r.u16().map_err(bad)? as usize;
        let sig = r.bytes(slen).map_err(bad)?.to_vec();
        if r.left() != 0 || admins.len() != n || &c != collective || sig.is_empty() {
            return Err(Error::Config("malformed admin list".into()));
        }
        Ok(Admins {
            collective: c,
            seq,
            prev,
            issued_ms,
            admins,
            signer,
            sig,
        })
    }
}

/// What a member (or the relay) knows of who's in its collective: the
/// founder's signing key, the admin chain, and the revocation list.
/// Certificates are checked against it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trust {
    pub collective: CollectiveId,
    founder: Option<AdminPublicKey>,
    chain: Vec<Admins>,
    admins: BTreeMap<AdminId, AdminPublicKey>,
    crl: Option<Crl>,
}

impl Trust {
    /// Knowing the founder's signing public key: list 0 is the founder alone
    pub fn new(founder: AdminPublicKey) -> Trust {
        let id = founder.id();
        let collective = CollectiveId(id.0);
        let mut admins = BTreeMap::new();
        admins.insert(id, founder.clone());
        Trust {
            collective,
            founder: Some(founder),
            chain: Vec::new(),
            admins,
            crl: None,
        }
    }

    /// Knowing only the collective's 32-byte ID (e.g. a freshly configured
    /// relay): [`Trust::set_founder`] supplies the founder's public key once
    /// a member or admin connects, verified against `collective.founder()`.
    pub fn empty(collective: CollectiveId) -> Trust {
        Trust {
            collective,
            founder: None,
            chain: Vec::new(),
            admins: BTreeMap::new(),
            crl: None,
        }
    }

    pub fn founder(&self) -> Option<&AdminPublicKey> {
        self.founder.as_ref()
    }

    /// Supplies the founder's public key if it matches `self.collective`.
    /// Returns `Ok(true)` if newly learned, `Ok(false)` if already known.
    pub fn set_founder(&mut self, pk: AdminPublicKey) -> Result<bool> {
        if pk.id() != self.collective.founder() {
            return Err(Error::Refused("founder key does not match collective id".into()));
        }
        if self.founder.is_some() {
            return Ok(false);
        }
        if self.chain.is_empty() {
            self.admins.insert(pk.id(), pk.clone());
        }
        self.founder = Some(pk);
        Ok(true)
    }

    /// The `seq` of the current admin list (0: the founder's)
    pub fn admins_seq(&self) -> u64 {
        self.chain.len() as u64
    }

    pub fn admins(&self) -> &BTreeMap<AdminId, AdminPublicKey> {
        &self.admins
    }

    pub fn admin_key(&self, a: &AdminId) -> Option<&AdminPublicKey> {
        self.admins.get(a)
    }

    pub fn is_admin(&self, a: &AdminId) -> bool {
        self.admins.contains_key(a)
    }

    /// The lists after `seq`, for one that knows only up to it
    pub fn since(&self, seq: u64) -> &[Admins] {
        &self.chain[(seq as usize).min(self.chain.len())..]
    }

    fn head(&self) -> [u8; 32] {
        self.chain.last().map_or([0; 32], |a| a.hash())
    }

    /// The list after the current one: `admins`, signed by `by` at `now_ms`
    pub fn next(
        &self,
        by: &AdminKey,
        admins: BTreeMap<AdminId, AdminPublicKey>,
        now_ms: u64,
    ) -> Result<Admins> {
        let mut a = Admins {
            collective: self.collective,
            seq: self.admins_seq() + 1,
            prev: self.head(),
            issued_ms: now_ms,
            admins,
            signer: by.id,
            sig: Vec::new(),
        };
        a.sig = by.sign(&a.signed());
        Ok(a)
    }

    /// Takes `a` if it is the next list: signed by an admin of the current
    /// one, linked to it, not empty, signer remains on the list.
    /// Ok(false): one already known.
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
        let Some(signer_pk) = self.admin_key(&a.signer) else {
            return Err(Error::Refused("admin list not signed by an admin".into()));
        };
        if !a.verify_with(signer_pk) {
            return Err(Error::Refused("admin list badly signed".into()));
        }
        if a.admins.is_empty() || a.admins.len() > MAX_ADMINS {
            return Err(Error::Refused("an admin list must have 1 to 64 admins".into()));
        }
        if !a.admins.contains_key(&a.signer) {
            return Err(Error::Refused("an admin cannot remove itself".into()));
        }
        self.admins = a.admins.clone();
        self.chain.push(a);
        Ok(true)
    }

    /// [`Trust::extend`] with each of `lists`, in order (those known are
    /// skipped). Checks sequence bounds before expensive verification.
    /// Ok(true): something new.
    pub fn extend_all(&mut self, lists: &[Vec<u8>]) -> Result<bool> {
        let mut new = false;
        let mut seen = BTreeSet::new();
        for b in lists {
            let a = Admins::from_bytes(b, &self.collective)?;
            if !seen.insert(a.seq) {
                return Err(Error::Refused("duplicate admin list sequence".into()));
            }
            new |= self.extend(a)?;
        }
        Ok(new)
    }

    pub fn crl(&self) -> Option<&Crl> {
        self.crl.as_ref()
    }

    pub fn crl_seq(&self) -> u64 {
        self.crl.as_ref().map_or(0, |c| c.seq)
    }

    /// Takes `crl` if it is newer and signed by a current admin.
    /// Ok(false): not newer.
    pub fn set_crl(&mut self, crl: Crl) -> Result<bool> {
        if crl.collective != self.collective {
            return Err(Error::Refused("a revocation list of another collective".into()));
        }
        if crl.seq <= self.crl_seq() {
            return Ok(false);
        }
        if crl.seq == u64::MAX {
            return Err(Error::Refused("invalid revocation list sequence".into()));
        }
        let Some(signer_pk) = self.admin_key(&crl.signer) else {
            return Err(Error::Refused("revocation list not signed by an admin".into()));
        };
        if !crl.verify_with(signer_pk) {
            return Err(Error::Refused("revocation list badly signed".into()));
        }
        self.crl = Some(crl);
        Ok(true)
    }

    pub fn revoked(&self, k: &KeyId) -> bool {
        self.crl.as_ref().is_some_and(|c| c.revoked(k))
    }

    /// Of this collective, validly signed by a current admin, not expired at
    /// `now_ms`, not revoked
    pub fn check(&self, cert: &Cert, now_ms: u64) -> Result<()> {
        if cert.collective != self.collective {
            return Err(Error::Refused(format!(
                "{}: not a certificate of this collective",
                cert.name
            )));
        }
        let Some(signer_pk) = self.admin_key(&cert.signer) else {
            return Err(Error::Refused(format!(
                "{}: not signed by an admin",
                cert.name
            )));
        };
        if !cert.verify_with(signer_pk) {
            return Err(Error::Refused(format!("{}: bad signature", cert.name)));
        }
        if cert.expires_ms != 0 && cert.expires_ms <= now_ms {
            return Err(Error::Refused(format!(
                "{}: certificate expired",
                cert.name
            )));
        }
        if self.revoked(&cert.key_id()) {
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

/// Where the relay is: its 32-byte [`KeyId`] (for the suite in use) and its
/// address (`KEY_ID@HOST:PORT`)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAddr {
    pub key: KeyId,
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

/// What a new client or service is given to join:
/// `cv1:<base32(suite[1] || token[16] || collective[32] || relay_id[32])>@HOST:PORT`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub suite: Suite,
    pub token: [u8; 16],
    pub collective: CollectiveId,
    pub relay: RelayAddr,
}

impl Invite {
    pub fn token_hash(token: &[u8; 16]) -> [u8; 32] {
        let mut out = [0; 32];
        Blake2b::new_keyed(32, b"collective invite 1")
            .update(token)
            .finalize_at(&mut out);
        out
    }
}

impl std::fmt::Display for Invite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut b = Vec::with_capacity(81);
        b.push(self.suite.code());
        b.extend_from_slice(&self.token);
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
        if b.len() != 81 || !addr.contains(':') {
            return Err(bad());
        }
        let suite = Suite::from_code(b[0]).ok_or_else(bad)?;
        Ok(Invite {
            suite,
            token: b[1..17].try_into().unwrap(),
            collective: CollectiveId(b[17..49].try_into().unwrap()),
            relay: RelayAddr {
                key: KeyId(b[49..81].try_into().unwrap()),
                addr: addr.to_string(),
            },
        })
    }
}

/// What makes an identity a member: its collective, the founder's signing key,
/// its relay(s), its certificate, and the admin chain as it was given (more of
/// it comes from the relay).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Membership {
    pub collective: CollectiveId,
    /// the founder's signing public key (matches `collective`)
    pub founder: AdminPublicKey,
    /// primary / bootstrap relay
    pub relay: RelayAddr,
    /// additional relays serving this collective (for lowest-RTT home relay
    /// selection, failover, and multi-IP NAT classification)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<RelayAddr>,
    /// base64 of the certificate
    pub cert: String,
    /// base64 of the admin lists after the founder's
    #[serde(default)]
    pub admins: Vec<String>,
}

impl Membership {
    pub fn new(cert: &Cert, relay: RelayAddr, trust: &Trust) -> Membership {
        let founder = trust
            .founder()
            .expect("trust must contain the founder's public key")
            .clone();
        Membership {
            collective: cert.collective,
            founder,
            relay,
            relays: Vec::new(),
            cert: cert.to_base64(),
            admins: trust.chain_base64(),
        }
    }

    /// Membership configured with multiple relays (the first is the primary).
    pub fn with_relays(cert: &Cert, relays: Vec<RelayAddr>, trust: &Trust) -> Result<Membership> {
        let mut iter = relays.into_iter();
        let first = iter
            .next()
            .ok_or_else(|| Error::Config("at least one relay is required".into()))?;
        let mut m = Membership::new(cert, first, trust);
        for r in iter {
            if r.key != m.relay.key && !m.relays.iter().any(|x| x.key == r.key) {
                m.relays.push(r);
            }
        }
        Ok(m)
    }

    /// All configured relays, deduplicated by key, primary first.
    pub fn all_relays(&self) -> Vec<RelayAddr> {
        let mut out = vec![self.relay.clone()];
        for r in &self.relays {
            if !out.iter().any(|x| x.key == r.key) {
                out.push(r.clone());
            }
        }
        out
    }

    pub fn cert(&self) -> Result<Cert> {
        Cert::from_base64(&self.cert)
    }

    /// The admin chain it holds (no revocation list)
    pub fn trust(&self) -> Trust {
        let mut t = Trust::empty(self.collective);
        if t.set_founder(self.founder.clone()).is_ok() {
            t.load_chain(&self.admins);
        }
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Identity;

    const NOW: u64 = 1_700_000_000_000;

    #[test]
    fn certs_all_suites() {
        for suite in Suite::ALL {
            let admin = AdminKey::generate(suite, crate::random::os());
            let c0 = admin.collective();
            let t = Trust::new(admin.public.clone());
            let m = Identity::generate(suite, crate::random::os());
            let c = Cert::sign(&admin, c0, Role::Service, m.public.clone(), "box-a", 0, NOW)
                .unwrap();
            let back = Cert::from_base64(&c.to_base64()).unwrap();
            assert_eq!(back, c);
            t.check(&back, NOW).unwrap();

            let other = AdminKey::generate(suite, crate::random::os());
            assert!(Trust::new(other.public.clone()).check(&back, NOW).is_err());

            let mut forged = c.clone();
            forged.name = "box-b".into();
            let forged_parsed = Cert::from_bytes(&forged.to_bytes()).unwrap();
            assert!(t.check(&forged_parsed, NOW).is_err());

            let mut forged = c.clone();
            forged.role = Role::Client;
            let forged_parsed = Cert::from_bytes(&forged.to_bytes()).unwrap();
            assert!(t.check(&forged_parsed, NOW).is_err());

            // expires before issued rejected
            assert!(Cert::sign(&admin, c0, Role::Client, m.public.clone(), "box-a", 1, NOW).is_err());
            let soon = Cert::sign(
                &admin,
                c0,
                Role::Client,
                m.public.clone(),
                "box-a",
                NOW + 10,
                NOW,
            )
            .unwrap();
            t.check(&soon, NOW + 9).unwrap();
            assert!(t.check(&soon, NOW + 10).is_err());
            assert!(Cert::sign(&admin, c0, Role::Client, m.public.clone(), "Bad Name", 0, NOW).is_err());

            let c2 = Cert::sign(&other, c0, Role::Client, m.public.clone(), "x", 0, NOW).unwrap();
            assert!(t.check(&c2, NOW).is_err());

            let crl = Crl::sign(&admin, c0, 3, [m.id].into(), NOW);
            let crl = Crl::from_base64(&crl.to_base64(), &c0).unwrap();
            assert_eq!(crl.seq, 3);
            let mut t2 = t.clone();
            assert!(t2.set_crl(crl.clone()).unwrap());
            assert!(!t2.set_crl(crl.clone()).unwrap());
            assert!(t2.check(&c, NOW).is_err());
            assert!(Crl::from_base64(&crl.to_base64(), &other.collective()).is_err());
            assert!(t
                .clone()
                .set_crl(Crl::sign(&other, c0, 4, BTreeSet::new(), NOW))
                .is_err());
        }
    }

    #[test]
    fn admin_chain_cross_suite_migration() {
        // Start with Classic25519 founder, add Classic448 admin, remove founder, add Pq1024 admin!
        let founder = AdminKey::generate(Suite::Classic25519, crate::random::os());
        let c0 = founder.collective();
        let b = AdminKey::generate(Suite::Classic448, crate::random::os());
        let c = AdminKey::generate(Suite::Pq1024, crate::random::os());
        let mut t = Trust::new(founder.public.clone());

        // founder adds b (Classic448)
        let l1 = t
            .next(
                &founder,
                [(founder.id, founder.public.clone()), (b.id, b.public.clone())].into(),
                NOW,
            )
            .unwrap();
        let back = Admins::from_bytes(&l1.to_bytes(), &c0).unwrap();
        assert!(t.extend(back).unwrap());
        assert!(!t.extend(l1.clone()).unwrap());

        // b removes founder, adds c (Pq1024)
        let l2 = t
            .next(
                &b,
                [(b.id, b.public.clone()), (c.id, c.public.clone())].into(),
                NOW,
            )
            .unwrap();
        // c isn't an admin of list 1 yet
        let mut wrong = t.clone();
        assert!(wrong
            .extend(wrong.next(&c, [(c.id, c.public.clone())].into(), NOW).unwrap())
            .is_err());
        // b cannot remove itself
        assert!(t
            .clone()
            .extend(t.next(&b, [(c.id, c.public.clone())].into(), NOW).unwrap())
            .is_err());

        let mut fresh = Trust::new(founder.public.clone());
        assert!(t.extend(l2.clone()).unwrap());
        assert_eq!(t.admins_seq(), 2);
        assert!(!t.is_admin(&founder.id));

        // founder's cert is refused; c (Pq1024) re-signs it
        let m = Identity::generate(Suite::Pq768, crate::random::os()).public;
        let old = Cert::sign(&founder, c0, Role::Service, m.clone(), "s", 0, NOW).unwrap();
        assert!(t.check(&old, NOW).is_err());
        t.check(&old.resign(&c, NOW).unwrap(), NOW).unwrap();

        // fresh trust follows chain in order
        assert!(fresh.extend(l2.clone()).is_err());
        let lists: Vec<Vec<u8>> = t.since(0).iter().map(|a| a.to_bytes()).collect();
        assert!(fresh.extend_all(&lists).unwrap());
        assert_eq!(fresh, t);

        let mut loaded = Trust::new(founder.public.clone());
        loaded.load_chain(&t.chain_base64());
        assert_eq!(loaded, t);

        // fork refused
        let mut fork = Trust::new(founder.public.clone());
        fork.extend(l1).unwrap();
        let other2 = fork
            .next(&founder, [(founder.id, founder.public.clone())].into(), NOW)
            .unwrap();
        assert!(t.extend(other2).is_err());

        // empty refused
        assert!(t
            .clone()
            .extend(t.next(&b, BTreeMap::new(), NOW).unwrap())
            .is_err());
        // removed founder can't sign
        assert!(t
            .clone()
            .extend(
                t.next(&founder, [(founder.id, founder.public.clone())].into(), NOW)
                    .unwrap()
            )
            .is_err());
    }

    #[test]
    fn invites() {
        for suite in Suite::ALL {
            let inv = Invite {
                suite,
                token: [9; 16],
                collective: AdminKey::generate(suite, crate::random::os()).collective(),
                relay: RelayAddr {
                    key: Identity::generate(suite, crate::random::os()).id,
                    addr: "relay.example:7700".into(),
                },
            };
            let s = inv.to_string();
            assert!(s.starts_with("cv1:"));
            assert_eq!(s.parse::<Invite>().unwrap(), inv);
        }
    }
}
