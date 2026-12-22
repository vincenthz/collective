//! Suites, 32-byte identifiers, and typed keys:
//! - [`Suite`]: Classic25519 (X25519+Ed25519), Classic448 (X448+Ed448),
//!   Pq768 (ML-KEM-768+ML-DSA-65), Pq1024 (ML-KEM-1024+ML-DSA-87).
//! - Fixed 32-byte IDs ([`KeyId`], [`AdminId`], [`CollectiveId`]) derived as
//!   domain-separated BLAKE2b-256 hashes of `(suite || public_key)`, written in
//!   grouped base32 ([`crate::b32`]).
//! - Tagged variable-length public keys ([`PublicKey`], [`AdminPublicKey`])
//!   and secret key pairs ([`Identity`], [`AdminKey`]), wiped on drop.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use cryptoxide::hashing::blake2b::ContextDyn as Blake2b;
use hiss::curve::ed25519::{Ed25519PublicKey, Ed25519Signature, SoftwareEd25519PrivateKey};
use hiss::curve::mldsa::{
    MlDsa65, MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa65Signature, MlDsa87, MlDsa87PrivateKey,
    MlDsa87PublicKey, MlDsa87Signature,
};
use hiss::curve::mlkem::{
    MlKem768PrivateKey, MlKem768PublicKey, MlKem1024PrivateKey, MlKem1024PublicKey,
};
use hiss::curve::x25519::{SoftwareX25519PrivateKey, X25519PublicKey};
use hiss::curve::x448::{SoftwareX448PrivateKey, X448PublicKey};
use hiss::provider::{MlDsaSigner, SigningProvider};
use hiss::zeroize::{zeroize_array, zeroize_bytes};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ed448::{self, Ed448PrivateKey, Ed448PublicKey};
use crate::random::{Given, Random};
use crate::{Error, Result};

const KEY_ID_CONTEXT: &[u8] = b"collective key id 1";
const ADMIN_ID_CONTEXT: &[u8] = b"collective admin id 1";
const MLDSA_HEDGE_CONTEXT: &[u8] = b"collective mldsa hedge 1";

hiss::mldsa_context! {
    /// Domain context for all ML-DSA signatures in collective
    pub(crate) struct CollectiveDsaCtx = b"collective mldsa 1";
}

/// Cryptographic suite: pairs transport key exchange, signatures, and hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[repr(u8)]
pub enum Suite {
    /// X25519 + Ed25519 + ChaChaPoly + BLAKE2s
    #[default]
    Classic25519 = 1,
    /// X448 + Ed448 + ChaChaPoly + BLAKE2b
    Classic448 = 2,
    /// ML-KEM-768 + ML-DSA-65 + ChaChaPoly + BLAKE2b (NIST Level 3 PQ)
    Pq768 = 3,
    /// ML-KEM-1024 + ML-DSA-87 + ChaChaPoly + BLAKE2b (NIST Level 5 PQ)
    Pq1024 = 4,
}

impl Suite {
    pub const ALL: [Suite; 4] = [
        Suite::Classic25519,
        Suite::Classic448,
        Suite::Pq768,
        Suite::Pq1024,
    ];

    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(c: u8) -> Option<Suite> {
        match c {
            1 => Some(Suite::Classic25519),
            2 => Some(Suite::Classic448),
            3 => Some(Suite::Pq768),
            4 => Some(Suite::Pq1024),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Suite::Classic25519 => "classic25519",
            Suite::Classic448 => "classic448",
            Suite::Pq768 => "pq768",
            Suite::Pq1024 => "pq1024",
        }
    }

    pub fn is_pq(self) -> bool {
        matches!(self, Suite::Pq768 | Suite::Pq1024)
    }

    /// Raw seed size for an [`Identity`] of this suite
    pub fn identity_seed_len(self) -> usize {
        match self {
            Suite::Classic25519 => 32,
            Suite::Classic448 => 56,
            Suite::Pq768 => MlKem768PrivateKey::SEED_SIZE,
            Suite::Pq1024 => MlKem1024PrivateKey::SEED_SIZE,
        }
    }

    /// Raw public key size for an [`Identity`] of this suite (without suite byte)
    pub fn identity_pub_len(self) -> usize {
        match self {
            Suite::Classic25519 => 32,
            Suite::Classic448 => 56,
            Suite::Pq768 => MlKem768PublicKey::SIZE,
            Suite::Pq1024 => MlKem1024PublicKey::SIZE,
        }
    }

    /// Raw seed size for an [`AdminKey`] of this suite
    pub fn admin_seed_len(self) -> usize {
        match self {
            Suite::Classic25519 => 32,
            Suite::Classic448 => ed448::SEED_SIZE,
            Suite::Pq768 => MlDsa65PrivateKey::SEED_SIZE,
            Suite::Pq1024 => MlDsa87PrivateKey::SEED_SIZE,
        }
    }

    /// Raw public key size for an [`AdminKey`] of this suite (without suite byte)
    pub fn admin_pub_len(self) -> usize {
        match self {
            Suite::Classic25519 => 32,
            Suite::Classic448 => ed448::PUBLIC_KEY_SIZE,
            Suite::Pq768 => MlDsa65PublicKey::SIZE,
            Suite::Pq1024 => MlDsa87PublicKey::SIZE,
        }
    }

    /// Signature size produced by an [`AdminKey`] of this suite
    pub fn sig_len(self) -> usize {
        match self {
            Suite::Classic25519 => 64,
            Suite::Classic448 => ed448::SIGNATURE_SIZE,
            Suite::Pq768 => MlDsa65Signature::<CollectiveDsaCtx>::SIZE,
            Suite::Pq1024 => MlDsa87Signature::<CollectiveDsaCtx>::SIZE,
        }
    }
}

impl fmt::Display for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Suite {
    type Err = Error;

    fn from_str(s: &str) -> Result<Suite> {
        match s.trim().to_ascii_lowercase().as_str() {
            "classic25519" | "25519" => Ok(Suite::Classic25519),
            "classic448" | "448" => Ok(Suite::Classic448),
            "pq768" | "mlkem768" => Ok(Suite::Pq768),
            "pq1024" | "mlkem1024" => Ok(Suite::Pq1024),
            _ => Err(Error::Config(format!(
                "unknown suite '{s}' (classic25519, classic448, pq768, pq1024)"
            ))),
        }
    }
}

impl Serialize for Suite {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for Suite {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Suite, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

fn derive_id(context: &[u8], suite: Suite, raw: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Blake2b::new(32)
        .update(context)
        .update(&[suite.code()])
        .update(raw)
        .finalize_at(&mut out);
    out
}

/// A 32-byte identifier of an identity or relay:
/// `BLAKE2b-256("collective key id 1" || suite || pubkey)`.
/// Always 32 bytes regardless of algorithm, written in grouped base32.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub [u8; 32]);

impl KeyId {
    pub fn from_slice(b: &[u8]) -> std::result::Result<KeyId, String> {
        let arr: [u8; 32] = b
            .try_into()
            .map_err(|_| format!("a key id is 32 bytes, not {}", b.len()))?;
        Ok(KeyId(arr))
    }

    pub fn short(&self) -> String {
        crate::b32::encode(&self.0)[..8].to_string()
    }
}

/// The 32-byte identifier of a collective: its founder's [`AdminId`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CollectiveId(pub [u8; 32]);

impl CollectiveId {
    pub fn from_slice(b: &[u8]) -> std::result::Result<CollectiveId, String> {
        let arr: [u8; 32] = b
            .try_into()
            .map_err(|_| format!("a collective id is 32 bytes, not {}", b.len()))?;
        Ok(CollectiveId(arr))
    }

    /// Its first admin's id
    pub fn founder(&self) -> AdminId {
        AdminId(self.0)
    }

    pub fn short(&self) -> String {
        crate::b32::encode(&self.0)[..8].to_string()
    }
}

/// A 32-byte identifier of an admin:
/// `BLAKE2b-256("collective admin id 1" || suite || admin_pubkey)`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AdminId(pub [u8; 32]);

impl AdminId {
    pub fn from_slice(b: &[u8]) -> std::result::Result<AdminId, String> {
        let arr: [u8; 32] = b
            .try_into()
            .map_err(|_| format!("an admin id is 32 bytes, not {}", b.len()))?;
        Ok(AdminId(arr))
    }

    pub fn short(&self) -> String {
        crate::b32::encode(&self.0)[..8].to_string()
    }
}

macro_rules! text_id {
    ($t:ty, $what:literal) => {
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&crate::b32::grouped(&self.0))
            }
        }

        impl fmt::Debug for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        impl FromStr for $t {
            type Err = Error;

            fn from_str(s: &str) -> Result<$t> {
                let b = crate::b32::decode(s.trim()).ok_or_else(|| {
                    Error::Config(format!("invalid {} '{s}': not base32", $what))
                })?;
                <$t>::from_slice(&b)
                    .map_err(|e| Error::Config(format!("invalid {} '{s}': {e}", $what)))
            }
        }

        impl Serialize for $t {
            fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                s.serialize_str(&self.to_string())
            }
        }

        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<$t, D::Error> {
                let s = String::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

text_id!(KeyId, "key id");
text_id!(CollectiveId, "collective id");
text_id!(AdminId, "admin id");

/// An identity's (a client's, a service's, or a relay's) tagged transport public key
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PublicKey {
    X25519([u8; 32]),
    X448([u8; 56]),
    MlKem768(Box<[u8; 1184]>),
    MlKem1024(Box<[u8; 1568]>),
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.suite(), self.id())
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.id())
    }
}

impl PublicKey {
    pub fn suite(&self) -> Suite {
        match self {
            PublicKey::X25519(_) => Suite::Classic25519,
            PublicKey::X448(_) => Suite::Classic448,
            PublicKey::MlKem768(_) => Suite::Pq768,
            PublicKey::MlKem1024(_) => Suite::Pq1024,
        }
    }

    /// Raw public key bytes (without leading suite byte)
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            PublicKey::X25519(b) => b,
            PublicKey::X448(b) => b,
            PublicKey::MlKem768(b) => &b[..],
            PublicKey::MlKem1024(b) => &b[..],
        }
    }

    /// Tagged wire encoding: `[suite_code || raw_bytes]`
    pub fn to_bytes(&self) -> Vec<u8> {
        let raw = self.as_bytes();
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(self.suite().code());
        out.extend_from_slice(raw);
        out
    }

    /// Parse and validate from `[suite_code || raw_bytes]`
    pub fn from_bytes(b: &[u8]) -> std::result::Result<PublicKey, String> {
        let (&code, raw) = b.split_first().ok_or_else(|| "empty public key".to_string())?;
        let suite =
            Suite::from_code(code).ok_or_else(|| format!("unknown public key suite {code}"))?;
        Self::from_suite_raw(suite, raw)
    }

    /// Parse and validate raw key bytes for `suite`
    pub fn from_suite_raw(suite: Suite, raw: &[u8]) -> std::result::Result<PublicKey, String> {
        match suite {
            Suite::Classic25519 => {
                let key: [u8; 32] = raw
                    .try_into()
                    .map_err(|_| format!("an X25519 key is 32 bytes, not {}", raw.len()))?;
                let point = X25519PublicKey::from_bytes(&key).map_err(|e| e.to_string())?;
                if SoftwareX25519PrivateKey::from_bytes([1; 32])
                    .dh(&point)
                    .as_bytes()
                    == &[0; 32]
                {
                    return Err("not a usable X25519 key (a low-order point)".into());
                }
                Ok(PublicKey::X25519(key))
            }
            Suite::Classic448 => {
                let key: [u8; 56] = raw
                    .try_into()
                    .map_err(|_| format!("an X448 key is 56 bytes, not {}", raw.len()))?;
                let point = X448PublicKey::from_bytes(&key).map_err(|e| e.to_string())?;
                if SoftwareX448PrivateKey::from_bytes([1; 56])
                    .dh(&point)
                    .as_bytes()
                    == &[0; 56]
                {
                    return Err("not a usable X448 key (a low-order point)".into());
                }
                Ok(PublicKey::X448(key))
            }
            Suite::Pq768 => {
                let pk = MlKem768PublicKey::from_bytes(raw).map_err(|e| e.to_string())?;
                Ok(PublicKey::MlKem768(Box::new(*pk.to_bytes())))
            }
            Suite::Pq1024 => {
                let pk = MlKem1024PublicKey::from_bytes(raw).map_err(|e| e.to_string())?;
                Ok(PublicKey::MlKem1024(Box::new(*pk.to_bytes())))
            }
        }
    }

    /// Its canonical 32-byte identifier
    pub fn id(&self) -> KeyId {
        KeyId(derive_id(KEY_ID_CONTEXT, self.suite(), self.as_bytes()))
    }

    pub fn short(&self) -> String {
        self.id().short()
    }
}

/// An admin's tagged signing public key
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AdminPublicKey {
    Ed25519([u8; 32]),
    Ed448([u8; 57]),
    MlDsa65(Box<[u8; 1952]>),
    MlDsa87(Box<[u8; 2592]>),
}

impl fmt::Debug for AdminPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.suite(), self.id())
    }
}

impl fmt::Display for AdminPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.id())
    }
}

impl AdminPublicKey {
    pub fn suite(&self) -> Suite {
        match self {
            AdminPublicKey::Ed25519(_) => Suite::Classic25519,
            AdminPublicKey::Ed448(_) => Suite::Classic448,
            AdminPublicKey::MlDsa65(_) => Suite::Pq768,
            AdminPublicKey::MlDsa87(_) => Suite::Pq1024,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            AdminPublicKey::Ed25519(b) => b,
            AdminPublicKey::Ed448(b) => b,
            AdminPublicKey::MlDsa65(b) => &b[..],
            AdminPublicKey::MlDsa87(b) => &b[..],
        }
    }

    /// Tagged wire encoding: `[suite_code || raw_bytes]`
    pub fn to_bytes(&self) -> Vec<u8> {
        let raw = self.as_bytes();
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(self.suite().code());
        out.extend_from_slice(raw);
        out
    }

    pub fn from_bytes(b: &[u8]) -> std::result::Result<AdminPublicKey, String> {
        let (&code, raw) = b
            .split_first()
            .ok_or_else(|| "empty admin public key".to_string())?;
        let suite =
            Suite::from_code(code).ok_or_else(|| format!("unknown admin key suite {code}"))?;
        Self::from_suite_raw(suite, raw)
    }

    pub fn from_suite_raw(suite: Suite, raw: &[u8]) -> std::result::Result<AdminPublicKey, String> {
        match suite {
            Suite::Classic25519 => {
                let k: [u8; 32] = raw
                    .try_into()
                    .map_err(|_| format!("an Ed25519 key is 32 bytes, not {}", raw.len()))?;
                Ed25519PublicKey::from_bytes(&k).map_err(|e| e.to_string())?;
                Ok(AdminPublicKey::Ed25519(k))
            }
            Suite::Classic448 => {
                let pk = Ed448PublicKey::from_bytes(raw)?;
                Ok(AdminPublicKey::Ed448(*pk.as_bytes()))
            }
            Suite::Pq768 => {
                let pk = MlDsa65PublicKey::from_bytes(raw).map_err(|e| e.to_string())?;
                Ok(AdminPublicKey::MlDsa65(Box::new(*pk.as_bytes())))
            }
            Suite::Pq1024 => {
                let pk = MlDsa87PublicKey::from_bytes(raw).map_err(|e| e.to_string())?;
                Ok(AdminPublicKey::MlDsa87(Box::new(*pk.as_bytes())))
            }
        }
    }

    pub fn id(&self) -> AdminId {
        AdminId(derive_id(ADMIN_ID_CONTEXT, self.suite(), self.as_bytes()))
    }

    pub fn short(&self) -> String {
        self.id().short()
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        match self {
            AdminPublicKey::Ed25519(k) => {
                let Ok(pk) = Ed25519PublicKey::from_bytes(k) else {
                    return false;
                };
                let Ok(s): std::result::Result<[u8; 64], _> = sig.try_into() else {
                    return false;
                };
                let Ok(s) = Ed25519Signature::try_from_bytes(&s) else {
                    return false;
                };
                pk.verify(s, msg)
            }
            AdminPublicKey::Ed448(k) => {
                let Ok(pk) = Ed448PublicKey::from_bytes(k) else {
                    return false;
                };
                let Ok(s): std::result::Result<[u8; 114], _> = sig.try_into() else {
                    return false;
                };
                pk.verify(msg, &s)
            }
            AdminPublicKey::MlDsa65(k) => {
                let Ok(pk) = MlDsa65PublicKey::from_bytes(&k[..]) else {
                    return false;
                };
                let Ok(s) = MlDsa65Signature::<CollectiveDsaCtx>::from_bytes(sig) else {
                    return false;
                };
                pk.verify(&s, msg)
            }
            AdminPublicKey::MlDsa87(k) => {
                let Ok(pk) = MlDsa87PublicKey::from_bytes(&k[..]) else {
                    return false;
                };
                let Ok(s) = MlDsa87Signature::<CollectiveDsaCtx>::from_bytes(sig) else {
                    return false;
                };
                pk.verify(&s, msg)
            }
        }
    }

    pub fn to_base64(&self) -> String {
        crate::b64::encode(&self.to_bytes())
    }

    pub fn from_base64(s: &str) -> Result<AdminPublicKey> {
        let b = crate::b64::decode(s)
            .ok_or_else(|| Error::Config("malformed admin public key".into()))?;
        AdminPublicKey::from_bytes(&b).map_err(Error::Config)
    }
}

impl Serialize for AdminPublicKey {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_base64())
    }
}

impl<'de> Deserialize<'de> for AdminPublicKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<AdminPublicKey, D::Error> {
        let s = String::deserialize(d)?;
        AdminPublicKey::from_base64(&s).map_err(serde::de::Error::custom)
    }
}

enum IdentitySecret {
    X25519([u8; 32]),
    X448([u8; 56]),
    MlKem768 {
        seed: [u8; 64],
        expanded: Arc<MlKem768PrivateKey>,
    },
    MlKem1024 {
        seed: [u8; 64],
        expanded: Arc<MlKem1024PrivateKey>,
    },
}

impl Drop for IdentitySecret {
    fn drop(&mut self) {
        match self {
            IdentitySecret::X25519(b) => zeroize_array(b),
            IdentitySecret::X448(b) => zeroize_array(b),
            IdentitySecret::MlKem768 { seed, .. } => zeroize_array(seed),
            IdentitySecret::MlKem1024 { seed, .. } => zeroize_array(seed),
        }
    }
}

impl Clone for IdentitySecret {
    fn clone(&self) -> Self {
        match self {
            IdentitySecret::X25519(b) => IdentitySecret::X25519(*b),
            IdentitySecret::X448(b) => IdentitySecret::X448(*b),
            IdentitySecret::MlKem768 { seed, expanded } => IdentitySecret::MlKem768 {
                seed: *seed,
                expanded: expanded.clone(),
            },
            IdentitySecret::MlKem1024 { seed, expanded } => IdentitySecret::MlKem1024 {
                seed: *seed,
                expanded: expanded.clone(),
            },
        }
    }
}

/// An identity's (a client's, a service's, or a relay's) key pair for a [`Suite`]
#[derive(Clone)]
pub struct Identity {
    secret: IdentitySecret,
    pub public: PublicKey,
    pub id: KeyId,
}

impl Identity {
    /// A new key of `suite`, derived from a 32-byte random seed
    pub fn generate(suite: Suite, seed: [u8; 32]) -> Identity {
        let mut rng = Random::new(seed);
        let raw = rng.vec(suite.identity_seed_len());
        let out = Identity::from_seed(suite, &raw).expect("valid generated seed");
        let mut raw = raw;
        zeroize_bytes(&mut raw);
        out
    }

    /// Convenience for the default X25519 suite
    pub fn from_private(private: [u8; 32]) -> Identity {
        Identity::from_seed(Suite::Classic25519, &private).expect("32 bytes is a valid X25519 key")
    }

    /// From the exact raw seed bytes of `suite` (32, 56, or 64 bytes)
    pub fn from_seed(suite: Suite, seed: &[u8]) -> Result<Identity> {
        let (secret, public) = match suite {
            Suite::Classic25519 => {
                let s: [u8; 32] = seed.try_into().map_err(|_| {
                    Error::Config(format!("an X25519 private key is 32 bytes, not {}", seed.len()))
                })?;
                let pk = SoftwareX25519PrivateKey::from_bytes(s).public_key();
                (IdentitySecret::X25519(s), PublicKey::X25519(*pk.as_bytes()))
            }
            Suite::Classic448 => {
                let s: [u8; 56] = seed.try_into().map_err(|_| {
                    Error::Config(format!("an X448 private key is 56 bytes, not {}", seed.len()))
                })?;
                let pk = SoftwareX448PrivateKey::from_bytes(s).public_key();
                (IdentitySecret::X448(s), PublicKey::X448(*pk.as_bytes()))
            }
            Suite::Pq768 => {
                let s: [u8; 64] = seed.try_into().map_err(|_| {
                    Error::Config(format!(
                        "an ML-KEM-768 seed is 64 bytes, not {}",
                        seed.len()
                    ))
                })?;
                let sk = MlKem768PrivateKey::from_seed(&s)
                    .map_err(|e| Error::Config(format!("ML-KEM-768 key: {e}")))?;
                let pk = PublicKey::MlKem768(Box::new(*sk.public_key().to_bytes()));
                (
                    IdentitySecret::MlKem768 {
                        seed: s,
                        expanded: Arc::new(sk),
                    },
                    pk,
                )
            }
            Suite::Pq1024 => {
                let s: [u8; 64] = seed.try_into().map_err(|_| {
                    Error::Config(format!(
                        "an ML-KEM-1024 seed is 64 bytes, not {}",
                        seed.len()
                    ))
                })?;
                let sk = MlKem1024PrivateKey::from_seed(&s)
                    .map_err(|e| Error::Config(format!("ML-KEM-1024 key: {e}")))?;
                let pk = PublicKey::MlKem1024(Box::new(*sk.public_key().to_bytes()));
                (
                    IdentitySecret::MlKem1024 {
                        seed: s,
                        expanded: Arc::new(sk),
                    },
                    pk,
                )
            }
        };
        let id = public.id();
        Ok(Identity { secret, public, id })
    }

    pub fn suite(&self) -> Suite {
        self.public.suite()
    }

    pub fn id(&self) -> KeyId {
        self.id
    }

    /// Tagged secret bytes (`[suite_code || seed]`) for private key files
    pub fn to_secret_bytes(&self) -> Vec<u8> {
        let raw = self.seed_bytes();
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(self.suite().code());
        out.extend_from_slice(raw);
        out
    }

    /// Parse from `[suite_code || seed]` (or bare 32-byte X25519 key)
    pub fn from_secret_bytes(b: &[u8]) -> Result<Identity> {
        if b.len() == 32 {
            return Identity::from_seed(Suite::Classic25519, b);
        }
        let (&code, raw) = b
            .split_first()
            .ok_or_else(|| Error::Config("empty identity key".into()))?;
        let suite =
            Suite::from_code(code).ok_or_else(|| Error::Config(format!("unknown suite {code}")))?;
        Identity::from_seed(suite, raw)
    }

    pub fn seed_bytes(&self) -> &[u8] {
        match &self.secret {
            IdentitySecret::X25519(b) => b,
            IdentitySecret::X448(b) => b,
            IdentitySecret::MlKem768 { seed, .. } => seed,
            IdentitySecret::MlKem1024 { seed, .. } => seed,
        }
    }

    pub(crate) fn x25519_key(&self) -> Option<SoftwareX25519PrivateKey> {
        match &self.secret {
            IdentitySecret::X25519(b) => Some(SoftwareX25519PrivateKey::from_bytes(*b)),
            _ => None,
        }
    }

    pub(crate) fn x448_key(&self) -> Option<SoftwareX448PrivateKey> {
        match &self.secret {
            IdentitySecret::X448(b) => Some(SoftwareX448PrivateKey::from_bytes(*b)),
            _ => None,
        }
    }

    pub(crate) fn mlkem768_key(&self) -> Option<MlKem768PrivateKey> {
        match &self.secret {
            IdentitySecret::MlKem768 { expanded, .. } => Some(expanded.duplicate()),
            _ => None,
        }
    }

    pub(crate) fn mlkem1024_key(&self) -> Option<MlKem1024PrivateKey> {
        match &self.secret {
            IdentitySecret::MlKem1024 { expanded, .. } => Some(expanded.duplicate()),
            _ => None,
        }
    }
}

enum AdminSecret {
    Ed25519 {
        seed: [u8; 32],
        key: SoftwareEd25519PrivateKey,
    },
    Ed448(Ed448PrivateKey),
    MlDsa65 {
        seed: [u8; 32],
        key: MlDsa65PrivateKey,
    },
    MlDsa87 {
        seed: [u8; 32],
        key: MlDsa87PrivateKey,
    },
}

impl Drop for AdminSecret {
    fn drop(&mut self) {
        match self {
            AdminSecret::Ed25519 { seed, .. } => zeroize_array(seed),
            AdminSecret::Ed448(_) => {}
            AdminSecret::MlDsa65 { seed, .. } => zeroize_array(seed),
            AdminSecret::MlDsa87 { seed, .. } => zeroize_array(seed),
        }
    }
}

/// An admin's signing key pair for a [`Suite`]
pub struct AdminKey {
    secret: AdminSecret,
    pub public: AdminPublicKey,
    pub id: AdminId,
}

impl AdminKey {
    /// A new admin key of `suite`, derived from a 32-byte random seed
    pub fn generate(suite: Suite, seed: [u8; 32]) -> AdminKey {
        let mut rng = Random::new(seed);
        let mut raw = rng.vec(suite.admin_seed_len());
        let out = AdminKey::from_seed_bytes(suite, &raw).expect("valid generated admin seed");
        zeroize_bytes(&mut raw);
        out
    }

    /// Convenience for the default Ed25519 suite
    pub fn from_seed(seed: [u8; 32]) -> AdminKey {
        AdminKey::from_seed_bytes(Suite::Classic25519, &seed).expect("32 bytes is Ed25519")
    }

    /// From the exact raw seed bytes of `suite` (32 or 57 bytes)
    pub fn from_seed_bytes(suite: Suite, seed: &[u8]) -> Result<AdminKey> {
        let (secret, public) = match suite {
            Suite::Classic25519 => {
                let s: [u8; 32] = seed.try_into().map_err(|_| {
                    Error::Config(format!("an Ed25519 seed is 32 bytes, not {}", seed.len()))
                })?;
                let key = SoftwareEd25519PrivateKey::from_seed(s);
                let pk = AdminPublicKey::Ed25519(*key.public_key().as_bytes());
                (AdminSecret::Ed25519 { seed: s, key }, pk)
            }
            Suite::Classic448 => {
                let s: [u8; 57] = seed.try_into().map_err(|_| {
                    Error::Config(format!("an Ed448 seed is 57 bytes, not {}", seed.len()))
                })?;
                let key = Ed448PrivateKey::from_seed(s);
                let pk = AdminPublicKey::Ed448(*key.public_key().as_bytes());
                (AdminSecret::Ed448(key), pk)
            }
            Suite::Pq768 => {
                let s: [u8; 32] = seed.try_into().map_err(|_| {
                    Error::Config(format!("an ML-DSA-65 seed is 32 bytes, not {}", seed.len()))
                })?;
                let key = MlDsa65PrivateKey::from_seed(&s)
                    .map_err(|e| Error::Config(format!("ML-DSA-65 key: {e}")))?;
                let pk = AdminPublicKey::MlDsa65(Box::new(*key.public_key().as_bytes()));
                (AdminSecret::MlDsa65 { seed: s, key }, pk)
            }
            Suite::Pq1024 => {
                let s: [u8; 32] = seed.try_into().map_err(|_| {
                    Error::Config(format!("an ML-DSA-87 seed is 32 bytes, not {}", seed.len()))
                })?;
                let key = MlDsa87PrivateKey::from_seed(&s)
                    .map_err(|e| Error::Config(format!("ML-DSA-87 key: {e}")))?;
                let pk = AdminPublicKey::MlDsa87(Box::new(*key.public_key().as_bytes()));
                (AdminSecret::MlDsa87 { seed: s, key }, pk)
            }
        };
        let id = public.id();
        Ok(AdminKey { secret, public, id })
    }

    pub fn suite(&self) -> Suite {
        self.public.suite()
    }

    pub fn id(&self) -> AdminId {
        self.id
    }

    /// The collective this key founds (whose id is its [`AdminId`])
    pub fn collective(&self) -> CollectiveId {
        CollectiveId(self.id.0)
    }

    /// Signs `msg` deterministically (for ML-DSA, derives a per-message hedged
    /// 32-byte nonce via keyed BLAKE2b over `(seed, msg)`)
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sign_with_hedge(msg, None)
    }

    /// Signs `msg`, mixing optional fresh entropy `extra` into ML-DSA's hedge
    pub fn sign_with_hedge(&self, msg: &[u8], extra: Option<[u8; 32]>) -> Vec<u8> {
        match &self.secret {
            AdminSecret::Ed25519 { key, .. } => key.sign(msg).as_bytes().to_vec(),
            AdminSecret::Ed448(key) => key.sign(msg).to_vec(),
            AdminSecret::MlDsa65 { seed, key } => {
                let mut rnd = mldsa_hedge(seed, msg, extra);
                let signer = MlDsaSigner::new(Given::new(rnd));
                zeroize_array(&mut rnd);
                SigningProvider::<MlDsa65<CollectiveDsaCtx>>::sign(&signer, key, msg)
                    .expect("ML-DSA-65 sign")
                    .as_bytes()
                    .to_vec()
            }
            AdminSecret::MlDsa87 { seed, key } => {
                let mut rnd = mldsa_hedge(seed, msg, extra);
                let signer = MlDsaSigner::new(Given::new(rnd));
                zeroize_array(&mut rnd);
                SigningProvider::<MlDsa87<CollectiveDsaCtx>>::sign(&signer, key, msg)
                    .expect("ML-DSA-87 sign")
                    .as_bytes()
                    .to_vec()
            }
        }
    }

    pub fn seed_bytes(&self) -> &[u8] {
        match &self.secret {
            AdminSecret::Ed25519 { seed, .. } => seed,
            AdminSecret::Ed448(key) => key.seed(),
            AdminSecret::MlDsa65 { seed, .. } => seed,
            AdminSecret::MlDsa87 { seed, .. } => seed,
        }
    }

    /// Tagged secret bytes (`[suite_code || seed]`) for private key files
    pub fn to_secret_bytes(&self) -> Vec<u8> {
        let raw = self.seed_bytes();
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(self.suite().code());
        out.extend_from_slice(raw);
        out
    }

    /// Parse from `[suite_code || seed]` (or bare 32-byte Ed25519 seed)
    pub fn from_secret_bytes(b: &[u8]) -> Result<AdminKey> {
        if b.len() == 32 {
            return AdminKey::from_seed_bytes(Suite::Classic25519, b);
        }
        let (&code, raw) = b
            .split_first()
            .ok_or_else(|| Error::Config("empty admin key".into()))?;
        let suite =
            Suite::from_code(code).ok_or_else(|| Error::Config(format!("unknown suite {code}")))?;
        AdminKey::from_seed_bytes(suite, raw)
    }
}

fn mldsa_hedge(seed: &[u8; 32], msg: &[u8], extra: Option<[u8; 32]>) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut h = Blake2b::new_keyed(32, seed).update(MLDSA_HEDGE_CONTEXT);
    if let Some(e) = extra {
        h = h.update(&e);
    }
    h.update(msg).finalize_at(&mut out);
    out
}

/// 1 to 63 of `a-z 0-9 - _ .`, starting with a letter or a digit
pub fn valid_name(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_suites_keys_and_sigs() {
        for suite in Suite::ALL {
            let id = Identity::generate(suite, crate::random::os());
            assert_eq!(id.suite(), suite);
            assert_eq!(id.public.as_bytes().len(), suite.identity_pub_len());
            let id_back = Identity::from_secret_bytes(&id.to_secret_bytes()).unwrap();
            assert_eq!(id_back.public, id.public);
            assert_eq!(id_back.id, id.id);

            let pk_back = PublicKey::from_bytes(&id.public.to_bytes()).unwrap();
            assert_eq!(pk_back, id.public);
            assert_eq!(pk_back.id(), id.id);

            // KeyId text representation is always 62 chars (52 base32 + 10 dashes)
            let s = id.id.to_string();
            assert_eq!(s.len(), 62);
            assert_eq!(s.parse::<KeyId>().unwrap(), id.id);
            assert_eq!(
                s.replace('-', "").to_uppercase().parse::<KeyId>().unwrap(),
                id.id
            );

            let admin = AdminKey::generate(suite, crate::random::os());
            assert_eq!(admin.suite(), suite);
            assert_eq!(admin.public.as_bytes().len(), suite.admin_pub_len());
            let admin_back = AdminKey::from_secret_bytes(&admin.to_secret_bytes()).unwrap();
            assert_eq!(admin_back.public, admin.public);
            assert_eq!(admin_back.id, admin.id);

            let sig = admin.sign(b"hello collective");
            assert_eq!(sig.len(), suite.sig_len());
            assert!(admin.public.verify(b"hello collective", &sig));
            assert!(!admin.public.verify(b"hello collectiva", &sig));
            let apk_back = AdminPublicKey::from_base64(&admin.public.to_base64()).unwrap();
            assert_eq!(apk_back, admin.public);
            assert_eq!(admin.collective().founder(), admin.id);
        }

        // Low-order X25519 and X448 keys rejected
        let mut zero25519 = vec![Suite::Classic25519.code()];
        zero25519.extend_from_slice(&[0; 32]);
        assert!(PublicKey::from_bytes(&zero25519).is_err());

        let mut zero448 = vec![Suite::Classic448.code()];
        zero448.extend_from_slice(&[0; 56]);
        assert!(PublicKey::from_bytes(&zero448).is_err());
    }

    #[test]
    fn names() {
        assert!(valid_name("box-a"));
        assert!(valid_name("a.b_c9"));
        assert!(!valid_name("Box"));
        assert!(!valid_name("-a"));
        assert!(!valid_name(""));
        assert!(!valid_name(&"a".repeat(64)));
    }
}
