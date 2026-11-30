//! Keys: an identity's (X25519, its Noise static key), the admins'
//! (Ed25519; the first admin's public key is the collective id), and their
//! files.

use std::fmt;
use std::str::FromStr;

use hiss::curve::ed25519::{Ed25519PublicKey, Ed25519Signature, SoftwareEd25519PrivateKey};
use hiss::curve::x25519::{SoftwareX25519PrivateKey, X25519PublicKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Error, Result};

/// An identity's (a client's, a service's, the relay's) X25519 public key,
/// written in grouped base32 ([`crate::b32`])
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    /// Refuses all but 32 bytes, and the low-order points (their DH is fixed)
    pub fn from_bytes(b: &[u8]) -> std::result::Result<PublicKey, String> {
        let key: [u8; 32] = b
            .try_into()
            .map_err(|_| format!("a key is 32 bytes, not {}", b.len()))?;
        let point = X25519PublicKey::from_bytes(&key).map_err(|e| e.to_string())?;
        if SoftwareX25519PrivateKey::from_bytes([1; 32])
            .dh(&point)
            .as_bytes()
            == &[0; 32]
        {
            return Err("not a usable key (a low-order point)".into());
        }
        Ok(PublicKey(key))
    }

    /// The first characters, for messages
    pub fn short(&self) -> String {
        crate::b32::encode(&self.0)[..8].to_string()
    }
}

/// The id of a collective: the Ed25519 public key of its first admin
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CollectiveId(pub [u8; 32]);

impl CollectiveId {
    /// Its first admin
    pub fn founder(&self) -> AdminId {
        AdminId(self.0)
    }

    /// The first characters, for messages
    pub fn short(&self) -> String {
        crate::b32::encode(&self.0)[..8].to_string()
    }
}

/// An admin's Ed25519 public key
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AdminId(pub [u8; 32]);

impl AdminId {
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> bool {
        let Ok(k) = Ed25519PublicKey::from_bytes(&self.0) else {
            return false;
        };
        let Ok(s) = Ed25519Signature::try_from_bytes(sig) else {
            return false;
        };
        k.verify(s, msg)
    }

    /// The first characters, for messages
    pub fn short(&self) -> String {
        crate::b32::encode(&self.0)[..8].to_string()
    }
}

macro_rules! text_key {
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
                let b = crate::b32::decode(s.trim())
                    .ok_or_else(|| Error::Config(format!("invalid {} '{s}': not base32", $what)))?;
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

impl PublicKey {
    fn from_slice(b: &[u8]) -> std::result::Result<PublicKey, String> {
        PublicKey::from_bytes(b)
    }
}

fn ed25519_from_slice(b: &[u8]) -> std::result::Result<[u8; 32], String> {
    let k: [u8; 32] = b
        .try_into()
        .map_err(|_| format!("a key is 32 bytes, not {}", b.len()))?;
    Ed25519PublicKey::from_bytes(&k).map_err(|e| e.to_string())?;
    Ok(k)
}

impl CollectiveId {
    fn from_slice(b: &[u8]) -> std::result::Result<CollectiveId, String> {
        ed25519_from_slice(b).map(CollectiveId)
    }
}

impl AdminId {
    fn from_slice(b: &[u8]) -> std::result::Result<AdminId, String> {
        ed25519_from_slice(b).map(AdminId)
    }
}

text_key!(PublicKey, "key");
text_key!(CollectiveId, "collective id");
text_key!(AdminId, "admin key");

/// An identity's (a client's, a service's, the relay's) key pair
#[derive(Clone)]
pub struct Identity {
    private: [u8; 32],
    pub public: PublicKey,
}

impl Identity {
    /// A new key, from 32 random bytes
    pub fn generate(random: [u8; 32]) -> Identity {
        Identity::from_private(random)
    }

    pub fn from_private(private: [u8; 32]) -> Identity {
        let public = SoftwareX25519PrivateKey::from_bytes(private).public_key();
        Identity {
            private,
            public: PublicKey(*public.as_bytes()),
        }
    }

    pub fn private(&self) -> &[u8; 32] {
        &self.private
    }

    pub(crate) fn noise_key(&self) -> SoftwareX25519PrivateKey {
        SoftwareX25519PrivateKey::from_bytes(self.private)
    }

}

/// An admin's Ed25519 key pair
pub struct AdminKey {
    key: SoftwareEd25519PrivateKey,
    pub public: AdminId,
}

impl AdminKey {
    /// A new key, from 32 random bytes
    pub fn generate(random: [u8; 32]) -> AdminKey {
        AdminKey::from_seed(random)
    }

    pub fn from_seed(seed: [u8; 32]) -> AdminKey {
        let key = SoftwareEd25519PrivateKey::from_seed(seed);
        let public = AdminId(*key.public_key().as_bytes());
        AdminKey { key, public }
    }

    /// The collective this key founds (whose id it is)
    pub fn collective(&self) -> CollectiveId {
        CollectiveId(self.public.0)
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        *self.key.sign(msg).as_bytes()
    }

    /// The private key's seed, to keep it
    pub fn seed(&self) -> &[u8; 32] {
        self.key.seed()
    }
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
    fn keys_text() {
        let id = Identity::generate(crate::random::os());
        let s = id.public.to_string();
        // 52 characters in groups of 5
        assert_eq!(s.len(), 62);
        assert_eq!(s.matches('-').count(), 10);
        assert_eq!(s.parse::<PublicKey>().unwrap(), id.public);
        // typed back without the groups, in capitals
        assert_eq!(s.replace('-', "").to_uppercase().parse::<PublicKey>().unwrap(), id.public);
        assert_eq!(id.public.short(), format!("{}{}", &s[..5], &s[6..9]));
        assert!("abc".parse::<PublicKey>().is_err());
        assert!(PublicKey::from_bytes(&[0; 32]).is_err());

        let admin = AdminKey::generate(crate::random::os());
        let sig = admin.sign(b"hello");
        assert!(admin.public.verify(b"hello", &sig));
        assert!(!admin.public.verify(b"hellp", &sig));
        assert_eq!(
            admin.collective().to_string().parse::<CollectiveId>().unwrap(),
            admin.collective()
        );
        assert_eq!(admin.collective().founder(), admin.public);
        assert_eq!(admin.public.to_string().parse::<AdminId>().unwrap(), admin.public);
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
