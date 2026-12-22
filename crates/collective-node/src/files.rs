//! Keys and memberships in files, for an application that keeps them so:
//! written atomically and readable only by the user (see [`fsec`](crate::fsec)).
//! Keys are written as grouped base32, memberships as JSON.

use std::path::Path;

use collective::b32;
use collective::{AdminKey, Error, Identity, Membership, Result};
use hiss::zeroize::zeroize_bytes;

use crate::fsec;

fn load_secret_bytes(path: &Path, what: &str) -> Result<Vec<u8>> {
    let shown = path.display();
    let mut data = fsec::read_private(path)
        .map_err(Error::Config)?
        .ok_or_else(|| Error::Config(format!("no {what} at {shown}")))?;
    let text = String::from_utf8_lossy(&data);
    let bytes = b32::decode(text.trim_end())
        .ok_or_else(|| Error::Config(format!("{shown}: not a key (base32 expected)")));
    zeroize_bytes(&mut data);
    bytes
}

fn save_secret_bytes(path: &Path, secret: &[u8], force: bool) -> Result<()> {
    let mut text = format!("{}\n", b32::grouped(secret));
    let res = fsec::write_private(path, text.as_bytes(), force).map_err(Error::Config);
    // SAFETY: wiping UTF-8 String bytes before immediate drop
    zeroize_bytes(unsafe { text.as_bytes_mut() });
    res
}

pub fn load_identity(path: &Path) -> Result<Identity> {
    let mut bytes = load_secret_bytes(path, "identity key")?;
    let res = Identity::from_secret_bytes(&bytes);
    zeroize_bytes(&mut bytes);
    res
}

/// An existing key is kept unless `force`
pub fn save_identity(id: &Identity, path: &Path, force: bool) -> Result<()> {
    let mut secret = id.to_secret_bytes();
    let res = save_secret_bytes(path, &secret, force);
    zeroize_bytes(&mut secret);
    res
}

pub fn load_admin_key(path: &Path) -> Result<AdminKey> {
    let mut bytes = load_secret_bytes(path, "admin key")?;
    let res = AdminKey::from_secret_bytes(&bytes);
    zeroize_bytes(&mut bytes);
    res
}

/// An existing key is kept unless `force`
pub fn save_admin_key(key: &AdminKey, path: &Path, force: bool) -> Result<()> {
    let mut secret = key.to_secret_bytes();
    let res = save_secret_bytes(path, &secret, force);
    zeroize_bytes(&mut secret);
    res
}

/// Loads a 32-byte master seed (e.g. for a multi-suite relay)
pub fn load_seed(path: &Path) -> Result<[u8; 32]> {
    let shown = path.display();
    let mut bytes = load_secret_bytes(path, "key seed")?;
    let res: Result<[u8; 32]> = bytes.clone().try_into().map_err(|b: Vec<u8>| {
        Error::Config(format!("{shown}: a seed is 32 bytes, not {}", b.len()))
    });
    zeroize_bytes(&mut bytes);
    res
}

/// Saves a 32-byte master seed
pub fn save_seed(seed: &[u8; 32], path: &Path, force: bool) -> Result<()> {
    save_secret_bytes(path, seed, force)
}

pub fn load_membership(path: &Path) -> Result<Membership> {
    let data = fsec::read_private(path)
        .map_err(Error::Config)?
        .ok_or_else(|| Error::Config(format!("not a member: no {}", path.display())))?;
    serde_json::from_slice(&data).map_err(|e| Error::Config(format!("{}: {e}", path.display())))
}

pub fn save_membership(m: &Membership, path: &Path) -> Result<()> {
    let mut text = serde_json::to_string_pretty(m).unwrap();
    text.push('\n');
    fsec::write_private(path, text.as_bytes(), true).map_err(Error::Config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::random;
    use collective::Suite;

    #[test]
    fn saved_keys() {
        let dir = std::env::temp_dir().join(format!("collective-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for suite in Suite::ALL {
            let key = dir.join(format!("key-{suite}"));
            let admin_key = dir.join(format!("admin-{suite}.key"));
            let id = Identity::generate(suite, random());
            save_identity(&id, &key, false).unwrap();
            assert!(save_identity(&id, &key, false).is_err());
            let loaded = load_identity(&key).unwrap();
            assert_eq!(loaded.public, id.public);
            assert_eq!(loaded.id, id.id);

            let admin = AdminKey::generate(suite, random());
            save_admin_key(&admin, &admin_key, false).unwrap();
            let aloaded = load_admin_key(&admin_key).unwrap();
            assert_eq!(aloaded.public, admin.public);
            assert_eq!(aloaded.id, admin.id);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
