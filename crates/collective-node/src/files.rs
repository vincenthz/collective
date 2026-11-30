//! Keys and memberships in files, for an application that keeps them so:
//! written atomically and readable only by the user (see [`fsec`](crate::fsec)).
//! Keys are written as grouped base32, memberships as JSON.

use std::path::Path;

use collective::b32;
use collective::{AdminKey, Error, Identity, Membership, Result};

use crate::fsec;

fn load_secret(path: &Path, what: &str) -> Result<[u8; 32]> {
    let shown = path.display();
    let data = fsec::read_private(path)
        .map_err(Error::Config)?
        .ok_or_else(|| Error::Config(format!("no {what} at {shown}")))?;
    let text = String::from_utf8_lossy(&data);
    let bytes = b32::decode(text.trim_end())
        .ok_or_else(|| Error::Config(format!("{shown}: not a key (base32 expected)")))?;
    bytes
        .try_into()
        .map_err(|b: Vec<u8>| Error::Config(format!("{shown}: a key is 32 bytes, not {}", b.len())))
}

fn save_secret(path: &Path, secret: &[u8; 32], force: bool) -> Result<()> {
    let text = format!("{}\n", b32::grouped(secret));
    fsec::write_private(path, text.as_bytes(), force).map_err(Error::Config)
}

pub fn load_identity(path: &Path) -> Result<Identity> {
    Ok(Identity::from_private(load_secret(path, "identity key")?))
}

/// An existing key is kept unless `force`
pub fn save_identity(id: &Identity, path: &Path, force: bool) -> Result<()> {
    save_secret(path, id.private(), force)
}

pub fn load_admin_key(path: &Path) -> Result<AdminKey> {
    Ok(AdminKey::from_seed(load_secret(path, "admin key")?))
}

/// An existing key is kept unless `force`
pub fn save_admin_key(key: &AdminKey, path: &Path, force: bool) -> Result<()> {
    save_secret(path, key.seed(), force)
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

    #[test]
    fn saved_keys() {
        let dir = std::env::temp_dir().join(format!("collective-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (key, admin_key) = (dir.join("key"), dir.join("admin.key"));
        let id = Identity::generate(random());
        save_identity(&id, &key, false).unwrap();
        assert!(save_identity(&id, &key, false).is_err());
        assert_eq!(load_identity(&key).unwrap().public, id.public);
        let admin = AdminKey::generate(random());
        save_admin_key(&admin, &admin_key, false).unwrap();
        assert_eq!(load_admin_key(&admin_key).unwrap().public, admin.public);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
