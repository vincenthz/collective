//! Files only we may read: keys, the membership, the relay's state. They
//! must be ours, not links, and not accessible by others; new ones are
//! written to a temporary name and renamed.
//!
//! Unix: new files are 0600 in a 0700 directory, and a file is refused if
//! its group or others have any bit. Windows: new files and directories
//! get a protected ACL granting only us (and SYSTEM); a file is refused if
//! it lets anyone else (but SYSTEM and the Administrators) read or change
//! it.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

/// A private file: ours, not a link, accessible by nobody else. `None`
/// when it isn't there.
pub fn read_private(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let shown = path.display();
    let mut file = match sys::open_nofollow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) if sys::is_link_error(&e) => {
            return Err(format!("{shown} is a symbolic link: refused"));
        }
        Err(e) => return Err(format!("{shown}: {e}")),
    };
    let m = file.metadata().map_err(|e| format!("{shown}: {e}"))?;
    if sys::is_link(&m) {
        return Err(format!("{shown} is a symbolic link: refused"));
    }
    if !m.is_file() {
        return Err(format!("{shown} is not a file"));
    }
    sys::check_private(&file, &m, path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|e| format!("{shown}: {e}"))?;
    Ok(Some(data))
}

/// Written atomically (a temporary file renamed), private, its directory
/// made private if it has to be created. An existing file is kept unless
/// `replace`.
pub fn write_private(path: &Path, data: &[u8], replace: bool) -> Result<(), String> {
    let shown = path.display();
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        sys::create_dirs(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    if !replace && fs::symlink_metadata(path).is_ok() {
        return Err(format!("{shown} exists: give --force to replace it"));
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f: File = sys::create_new(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let written = f.write_all(data).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = written.and_then(|_| fs::rename(&tmp, path)) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{shown}: {e}"));
    }
    Ok(())
}

#[cfg(unix)]
mod sys {
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::Path;

    pub fn open_nofollow(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }

    pub fn is_link_error(e: &io::Error) -> bool {
        e.raw_os_error() == Some(libc::ELOOP)
    }

    pub fn is_link(_: &Metadata) -> bool {
        // O_NOFOLLOW refused it already
        false
    }

    pub fn check_private(_: &File, m: &Metadata, path: &Path) -> Result<(), String> {
        let shown = path.display();
        // SAFETY: geteuid has no preconditions and cannot fail
        if m.uid() != unsafe { libc::geteuid() } {
            return Err(format!("{shown} is not owned by you: refused"));
        }
        if m.mode() & 0o077 != 0 {
            return Err(format!(
                "{shown} is accessible by others: chmod 600 {shown}"
            ));
        }
        Ok(())
    }

    pub fn create_dirs(dir: &Path) -> io::Result<()> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }

    pub fn create_new(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
}

#[cfg(windows)]
mod sys {
    use std::ffi::OsStr;
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_SUCCESS, GENERIC_WRITE, HANDLE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
        GetSecurityDescriptorDacl, GetTokenInformation, INHERIT_ONLY_ACE, IsWellKnownSid,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
        WinCreatorOwnerRightsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL, WRITE_DAC,
    };
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Rights that make a file not private: reading or writing its data,
    /// changing its ACL or owner, and the generic rights that include them
    const SENSITIVE: u32 = 0x1 // FILE_READ_DATA
        | 0x2 // FILE_WRITE_DATA
        | 0x4 // FILE_APPEND_DATA
        | WRITE_DAC
        | 0x8_0000 // WRITE_OWNER
        | 0x1000_0000 // GENERIC_ALL
        | GENERIC_WRITE
        | 0x8000_0000; // GENERIC_READ

    pub fn open_nofollow(path: &Path) -> io::Result<File> {
        // a link is opened itself, not followed: is_link sees it
        OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    pub fn is_link_error(_: &io::Error) -> bool {
        false
    }

    pub fn is_link(m: &Metadata) -> bool {
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }

    /// The SID of the user we run as: TOKEN_USER and the SID after it
    struct User(Vec<u64>);

    impl User {
        fn current() -> io::Result<User> {
            let mut token: HANDLE = null_mut();
            // SAFETY: the pseudo-handle of our process, an out pointer
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut len = 0u32;
            // SAFETY: asks for the size only
            unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len) };
            let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
            // SAFETY: a buffer of at least `len` bytes, 8-aligned
            let ok = unsafe {
                GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len)
            };
            let err = io::Error::last_os_error();
            // SAFETY: the token opened above, closed once
            unsafe { CloseHandle(token) };
            if ok == 0 {
                return Err(err);
            }
            Ok(User(buf))
        }

        fn sid(&self) -> PSID {
            // SAFETY: GetTokenInformation filled a TOKEN_USER at the start
            unsafe { (*(self.0.as_ptr() as *const TOKEN_USER)).User.Sid }
        }

        fn sid_string(&self) -> io::Result<String> {
            let mut s = null_mut();
            // SAFETY: a valid SID; `s` is allocated by the call, freed below
            if unsafe { ConvertSidToStringSidW(self.sid(), &mut s) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut n = 0;
            // SAFETY: a NUL-terminated string
            while unsafe { *s.add(n) } != 0 {
                n += 1;
            }
            // SAFETY: `n` characters before the NUL
            let out = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(s, n) });
            // SAFETY: allocated by ConvertSidToStringSidW
            unsafe { LocalFree(s.cast()) };
            Ok(out)
        }

        /// Us, SYSTEM, the Administrators: who may have access
        fn trusts(&self, sid: PSID) -> bool {
            // SAFETY: valid SIDs
            unsafe {
                EqualSid(sid, self.sid()) != 0
                    || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
            }
        }
    }

    pub fn check_private(file: &File, _: &Metadata, path: &Path) -> Result<(), String> {
        let shown = path.display();
        let user = User::current().map_err(|e| format!("{shown}: who are we? {e}"))?;
        let (mut owner, mut dacl, mut sd): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) =
            (null_mut(), null_mut(), null_mut());
        // SAFETY: an open handle (with READ_CONTROL, in GENERIC_READ); out
        // pointers into `sd`, freed below
        let r = unsafe {
            GetSecurityInfo(
                file.as_raw_handle() as HANDLE,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        if r != ERROR_SUCCESS {
            return Err(format!(
                "{shown}: reading its ACL: {}",
                io::Error::from_raw_os_error(r as i32)
            ));
        }
        // SAFETY: `owner` and `dacl` point into `sd`, alive until LocalFree
        let verdict = unsafe { judge(&user, owner, dacl) };
        // SAFETY: allocated by GetSecurityInfo
        unsafe { LocalFree(sd) };
        match verdict {
            Ok(()) => Ok(()),
            Err(Judged::NotOurs) => Err(format!("{shown} is not owned by you: refused")),
            Err(Judged::Open) => Err(format!(
                "{shown} is accessible by others: icacls \"{shown}\" /inheritance:r /grant:r \"%USERNAME%:F\""
            )),
        }
    }

    enum Judged {
        NotOurs,
        Open,
    }

    /// # Safety
    /// `owner` a valid SID, `dacl` null or a valid ACL
    unsafe fn judge(user: &User, owner: PSID, dacl: *mut ACL) -> Result<(), Judged> {
        if owner.is_null() || !user.trusts(owner) {
            return Err(Judged::NotOurs);
        }
        // no DACL: everyone may do anything
        if dacl.is_null() {
            return Err(Judged::Open);
        }
        // SAFETY: the caller's promise
        let count = unsafe { (*dacl).AceCount };
        for i in 0..count as u32 {
            let mut ace = null_mut();
            // SAFETY: an index below AceCount
            if unsafe { GetAce(dacl, i, &mut ace) } == 0 {
                return Err(Judged::Open);
            }
            // SAFETY: every ACE starts with its header
            let h = unsafe { &*(ace as *const ACE_HEADER) };
            if h.AceFlags as u32 & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            match h.AceType as u32 {
                // these two are laid out the same: header, mask, SID
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                    // SAFETY: an ACE of this type
                    let a = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
                    let sid = &a.SidStart as *const u32 as PSID;
                    let owner_rights =
                        // SAFETY: the SID that starts at SidStart
                        unsafe { IsWellKnownSid(sid, WinCreatorOwnerRightsSid) } != 0;
                    if a.Mask & SENSITIVE != 0 && !owner_rights && !user.trusts(sid) {
                        return Err(Judged::Open);
                    }
                }
                // the object ACEs (Active Directory): not on a private file
                5 | 11 => return Err(Judged::Open),
                // denies, audits
                _ => {}
            }
        }
        Ok(())
    }

    /// Only us and SYSTEM, not inherited from the parent; `inherit`: for
    /// a directory, passed to what's created in it
    fn private_acl(inherit: bool) -> io::Result<(PSECURITY_DESCRIPTOR, *mut ACL)> {
        let sid = User::current()?.sid_string()?;
        let flags = if inherit { "OICI" } else { "" };
        let sddl = format!("D:P(A;{flags};FA;;;{sid})(A;{flags};FA;;;SY)");
        let sddl = wide(OsStr::new(&sddl));
        let mut sd = null_mut();
        // SAFETY: a NUL-terminated string; `sd` is allocated by the call
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
        // SAFETY: the descriptor made above
        if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } == 0
            || present == 0
        {
            let e = io::Error::last_os_error();
            // SAFETY: allocated by the conversion
            unsafe { LocalFree(sd) };
            return Err(e);
        }
        Ok((sd, dacl))
    }

    const SET_DACL: u32 = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;

    /// Like `mkdir -p -m 700`: each directory created gets the private ACL
    pub fn create_dirs(dir: &Path) -> io::Result<()> {
        let missing: Vec<&Path> = dir
            .ancestors()
            .take_while(|d| !d.as_os_str().is_empty() && fs::symlink_metadata(d).is_err())
            .collect();
        fs::create_dir_all(dir)?;
        if missing.is_empty() {
            return Ok(());
        }
        let (sd, dacl) = private_acl(true)?;
        let mut result = Ok(());
        for d in missing.iter().rev() {
            let name = wide(d.as_os_str());
            // SAFETY: a NUL-terminated path, the DACL from `sd`
            let r = unsafe {
                SetNamedSecurityInfoW(
                    name.as_ptr(),
                    SE_FILE_OBJECT,
                    SET_DACL,
                    null_mut(),
                    null_mut(),
                    dacl,
                    null(),
                )
            };
            if r != ERROR_SUCCESS {
                result = Err(io::Error::from_raw_os_error(r as i32));
                break;
            }
        }
        // SAFETY: allocated by private_acl
        unsafe { LocalFree(sd) };
        result
    }

    /// Created empty, then given the private ACL before anything is written
    pub fn create_new(path: &Path) -> io::Result<File> {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_WRITE | WRITE_DAC | READ_CONTROL)
            .open(path)?;
        let (sd, dacl) = private_acl(false)?;
        // SAFETY: an open handle with WRITE_DAC, the DACL from `sd`
        let r = unsafe {
            SetSecurityInfo(
                f.as_raw_handle() as HANDLE,
                SE_FILE_OBJECT,
                SET_DACL,
                null_mut(),
                null_mut(),
                dacl,
                null(),
            )
        };
        // SAFETY: allocated by private_acl
        unsafe { LocalFree(sd) };
        if r != ERROR_SUCCESS {
            drop(f);
            let _ = fs::remove_file(path);
            return Err(io::Error::from_raw_os_error(r as i32));
        }
        Ok(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("collective-fsec-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn written_then_read() {
        let d = dir("rw");
        let p = d.join("a").join("secret");
        assert_eq!(read_private(&p).unwrap(), None);
        write_private(&p, b"one", false).unwrap();
        assert_eq!(read_private(&p).unwrap().unwrap(), b"one");
        assert!(write_private(&p, b"two", false).is_err());
        write_private(&p, b"two", true).unwrap();
        assert_eq!(read_private(&p).unwrap().unwrap(), b"two");
        // no temporary file left behind
        assert_eq!(fs::read_dir(d.join("a")).unwrap().count(), 1);
        fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("refused");
        let p = d.join("secret");
        write_private(&p, b"x", false).unwrap();
        assert_eq!(fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_private(&p).unwrap_err().contains("accessible by others"));
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        let link = d.join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(read_private(&link).unwrap_err().contains("symbolic link"));
        fs::remove_dir_all(&d).unwrap();
    }
}
