//! Pin the private directory, trust roots and leaf of an independent lab client.
use rustix::fs::{Mode, OFlags, open, openat};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const DIRECTORY: &str =
    "Use an absolute path to a private directory you own with mode 0700.";
const KEY: &str = "Client key.der must be a regular, unshared file you own with mode 0600.";
const PUBLIC: &str = "Check the certificates and rotation.json in the client directory.";
const CHANGED: &str = "Client credentials changed. Restart with the intended credentials.";
const TIMEOUT: u64 = 20;
pub(crate) fn now() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
        .filter(|&t| t > 0)
        .ok_or("Cannot verify the grant expiry. Check the system clock.")
}

fn fingerprint(cert: &[u8]) -> String {
    Sha256::digest(cert)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// Remote reads the active client leaf from the calendar even when cert.der
// has not changed. Do not cross a client rotation during its slot wait or request.
fn check_calendar(bytes: &[u8], cert: &[u8], at: u64) -> Result<(), &'static str> {
    type Schedule = BTreeMap<String, Vec<(u64, Vec<u8>)>>;
    let calendar: Schedule = serde_json::from_slice(bytes).map_err(|_| PUBLIC)?;
    let entries = calendar
        .get("cert")
        .filter(|v| !v.is_empty())
        .ok_or(PUBLIC)?;
    let current = entries
        .iter()
        .rposition(|(start, _)| *start <= at)
        .unwrap_or(0);
    if entries[current..]
        .iter()
        .any(|(start, der)| *start <= at.saturating_add(TIMEOUT + 2) && der.as_slice() != cert)
    {
        return Err("The active or upcoming client certificate differs from cert.der.");
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    changed: (i64, i64),
    size: u64,
}

impl From<&Metadata> for Stamp {
    fn from(m: &Metadata) -> Self {
        Self {
            device: m.dev(),
            inode: m.ino(),
            changed: (m.ctime(), m.ctime_nsec()),
            size: m.len(),
        }
    }
}

pub(crate) struct Credentials {
    pub(crate) path: PathBuf,
    // Keep the original directory alive so a replacement cannot reuse its inode.
    _directory: File,
    stamps: [Stamp; 6],
    pub(crate) credential_id: String,
    trust: [[u8; 32]; 3],
}

impl Credentials {
    pub(crate) fn open(path: &Path) -> Result<Self, &'static str> {
        if !path.is_absolute() {
            return Err(DIRECTORY);
        }
        // The parent is trusted. Strip trailing slashes and /. so NOFOLLOW
        // checks the directory itself, then inspect its children relative to it.
        let path: PathBuf = path.components().collect();
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let dir = File::from(
            open(path.as_path(), flags | OFlags::DIRECTORY, Mode::empty())
                .map_err(|_| DIRECTORY)?,
        );
        let meta = dir.metadata().map_err(|_| DIRECTORY)?;
        let uid = rustix::process::geteuid().as_raw();
        if meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
            return Err(DIRECTORY);
        }
        let regular = |name: &str, error: &'static str| {
            let file = File::from(openat(&dir, name, flags, Mode::empty()).map_err(|_| error)?);
            let m = file.metadata().map_err(|_| error)?;
            if !m.is_file() || !(1..=65536).contains(&m.len()) {
                return Err(error);
            }
            Ok((file, m))
        };
        let (_, key) = regular("key.der", KEY)?;
        if key.uid() != uid || key.mode() & 0o7777 != 0o600 || key.nlink() != 1 {
            return Err(KEY);
        }
        let public = |name: &str| -> Result<(Vec<u8>, Metadata), &'static str> {
            let (file, m) = regular(name, PUBLIC)?;
            let mut bytes = Vec::new();
            file.take(65537)
                .read_to_end(&mut bytes)
                .map_err(|_| PUBLIC)?;
            if bytes.len() as u64 != m.len() {
                return Err(PUBLIC);
            }
            Ok((bytes, m))
        };
        let (leaf, cert) = public("cert.der")?;
        let (root, ca) = public("ca.der")?;
        let (peer, server) = public("server.der")?;
        let (schedule, rotation) = public("rotation.json")?;
        check_calendar(&schedule, &leaf, now()?)?;
        Ok(Self {
            path,
            _directory: dir,
            stamps: [&meta, &key, &cert, &ca, &server, &rotation].map(Stamp::from),
            credential_id: fingerprint(&leaf),
            trust: [&root, &peer, &schedule].map(|bytes| Sha256::digest(bytes).into()),
        })
    }

    pub(crate) fn check(&self) -> Result<(), &'static str> {
        let current = Self::open(&self.path)?;
        if current.stamps != self.stamps
            || current.credential_id != self.credential_id
            || current.trust != self.trust
        {
            return Err(CHANGED);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    };

    const ID: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    #[test]
    fn scheduled_client_leaf_must_stay_bound_to_cert_der() {
        let future = br#"{"cert":[[100,[2]]]}"#;
        assert!(check_calendar(future, &[1], 20).is_ok());
        assert!(check_calendar(future, &[1], 99).is_err());
        let schedule = br#"{"cert":[[10,[1]],[100,[2]],[200,[3]]]}"#;
        assert!(check_calendar(schedule, &[1], 20).is_ok());
        assert!(check_calendar(schedule, &[1], 99).is_err());
        assert!(check_calendar(schedule, &[1], 100).is_err());
        assert!(check_calendar(schedule, &[2], 100).is_ok());
        assert!(check_calendar(b"{}", &[1], 20).is_err());
        assert!(check_calendar(b"invalid", &[1], 20).is_err());
    }

    // Only synthetic bytes are needed to exercise local file checks.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn private_dir(path: &Path) {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    fn populate(dir: &Path) {
        private_dir(dir);
        fs::write(dir.join("key.der"), b"synthetic").unwrap();
        fs::set_permissions(dir.join("key.der"), fs::Permissions::from_mode(0o600)).unwrap();
        for name in ["cert.der", "ca.der", "server.der"] {
            fs::write(dir.join(name), b"abc").unwrap();
        }
        fs::write(dir.join("rotation.json"), br#"{"cert":[[1,[97,98,99]]]}"#).unwrap();
    }

    #[test]
    fn private_files_and_directory_identity_are_checked_throughout_the_session() {
        assert!(Credentials::open(Path::new("relative")).is_err());
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("cells-reader-{}-{nonce}", std::process::id()));
        private_dir(&root);
        let scratch = Scratch(root);
        let dir = scratch.0.join("reader");
        let key = dir.join("key.der");
        populate(&dir);
        let original = Credentials::open(&dir).unwrap();
        assert_eq!(original.credential_id, ID);
        assert_eq!(original.check(), Ok(()));
        fs::rename(&dir, scratch.0.join("old")).unwrap();
        populate(&dir);
        assert_eq!(original.check(), Err(CHANGED));

        let current = Credentials::open(&dir).unwrap();
        fs::write(dir.join("server.der"), b"xyz").unwrap();
        assert_eq!(current.check(), Err(CHANGED));
        let current = Credentials::open(&dir).unwrap();
        fs::rename(&key, scratch.0.join("old-key")).unwrap();
        fs::write(&key, b"synthetic").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(current.check(), Err(CHANGED));
        let current = Credentials::open(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(current.check(), Err(DIRECTORY));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(current.check(), Err(KEY));
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = scratch.0.join("alias");
        symlink(&dir, &alias).unwrap();
        assert!(Credentials::open(&alias.join(".")).is_err());
        let other = scratch.0.join("other");
        fs::hard_link(&key, &other).unwrap();
        assert_eq!(current.check(), Err(KEY));
        fs::remove_file(&key).unwrap();
        symlink(&other, &key).unwrap();
        assert_eq!(current.check(), Err(KEY));
        fs::remove_file(&key).unwrap();
        private_dir(&key);
        assert_eq!(current.check(), Err(KEY));
    }
}
