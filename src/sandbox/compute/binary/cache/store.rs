//! The operator owns the parent and policy. All cache writers lock the same directory.
use crate::{job, project::hash};
use rustix::{
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags},
    io::Errno,
    process::geteuid,
};
use std::{
    fs::File,
    io::{ErrorKind, Read, Seek, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

const MAX_BLOB: u64 = 1024 * 1024;
const MAX_BYTES: u64 = 4 * MAX_BLOB;
const MAX_ENTRIES: usize = 8;
const INVALID: &str = "Invalid dependency cache key, size or digest";
const UNAVAILABLE: &str = "Dependency cache unavailable or unsafe";
const BUSY: &str = "Dependency cache busy or lock unavailable";
const CORRUPT: &str = "Dependency cache blob failed verification";
const FULL: &str = "Dependency cache limit exceeded";
const FLAGS: OFlags = OFlags::CLOEXEC
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);
const DIR_FLAGS: OFlags = FLAGS.union(OFlags::RDONLY).union(OFlags::DIRECTORY);

pub(super) struct Store {
    // The OS lock lives on this descriptor. Serialize users sharing it, too.
    dir: Mutex<File>,
}

impl Store {
    pub(super) fn lock(root: &Path) -> Result<Self, String> {
        if !root.is_absolute() {
            return Err(UNAVAILABLE.into());
        }
        // A trailing slash or "/." would let the kernel follow the last symlink.
        let root: PathBuf = root.components().collect();
        let fd = fs::open(root.as_path(), DIR_FLAGS, Mode::empty()).map_err(|_| UNAVAILABLE)?;
        let store = Self {
            dir: Mutex::new(File::from(fd)),
        };
        store.directory()?.try_lock().map_err(|_| BUSY)?;
        Ok(store)
    }

    fn directory(&self) -> Result<MutexGuard<'_, File>, &'static str> {
        let dir = self.dir.try_lock().map_err(|_| BUSY)?;
        let meta = dir.metadata().map_err(|_| UNAVAILABLE)?;
        if !meta.is_dir() || meta.uid() != geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
            return Err(UNAVAILABLE);
        }
        Ok(dir)
    }

    pub(super) fn read(
        &self,
        key: &str,
        size: u64,
        sha256: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let name = blob_name(key)?;
        if !(1..=MAX_BLOB).contains(&size) || !hex(sha256) {
            return Err(INVALID.into());
        }
        let dir = self.directory()?;
        read_blob(&dir, &name, size, sha256).map_err(String::from)
    }

    #[cfg(test)]
    fn put(&self, key: &str, bytes: &[u8], sha256: &str) -> Result<(), String> {
        self.put_while(key, bytes, sha256, || true)
    }

    pub(super) fn put_while(
        &self,
        key: &str,
        bytes: &[u8],
        sha256: &str,
        current: impl Fn() -> bool,
    ) -> Result<(), String> {
        let name = blob_name(key)?;
        let size = bytes.len() as u64;
        if !(1..=MAX_BLOB).contains(&size) || !hex(sha256) || hash(bytes) != sha256 {
            return Err(INVALID.into());
        }
        let dir = self.directory()?;
        // Reserve one slot and the full length before creating even a temporary file.
        let mut count = 1;
        let mut total = size;
        let mut present = false;
        for entry in blob_names(&dir)? {
            if entry == name {
                present = true;
                continue;
            }
            let len = inspect(&dir, &entry)?.ok_or(UNAVAILABLE)?;
            if !(1..=MAX_BLOB).contains(&len) {
                return Err(CORRUPT.into());
            }
            count += 1;
            total += len;
        }
        if count > MAX_ENTRIES || total > MAX_BYTES {
            return Err(FULL.into());
        }
        if present {
            if read_blob(&dir, &name, size, sha256)?.as_deref() != Some(bytes) {
                return Err(CORRUPT.into());
            }
            return current().then_some(()).ok_or_else(|| super::CHANGED.into());
        }
        publish(&dir, &name, bytes, sha256, current).map_err(String::from)
    }

    pub(super) fn remove(&self, key: &str) -> Result<bool, String> {
        let name = blob_name(key)?;
        let dir = self.directory()?;
        let Some(file) = open_blob(&dir, &name)? else {
            return Ok(false);
        };
        // Require the exact spelling even on case-insensitive filesystems.
        if !blob_names(&dir)?.contains(&name) {
            return Err(UNAVAILABLE.into());
        }
        private_size(&check_name(&dir, &name, &file)?)?;
        fs::unlinkat(&*dir, name.as_str(), AtFlags::empty()).map_err(|_| UNAVAILABLE)?;
        sync_directory(&dir)?;
        Ok(true)
    }
}

fn hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn blob_name(key: &str) -> Result<String, &'static str> {
    if !hex(key) {
        return Err(INVALID);
    }
    Ok(format!("blob-{key}"))
}

fn blob_names(dir: &File) -> Result<Vec<String>, &'static str> {
    let mut names = Vec::new();
    // A fresh open description starts each scan at offset zero.
    let fd = fs::openat(dir, ".", DIR_FLAGS, Mode::empty()).map_err(|_| UNAVAILABLE)?;
    let entries = Dir::new(fd).map_err(|_| UNAVAILABLE)?;
    for (index, entry) in entries.enumerate() {
        // Include the policy and both dot entries in the raw iteration bound.
        if index >= MAX_ENTRIES + 3 {
            return Err(FULL);
        }
        let entry = entry.map_err(|_| UNAVAILABLE)?;
        let name = entry.file_name().to_str().map_err(|_| UNAVAILABLE)?;
        if matches!(name, "." | "..") {
            continue;
        }
        if name == "dependencies.json" {
            let policy =
                fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| UNAVAILABLE)?;
            if !single_link_file(&policy) {
                return Err(UNAVAILABLE);
            }
            continue;
        }
        // Orphaned temporaries also fail closed. Never sweep other writers' files.
        if !name.strip_prefix("blob-").is_some_and(hex) {
            return Err(UNAVAILABLE);
        }
        if names.len() == MAX_ENTRIES {
            return Err(FULL);
        }
        names.push(name.to_owned());
    }
    Ok(names)
}

fn single_link_file(stat: &fs::Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile && stat.st_nlink == 1
}

fn private_size(stat: &fs::Stat) -> Result<u64, &'static str> {
    if !single_link_file(stat)
        || stat.st_uid != geteuid().as_raw()
        || stat.st_mode & 0o7777 != 0o600
    {
        return Err(UNAVAILABLE);
    }
    Ok(stat.st_size as u64)
}

fn inspect(dir: &File, name: &str) -> Result<Option<u64>, &'static str> {
    match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => private_size(&stat).map(Some),
        Err(Errno::NOENT) => Ok(None),
        Err(_) => Err(UNAVAILABLE),
    }
}

fn open_blob(dir: &File, name: &str) -> Result<Option<File>, &'static str> {
    // Reject devices before opening. Recheck the actual descriptor below.
    if inspect(dir, name)?.is_none() {
        return Ok(None);
    }
    let fd =
        fs::openat(dir, name, FLAGS | OFlags::RDONLY, Mode::empty()).map_err(|_| UNAVAILABLE)?;
    Ok(Some(File::from(fd)))
}

fn read_blob(
    dir: &File,
    name: &str,
    size: u64,
    sha256: &str,
) -> Result<Option<Vec<u8>>, &'static str> {
    open_blob(dir, name)?
        .map(|file| verify(&file, size, sha256))
        .transpose()
}

fn check_name(dir: &File, name: &str, file: &File) -> Result<fs::Stat, &'static str> {
    let held = fs::fstat(file).map_err(|_| UNAVAILABLE)?;
    let named = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| UNAVAILABLE)?;
    if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino) {
        return Err(UNAVAILABLE);
    }
    Ok(named)
}

fn verify(file: &File, size: u64, sha256: &str) -> Result<Vec<u8>, &'static str> {
    if private_size(&fs::fstat(file).map_err(|_| UNAVAILABLE)?)? != size {
        return Err(CORRUPT);
    }
    let mut bytes = Vec::with_capacity(size as usize + 1);
    file.take(size + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| UNAVAILABLE)?;
    if bytes.len() as u64 != size || hash(&bytes) != sha256 {
        return Err(CORRUPT);
    }
    Ok(bytes)
}

fn publish(
    dir: &File,
    name: &str,
    bytes: &[u8],
    sha256: &str,
    current: impl Fn() -> bool,
) -> Result<(), &'static str> {
    let tmp = format!(".pending-{}", job::key().map_err(|_| UNAVAILABLE)?);
    let flags = FLAGS | OFlags::RDWR | OFlags::CREATE | OFlags::EXCL;
    let fd =
        fs::openat(dir, tmp.as_str(), flags, Mode::RUSR | Mode::WUSR).map_err(|_| UNAVAILABLE)?;
    let mut file = File::from(fd);
    let result = (|| {
        private_size(&fs::fstat(&file).map_err(|_| UNAVAILABLE)?)?;
        file.write_all(bytes).map_err(|_| UNAVAILABLE)?;
        file.sync_all().map_err(|_| UNAVAILABLE)?;
        file.rewind().map_err(|_| UNAVAILABLE)?;
        if verify(&file, bytes.len() as u64, sha256)? != bytes {
            return Err(CORRUPT);
        }
        private_size(&check_name(dir, &tmp, &file)?)?;
        if !current() {
            return Err(super::CHANGED);
        }
        install(dir, &tmp, name)
    })();
    // Only clean up after our own exclusive create, never on a name collision.
    if result.is_err() {
        check_name(dir, &tmp, &file)?;
        fs::unlinkat(dir, tmp.as_str(), AtFlags::empty()).map_err(|_| UNAVAILABLE)?;
    }
    let synced = sync_directory(dir);
    // Readers take the same directory lock. If the synchronous commit
    // crosses the fence, retract only our newly installed inode before
    // releasing that lock. Never remove a pre-existing verified entry.
    if result.is_ok() && (!current() || synced.is_err()) {
        private_size(&check_name(dir, name, &file)?)?;
        fs::unlinkat(dir, name, AtFlags::empty()).map_err(|_| UNAVAILABLE)?;
        sync_directory(dir)?;
        synced?;
        return Err(super::CHANGED);
    }
    synced?;
    result
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn install(dir: &File, tmp: &str, name: &str) -> Result<(), &'static str> {
    // A single rename avoids a crash window with two links to the same blob.
    fs::renameat_with(dir, tmp, dir, name, fs::RenameFlags::NOREPLACE).map_err(|_| UNAVAILABLE)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn install(dir: &File, tmp: &str, name: &str) -> Result<(), &'static str> {
    fs::linkat(dir, tmp, dir, name, AtFlags::empty()).map_err(|_| UNAVAILABLE)?;
    fs::unlinkat(dir, tmp, AtFlags::empty()).map_err(|_| UNAVAILABLE)
}

fn sync_directory(dir: &File) -> Result<(), &'static str> {
    match dir.sync_all() {
        Ok(()) => Ok(()),
        Err(e) if matches!(e.kind(), ErrorKind::Unsupported | ErrorKind::InvalidInput) => Ok(()),
        Err(_) => Err(UNAVAILABLE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env, fs as disk,
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    };

    struct Root(PathBuf);

    impl Root {
        fn new() -> Self {
            let path = env::temp_dir().join(format!("cells-store-{}", job::key().unwrap()));
            disk::DirBuilder::new().mode(0o700).create(&path).unwrap();
            let root = Self(path);
            disk::write(root.0.join("dependencies.json"), b"{}").unwrap();
            root
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            disk::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn private_absolute_directory_locked_until_drop() {
        let root = Root::new();
        assert!(Store::lock(Path::new(".")).is_err());
        assert!(Store::lock(&root.0.join("missing")).is_err());
        let alias = root.0.join("alias");
        symlink(&root.0, &alias).unwrap();
        assert!(Store::lock(&alias).is_err());
        assert!(Store::lock(&alias.join(".")).is_err());
        let store = Store::lock(&root.0).unwrap();
        assert!(Store::lock(&root.0).is_err());
        drop(store);
        assert!(Store::lock(&root.0).is_ok());
        disk::set_permissions(&root.0, disk::Permissions::from_mode(0o750)).unwrap();
        assert!(Store::lock(&root.0).is_err());
    }

    #[test]
    fn lock_and_writes_stay_with_the_open_directory() {
        let parent = Root::new();
        let path = parent.0.join("cache");
        let moved = parent.0.join("moved");
        disk::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let store = Store::lock(&path).unwrap();
        disk::rename(&path, &moved).unwrap();
        disk::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let key = hash(b"key");
        store.put(&key, b"x", &hash(b"x")).unwrap();
        let name = blob_name(&key).unwrap();
        assert!(moved.join(&name).is_file());
        assert!(!path.join(&name).exists());
        assert!(Store::lock(&moved).is_err());
    }

    #[test]
    fn expiry_at_either_side_of_commit_cannot_publish_or_remove_a_prior_hit() {
        let root = Root::new();
        let store = Store::lock(&root.0).unwrap();
        let key = hash(b"key");
        let sha = hash(b"abc");
        for cutoff in 0..=1 {
            let calls = std::cell::Cell::new(0);
            assert!(
                store
                    .put_while(&key, b"abc", &sha, || {
                        calls.set(calls.get() + 1);
                        calls.get() <= cutoff
                    })
                    .is_err()
            );
            assert_eq!(calls.get(), cutoff + 1);
            assert_eq!(store.read(&key, 3, &sha).unwrap(), None);
            assert_eq!(disk::read_dir(&root.0).unwrap().count(), 1);
        }
        store.put(&key, b"abc", &sha).unwrap();
        assert!(store.put_while(&key, b"abc", &sha, || false).is_err());
        assert_eq!(store.read(&key, 3, &sha).unwrap(), Some(b"abc".to_vec()));
    }

    #[test]
    fn validate_even_on_miss_and_never_replace() {
        let root = Root::new();
        let store = Store::lock(&root.0).unwrap();
        let key = hash(b"key");
        let sha = hash(b"abc");
        for bad in [
            "../dependencies.json",
            &"A".repeat(64),
            &"g".repeat(64),
            &key[..63],
        ] {
            assert!(store.read(bad, 3, &sha).is_err());
            assert!(store.read(&key, 3, bad).is_err());
            assert!(store.put(bad, b"abc", &sha).is_err());
            assert!(store.remove(bad).is_err());
        }
        assert!(store.read(&key, 0, &sha).is_err());
        assert!(store.read(&key, u64::MAX, &sha).is_err());
        assert!(store.put(&key, b"", &hash(b"")).is_err());
        assert!(store.put(&key, b"bad", &sha).is_err());
        assert_eq!(store.read(&key, 3, &sha).unwrap(), None);
        store.put(&key, b"abc", &sha).unwrap();
        store.put(&key, b"abc", &sha).unwrap();
        assert!(store.put(&key, b"xyz", &hash(b"xyz")).is_err());
        assert!(store.read(&key, 2, &sha).is_err());
        assert!(store.read(&key, 3, &hash(b"xyz")).is_err());
        let name = blob_name(&key).unwrap();
        assert!(
            publish(
                &store.directory().unwrap(),
                &name,
                b"xyz",
                &hash(b"xyz"),
                || true
            )
            .is_err()
        );
        assert_eq!(store.read(&key, 3, &sha).unwrap().unwrap(), b"abc");
        let path = root.0.join(name);
        disk::write(&path, b"bad").unwrap();
        assert!(store.read(&key, 3, &sha).is_err());
        assert!(store.put(&key, b"abc", &sha).is_err());
        File::create(path).unwrap().set_len(MAX_BLOB + 1).unwrap();
        assert!(store.put(&hash(b"other"), b"abc", &sha).is_err());
        assert!(store.remove(&key).unwrap());
        assert!(!store.remove(&key).unwrap());
    }

    #[test]
    fn reject_links_nonregular_and_public_entries() {
        let root = Root::new();
        let store = Store::lock(&root.0).unwrap();
        let key = hash(b"key");
        let sha = hash(b"x");
        let path = root.0.join(blob_name(&key).unwrap());
        let rejected = || {
            assert!(store.read(&key, 1, &sha).is_err());
            assert!(store.put(&key, b"x", &sha).is_err());
            assert!(store.remove(&key).is_err());
        };
        symlink("missing", &path).unwrap();
        rejected();
        disk::remove_file(&path).unwrap();
        disk::create_dir(&path).unwrap();
        rejected();
        disk::remove_dir(&path).unwrap();
        store.put(&key, b"x", &sha).unwrap();
        let link = root.0.join("link");
        disk::hard_link(&path, &link).unwrap();
        rejected();
        disk::remove_file(link).unwrap();
        disk::set_permissions(&path, disk::Permissions::from_mode(0o640)).unwrap();
        rejected();
    }

    #[test]
    fn bound_the_whole_directory_and_preserve_orphans() {
        let root = Root::new();
        let store = Store::lock(&root.0).unwrap();
        let small = |i| store.put(&hash(&[i]), b"x", &hash(b"x"));
        let orphan = root.0.join(".pending-orphan");
        disk::write(&orphan, b"keep").unwrap();
        assert!(small(0).is_err());
        assert_eq!(disk::read(&orphan).unwrap(), b"keep");
        disk::remove_file(orphan).unwrap();
        let bytes = vec![7; MAX_BLOB as usize + 1];
        assert!(store.put(&hash(&[0]), &bytes, &hash(&bytes)).is_err());
        let blob = &bytes[1..];
        let sha = hash(blob);
        for i in 0..4 {
            store.put(&hash(&[i]), blob, &sha).unwrap();
        }
        assert!(small(4).is_err());
        assert!(store.remove(&hash(&[0])).unwrap());
        for i in 4..9 {
            small(i).unwrap();
        }
        small(8).unwrap();
        assert!(small(9).is_err());
    }
}
