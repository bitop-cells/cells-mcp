//! Publish a synced intent before sending one privately authorized operation.
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
pub(super) fn key() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("randomness unavailable"))?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

pub(super) fn persist(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    // Publish fully synced bytes without replacing an existing claim or report.
    let tmp = dir.join(format!(".pending-{}", key()?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = file
        .write_all(data)
        .and_then(|_| file.sync_all())
        .and_then(|_| std::fs::hard_link(&tmp, dir.join(name)));
    let removed = std::fs::remove_file(tmp);
    result?;
    removed?;
    File::open(dir)?.sync_all()
}
