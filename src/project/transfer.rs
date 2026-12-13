//! The worker already checks the final upload digest. Verify export bytes here too.
use super::steps::Budget;
use crate::job::{Guest, key};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io;

pub(super) const LIMIT: usize = 8 * 1024 * 1024;
const BLOCK: usize = 49152;

pub(super) fn hash(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(out, "{byte:02x}").expect("string formatting");
    }
    out
}

pub(super) fn keys(size: usize) -> io::Result<Vec<String>> {
    (0..size.div_ceil(BLOCK).max(1)).map(|_| key()).collect()
}

pub(super) async fn upload(
    guest: &Guest<'_>,
    keys: &[String],
    archive: &[u8],
    sha: &str,
    budget: Option<Budget>,
    control: Option<(&super::worker::Active, &str)>,
) -> Result<(), String> {
    for (index, bytes) in archive.chunks(BLOCK).enumerate() {
        if let Some((active, id)) = control {
            active.checkpoint(id, index == 0).await?;
        }
        Budget::ensure_time(budget)?;
        let offset = index * BLOCK;
        let body = json!({"name":"source.tar.gz","offset":offset,"size":archive.len(),"sha256":sha,"data":STANDARD.encode(bytes)});
        let r = guest.operation(&keys[index], "put", body).await?;
        let end = offset + bytes.len();
        if r["offset"] != end || r["complete"] != (end == archive.len()) {
            return Err("Source transfer unconfirmed".into());
        }
    }
    Ok(())
}

#[derive(Default)]
struct Download {
    data: Vec<u8>,
    expected: Option<(usize, String)>,
}

impl Download {
    fn append(&mut self, r: &Value) -> Option<bool> {
        let size = usize::try_from(r["size"].as_u64()?)
            .ok()
            .filter(|v| *v <= LIMIT)?;
        if self.expected.is_none() {
            self.expected = Some((size, r["sha256"].as_str()?.to_owned()));
        }
        let (total, sha) = self.expected.as_ref()?;
        if *total != size {
            return None;
        }
        let chunk = STANDARD.decode(r["data"].as_str()?).ok()?;
        if chunk.len() != size.checked_sub(self.data.len())?.min(BLOCK) {
            return None;
        }
        self.data.extend(chunk);
        if self.data.len() != size {
            return Some(false);
        }
        (hash(&self.data) == *sha).then_some(true)
    }
}

pub(super) async fn download(
    guest: &Guest<'_>,
    keys: &[String],
    name: &str,
    budget: Option<Budget>,
    control: Option<(&super::worker::Active, &str)>,
) -> Result<Vec<u8>, String> {
    let mut data = Download::default();
    for key in keys {
        if let Some((active, id)) = control {
            active.checkpoint(id, data.expected.is_none()).await?;
        }
        Budget::ensure_time(budget)?;
        let r = guest
            .operation(key, "get", json!({"name":name,"offset":data.data.len()}))
            .await?;
        if data
            .append(&r)
            .ok_or("Artifact length or digest mismatch")?
        {
            return Ok(data.data);
        }
    }
    Err("Too many artifact chunks".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn artifact_must_match_size_and_checksum_across_chunks() {
        let bytes = vec![42; BLOCK + 1];
        let first = json!({"size":bytes.len(),"sha256":hash(&bytes),"data":STANDARD.encode(&bytes[..BLOCK])});
        let mut last = json!({"size":bytes.len(),"data":STANDARD.encode([42])});
        let mut d = Download::default();
        assert_eq!(d.append(&first), Some(false));
        assert_eq!(d.append(&last), Some(true));
        assert_eq!(d.data, bytes);
        for (field, bad) in [
            ("size", json!(BLOCK)),
            ("size", json!(LIMIT + 1)),
            ("data", json!("")),
            ("data", json!("YQ==")),
        ] {
            let mut d = Download::default();
            assert_eq!(d.append(&first), Some(false));
            let mut changed = last.clone();
            changed[field] = bad;
            assert_eq!(d.append(&changed), None);
        }
        last["size"] = json!(0);
        last["data"] = json!("");
        last["sha256"] = json!(hash(&[]));
        assert_eq!(Download::default().append(&last), Some(true));
    }
}
