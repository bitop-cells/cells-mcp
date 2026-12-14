//! The worker already checks the final upload digest. Verify export bytes here too.
use super::steps::Budget;
use crate::job::{Guest, OperationError, key};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io;

pub(super) const LIMIT: usize = 8 * 1024 * 1024;
const BLOCK: usize = 49152;

pub(crate) fn hash(bytes: &[u8]) -> String {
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

type Control<'a> = Option<(&'a super::worker::Active, &'a str)>;

async fn check(budget: Option<Budget>, control: Control<'_>, boundary: bool) -> Result<(), String> {
    if let Some((active, id)) = control {
        Budget::checkpoint(budget, active.checkpoint(id, boundary)).await
    } else {
        Budget::ensure_time(budget)
    }
}

// A transient error is ambiguous. The only allowed follow-ups are reads.
// Receipt queries use the original key. New artifact reads use a separate
// deterministic key so an operator can trace both from intent.json.
#[derive(Clone, Copy)]
enum Chunk {
    Upload,
    Download,
}

impl Chunk {
    async fn exchange<F: Future<Output = Result<Value, OperationError>>>(
        self,
        key: &str,
        budget: Option<Budget>,
        before_recovery: impl Future<Output = Result<(), String>>,
        mut send: impl FnMut(String, &'static str) -> F,
    ) -> Result<Value, String> {
        let verb = match self {
            Self::Upload => "put",
            Self::Download => "get",
        };
        match send(key.to_owned(), verb).await {
            Ok(reply) => return Ok(reply),
            Err(OperationError::Unavailable) => (),
            Err(e) => return Err(e.into()),
        }
        before_recovery.await?;
        Budget::ensure_time(budget)?;
        let until = Budget::recovery_deadline(budget);
        // Limit only the read-only follow-up. Never abandon a guest write
        // in flight to start recovery.
        tokio::time::timeout_at(until, async {
            match self {
                Self::Upload => send(key.to_owned(), "put-receipt")
                    .await
                    .map_err(|_| "Source transfer unconfirmed".into()),
                Self::Download => {
                    let retry = hash(format!("cells/get-retry/v1/{key}").as_bytes());
                    send(retry[..32].to_owned(), "get")
                        .await
                        .map_err(String::from)
                }
            }
        })
        .await
        .map_err(|_| "Transfer recovery timed out")?
    }
}

pub(super) async fn upload(
    guest: &Guest<'_>,
    keys: &[String],
    archive: &[u8],
    sha: &str,
    budget: Option<Budget>,
    control: Control<'_>,
) -> Result<(), String> {
    for (index, bytes) in archive.chunks(BLOCK).enumerate() {
        check(budget, control, index == 0).await?;
        let offset = index * BLOCK;
        let body = json!({"name":"source.tar.gz","offset":offset,"size":archive.len(),"sha256":sha,"data":STANDARD.encode(bytes)});
        let r = Chunk::Upload
            .exchange(
                &keys[index],
                budget,
                check(budget, control, true),
                |key, verb| {
                    let body = body.clone();
                    async move { guest.operation(&key, verb, body).await }
                },
            )
            .await?;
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
    control: Control<'_>,
) -> Result<Vec<u8>, String> {
    let mut data = Download::default();
    for key in keys {
        check(budget, control, data.expected.is_none()).await?;
        let offset = data.data.len();
        let r = Chunk::Download
            .exchange(
                key,
                budget,
                check(budget, control, true),
                |key, verb| async move {
                    guest
                        .operation(&key, verb, json!({"name":name,"offset":offset}))
                        .await
                },
            )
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
    #[tokio::test]
    async fn ambiguous_transfer_never_reissues_a_write_or_loops() {
        let key = "1".repeat(32);
        for op in [Chunk::Upload, Chunk::Download] {
            let mut calls = Vec::new();
            let result = op
                .exchange(&key, None, async { Ok(()) }, |k, verb| {
                    calls.push((k, verb.to_owned()));
                    std::future::ready(Err(OperationError::Unavailable))
                })
                .await;
            assert!(result.is_err());
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0].0, key);
            match op {
                Chunk::Upload => {
                    assert_eq!(calls[0].1, "put");
                    assert_eq!(calls[1], (key.clone(), "put-receipt".to_owned()));
                }
                Chunk::Download => {
                    assert_eq!(calls[0].1, "get");
                    assert_eq!(calls[1].1, "get");
                    assert_ne!(calls[1].0, key);
                    assert_eq!(calls[1].0.len(), 32);
                }
            }
            for denied in [true, false] {
                let mut count = 0;
                let budget = (!denied).then(|| Budget::new(30, std::time::Duration::from_secs(1)));
                let result = op
                    .exchange(&key, budget, async { Ok(()) }, |_, _| {
                        count += 1;
                        std::future::ready(Err(if denied {
                            OperationError::Rejected("denied")
                        } else {
                            OperationError::Unavailable
                        }))
                    })
                    .await;
                assert!(result.is_err());
                assert_eq!(count, 1);
            }
        }
    }

    #[tokio::test]
    async fn cancellation_and_lease_fence_recovery() {
        for op in [Chunk::Upload, Chunk::Download] {
            let mut count = 0;
            let stopped = op
                .exchange(
                    "key",
                    None,
                    async { Err(super::super::worker::CANCELLED.to_owned()) },
                    |_, _| {
                        count += 1;
                        std::future::ready(Err(OperationError::Unavailable))
                    },
                )
                .await;
            assert_eq!(stopped.unwrap_err(), super::super::worker::CANCELLED);
            assert_eq!(count, 1);
        }
        let mut attempts = 0;
        let budget = Budget::new(31, std::time::Duration::from_secs(5));
        let result = Chunk::Upload
            .exchange("key", Some(budget), async { Ok(()) }, |_, _| {
                attempts += 1;
                let stall = attempts > 1;
                async move {
                    if stall {
                        std::future::pending::<()>().await;
                    }
                    Err(OperationError::Unavailable)
                }
            })
            .await;
        assert_eq!(attempts, 2);
        assert_eq!(result.unwrap_err(), "Transfer recovery timed out");
    }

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
