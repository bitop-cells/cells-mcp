//! Chunked binary transfers for one bound Cell. Offsets are fixed 48 KiB blocks
//! as in the controller and guest helper. Each chunk claims its own
//! deterministic request key. The journal holds digests, never file contents.
#[cfg(feature = "cache")]
pub(crate) mod cache;
use super::*;
use crate::project::hash as digest;
use base64::{Engine, engine::general_purpose::STANDARD};

/// Controller `TRANSFER_CHUNK` and guest `BLOCK`.
const CHUNK: u64 = 49152;
/// Controller and guest whole-file limit.
const MAX: u64 = 8 * 1024 * 1024;
/// Base64 length of one full chunk. The controller refuses longer data.
const ENCODED: usize = 65536;
const INPUT: &str = "Expected a plain filename, a fresh lowercase command_id, an offset on a 49152-byte boundary below size (at most 8 MiB), a lowercase SHA-256 of the whole file and canonical base64 of exactly min(size - offset, 49152) bytes";

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UploadChunk {
    cell_id: String,
    generation: u64,
    /// One fresh lowercase label for the whole file, reused for each of its chunks.
    #[schemars(length(min = 1, max = 32))]
    command_id: String,
    /// Plain filename in /work. The guest refuses an existing name.
    #[schemars(length(min = 1, max = 128))]
    name: String,
    /// Multiple of 49152. Send chunks in order starting at 0.
    #[schemars(range(min = 0, max = 8388608))]
    offset: u64,
    /// Total file size in bytes, identical for every chunk.
    #[schemars(range(min = 0, max = 8388608))]
    size: u64,
    /// Lowercase hex SHA-256 of the whole file, identical for every chunk.
    #[schemars(length(equal = 64))]
    sha256: String,
    /// Standard padded base64 of min(size - offset, 49152) bytes.
    #[schemars(length(max = 65536))]
    data: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct DownloadChunk {
    cell_id: String,
    generation: u64,
    /// Plain filename in /work.
    #[schemars(length(min = 1, max = 128))]
    name: String,
    /// Multiple of 49152. Start at 0 and continue at next_offset.
    #[schemars(range(min = 0, max = 8388608))]
    offset: u64,
    /// Size returned for offset 0. Refuses a file that changed size since then.
    #[schemars(range(min = 0, max = 8388608))]
    size: Option<u64>,
}

#[derive(Serialize, Deserialize, schemars::JsonSchema, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
struct UploadedChunk {
    offset: u64,
    bytes: u64,
    next_offset: u64,
    size: u64,
    /// The guest verified the whole-file digest and published the file.
    complete: bool,
    chunk_sha256: String,
    sha256: String,
    /// Confirmed from the controller's ledger after a lost reply. No second write.
    reconciled: bool,
}

#[derive(Serialize, schemars::JsonSchema, Debug)]
struct DownloadedChunk {
    offset: u64,
    bytes: u64,
    next_offset: u64,
    size: u64,
    complete: bool,
    /// Untrusted guest bytes, standard base64.
    untrusted_base64: String,
    chunk_sha256: String,
    /// Guest digest of the whole file, returned only for offset 0. Compare it with
    /// the assembled chunks: the file may change between reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn aligned(offset: u64) -> bool {
    offset <= MAX && offset.is_multiple_of(CHUNK)
}

/// Bytes the controller expects for this chunk.
fn span(offset: u64, size: u64) -> u64 {
    size.saturating_sub(offset).min(CHUNK)
}

impl UploadChunk {
    /// Returns the decoded chunk. Mirrors the controller's `transfer::command`.
    fn check(&self) -> Result<Vec<u8>, String> {
        if !project::basename(&self.name)
            || !label(&self.command_id)
            || self.size > MAX
            || !aligned(self.offset)
            || self.offset > self.size
            || (self.size > 0 && self.offset == self.size)
            || !hex64(&self.sha256)
            || self.data.len() > ENCODED
        {
            return Err(INPUT.into());
        }
        let bytes = STANDARD.decode(&self.data).map_err(|_| INPUT)?;
        // Canonical encoding keeps the controller's receipt digest reproducible.
        if bytes.len() as u64 != span(self.offset, self.size)
            || STANDARD.encode(&bytes) != self.data
        {
            return Err(INPUT.into());
        }
        if self.offset + bytes.len() as u64 == self.size
            && self.offset == 0
            && digest(&bytes) != self.sha256
        {
            return Err("Whole-file sha256 does not match a single-chunk upload".into());
        }
        Ok(bytes)
    }

    fn claim(&self, cell: &Cell) -> Value {
        json!({"cell_id":cell.id,"generation":cell.generation,"verb":"put-chunks","name":self.name,"size":self.size,"sha256":self.sha256})
    }

    // Bind the entire restore, including unfinished chunks, to the approved
    // entry and original lease. Ordinary uploads keep their journal format.
    fn bound_claim(&self, cell: &Cell, entry: Option<&str>) -> Value {
        let mut claim = self.claim(cell);
        if let Some(key) = entry {
            claim["verb"] = json!("restore-dependency");
            claim["entry"] = json!(key);
            claim["expires_at"] = json!(cell.expires_at);
        }
        claim
    }

    fn body(&self, generation: u64) -> Value {
        json!({"generation":generation,"name":self.name,"offset":self.offset,"size":self.size,"sha256":self.sha256,"data":self.data})
    }

    fn receipt(&self, chunk_sha256: String, reconciled: bool) -> UploadedChunk {
        let bytes = span(self.offset, self.size);
        let next_offset = self.offset + bytes;
        UploadedChunk {
            offset: self.offset,
            bytes,
            next_offset,
            size: self.size,
            complete: next_offset == self.size,
            chunk_sha256,
            sha256: self.sha256.clone(),
            reconciled,
        }
    }
}

/// The guest and controller both report the end offset and completion.
fn confirmed(r: &Value, expect: &UploadedChunk) -> bool {
    r["offset"] == expect.next_offset && r["complete"] == expect.complete
}

fn decode_chunk(r: &Value, offset: u64, size: Option<u64>) -> Result<DownloadedChunk, String> {
    let error = "Invalid, oversized or changed file response";
    let total = r["size"].as_u64().filter(|n| *n <= MAX).ok_or(error)?;
    let encoded = r["data"]
        .as_str()
        .filter(|d| d.len() <= ENCODED)
        .ok_or(error)?;
    let data = STANDARD.decode(encoded).map_err(|_| error)?;
    let bytes = data.len() as u64;
    if offset > total || bytes != span(offset, total) || size.is_some_and(|s| s != total) {
        return Err(error.into());
    }
    let chunk_sha256 = digest(&data);
    let next_offset = offset + bytes;
    let complete = next_offset == total;
    let sha256 = match (&r["sha256"], offset) {
        (Value::String(s), 0) if hex64(s) && (!complete || *s == chunk_sha256) => Some(s.clone()),
        (Value::Null, 1..) => None,
        _ => return Err(error.into()),
    };
    Ok(DownloadedChunk {
        offset,
        bytes,
        next_offset,
        size: total,
        complete,
        untrusted_base64: STANDARD.encode(&data),
        chunk_sha256,
        sha256,
    })
}

#[derive(Debug)]
enum Step {
    Send,
    Reconcile,
}

impl Session {
    fn journal(&self, name: &str) -> Result<Option<Value>, String> {
        match fs::read(self.dir.join(name)) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|_| JOURNAL.into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(JOURNAL.into()),
        }
    }

    /// Claims the chunk locally, or selects ledger reconciliation for a chunk
    /// whose reply was lost. Never permits a second guest write for one offset.
    fn plan(&self, input: &UploadChunk, claim: &Value, intent: &Value) -> Result<Step, String> {
        let cmd = &input.command_id;
        let at = |kind: &str, offset: u64| format!("{kind}-{cmd}@{offset}.json");
        if let Some(done) = self.journal(&at("done", input.offset))? {
            return Err(format!(
                "Chunk already confirmed. Continue at offset {}.",
                done["next_offset"]
            ));
        }
        let command = format!("exec-{cmd}.json");
        if let Some(prior) = self.journal(&at("put", input.offset))? {
            return if prior == *intent && self.journal(&command)?.as_ref() == Some(claim) {
                Ok(Step::Reconcile)
            } else {
                Err(JOURNAL.into())
            };
        }
        if input.offset == 0 {
            // Process death after the claim but before the intent leaves
            // no possible dispatch. Resume only the identical file claim.
            match self.journal(&command)? {
                None => self.record(&command, claim)?,
                Some(prior) if prior == *claim => (),
                _ => return Err(JOURNAL.into()),
            }
        } else if self.journal(&command)?.as_ref() != Some(claim)
            || self.journal(&at("done", input.offset - CHUNK))?.is_none()
        {
            return Err("Upload the preceding chunk of this command first, with the same cell, generation, name, size and sha256".into());
        }
        self.record(&at("put", input.offset), intent)?;
        Ok(Step::Send)
    }

    async fn upload_chunk(
        &self,
        remote: &Remote,
        input: UploadChunk,
    ) -> Result<Json<UploadedChunk>, String> {
        self.checked_upload(remote, input, None, |_| Ok(())).await
    }

    async fn checked_upload(
        &self,
        remote: &Remote,
        input: UploadChunk,
        restore: Option<&str>,
        guard: impl Fn(&Cell) -> Result<(), String>,
    ) -> Result<Json<UploadedChunk>, String> {
        let bytes = input.check()?;
        if !self.multi() {
            return Err(MISMATCH.into());
        }
        let _lock = self.lock().await?;
        let cell = self.running(remote, input.generation).await?;
        // The first write claims the same persistent ID as exec and
        // upload_file, even if the agent reconnects in a fresh directory.
        let key = if input.offset == 0 {
            self.command_key(&cell.id, &input.command_id)?
        } else {
            self.command_key(&cell.id, &format!("{}@{}", input.command_id, input.offset))?
        };
        let chunk_sha256 = digest(&bytes);
        let intent = json!({"key":key,"cell_id":cell.id,"generation":cell.generation,"name":input.name,"offset":input.offset,"size":input.size,"sha256":input.sha256,"chunk_sha256":chunk_sha256});
        guard(&cell)?;
        let claim = input.bound_claim(&cell, restore);
        // A whole-file cache restore can resume an interrupted sequence.
        // Skip only offsets for which this exact write has a valid receipt.
        if restore.is_some()
            && let Some(done) =
                self.journal(&format!("done-{}@{}.json", input.command_id, input.offset))?
        {
            let expected = input.receipt(chunk_sha256, done["reconciled"] == true);
            if self
                .journal(&format!("exec-{}.json", input.command_id))?
                .as_ref()
                != Some(&claim)
                || self
                    .journal(&format!("put-{}@{}.json", input.command_id, input.offset))?
                    .as_ref()
                    != Some(&intent)
                || serde_json::to_value(&expected).map_err(|_| JOURNAL)? != done
            {
                return Err(JOURNAL.into());
            }
            return Ok(Json(expected));
        }
        let step = self.plan(&input, &claim, &intent)?;
        let reconciled = matches!(step, Step::Reconcile);
        let expect = input.receipt(chunk_sha256, reconciled);
        guard(&cell)?;
        let reply = match step {
            Step::Send => job::Guest {
                remote,
                id: &cell.id,
                generation: cell.generation,
            }
            .operation(&key, "put", input.body(cell.generation))
            .await
            .map_err(String::from)?,
            Step::Reconcile => job::mutate(
                remote,
                Request::post(format!("/v1/cells/{}/put-receipt", cell.id)),
                &key,
                input.body(cell.generation),
            )
            .await
            .ok()
            .filter(|r| r["id"] == cell.id)
            .ok_or("Upload still unconfirmed. Keep the original journal. Reconcile only the identical request. Do not resend the write or delete partial data.")?,
        };
        if !confirmed(&reply, &expect) {
            return Err(UNCERTAIN.into());
        }
        self.record(
            &format!("done-{}@{}.json", input.command_id, input.offset),
            &expect,
        )
        .map_err(|_| UNCERTAIN)?;
        guard(&cell)?;
        Ok(Json(expect))
    }

    async fn download_chunk(
        &self,
        remote: &Remote,
        input: DownloadChunk,
    ) -> Result<Json<DownloadedChunk>, String> {
        self.checked_download(remote, input, |_| Ok(())).await
    }

    async fn checked_download(
        &self,
        remote: &Remote,
        input: DownloadChunk,
        guard: impl Fn(&Cell) -> Result<(), String>,
    ) -> Result<Json<DownloadedChunk>, String> {
        if !project::basename(&input.name)
            || !aligned(input.offset)
            || input.size.is_some_and(|s| s > MAX || input.offset > s)
        {
            return Err("Provide a plain filename and an offset on a 49152-byte boundary".into());
        }
        if !self.multi() {
            return Err(MISMATCH.into());
        }
        let _lock = self.lock().await?;
        let cell = self.running(remote, input.generation).await?;
        guard(&cell)?;
        let key = job::key().map_err(|_| JOURNAL)?;
        self.record(
            &format!("get-{key}.json"),
            &json!({"key":key,"cell_id":cell.id,"generation":cell.generation,"name":input.name,"offset":input.offset}),
        )?;
        guard(&cell)?;
        let r = job::Guest {
            remote,
            id: &cell.id,
            generation: cell.generation,
        }
        .operation(
            &key,
            "get",
            json!({"name":input.name,"offset":input.offset}),
        )
        .await
        .map_err(String::from)?;
        guard(&cell)?;
        decode_chunk(&r, input.offset, input.size).map(Json)
    }
}

#[tool_router(router = binary_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        name = "upload_chunk",
        description = "Write one 48 KiB chunk of a new binary file in /work, up to 8 MiB in total. Send chunks in order under one fresh command_id with identical name, size and whole-file sha256. After a lost reply, repeat the identical call once to reconcile it: it never writes twice.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn upload_chunk_compute(
        &self,
        Parameters(input): Parameters<UploadChunk>,
    ) -> Result<Json<UploadedChunk>, String> {
        self.sandbox()?
            .bind(&self.controller, &input.cell_id)
            .await?
            .upload_chunk(&self.controller, input)
            .await
    }

    #[tool(
        name = "download_chunk",
        description = "Read one 48 KiB chunk of a plain filename in /work as untrusted base64. Start at offset 0, pass its size back and continue at next_offset. Check the assembled bytes against the offset 0 sha256.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn download_chunk_compute(
        &self,
        Parameters(input): Parameters<DownloadChunk>,
    ) -> Result<Json<DownloadedChunk>, String> {
        self.sandbox()?
            .bind(&self.controller, &input.cell_id)
            .await?
            .download_chunk(&self.controller, input)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    const ID: &str = "c-0123456789abcdef0123456789abcdef";

    fn upload(offset: u64, size: u64, bytes: &[u8], sha256: &str) -> UploadChunk {
        UploadChunk {
            cell_id: ID.into(),
            generation: 1,
            command_id: "blob".into(),
            name: "blob.bin".into(),
            offset,
            size,
            sha256: sha256.into(),
            data: STANDARD.encode(bytes),
        }
    }

    fn cell() -> Cell {
        Cell {
            id: ID.into(),
            name: None,
            generation: 1,
            state: "running".into(),
            image: "busybox".into(),
            network: "none".into(),
            expires_at: 0,
            max_run_seconds: 60,
            resources: None,
            #[cfg(feature = "containers")]
            isolation: None,
            #[cfg(feature = "containers")]
            limits: None,
        }
    }

    #[test]
    fn chunks_match_controller_bounds() {
        let size = CHUNK + 3;
        let full = vec![0xffu8; CHUNK as usize];
        let sha = "a".repeat(64);
        assert_eq!(upload(0, size, &full, &sha).check().unwrap(), full);
        assert!(upload(CHUNK, size, &[0, 1, 2], &sha).check().is_ok());
        assert_eq!(STANDARD.encode(&full).len(), ENCODED);
        let empty = digest(b"");
        assert!(upload(0, 0, b"", &empty).check().is_ok());
        assert!(upload(0, 2, b"\0\xff", &digest(b"\0\xff")).check().is_ok());
        for bad in [
            upload(0, 2, b"\0\xff", &sha),           // single chunk, wrong digest
            upload(0, size, &full[1..], &sha),       // short chunk
            upload(CHUNK, size, &[0, 1], &sha),      // short tail
            upload(1, size, &[0], &sha),             // unaligned
            upload(size, size, b"", &sha),           // at end
            upload(2 * CHUNK, size, b"", &sha),      // past end
            upload(0, MAX + 1, &full, &sha),         // too large
            upload(0, size, &full, &"A".repeat(64)), // uppercase digest
            upload(0, size, &full, "abc"),           // short digest
        ] {
            assert!(bad.check().is_err(), "{} {}", bad.offset, bad.size);
        }
        for name in ["../x", ".hidden", "a/b", "", "-x"] {
            let mut bad = upload(CHUNK, size, &[0, 1, 2], &sha);
            bad.name = name.into();
            assert!(bad.check().is_err(), "{name}");
        }
        for id in ["Bad", "a@0", "", "-a"] {
            let mut bad = upload(CHUNK, size, &[0, 1, 2], &sha);
            bad.command_id = id.into();
            assert!(bad.check().is_err(), "{id}");
        }
        let mut loose = upload(CHUNK, size, &[0, 1, 2], &sha);
        loose.data = "AAEC\n".into();
        assert!(loose.check().is_err());
        loose.data = "AAEC".into();
        assert!(loose.check().is_ok());
        loose.data = "AAE".into();
        assert!(loose.check().is_err());
    }

    #[test]
    fn upload_receipt_matches_guest_reply() {
        let size = CHUNK + 3;
        let sha = "a".repeat(64);
        let first = upload(0, size, &vec![1; CHUNK as usize], &sha).receipt("x".into(), false);
        assert!(confirmed(
            &json!({"id":ID,"offset":CHUNK,"complete":false}),
            &first
        ));
        assert!(!confirmed(&json!({"offset":CHUNK,"complete":true}), &first));
        assert!(!confirmed(&json!({"offset":size,"complete":false}), &first));
        let last = upload(CHUNK, size, &[1, 2, 3], &sha).receipt("x".into(), true);
        assert_eq!(
            (last.bytes, last.next_offset, last.complete),
            (3, size, true)
        );
        assert!(confirmed(&json!({"offset":size,"complete":true}), &last));
        let body = upload(CHUNK, size, &[1, 2, 3], &sha).body(4);
        let mut fields: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
        fields.sort();
        assert_eq!(
            fields,
            ["data", "generation", "name", "offset", "sha256", "size"]
        );
    }

    #[test]
    fn download_output_is_bounded_and_digested() {
        let reply = |data: &[u8], size: u64, sha: Value| json!({"id":ID,"data":STANDARD.encode(data),"size":size,"sha256":sha});
        let whole = b"\0binary\xff";
        let ok = decode_chunk(&reply(whole, 8, json!(digest(whole))), 0, None).unwrap();
        assert!(ok.complete && ok.next_offset == 8 && ok.sha256.is_some());
        let first = vec![7u8; CHUNK as usize];
        let head = decode_chunk(&reply(&first, CHUNK + 1, json!("b".repeat(64))), 0, None).unwrap();
        assert!(!head.complete && head.next_offset == CHUNK);
        let tail =
            decode_chunk(&reply(b"z", CHUNK + 1, Value::Null), CHUNK, Some(CHUNK + 1)).unwrap();
        assert!(tail.complete && tail.sha256.is_none());
        assert_eq!(tail.chunk_sha256, digest(b"z"));
        let empty = decode_chunk(&reply(b"", 0, json!(digest(b""))), 0, Some(0)).unwrap();
        assert!(empty.complete && empty.bytes == 0);
        for (r, offset, size) in [
            (reply(whole, 8, json!(digest(b"other"))), 0, None), // whole digest mismatch
            (reply(whole, 9, json!(digest(whole))), 0, None),    // short read
            (reply(whole, 8, Value::Null), 0, None),             // missing digest
            (reply(b"z", CHUNK + 1, json!(digest(b"z"))), CHUNK, None), // unexpected digest
            (reply(b"z", CHUNK + 1, Value::Null), CHUNK, Some(CHUNK + 2)), // size changed
            (reply(b"", 1, Value::Null), CHUNK, None),           // offset beyond file
            (reply(whole, MAX + 1, json!(digest(whole))), 0, None),
            (json!({"data":"%%","size":1,"sha256":Value::Null}), 0, None),
            (json!({"size":8,"sha256":digest(whole)}), 0, None),
        ] {
            assert!(decode_chunk(&r, offset, size).is_err(), "{r}");
        }
    }

    #[test]
    fn journal_fences_order_and_replay() {
        let dir = env::temp_dir().join(format!("binary-test-{:x}", getrandom::u64().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let s = Session {
            dir: dir.clone(),
            runner: "test".into(),
            scope: Scope::Cell {
                id: ID.into(),
                name: "sandbox-000000000000".into(),
                network: RunnerNetwork::None,
            },
        };
        let sha = "c".repeat(64);
        let size = 2 * CHUNK + 1;
        let full = vec![0u8; CHUNK as usize];
        let intent =
            |u: &UploadChunk| json!({"offset":u.offset,"chunk":digest(&u.check().unwrap())});
        let (a, b) = (
            upload(0, size, &full, &sha),
            upload(CHUNK, size, &full, &sha),
        );
        // A pending intent alone cannot authorize a receipt lookup. A
        // restore retains its entry ID and lease even on a reconnect.
        let mut restore = upload(0, 1, b"x", &digest(b"x"));
        restore.command_id = "recover".into();
        let original = restore.bound_claim(&cell(), Some("key-one"));
        let pending = intent(&restore);
        s.record("put-recover@0.json", &pending).unwrap();
        assert!(s.plan(&restore, &original, &pending).is_err());
        s.record("exec-recover.json", &original).unwrap();
        assert!(matches!(
            s.plan(&restore, &original, &pending),
            Ok(Step::Reconcile)
        ));
        let mut later = cell();
        later.expires_at += 1;
        for other in [
            restore.bound_claim(&cell(), None),
            restore.bound_claim(&cell(), Some("key-two")),
            restore.bound_claim(&later, Some("key-one")),
        ] {
            assert!(s.plan(&restore, &other, &pending).is_err());
        }
        // A later chunk cannot run ahead of its predecessor.
        s.record(&format!("exec-{}.json", a.command_id), &a.claim(&cell()))
            .unwrap();
        assert!(s.plan(&a, &json!({}), &intent(&a)).is_err());
        assert!(s.plan(&b, &b.claim(&cell()), &intent(&b)).is_err());
        assert!(matches!(
            s.plan(&a, &a.claim(&cell()), &intent(&a)),
            Ok(Step::Send)
        ));
        // An unconfirmed chunk may only reconcile with identical arguments.
        assert!(
            s.plan(&a, &a.bound_claim(&cell(), Some("key-one")), &intent(&a))
                .is_err()
        );
        assert!(matches!(
            s.plan(&a, &a.claim(&cell()), &intent(&a)),
            Ok(Step::Reconcile)
        ));
        let other = upload(0, size, &vec![1u8; CHUNK as usize], &sha);
        assert!(
            s.plan(&other, &other.claim(&cell()), &intent(&other))
                .is_err()
        );
        assert!(s.plan(&b, &b.claim(&cell()), &intent(&b)).is_err());
        s.record("done-blob@0.json", &a.receipt("x".into(), false))
            .unwrap();
        assert!(
            s.plan(&a, &a.claim(&cell()), &intent(&a))
                .unwrap_err()
                .contains("49152")
        );
        // The command claim binds name, size, digest and generation for every chunk.
        let mut moved = upload(CHUNK, size, &full, &sha);
        moved.name = "other.bin".into();
        assert!(
            s.plan(&moved, &moved.claim(&cell()), &intent(&moved))
                .is_err()
        );
        let mut rebooted = cell();
        rebooted.generation = 2;
        assert!(s.plan(&b, &b.claim(&rebooted), &intent(&b)).is_err());
        assert!(matches!(
            s.plan(&b, &b.claim(&cell()), &intent(&b)),
            Ok(Step::Send)
        ));
        // Reusing a command_id for a new file is refused locally.
        let mut again = upload(0, 1, b"x", &digest(b"x"));
        again.command_id = "blob".into();
        assert!(
            s.plan(&again, &again.claim(&cell()), &intent(&again))
                .is_err()
        );
        assert_ne!(
            s.command_key(ID, "blob@0").unwrap(),
            s.command_key(ID, "blob").unwrap()
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
