//! Immutable, operator-approved dependencies for one dedicated runner.
//! The launcher never unpacks, executes or returns the dependency bytes.
mod policy;
mod store;

use super::*;
use crate::sandbox::compute::pinned::{Object, read_file};
use policy::{Entry, Policy};
use std::{path::Path, time::Instant};
use store::Store;

const DENIED: &str = "Dependency cache unavailable for this runner or policy";
const EXPIRED: &str = "Dependency approval expired";
const CHANGED: &str =
    "The dependency or the target Cell changed. Check the approved digest, generation and lease.";
const UNCONFIRMED: &str = "Transfer unconfirmed. Check the target file and original journal before continuing. Do not start a second upload.";
const LIMIT: Duration = Duration::from_secs(45);

pub(crate) struct Source {
    folder: PathBuf,
    pin: String,
    runner: String,
    credentials: PathBuf,
    until: Instant,
}

fn wall() -> Result<Duration, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DENIED.into())
}

impl Source {
    pub(crate) fn configured(
        runner: &str,
        multi: bool,
        credentials: &Path,
    ) -> Result<Option<Self>, String> {
        let dir = env::var_os("CELLS_DEPENDENCY_DIR").map(PathBuf::from);
        let pin = env::var_os("CELLS_DEPENDENCIES_SHA256")
            .map(|s| s.into_string().map_err(|_| DENIED))
            .transpose()?;
        Self::open(runner, multi, credentials, dir, pin)
    }

    fn open(
        runner: &str,
        multi: bool,
        credentials: &Path,
        dir: Option<PathBuf>,
        pin: Option<String>,
    ) -> Result<Option<Self>, String> {
        let (folder, pin) = match (dir, pin) {
            (None, None) => return Ok(None),
            (Some(folder), Some(pin)) if multi => (folder, pin),
            _ => return Err(DENIED.into()),
        };
        let _lock = Store::lock(&folder)?;
        let mut source = Self {
            folder,
            pin,
            runner: runner.into(),
            credentials: credentials.into(),
            until: Instant::now(),
        };
        let p = source.policy()?;
        let now = wall()?;
        if now.as_secs() < p.issued_at {
            return Err(DENIED.into());
        }
        // Expired approvals allow explicit removal only. Rolling the wall
        // clock back cannot extend the lifetime of an open launcher.
        source.until += Duration::from_secs(p.expires_at).saturating_sub(now);
        Ok(Some(source))
    }

    pub(crate) fn allowed(&self, session: &Session) -> bool {
        matches!(session.scope, Scope::Runner) && session.runner == self.runner
    }

    fn policy(&self) -> Result<Policy, String> {
        // These pins identify the original installation. The mTLS client
        // separately validates scheduled renewals on each request.
        let cert =
            |file| read_file(&self.credentials.join(file), 65536).map(|bytes| digest(&bytes));
        let bytes = read_file(&self.folder.join("dependencies.json"), 16384)?;
        policy::parse(
            &bytes,
            &self.pin,
            &self.runner,
            &cert("ca.der")?,
            &cert("cert.der")?,
        )
        .map_err(|_| DENIED.into())
    }

    fn check(&self) -> Result<Policy, String> {
        let p = self.policy()?;
        if !p.active(wall()?.as_secs()) || Instant::now() >= self.until {
            return Err(EXPIRED.into());
        }
        Ok(p)
    }
}

impl Policy {
    fn select(&self, name: &str, sha256: &str) -> Result<&Entry, String> {
        self.dependencies
            .iter()
            .find(|e| e.name == name && e.sha256 == sha256)
            .ok_or_else(|| DENIED.into())
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Selection {
    dependency: String,
    sha256: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct FileTarget {
    dependency: String,
    sha256: String,
    cell_id: String,
    generation: u64,
    /// One plain filename in the isolated Cell's /work.
    filename: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Restore {
    #[serde(deserialize_with = "target_object")]
    #[schemars(with = "FileTarget")]
    target: FileTarget,
    /// One fresh command label, reused only to reconcile this exact transfer.
    #[schemars(length(min = 1, max = 32))]
    command_id: String,
}

fn target_object<'de, D: serde::Deserializer<'de>>(d: D) -> Result<FileTarget, D::Error> {
    Object::<FileTarget>::deserialize(d).map(|v| v.0)
}

#[derive(Serialize, schemars::JsonSchema)]
struct State {
    dependency: String,
    sha256: String,
    size: u64,
    cached: bool,
}

impl Entry {
    fn state(&self, cached: bool) -> State {
        State {
            dependency: self.name.clone(),
            sha256: self.sha256.clone(),
            size: self.size,
            cached,
        }
    }
}

#[derive(Serialize, schemars::JsonSchema)]
struct Listing {
    expires_at: u64,
    dependencies: Vec<State>,
}

#[derive(Serialize, schemars::JsonSchema)]
struct Restored {
    cell_id: String,
    generation: u64,
    filename: String,
    size: u64,
    sha256: String,
}

struct Transfer<'a> {
    source: &'a Source,
    session: Session,
    remote: &'a Remote,
    original: Cell,
    target: &'a FileTarget,
    entry: &'a Entry,
    until: Instant,
}

impl Transfer<'_> {
    fn guard(&self, current: &Cell) -> Result<(), String> {
        self.source.check()?;
        if self.original != *current
            || current.state != "running"
            || current.network != "none"
            || current.id != self.target.cell_id
            || current.generation != self.target.generation
            || wall()?.as_secs() >= current.expires_at
            || Instant::now() >= self.until
        {
            return Err(CHANGED.into());
        }
        Ok(())
    }

    async fn read(&self) -> Result<Vec<u8>, String> {
        let mut bytes = Vec::with_capacity(self.entry.size as usize);
        while (bytes.len() as u64) < self.entry.size {
            let offset = bytes.len() as u64;
            let req = DownloadChunk {
                cell_id: self.original.id.clone(),
                generation: self.original.generation,
                name: self.target.filename.clone(),
                offset,
                size: Some(self.entry.size),
            };
            let Json(chunk) = self
                .session
                .checked_download(self.remote, req, |c| self.guard(c))
                .await?;
            if offset == 0 && chunk.sha256.as_ref() != Some(&self.entry.sha256) {
                return Err(CHANGED.into());
            }
            let data = STANDARD
                .decode(chunk.untrusted_base64)
                .map_err(|_| CHANGED)?;
            bytes.extend(data);
        }
        if bytes.len() as u64 != self.entry.size || digest(&bytes) != self.entry.sha256 {
            return Err(CHANGED.into());
        }
        Ok(bytes)
    }

    async fn write(&self, command: &str, key: &str, bytes: &[u8]) -> Result<(), String> {
        for (i, data) in bytes.chunks(CHUNK as usize).enumerate() {
            let req = UploadChunk {
                cell_id: self.original.id.clone(),
                generation: self.original.generation,
                name: self.target.filename.clone(),
                command_id: command.into(),
                offset: i as u64 * CHUNK,
                size: self.entry.size,
                sha256: self.entry.sha256.clone(),
                data: STANDARD.encode(data),
            };
            self.session
                .checked_upload(self.remote, req, Some(key), |c| self.guard(c))
                .await?;
        }
        // A reconciled receipt proves a previous write. The guest might
        // have removed or edited the file since then. Check the actual bytes.
        if self.read().await? != bytes {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

impl Cells {
    fn cache_source(&self) -> Result<&Source, String> {
        let session = self.sandbox()?;
        self.tools
            .cache
            .as_ref()
            .filter(|c| c.allowed(session))
            .ok_or_else(|| DENIED.into())
    }

    async fn open_cache(&self, removal: bool) -> Result<(Store, Policy), String> {
        let start = Instant::now();
        let source = self.cache_source()?;
        let end = if removal {
            start + LIMIT
        } else {
            (start + LIMIT).min(source.until)
        };
        if start >= end {
            return Err(EXPIRED.into());
        }
        tokio::time::timeout_at(end.into(), self.sandbox()?.inventory(&self.controller))
            .await
            .map_err(|_| DENIED)??;
        let store = Store::lock(&source.folder)?;
        let policy = if removal {
            source.policy()?
        } else {
            source.check()?
        };
        if Instant::now() >= end {
            return Err(DENIED.into());
        }
        Ok((store, policy))
    }

    async fn transfer(&self, target: &FileTarget, command: Option<&str>) -> Result<State, String> {
        if !project::basename(&target.filename) || command.is_some_and(|cmd| !label(cmd)) {
            return Err("Use a plain guest filename and a valid command label".into());
        }
        let source = self.cache_source()?;
        let end = (Instant::now() + LIMIT).min(source.until);
        source.check()?.select(&target.dependency, &target.sha256)?;
        tokio::time::timeout_at(end.into(), self.transfer_checked(target, command, end))
            .await
            .map_err(|_| UNCONFIRMED)?
    }

    async fn transfer_checked(
        &self,
        target: &FileTarget,
        command: Option<&str>,
        end: Instant,
    ) -> Result<State, String> {
        let source = self.cache_source()?;
        let owner = self.sandbox()?;
        let session = owner.bind(&self.controller, &target.cell_id).await?;
        source.check()?;
        let original = session.running(&self.controller, target.generation).await?;
        let start = Instant::now();
        let lease = Duration::from_secs(original.expires_at)
            .checked_sub(wall()?)
            .ok_or(CHANGED)?;
        // One writer holds the same nonblocking lock through verification
        // and publication. A competing removal cannot race a restore.
        let store = Store::lock(&source.folder)?;
        let policy = source.check()?;
        let entry = policy.select(&target.dependency, &target.sha256)?;
        let key = policy.key(entry);
        let until = end.min(source.until).min(start + lease.min(LIMIT));
        let t = Transfer {
            source,
            session,
            remote: &self.controller,
            original,
            target,
            entry,
            until,
        };
        t.guard(&t.original)?;
        let operation = async {
            let captured = if let Some(cmd) = command {
                let bytes = store
                    .read(&key, entry.size, &entry.sha256)?
                    .ok_or("Dependency is not cached")?;
                t.write(cmd, &key, &bytes).await?;
                None
            } else {
                Some(t.read().await?)
            };
            let fresh = owner.bind(&self.controller, &target.cell_id).await?;
            t.guard(&fresh.running(&self.controller, target.generation).await?)?;
            if let Some(bytes) = captured {
                store.put_while(&key, &bytes, &entry.sha256, || t.guard(&t.original).is_ok())?;
            }
            Ok(entry.state(true))
        };
        tokio::time::timeout_at(until.into(), operation)
            .await
            .map_err(|_| UNCONFIRMED)?
    }
}

#[tool_router(router = cache_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        description = "List your runner's approved dependencies, exact SHA-256 values, sizes, expiry and verified local availability. Returns metadata only.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn list_dependencies(
        &self,
        Parameters(_): Parameters<Empty>,
    ) -> Result<Json<Listing>, String> {
        let (store, policy) = self.open_cache(false).await?;
        let mut dependencies = Vec::new();
        for entry in &policy.dependencies {
            let hit = store
                .read(&policy.key(entry), entry.size, &entry.sha256)?
                .is_some();
            dependencies.push(entry.state(hit));
        }
        self.cache_source()?.check()?;
        Ok(Json(Listing {
            expires_at: policy.expires_at,
            dependencies,
        }))
    }

    #[tool(
        description = "Save a file from an isolated running Cell's /work in the private runner cache. Only the exact bytes approved by list_dependencies can be saved. No overwrite or execution.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn cache_dependency(
        &self,
        Parameters(input): Parameters<FileTarget>,
    ) -> Result<Json<State>, String> {
        self.transfer(&input, None).await.map(Json)
    }

    #[tool(
        description = "Copy a verified dependency to a new plain filename in an isolated Cell's /work. Never overwrites or executes it. If a reply is lost, reconcile only with the identical command_id, arguments and original journal. Check the file before taking further action.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn restore_dependency(
        &self,
        Parameters(input): Parameters<Restore>,
    ) -> Result<Json<Restored>, String> {
        let target = input.target;
        let state = self.transfer(&target, Some(&input.command_id)).await?;
        Ok(Json(Restored {
            cell_id: target.cell_id,
            generation: target.generation,
            filename: target.filename,
            size: state.size,
            sha256: state.sha256,
        }))
    }

    #[tool(
        description = "Remove this runner's cached copy by exact name and SHA-256, including after approval expires. Existing files in Cells are unaffected.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn remove_cached_dependency(
        &self,
        Parameters(input): Parameters<Selection>,
    ) -> Result<Json<State>, String> {
        let (store, policy) = self.open_cache(true).await?;
        let entry = policy.select(&input.dependency, &input.sha256)?;
        store.remove(&policy.key(entry))?;
        self.cache_source()?.policy()?;
        Ok(Json(entry.state(false)))
    }
}

#[cfg(test)]
mod tests;
