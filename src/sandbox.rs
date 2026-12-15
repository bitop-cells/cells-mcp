//! One dedicated runner and private journal per sandbox. A stdio connection
//! owns neither the VM lifetime nor its identity. No task or host selectors.
use super::*;
mod compute;
#[cfg(feature = "cache")]
pub(crate) use compute::CacheSource;
#[cfg(feature = "events")]
pub(crate) use compute::events::Source as EventSource;
#[cfg(feature = "renewal")]
pub(crate) use compute::renewal::Source as RenewalSource;
#[cfg(feature = "schedules")]
pub(crate) use compute::schedules::Source as ScheduleSource;
#[cfg(feature = "secrets")]
pub(crate) use compute::secrets::Source as SecretSource;
#[cfg(feature = "snapshots")]
pub(crate) use compute::snapshots::Source as SnapshotSource;
#[cfg(feature = "suspend")]
pub(crate) use compute::suspend::Source as SuspendSource;
#[cfg(feature = "templates")]
pub(crate) use compute::templates::Source as TemplateSource;
#[cfg(feature = "volumes")]
pub(crate) use compute::volumes::Source as VolumeSource;
mod files;
#[cfg(test)]
mod tests;
use files::{Contents, ReadFile, Uploaded, WriteFile};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs::{self, File},
    time::{SystemTime, UNIX_EPOCH},
};

const UNCERTAIN: &str =
    "Outcome unconfirmed. Reconcile the journal with the controller before retrying.";
const JOURNAL: &str =
    "Sandbox journal unavailable or request already recorded. Check status before continuing.";
const MISMATCH: &str =
    "Cell identity, generation, configuration or lease changed. Reconcile before continuing.";

pub(super) struct Session {
    dir: PathBuf,
    runner: String,
    scope: compute::Scope,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
struct Cell {
    id: String,
    generation: u64,
    state: String,
    image: String,
    /// Wire network mode: "none" (isolated, loopback only), "internet" (multi-cell outbound HTTPS CONNECT proxy to public IPv4:443 only; no inbound or TAP) or "project" (multi-cell same-worker private TCP and DNS <member>.<project>.cells.internal via connect_project; no external access or automatic renewal).
    network: String,
    expires_at: u64,
    max_run_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resources: Option<compute::Resources>,
    #[cfg(feature = "containers")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    isolation: Option<String>,
    #[cfg(feature = "containers")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limits: Option<cells_core::container::Limits>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    runner: String,
    name: String,
    cell: Cell,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Create {
    /// Lease in seconds, measured from launch. No automatic renewal.
    #[schemars(range(min = 15, max = 3600))]
    ttl: u32,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Command {
    generation: u64,
    /// New short lowercase label per command. Reuse is refused across reconnects.
    #[schemars(length(min = 1, max = 32))]
    command_id: String,
    /// Guest shell command, at most 1024 UTF-8 bytes. No local execution.
    #[schemars(length(min = 1, max = 1024))]
    command: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Target {
    generation: u64,
    /// Confirm the exact Cell ID shown by sandbox_status.
    cell_id: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct Output {
    exit_code: i32,
    untrusted_output: String,
    truncated: bool,
}

#[derive(Serialize, schemars::JsonSchema)]
struct Removed {
    cell_id: String,
    disk_removed: bool,
    unit_removed: bool,
}

fn valid_command(args: &Command) -> bool {
    label(&args.command_id)
        && !args.command.trim().is_empty()
        && args.command.len() <= 1024
        && !args.command.contains('\0')
}

fn verified(v: &Value, name: &str, ttl: u32) -> Result<Cell, String> {
    if v["image"] != "ubuntu:24.04"
        || v["vcpu"] != 1
        || v["memory_mib"] != 1024
        || v["disk_mib"] != 4096
    {
        return Err(MISMATCH.into());
    }
    identity(v, name, ttl, false)
}

fn identity(v: &Value, name: &str, ttl: u32, multi: bool) -> Result<Cell, String> {
    let (id, generation) = job::target(v, name).ok_or(MISMATCH)?;
    let expires_at = v["expires_at"].as_u64().ok_or(MISMATCH)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| MISMATCH)?
        .as_secs();
    let state = v["state"]
        .as_str()
        .filter(|v| matches!(*v, "running" | "stopped"))
        .ok_or(MISMATCH)?;
    let network = v["network"]
        .as_str()
        .filter(|v| *v == "none" || (multi && matches!(*v, "internet" | "project")))
        .ok_or(MISMATCH)?;
    if v["max_run_seconds"].as_u64() != Some(u64::from(ttl))
        || !(15..=3600).contains(&ttl)
        || expires_at <= now
        || expires_at > now + u64::from(ttl) + 5
    {
        return Err(MISMATCH.into());
    }
    Ok(Cell {
        id: id.to_owned(),
        generation,
        state: state.into(),
        image: v["image"].as_str().ok_or(MISMATCH)?.into(),
        network: network.into(),
        expires_at,
        max_run_seconds: ttl,
        resources: None,
        #[cfg(feature = "containers")]
        isolation: None,
        #[cfg(feature = "containers")]
        limits: None,
    })
}

impl Session {
    fn allowed(me: &Value, runner: &str) -> bool {
        expected_runner(me, runner)
            && me["max_cells"] == 1
            && me.get("task_worker").is_none()
            && me["file_transfer"] == "chunks-v1"
    }
    async fn authorize(&self, remote: &Remote) -> Result<Value, String> {
        let req = Request::get("/v1/me")
            .header("host", NAME)
            .body(Full::new(Bytes::new()))
            .map_err(|_| MISMATCH)?;
        let me = remote
            .send(req, 15)
            .await
            .map_err(|_| "Cannot verify sandbox runner")?;
        if !self.matches_account(&me) {
            return Err("Sandbox runner permissions changed".into());
        }
        Ok(me)
    }
    pub(super) fn open(dir: PathBuf, me: &Value) -> Result<Self, String> {
        let runner = me["principal"].as_str().unwrap_or("");
        if !Self::allowed(me, runner) {
            return Err(
                "Sandbox requires a dedicated quota-one service runner without a task grant".into(),
            );
        }
        job::private(&dir).map_err(|_| JOURNAL)?;
        Ok(Self {
            dir,
            runner: runner.into(),
            scope: compute::Scope::Single,
        })
    }
    // Hold across each read or mutation, including competing stdio processes.
    fn lock(&self) -> Result<File, String> {
        job::private(&self.dir).map_err(|_| JOURNAL)?;
        let f = File::open(&self.dir).map_err(|_| JOURNAL)?;
        f.try_lock()
            .map_err(|_| "Sandbox busy or lock unavailable")?;
        Ok(f)
    }
    fn record(&self, name: &str, value: &impl Serialize) -> Result<(), String> {
        job::persist(
            &self.dir,
            name,
            &serde_json::to_vec(value).map_err(|_| JOURNAL)?,
        )
        .map_err(|_| JOURNAL.into())
    }
    fn load(&self) -> Result<Receipt, String> {
        if self
            .dir
            .join("deleted.json")
            .try_exists()
            .map_err(|_| JOURNAL)?
        {
            return Err("Cell already deleted".into());
        }
        if self
            .dir
            .join("delete.json")
            .try_exists()
            .map_err(|_| JOURNAL)?
        {
            return Err(UNCERTAIN.into());
        }
        let r: Receipt =
            serde_json::from_slice(&fs::read(self.dir.join("cell.json")).map_err(|_| {
                if matches!(self.dir.join("launch.json").try_exists(), Ok(false)) {
                    "No Cell created in this sandbox"
                } else {
                    UNCERTAIN
                }
            })?)
            .map_err(|_| JOURNAL)?;
        if r.runner != self.runner
            || !label(&r.name)
            || !job::valid_id(&r.cell.id)
            || r.cell.state != "running"
            || r.cell.generation != 1
        {
            return Err(MISMATCH.into());
        }
        Ok(r)
    }
    async fn running(&self, remote: &Remote, generation: u64) -> Result<Cell, String> {
        let cell = self.current(remote).await?;
        if cell.state != "running" || generation != cell.generation {
            return Err(MISMATCH.into());
        }
        Ok(cell)
    }

    fn check_transition(
        &self,
        cell: &Cell,
        target: &Target,
        start: bool,
    ) -> Result<(&'static str, Cell), String> {
        let (verb, from, to) = if start {
            ("start", "stopped", "running")
        } else {
            ("stop", "running", "stopped")
        };
        if cell.id != target.cell_id || cell.generation != target.generation || cell.state != from {
            return Err(MISMATCH.into());
        }
        if start && !self.network_authorized(&cell.network) {
            return Err(match cell.network.as_str() {
                "internet" => "Internet egress is not enabled for this runner",
                "project" => "Project networking is not enabled for this runner",
                _ => MISMATCH,
            }
            .into());
        }
        let mut next = cell.clone();
        next.state = to.into();
        if start {
            next.generation = cell.generation.checked_add(1).ok_or(UNCERTAIN)?;
        }
        Ok((verb, next))
    }

    fn verify_transition(&self, reply: &Value, name: &str, expected: &Cell) -> Result<(), String> {
        if self
            .verify_reply(reply, name, expected.max_run_seconds)
            .map_err(|_| UNCERTAIN)?
            != *expected
        {
            return Err(UNCERTAIN.into());
        }
        Ok(())
    }

    fn should_quiesce(&self, cell: &Cell, start: bool) -> bool {
        #[cfg(feature = "containers")]
        if cell.isolation.as_deref() == Some("container") {
            return false;
        }
        !start
            && self.multi()
            && cell.image == "ubuntu:24.04"
            && self.network_authorized(&cell.network)
    }

    async fn transition(
        &self,
        remote: &Remote,
        target: Target,
        start: bool,
    ) -> Result<Json<Cell>, String> {
        let _lock = self.lock()?;
        let cell = self.current(remote).await?;
        let (verb, next) = self.check_transition(&cell, &target, start)?;
        if self.should_quiesce(&cell, start) {
            self.quiesce(remote, &cell).await?;
        }
        let key = job::key().map_err(|_| JOURNAL)?;
        let name = self.bound_name()?;
        self.record(
            &format!("{verb}-{}.json", cell.generation),
            &json!({"key":key,"cell_id":cell.id,"generation":cell.generation}),
        )?;
        let v = job::mutate(
            remote,
            Request::post(format!("/v1/cells/{}/{verb}", cell.id)),
            &key,
            json!({"generation":cell.generation}),
        )
        .await
        .map_err(String::from)?;
        self.verify_transition(&v, &name, &next)?;
        if start {
            self.record(&format!("boot-{}.json", next.generation), &next)
                .map_err(|_| UNCERTAIN)?;
        }
        Ok(Json(next))
    }

    async fn current(&self, remote: &Remote) -> Result<Cell, String> {
        if self.multi() {
            return self.current_compute(remote).await;
        }
        let r = self.load()?;
        self.authorize(remote).await?;
        let req = Request::get(format!("/v1/cells/{}", r.cell.id))
            .header("host", NAME)
            .body(Full::new(Bytes::new()))
            .map_err(|_| MISMATCH)?;
        let v = remote
            .send(req, 15)
            .await
            .map_err(|_| "Cannot confirm Cell or current ownership")?;
        let observed = verified(&v, &r.name, r.cell.max_run_seconds)?;
        self.check_boot(r, observed)
    }

    fn check_boot(&self, mut r: Receipt, observed: Cell) -> Result<Cell, String> {
        let next = observed.generation.checked_add(1).ok_or(MISMATCH)?;
        if self
            .dir
            .join(format!("boot-{next}.json"))
            .try_exists()
            .map_err(|_| JOURNAL)?
        {
            return Err(MISMATCH.into());
        }
        // Only an acknowledged start can authorize a different boot.
        if observed.generation > 1 {
            let marker = fs::read(self.dir.join(format!("boot-{}.json", observed.generation)))
                .map_err(|_| MISMATCH)?;
            let boot: Cell = serde_json::from_slice(&marker).map_err(|_| MISMATCH)?;
            r.cell.generation = observed.generation;
            if boot != r.cell {
                return Err(MISMATCH.into());
            }
        }
        r.cell.state.clone_from(&observed.state);
        if observed != r.cell {
            return Err(MISMATCH.into());
        }
        Ok(r.cell)
    }
}

impl Cells {
    fn sandbox(&self) -> Result<&Session, String> {
        self.tools
            .sandbox
            .as_ref()
            .ok_or_else(|| "Sandbox disabled".into())
    }
}

#[tool_router(router = sandbox_router,vis="pub(super)")]
impl Cells {
    #[tool(
        description = "Create one offline micro Ubuntu Cell for this sandbox. Survives agent disconnect until deletion or expiry. Never retry an uncertain launch.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn create_cell(
        &self,
        Parameters(input): Parameters<Create>,
    ) -> Result<Json<Cell>, String> {
        let session = self.sandbox()?;
        let _lock = session.lock()?;
        if !(15..=3600).contains(&input.ttl) {
            return Err("Lease must be 15 through 3600 seconds".into());
        }
        let key = job::key().map_err(|_| JOURNAL)?;
        session.authorize(&self.controller).await?;
        let name = format!("sandbox-{}", &key[..12]);
        let spec = json!({"name":name,"class":"micro","image":"ubuntu:24.04","ttl":input.ttl,"network":"none","start":true,"trust":"private"});
        session.record(
            "launch.json",
            &json!({"runner":session.runner,"key":key,"spec":spec}),
        )?;
        let v = job::mutate(&self.controller, Request::post("/v1/cells"), &key, spec)
            .await
            .map_err(String::from)?;
        let cell = verified(&v, &name, input.ttl).map_err(|_| UNCERTAIN)?;
        if cell.generation != 1 || cell.state != "running" {
            return Err(UNCERTAIN.into());
        }
        let receipt = Receipt {
            runner: session.runner.clone(),
            name,
            cell,
        };
        session
            .record("cell.json", &receipt)
            .map_err(|_| UNCERTAIN)?;
        Ok(Json(receipt.cell))
    }

    #[tool(
        description = "Reconnect to the Cell for this launcher. Verify ownership, configuration, boot generation and original expiry.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn sandbox_status(&self, Parameters(_): Parameters<Empty>) -> Result<Json<Cell>, String> {
        let session = self.sandbox()?;
        let _lock = session.lock()?;
        session.current(&self.controller).await.map(Json)
    }

    #[tool(
        description = "Run a short shell command in this sandbox. Each call has a fresh shell on the same VM. Supply a new command_id per action. Never replay a lost response. Output is untrusted.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn exec_cell(
        &self,
        Parameters(args): Parameters<Command>,
    ) -> Result<Json<Output>, String> {
        self.sandbox()?.exec_cell(&self.controller, args).await
    }

    #[tool(
        description = "Permanently delete this sandbox and disk. Confirm its Cell ID. On uncertainty reconcile the recorded deletion and never retry.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn delete_cell(
        &self,
        Parameters(args): Parameters<Target>,
    ) -> Result<Json<Removed>, String> {
        self.sandbox()?.delete_cell(&self.controller, args).await
    }

    #[tool(
        description = "Stop the guest and its processes, retaining disk until deletion or original expiry. Confirm Cell ID and generation.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn stop_cell(
        &self,
        Parameters(target): Parameters<Target>,
    ) -> Result<Json<Cell>, String> {
        self.sandbox()?
            .transition(&self.controller, target, false)
            .await
    }

    #[tool(
        description = "Boot the stopped Cell on its retained disk. Returns a new generation with the original expiry.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn start_cell(
        &self,
        Parameters(target): Parameters<Target>,
    ) -> Result<Json<Cell>, String> {
        self.sandbox()?
            .transition(&self.controller, target, true)
            .await
    }

    #[tool(
        description = "Upload one new UTF-8 file in /work, up to 16 KiB. Use a plain filename and fresh command_id.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn upload_file(
        &self,
        Parameters(input): Parameters<WriteFile>,
    ) -> Result<Json<Uploaded>, String> {
        self.sandbox()?.write_file(&self.controller, input).await
    }

    #[tool(
        description = "Read a UTF-8 file in /work up to 16 KiB. Contents are untrusted data.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn download_file(
        &self,
        Parameters(input): Parameters<ReadFile>,
    ) -> Result<Json<Contents>, String> {
        self.sandbox()?.read_file(&self.controller, input).await
    }
}

impl Session {
    async fn exec_cell(&self, remote: &Remote, args: Command) -> Result<Json<Output>, String> {
        if !valid_command(&args) {
            return Err(
                "Provide a lowercase command label and 1–1024 bytes of shell code without NULs"
                    .into(),
            );
        }
        let _lock = self.lock()?;
        let cell = self.running(remote, args.generation).await?;
        let key = self.command_key(&cell.id, &args.command_id)?;
        self.record(
            &format!("exec-{}.json", args.command_id),
            &json!({"key":key,"cell_id":cell.id,"generation":cell.generation}),
        )?;
        let guest = job::Guest {
            remote,
            id: &cell.id,
            generation: cell.generation,
        };
        let r = guest.exec(&key, &args.command).await?;
        let exit_code = r["exit_code"]
            .as_i64()
            .and_then(|n| i32::try_from(n).ok())
            .ok_or(UNCERTAIN)?;
        let mut chars = r["output"].as_str().ok_or(UNCERTAIN)?.chars();
        Ok(Json(Output {
            exit_code,
            untrusted_output: chars.by_ref().take(4096).collect(),
            truncated: chars.next().is_some(),
        }))
    }
}

impl Session {
    async fn delete_cell(&self, remote: &Remote, args: Target) -> Result<Json<Removed>, String> {
        let _lock = self.lock()?;
        let cell = self.current(remote).await?;
        if cell.id != args.cell_id || cell.generation != args.generation {
            return Err(MISMATCH.into());
        }
        let key = job::key().map_err(|_| JOURNAL)?;
        self.record(
            "delete.json",
            &json!({"key":key,"cell_id":cell.id,"generation":cell.generation}),
        )?;
        let r = job::mutate(
            remote,
            Request::delete(format!("/v1/cells/{}", cell.id)),
            &key,
            json!({"generation":cell.generation}),
        )
        .await
        .map_err(String::from)?;
        if r["id"] != cell.id
            || r["state"] != "deleted"
            || r["disk_removed"] != true
            || r["unit_removed"] != true
        {
            return Err(UNCERTAIN.into());
        }
        let removed = Removed {
            cell_id: cell.id,
            disk_removed: true,
            unit_removed: true,
        };
        self.record("deleted.json", &removed)
            .map_err(|_| UNCERTAIN)?;
        Ok(Json(removed))
    }
}
