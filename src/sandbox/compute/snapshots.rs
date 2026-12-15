//! One reserved disk snapshot per compute runner. Save and delete change the
//! slot. Launch consumes a Cell assignment and shares the create_cell journal.
use super::*;
use cells_core::snapshot::{self, Image, Save, Select, Slot};
use std::ffi::OsString;

const PATH: &str = "/v1/compute/snapshot";
const LEASE: u32 = 300;
const LEASE_SKEW: u64 = 5;
const NANO: Resources = Resources {
    vcpu: 1,
    memory_mib: 512,
    disk_gib: 1,
};
const DISABLED: &str =
    "CELLS_SNAPSHOT_ID requires a named compute runner and s- followed by 32 lowercase hex digits.";
const INVALID: &str = "Use the configured snapshot_id, current revision and a fresh 32-character lowercase hex request_id. Save also requires cell_id and generation.";
const TARGET: &str = "Use create_cell with class nano, arch arm64, image ubuntu and network isolated. Stop the Cell, detach any volume and check sandbox_status for the current generation, live lease and network none.";
const CHANGED: &str = "Snapshot state or request_id conflict. Check cell_snapshot for the current revision, source and last_request_id. Never replay an uncertain change.";
const EXPIRED: &str = "Cannot verify a live snapshot. Check source.expires_at with cell_snapshot. An expired snapshot requires explicit delete_cell_snapshot.";
const RECOVER: &str = "Snapshot change unconfirmed. Never replay it, even with another key. Call cell_snapshot. Require the same snapshot_id, exactly revision + 1, last_request_id equal to the original request_id and source matching the saved cell_id and generation or null for delete. Otherwise preserve the journal for operator review.";
const LAUNCH_RECOVER: &str = "Snapshot launch unconfirmed. Never replay it, even with another key. Call list_cells with the original user-provided launch request_id, then sandbox_status for the assigned Cell. An empty list is inconclusive.";

pub(crate) struct Source {
    runner: String,
    snapshot_id: String,
}

impl Source {
    pub(crate) fn configured(runner: &str, multi: bool) -> Result<Option<Self>, String> {
        Self::parse(runner, multi, env::var_os("CELLS_SNAPSHOT_ID"))
    }

    fn parse(runner: &str, multi: bool, id: Option<OsString>) -> Result<Option<Self>, String> {
        let Some(id) = id else {
            return Ok(None);
        };
        let snapshot_id = id.into_string().map_err(|_| DISABLED)?;
        if !multi || !label(runner) || runner == "operator" || !snapshot::valid_id(&snapshot_id) {
            return Err(DISABLED.into());
        }
        Ok(Some(Self {
            runner: runner.into(),
            snapshot_id,
        }))
    }

    pub(crate) fn allowed(&self, session: &Session) -> bool {
        matches!(session.scope, Scope::Runner) && session.runner == self.runner
    }

    pub(crate) async fn current(&self, remote: &Remote) -> Result<Slot, String> {
        let value = read(remote, PATH)
            .await
            .map_err(|_| "Cannot read the configured snapshot")?;
        Slot::checked(&value, &self.snapshot_id)
            .ok_or_else(|| "Cannot verify the configured snapshot".into())
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SaveInput {
    /// Exact configured ID from cell_snapshot.
    #[schemars(regex(pattern = "^s-[a-f0-9]{32}$"))]
    snapshot_id: String,
    /// Current odd revision of the empty slot.
    #[schemars(range(min = 1, max = 9007199254740989_u64))]
    revision: u64,
    /// Owned, stopped nano ARM64 Ubuntu Cell with no attached volume.
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    /// Current boot generation from sandbox_status.
    #[schemars(range(min = 1, max = 9007199254740990_u64))]
    generation: u64,
    /// Save a fresh random lowercase hex ID before calling.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SelectInput {
    /// Exact configured ID from cell_snapshot.
    #[schemars(regex(pattern = "^s-[a-f0-9]{32}$"))]
    snapshot_id: String,
    /// Current even revision of the image you reviewed.
    #[schemars(range(min = 2, max = 9007199254740990_u64))]
    revision: u64,
    /// Save a fresh random lowercase hex ID before calling.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

impl SelectInput {
    fn selection(&self) -> Select {
        Select {
            snapshot_id: self.snapshot_id.clone(),
            revision: self.revision,
        }
    }
}

// Require named fields even for the empty input. Never echo decoder errors
// containing caller-provided field names or values.
#[derive(schemars::JsonSchema)]
#[schemars(transparent)]
struct Args<T>(T);

trait Input: serde::de::DeserializeOwned {
    const ERROR: &'static str = INVALID;

    fn valid(&self) -> bool;
}

impl Input for Empty {
    const ERROR: &'static str = "cell_snapshot takes no arguments.";

    fn valid(&self) -> bool {
        true
    }
}

impl Input for SaveInput {
    fn valid(&self) -> bool {
        snapshot::valid_id(&self.snapshot_id)
            && (1..=snapshot::MAX - 2).contains(&self.revision)
            && !self.revision.is_multiple_of(2)
            && job::valid_id(&self.cell_id)
            && (1..snapshot::MAX).contains(&self.generation)
            && snapshot::key(&self.request_id)
    }
}

impl Input for SelectInput {
    fn valid(&self) -> bool {
        self.selection().valid() && snapshot::key(&self.request_id)
    }
}

impl<'de, T: Input> Deserialize<'de> for Args<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Value::deserialize(d)
            .ok()
            .filter(Value::is_object)
            .and_then(|v| serde_json::from_value::<T>(v).ok())
            .filter(Input::valid)
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom(T::ERROR))
    }
}

fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
        .filter(|&t| t > 0)
}

impl SaveInput {
    fn save(&self, bound: &Session, cell: &Cell) -> Result<Save, String> {
        if !matches!(&bound.scope, Scope::Cell { id, .. } if id == &self.cell_id)
            || cell.id != self.cell_id
            || cell.generation != self.generation
            || cell.state != "stopped"
            || cell.image != "ubuntu:24.04"
            || cell.network != "none"
            || cell.resources.as_ref() != Some(&NANO)
        {
            return Err(TARGET.into());
        }
        let save = Save {
            snapshot_id: self.snapshot_id.clone(),
            revision: self.revision,
            cell_id: cell.id.clone(),
            generation: cell.generation,
            expires_at: cell.expires_at,
        };
        if !save.valid() {
            return Err(TARGET.into());
        }
        Ok(save)
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum Change {
    Save(Save),
    Delete(Select),
}

impl Change {
    fn action(&self) -> &'static str {
        match self {
            Self::Save(_) => "save",
            Self::Delete(_) => "delete",
        }
    }

    fn require_lease(&self) -> Result<(), String> {
        if let Self::Save(save) = self
            && now().is_none_or(|t| t >= save.expires_at)
        {
            return Err(TARGET.into());
        }
        Ok(())
    }

    fn record_intent(&self, runner: &Session, slot: &Slot, key: &str) -> Result<(), String> {
        if !matches!(runner.scope, Scope::Runner) || !snapshot::key(key) {
            return Err(INVALID.into());
        }
        let (id, revision) = match self {
            Self::Save(c) if c.valid() && slot.source.is_none() => (&c.snapshot_id, c.revision),
            Self::Delete(c) if c.valid() && slot.source.is_some() => (&c.snapshot_id, c.revision),
            _ => return Err(CHANGED.into()),
        };
        if !slot.valid()
            || slot.snapshot_id != *id
            || slot.revision != revision
            || slot.last_request_id.as_deref() == Some(key)
        {
            return Err(CHANGED.into());
        }
        self.require_lease()?;
        runner
            .record(
                &format!("snapshot-{key}.json"),
                &json!({
                    "runner": runner.runner, "action": self.action(),
                    "request_id": key, "change": self
                }),
            )
            .map_err(|_| RECOVER.into())
    }

    fn confirmed(&self, reply: Value, key: &str) -> Result<Slot, String> {
        let id = match self {
            Self::Save(c) => &c.snapshot_id,
            Self::Delete(c) => &c.snapshot_id,
        };
        let slot = Slot::checked(&reply["snapshot"], id).ok_or(RECOVER)?;
        let confirmed = match self {
            Self::Save(c) => slot.confirms_save(c, key),
            Self::Delete(c) => slot.confirms_delete(c, key),
        };
        if !confirmed || reply != json!({"request_id": key, "snapshot": slot}) {
            return Err(RECOVER.into());
        }
        Ok(slot)
    }
}

fn launch_time(image: &Image) -> Option<u64> {
    now().filter(|t| (image.created_at..image.expires_at).contains(t))
}

// The clone gets its own lease. The worker can start it anywhere during the call.
fn fresh_lease(started: u64, received: u64, expires_at: u64) -> bool {
    let lease = u64::from(LEASE);
    started <= received
        && expires_at > received
        && started
            .checked_add(lease - LEASE_SKEW)
            .is_some_and(|min| expires_at >= min)
        && received
            .checked_add(lease + LEASE_SKEW)
            .is_some_and(|max| expires_at <= max)
}

struct Launch<'a> {
    runner: &'a Session,
    key: String,
    name: String,
    spec: Value,
    resources: Resources,
    select: Select,
    image: &'a Image,
}

impl<'a> Launch<'a> {
    fn claim(
        runner: &'a Session,
        policy: RunnerNetwork,
        inventory: &Inventory,
        input: SelectInput,
        slot: &'a Slot,
    ) -> Result<Self, String> {
        let select = input.selection();
        let provision = Provision {
            request_id: input.request_id,
            class: Some("nano".into()),
            image: Some("ubuntu".into()),
            arch: Some("arm64".into()),
            network: Some(Network::Isolated),
            ttl: LEASE,
            vcpu: None,
            memory_mib: None,
            disk_gib: None,
            name: None,
            #[cfg(feature = "containers")]
            isolation: None,
        };
        let (key, name, spec, resources) = provision.launch(&runner.runner, policy)?;
        if let Some(row) = inventory.cells.iter().find(|c| c.request_id == key) {
            return Err(format!(
                "Launch already assigned to {}. Check sandbox_status. Never replay it.",
                row.id
            ));
        }
        if !matches!(runner.scope, Scope::Runner)
            || !select.valid()
            || !slot.valid()
            || slot.snapshot_id != select.snapshot_id
            || slot.revision != select.revision
            || slot.last_request_id.as_ref() == Some(&provision.request_id)
            || slot.last_request_id.as_ref() == Some(&key)
        {
            return Err(CHANGED.into());
        }
        let image = slot.source.as_ref().ok_or(CHANGED)?;
        launch_time(image).ok_or(EXPIRED)?;
        runner
            .record(
                &format!("launch-{key}.json"),
                &json!({
                    "runner": runner.runner, "key": key, "spec": spec,
                    "snapshot": {
                        "snapshot_id": select.snapshot_id, "revision": select.revision,
                        "sha256": image.sha256
                    }
                }),
            )
            .map_err(|_| LAUNCH_RECOVER)?;
        Ok(Self {
            runner,
            key,
            name,
            spec,
            resources,
            select,
            image,
        })
    }

    fn receipt(&self, reply: &Value, started: u64, received: u64) -> Result<Cell, String> {
        // Snapshot launches always carry placement and the Firecracker disk profile.
        if reply["request_id"] != self.key
            || reply.get("error").is_some()
            || reply["snapshot_id"] != self.select.snapshot_id
            || reply["revision"].as_u64() != Some(self.select.revision)
            || reply["sha256"] != self.image.sha256
            || reply["id"] == self.image.cell_id
            || reply["arch"] != "arm64"
            || reply["trust"] != "private"
            || reply["runtime"] != "firecracker"
            || reply["disk_allocated_bytes"]
                .as_u64()
                .is_none_or(|bytes| bytes < 1 << 30)
        {
            return Err(LAUNCH_RECOVER.into());
        }
        let cell = self
            .runner
            .verify_create(reply, &self.name, LEASE, &self.spec, &self.resources)
            .map_err(|_| LAUNCH_RECOVER)?;
        if !fresh_lease(started, received, cell.expires_at) {
            return Err(LAUNCH_RECOVER.into());
        }
        self.runner
            .record(&format!("receipt-{}.json", self.key), &cell)
            .map_err(|_| LAUNCH_RECOVER)?;
        Ok(cell)
    }
}

impl Cells {
    fn snapshot_source(&self, id: Option<&str>) -> Result<(&Session, &Source), String> {
        let runner = self.sandbox()?;
        let source = self
            .tools
            .snapshot
            .as_ref()
            .filter(|s| s.allowed(runner))
            .ok_or(DISABLED)?;
        if id.is_some_and(|id| id != source.snapshot_id) {
            return Err(INVALID.into());
        }
        Ok((runner, source))
    }

    async fn change_snapshot(
        &self,
        runner: &Session,
        source: &Source,
        change: Change,
        key: &str,
    ) -> Result<Json<Slot>, String> {
        let current = source.current(&self.controller).await?;
        change.record_intent(runner, &current, key)?;
        change.require_lease().map_err(|_| {
            "Cannot verify the lease after journaling. No save sent. The request_id is reserved."
        })?;
        let reply = job::mutate(
            &self.controller,
            Request::post(format!("{PATH}/{}", change.action())),
            key,
            json!(change),
        )
        .await
        .map_err(|_| RECOVER)?;
        change.confirmed(reply, key).map(Json)
    }
}

#[tool_router(router = snapshot_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        description = "Read the reserved snapshot slot. Expired images remain until explicitly deleted. After a lost save or delete reply require the same snapshot_id, exactly revision + 1, last_request_id equal to the original request_id and source matching the saved cell_id and generation or null for delete. Later revisions are inconclusive. Never replay an uncertain change.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn cell_snapshot(
        &self,
        Parameters(_): Parameters<Args<Empty>>,
    ) -> Result<Json<Slot>, String> {
        let (runner, source) = self.snapshot_source(None)?;
        let _lock = runner.lock().await?;
        runner.authorize(&self.controller).await?;
        source.current(&self.controller).await.map(Json)
    }

    #[tool(
        description = "Save the stopped Cell's disk in the empty slot for 30 minutes. Use a nano arm64 Ubuntu Cell with isolated networking (none), a live lease and any volume detached. Confirm generation with sandbox_status and revision with cell_snapshot. Keep a fresh request_id. On uncertainty inspect cell_snapshot and never replay.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn save_cell_snapshot(
        &self,
        Parameters(args): Parameters<Args<SaveInput>>,
    ) -> Result<Json<Slot>, String> {
        let input = args.0;
        let (runner, source) = self.snapshot_source(Some(&input.snapshot_id))?;
        let bound = runner.bind(&self.controller, &input.cell_id).await?;
        let _cell_lock = bound.lock().await?;
        let cell = bound
            .current_compute_on(&self.controller, Some("arm64"))
            .await?;
        let save = input.save(&bound, &cell)?;
        let _runner_lock = runner.lock().await?;
        // Cell status omits attachments. Check the reserved volume when opted
        // in. The controller must enforce detachment atomically on every save.
        #[cfg(feature = "volumes")]
        if let Some(volume) = &self.tools.volume
            && (!volume.allowed(runner)
                || volume.current(&self.controller).await?.attached_to.as_ref() == Some(&cell.id))
        {
            return Err(TARGET.into());
        }
        self.change_snapshot(runner, source, Change::Save(save), &input.request_id)
            .await
    }

    #[tool(
        description = "Permanently delete the reviewed snapshot, including an expired image. Use the exact revision from cell_snapshot and a fresh request_id. On uncertainty inspect cell_snapshot for the next revision, matching last_request_id and null source. Never replay.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn delete_cell_snapshot(
        &self,
        Parameters(args): Parameters<Args<SelectInput>>,
    ) -> Result<Json<Slot>, String> {
        let input = args.0;
        let (runner, source) = self.snapshot_source(Some(&input.snapshot_id))?;
        let _lock = runner.lock().await?;
        runner.authorize(&self.controller).await?;
        self.change_snapshot(
            runner,
            source,
            Change::Delete(input.selection()),
            &input.request_id,
        )
        .await
    }

    #[tool(
        description = "Launch a new isolated nano arm64 Ubuntu Cell with a 300-second lease from the exact unexpired revision reviewed with cell_snapshot. Keep a fresh request_id. After a lost reply call list_cells with the original user-provided launch request_id, then sandbox_status. An empty list is inconclusive. Never replay an uncertain launch.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn launch_cell_snapshot(
        &self,
        Parameters(args): Parameters<Args<SelectInput>>,
    ) -> Result<Json<Cell>, String> {
        let input = args.0;
        let (runner, source) = self.snapshot_source(Some(&input.snapshot_id))?;
        let _lock = runner.lock().await?;
        let (inventory, me) = runner.inventory_with_account(&self.controller).await?;
        let current = source.current(&self.controller).await?;
        let launch = Launch::claim(
            runner,
            runner.network_policy(&me),
            &inventory,
            input,
            &current,
        )?;
        // Recheck the image after journal sync and start the lease window at send.
        let started = launch_time(launch.image).ok_or(
            "Snapshot expired while journaling. No launch sent. The request_id is reserved.",
        )?;
        let reply = job::mutate(
            &self.controller,
            Request::post(format!("{PATH}/launch")),
            &launch.key,
            json!(launch.select),
        )
        .await
        .map_err(|_| LAUNCH_RECOVER)?;
        let received = now().ok_or(LAUNCH_RECOVER)?;
        launch.receipt(&reply, started, received).map(Json)
    }
}

#[cfg(test)]
mod tests;
