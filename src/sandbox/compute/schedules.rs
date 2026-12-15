//! One reviewed schedule per named runner. Only starting a schedule needs
//! live Cell access. History and cancellation survive loss of the Cell.
use super::*;
use cells_core::schedule::{Plan, RunState, State, Status, key};
use std::{ffi::OsString, marker::PhantomData};

const PATH: &str = "/v1/compute/schedule";
const DISABLED: &str = "CELLS_SCHEDULE_ID requires a named compute runner and a valid schedule ID.";
const INVALID: &str = "Expected the configured schedule, exact named fields and a fresh 32-character lowercase hex request_id distinct from the other IDs.";
const UNAVAILABLE: &str = "Cannot verify the configured schedule. Preserve the original IDs and use cell_schedule to reconcile. Never replay an uncertain change.";
const CHANGED: &str = "Cannot confirm the reviewed plan or schedule state. Call cell_schedule and check the plan and IDs. Never replay an uncertain change.";
const TARGET: &str = "Cannot confirm the runner's assignment, running Cell, generation or lease. Review cell_schedule and sandbox_status before starting.";
const RECOVER: &str = "Schedule change unconfirmed. Preserve the schedule_id, start_request_id and request_id. Call cell_schedule and compare the plan and IDs. Never replay the change, even with a new request_id.";

pub(crate) struct Source {
    runner: String,
    schedule_id: String,
}

impl Source {
    pub(crate) fn configured(runner: &str, multi: bool) -> Result<Option<Self>, String> {
        Self::parse(runner, multi, env::var_os("CELLS_SCHEDULE_ID"))
    }

    fn parse(runner: &str, multi: bool, id: Option<OsString>) -> Result<Option<Self>, String> {
        let Some(id) = id else {
            return Ok(None);
        };
        let schedule_id = id.into_string().map_err(|_| DISABLED)?;
        if !multi || !label(runner) || runner == "operator" || !key(&schedule_id) {
            return Err(DISABLED.into());
        }
        Ok(Some(Self {
            runner: runner.into(),
            schedule_id,
        }))
    }

    pub(crate) fn allowed(&self, session: &Session) -> bool {
        matches!(session.scope, Scope::Runner) && session.runner == self.runner
    }

    fn from_tools(tools: &Tools) -> Result<(&Self, &Session), String> {
        let runner = tools.sandbox.as_ref().ok_or(DISABLED)?;
        let source = tools
            .schedules
            .as_ref()
            .filter(|s| s.allowed(runner))
            .ok_or(DISABLED)?;
        Ok((source, runner))
    }

    fn request() -> Result<Request<Full<Bytes>>, String> {
        Request::get(PATH)
            .header("host", NAME)
            .body(Full::new(Bytes::new()))
            .map_err(|_| UNAVAILABLE.into())
    }

    fn status(&self, bytes: &[u8]) -> Option<Status> {
        Status::parse(bytes).filter(|s| s.plan.schedule_id == self.schedule_id && s.valid())
    }

    pub(crate) async fn current(
        &self,
        session: &Session,
        remote: &Remote,
    ) -> Result<Status, String> {
        if !self.allowed(session) {
            return Err(DISABLED.into());
        }
        let req = Self::request()?;
        session.authorize(remote).await.map_err(|_| UNAVAILABLE)?;
        let bytes = remote
            .get_exact(req, 15, 8192)
            .await
            .map_err(|_| UNAVAILABLE)?;
        self.status(&bytes).ok_or_else(|| UNAVAILABLE.into())
    }
}

// Require maps at both levels. Deserializing straight from MapAccess keeps
// duplicate-field checks and avoids echoing caller-controlled diagnostics.
fn named<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(d: D) -> Result<T, D::Error> {
    struct Named<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Named<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("named fields")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }

    d.deserialize_map(Named::<T>(PhantomData))
        .map_err(|_| serde::de::Error::custom(INVALID))
}

#[derive(schemars::JsonSchema)]
#[schemars(transparent)]
struct Args<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Args<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        named(d).map(Self)
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Start {
    /// Exact approved plan reviewed in cell_schedule, including the command digest and timing.
    #[serde(deserialize_with = "named")]
    #[schemars(with = "Plan")]
    plan: Plan,
    /// Save this fresh ID as the start_request_id before starting.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Cancel {
    /// Configured schedule ID from cell_schedule.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    schedule_id: String,
    /// Exact request ID of the active start.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    start_request_id: String,
    /// Save a fresh ID distinct from both other IDs before cancelling.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

enum Change {
    Start(Start),
    Cancel(Cancel),
}

impl Change {
    fn action(&self) -> &'static str {
        match self {
            Self::Start(_) => "start",
            Self::Cancel(_) => "cancel",
        }
    }

    fn request_id(&self) -> &str {
        match self {
            Self::Start(input) => &input.request_id,
            Self::Cancel(input) => &input.request_id,
        }
    }

    fn valid_for(&self, source: &Source) -> bool {
        let id = self.request_id();
        key(id)
            && id != source.schedule_id
            && match self {
                Self::Start(input) => {
                    input.plan.schedule_id == source.schedule_id && input.plan.valid()
                }
                Self::Cancel(input) => {
                    input.schedule_id == source.schedule_id
                        && key(&input.start_request_id)
                        && input.start_request_id != input.schedule_id
                        && input.start_request_id != id
                }
            }
    }

    fn reviewed(&self, current: &Status) -> bool {
        match self {
            Self::Start(input) => current.state == State::Approved && current.plan == input.plan,
            Self::Cancel(input) => {
                current.plan.schedule_id == input.schedule_id
                    && current.state == State::Active
                    && current.start_request_id.as_deref() == Some(input.start_request_id.as_str())
                    && current.cancel_request_id.is_none()
                    && !current
                        .runs
                        .iter()
                        .any(|r| r.operation_id.as_ref() == Some(&input.request_id))
            }
        }
    }

    fn request(&self) -> Result<Request<Full<Bytes>>, String> {
        let body = match self {
            Self::Start(input) => json!({"plan": input.plan}),
            Self::Cancel(input) => json!({
                "schedule_id": input.schedule_id, "start_request_id": input.start_request_id
            }),
        };
        Request::post(format!("{PATH}/{}", self.action()))
            .header("host", NAME)
            .header("content-type", "application/json")
            .header("idempotency-key", self.request_id())
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(|_| INVALID.into())
    }

    // Under the runner lock, reserve the key across both actions and the
    // action across all keys. Neither claim is removed on a lost reply.
    fn record(&self, runner: &Session, current: &Status) -> Result<(), String> {
        let action = self.action();
        let request_id = self.request_id();
        if !matches!(runner.scope, Scope::Runner)
            || !key(request_id)
            || !key(&current.plan.schedule_id)
        {
            return Err(INVALID.into());
        }
        let claim = format!("schedule-{action}-{}.json", current.plan.schedule_id);
        if !matches!(runner.dir.join(&claim).try_exists(), Ok(false)) {
            return Err(RECOVER.into());
        }
        runner
            .record(
                &format!("schedule-{request_id}.json"),
                &json!({
                    "runner": runner.runner, "action": action, "plan": current.plan,
                    "start_request_id": current.start_request_id.as_deref().unwrap_or(request_id),
                    "request_id": request_id
                }),
            )
            .map_err(|_| RECOVER)?;
        runner
            .record(&claim, &json!({"request_id": request_id}))
            .map_err(|_| RECOVER.into())
    }

    fn confirms(&self, before: &Status, after: &Status, sent: u64, received: u64) -> bool {
        match self {
            Self::Start(input) => {
                let (Some(start), Some(first)) = (after.started_at, after.runs.first()) else {
                    return false;
                };
                after.state == State::Active
                    && after.runs.iter().all(|r| r.state == RunState::Pending)
                    && after.start_request_id.as_deref() == Some(input.request_id.as_str())
                    && after.cancel_request_id.is_none()
                    && sent > 0
                    && (sent..=received).contains(&start)
                    && start.checked_add(input.plan.interval_seconds) == Some(first.due_at)
            }
            Self::Cancel(input) => {
                after.state == State::Cancelled
                    && after.started_at == before.started_at
                    && after.start_request_id.as_deref() == Some(input.start_request_id.as_str())
                    && after.cancel_request_id.as_deref() == Some(input.request_id.as_str())
                    && cancellation_preserves_history(before, after)
            }
        }
    }
}

// A running check may finish between the last read and cancellation.
// Completed runs and existing admission identities cannot be rewritten.
fn cancellation_preserves_history(before: &Status, after: &Status) -> bool {
    use RunState::*;
    before.runs.len() == after.runs.len()
        && after
            .runs
            .iter()
            .any(|r| matches!(r.state, Running | Cancelled))
        && before
            .runs
            .iter()
            .zip(&after.runs)
            .all(|(old, new)| match old.state {
                Passed | Failed | Missed => old == new,
                Running => {
                    matches!(new.state, Running | Passed | Failed)
                        && old.operation_id == new.operation_id
                        && old.admitted_at == new.admitted_at
                }
                Pending => matches!(new.state, Cancelled | Running | Passed | Failed | Missed),
                _ => false,
            })
}

fn matches_cell(source: &Source, plan: &Plan, bound: &Session, cell: &Cell) -> bool {
    bound.runner == source.runner
        && matches!(&bound.scope, Scope::Cell { id, .. } if id == &plan.cell_id)
        && cell.id == plan.cell_id
        && cell.generation == plan.generation
        && cell.expires_at == plan.expires_at
        && cell.state == "running"
        && cell.image == "ubuntu:24.04"
        && cell.network == "none"
        && bound.network_authorized(&cell.network)
}

impl Cells {
    async fn change_schedule(&self, change: Change) -> Result<Json<Status>, String> {
        let (source, runner) = Source::from_tools(&self.tools)?;
        if !change.valid_for(source) {
            return Err(INVALID.into());
        }
        let remote = &self.controller;
        let _runner_lock = runner.lock().await.map_err(|_| RECOVER)?;
        let before = source.current(runner, remote).await?;
        if !change.reviewed(&before) {
            return Err(CHANGED.into());
        }
        // Only a verified plan can select a Cell. bind refreshes /me and
        // checks inventory. Hold the Cell lock through the single POST.
        let _cell_lock = if let Change::Start(input) = &change {
            if !before.can_start(now()) {
                return Err(CHANGED.into());
            }
            let plan = &input.plan;
            let bound = runner
                .bind(remote, &plan.cell_id)
                .await
                .map_err(|_| TARGET)?;
            let lock = bound.lock().await.map_err(|_| TARGET)?;
            let cell = bound.current_compute(remote).await.map_err(|_| TARGET)?;
            if !matches_cell(source, plan, &bound, &cell) || !before.can_start(now()) {
                return Err(TARGET.into());
            }
            Some(lock)
        } else {
            None
        };
        let req = change.request()?;
        change.record(runner, &before)?;
        // The remaining lease may have become too short during journal sync.
        let sent = now();
        if matches!(change, Change::Start(_)) && (sent == 0 || !before.can_start(sent)) {
            return Err(RECOVER.into());
        }
        let bytes = remote
            .send_exact(req, 15, 8192)
            .await
            .map_err(|_| RECOVER)?;
        let received = now();
        source
            .status(&bytes)
            .filter(|after| before.same_plan(after))
            .filter(|after| change.confirms(&before, after, sent, received))
            .map(Json)
            .ok_or_else(|| RECOVER.into())
    }
}

#[tool_router(router = schedule_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        description = "Read the configured schedule, including historical runs after Cell access ends. Review the full plan before starting. Reconcile uncertain changes by comparing the plan, state and original request IDs. Never replay a change.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn cell_schedule(
        &self,
        Parameters(_): Parameters<Args<Empty>>,
    ) -> Result<Json<Status>, String> {
        let (source, runner) = Source::from_tools(&self.tools)?;
        let _lock = runner.lock().await.map_err(|_| UNAVAILABLE)?;
        source.current(runner, &self.controller).await.map(Json)
    }

    #[tool(
        description = "Start the approved schedule once on its running Cell. Copy the exact plan reviewed in cell_schedule. Save a fresh random request_id as start_request_id. On uncertainty preserve the IDs, call cell_schedule and never replay.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn start_cell_schedule(
        &self,
        Parameters(args): Parameters<Args<Start>>,
    ) -> Result<Json<Status>, String> {
        self.change_schedule(Change::Start(args.0)).await
    }

    #[tool(
        description = "Cancel pending runs of the active schedule, even after losing Cell access. Use its schedule_id and start_request_id and save a fresh random request_id. On uncertainty preserve all IDs, call cell_schedule and never replay.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn cancel_cell_schedule(
        &self,
        Parameters(args): Parameters<Args<Cancel>>,
    ) -> Result<Json<Status>, String> {
        self.change_schedule(Change::Cancel(args.0)).await
    }
}

#[cfg(test)]
mod tests;
