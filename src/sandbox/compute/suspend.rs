//! Opt-in suspend and wake tools for idle compute environments.
//!
//! Every mutation binds exact Cell ID, current generation, and a fresh
//! 32-character lowercase hex request_id recorded in the runner's create-only
//! journal before dispatch. Never replay an uncertain transition; reconcile
//! via `cell_suspend_status`.

use super::*;
use cells_core::suspend::{MAX_SAFE_INTEGER, Record, State, Trigger, cell_id, key};
use std::{ffi::OsString, marker::PhantomData};

const SUSPEND_PATH: &str = "/v1/compute/suspend";
const WAKE_PATH: &str = "/v1/compute/wake";
const DISABLED: &str =
    "CELLS_SUSPEND_ENABLED=1 requires a named multi-cell compute runner session.";

pub(crate) struct Source {
    runner: String,
}

impl Source {
    pub(crate) fn configured(runner: &str, multi: bool) -> Result<Option<Self>, String> {
        Self::parse(runner, multi, env::var_os("CELLS_SUSPEND_ENABLED"))
    }

    fn parse(runner: &str, multi: bool, flag: Option<OsString>) -> Result<Option<Self>, String> {
        let Some(flag) = flag else {
            return Ok(None);
        };
        let value = flag.into_string().map_err(|_| DISABLED)?;
        if value != "1" || !multi || !label(runner) || runner == "operator" {
            return Err(DISABLED.into());
        }
        Ok(Some(Self {
            runner: runner.into(),
        }))
    }

    pub(crate) fn allowed(&self, session: &Session) -> bool {
        matches!(session.scope, Scope::Runner) && session.runner == self.runner
    }
}
const INVALID: &str = "Expected exact named fields, a valid cell_id, positive generation, and a fresh 32-character lowercase hex request_id.";
const UNAVAILABLE: &str = "Cannot verify Cell suspend status. Preserve the cell_id, generation, and request_id and retry cell_suspend_status.";
const CONFLICT: &str = "Cell state, generation, lease, or runner ownership does not permit this transition. Call cell_suspend_status to reconcile.";
const RECOVER: &str = "Suspend or wake outcome unconfirmed. Preserve the cell_id, generation, and request_id. Call cell_suspend_status to reconcile. Never replay the transition, even with a fresh request_id.";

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
enum TriggerChoice {
    Explicit,
    Idle,
}

// Reject non-string enum encodings such as {"explicit": null}.
impl<'de> Deserialize<'de> for TriggerChoice {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match String::deserialize(d)?.as_str() {
            "explicit" => Ok(Self::Explicit),
            "idle" => Ok(Self::Idle),
            _ => Err(serde::de::Error::custom(INVALID)),
        }
    }
}

impl From<TriggerChoice> for Trigger {
    fn from(choice: TriggerChoice) -> Self {
        match choice {
            TriggerChoice::Explicit => Self::Explicit,
            TriggerChoice::Idle => Self::Idle,
        }
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct StatusInput {
    /// Exact owned Cell ID to inspect.
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SuspendInput {
    /// Exact owned active Cell ID to suspend.
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    /// Exact current generation from cell_suspend_status.
    #[schemars(range(min = 1, max = 9007199254740991_u64))]
    generation: u64,
    /// "explicit" for immediate suspend or "idle" once the configured idle_timeout_seconds has elapsed.
    trigger: TriggerChoice,
    /// Fresh random 32-character lowercase hex ID. Save before calling; never replay on lost reply.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct WakeInput {
    /// Exact owned suspended Cell ID to wake on its original host.
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    /// Exact prior generation of the suspended Cell. Waking increments generation by 1.
    #[schemars(range(min = 1, max = 9007199254740990_u64))]
    generation: u64,
    /// Fresh random 32-character lowercase hex ID. Save before calling; never replay on lost reply.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn status_request(cid: &str) -> Result<Request<Full<Bytes>>, String> {
    if !cell_id(cid) {
        return Err(INVALID.into());
    }
    Request::get(format!("{SUSPEND_PATH}/{cid}"))
        .header("host", NAME)
        .body(Full::new(Bytes::new()))
        .map_err(|_| INVALID.into())
}

impl SuspendInput {
    fn valid(&self) -> bool {
        cell_id(&self.cell_id)
            && (1..=MAX_SAFE_INTEGER).contains(&self.generation)
            && key(&self.request_id)
    }

    fn request(&self) -> Result<Request<Full<Bytes>>, String> {
        if !self.valid() {
            return Err(INVALID.into());
        }
        let body = json!({
            "cell_id": self.cell_id,
            "generation": self.generation,
            "trigger": self.trigger,
        });
        Request::post(SUSPEND_PATH)
            .header("host", NAME)
            .header("content-type", "application/json")
            .header("idempotency-key", &self.request_id)
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(|_| INVALID.into())
    }

    fn can_apply(&self, before: &Record, runner: &str, now: u64) -> bool {
        if !self.valid()
            || !before.valid()
            || before.cell_id != self.cell_id
            || before.runner != runner
            || before.state != State::Active
            || before.revoked
            || before.generation != self.generation
            || now == 0
            || now >= before.expires_at
            || before
                .last_suspend
                .as_ref()
                .is_some_and(|r| r.request_id == self.request_id)
            || before
                .last_wake
                .as_ref()
                .is_some_and(|r| r.request_id == self.request_id)
        {
            return false;
        }
        if self.trigger == TriggerChoice::Idle {
            return before
                .idle_policy
                .is_some_and(|p| p.is_idle(before.last_activity_at, now));
        }
        true
    }

    fn confirms(&self, before: &Record, after: &Record) -> bool {
        let Some(receipt) = &after.last_suspend else {
            return false;
        };
        after.valid()
            && after.cell_id == before.cell_id
            && after.host == before.host
            && after.runner == before.runner
            && after.owner == before.owner
            && after.expires_at == before.expires_at
            && after.state == State::Suspended
            && after.generation == self.generation
            && after.reserved.vcpu == 0
            && after.reserved.memory_mib == 0
            && after.reserved.scratch_gib == after.configured.scratch_gib
            && receipt.request_id == self.request_id
            && receipt.trigger == Trigger::from(self.trigger)
            && receipt.compute_released
            && receipt.storage_retained
            && receipt.expires_at == before.expires_at
    }
}

impl WakeInput {
    fn valid(&self) -> bool {
        cell_id(&self.cell_id)
            && (1..MAX_SAFE_INTEGER).contains(&self.generation)
            && key(&self.request_id)
    }

    fn request(&self) -> Result<Request<Full<Bytes>>, String> {
        if !self.valid() {
            return Err(INVALID.into());
        }
        let body = json!({
            "cell_id": self.cell_id,
            "generation": self.generation,
        });
        Request::post(WAKE_PATH)
            .header("host", NAME)
            .header("content-type", "application/json")
            .header("idempotency-key", &self.request_id)
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(|_| INVALID.into())
    }

    fn can_apply(&self, before: &Record, runner: &str, now: u64) -> bool {
        self.valid()
            && before.valid()
            && before.cell_id == self.cell_id
            && before.runner == runner
            && before.state == State::Suspended
            && !before.revoked
            && before.generation == self.generation
            && now > 0
            && now < before.expires_at
            && before
                .last_suspend
                .as_ref()
                .is_some_and(|r| r.request_id != self.request_id)
            && before
                .last_wake
                .as_ref()
                .is_none_or(|r| r.request_id != self.request_id)
    }

    fn confirms(&self, before: &Record, after: &Record) -> bool {
        let Some(receipt) = &after.last_wake else {
            return false;
        };
        let Some(next_generation) = before.generation.checked_add(1) else {
            return false;
        };
        after.valid()
            && after.cell_id == before.cell_id
            && after.host == before.host
            && after.runner == before.runner
            && after.owner == before.owner
            && after.expires_at == before.expires_at
            && after.state == State::Active
            && after.generation == next_generation
            && after.reserved == after.configured
            && receipt.request_id == self.request_id
            && receipt.prior_generation == before.generation
            && receipt.generation == next_generation
            && receipt.expires_at == before.expires_at
    }
}

fn verify_status(bytes: &[u8], runner: &str, cid: &str) -> Option<Record> {
    Record::parse(bytes).filter(|r| r.cell_id == cid && r.runner == runner)
}

impl Session {
    fn is_suspend_runner(&self) -> bool {
        matches!(self.scope, Scope::Runner)
    }

    // Reserve both the request_id globally and the (action, cell_id, generation)
    // slot before network I/O. Never remove claims on an uncertain/lost reply so
    // callers must reconcile via cell_suspend_status instead of replaying.
    fn record_suspend_claim(
        &self,
        action: &'static str,
        cid: &str,
        generation: u64,
        request_id: &str,
    ) -> Result<(), String> {
        if !self.is_suspend_runner() || !cell_id(cid) || !key(request_id) {
            return Err(INVALID.into());
        }
        let slot = format!("{action}-cell-{cid}-{generation}.json");
        if !matches!(self.dir.join(&slot).try_exists(), Ok(false)) {
            return Err(RECOVER.into());
        }
        self.record(
            &format!("suspend-{request_id}.json"),
            &json!({
                "runner": self.runner,
                "action": action,
                "cell_id": cid,
                "generation": generation,
                "request_id": request_id,
            }),
        )
        .map_err(|_| RECOVER)?;
        self.record(&slot, &json!({"request_id": request_id}))
            .map_err(|_| RECOVER.into())
    }
}

impl Cells {
    fn suspend_runner(&self) -> Result<&Session, String> {
        let runner = self.tools.sandbox.as_ref().ok_or(DISABLED)?;
        self.tools
            .suspend
            .as_ref()
            .filter(|source| source.allowed(runner))
            .ok_or(DISABLED)?;
        Ok(runner)
    }

    async fn fetch_suspend_status(&self, runner: &Session, cid: &str) -> Result<Record, String> {
        let req = status_request(cid)?;
        runner
            .authorize(&self.controller)
            .await
            .map_err(|_| UNAVAILABLE)?;
        let bytes = self
            .controller
            .get_exact(req, 15, 8192)
            .await
            .map_err(|_| UNAVAILABLE)?;
        verify_status(&bytes, &runner.runner, cid).ok_or_else(|| UNAVAILABLE.into())
    }
}

#[tool_router(router = suspend_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        description = "Read the durable suspend/wake status for an owned Cell, including generation, hard lease expires_at, compute/storage reservations, idle policy, and last suspend/wake receipts. Use this to reconcile any lost or uncertain suspend/wake reply before taking further action.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn cell_suspend_status(
        &self,
        Parameters(args): Parameters<Args<StatusInput>>,
    ) -> Result<Json<Record>, String> {
        let runner = self.suspend_runner()?;
        let _lock = runner.lock().await.map_err(|_| UNAVAILABLE)?;
        self.fetch_suspend_status(runner, &args.0.cell_id)
            .await
            .map(Json)
    }

    #[tool(
        description = "Suspend an owned active Cell (explicit or idle-triggered) to free CPU and RAM after confirmed stop while retaining scratch disk, storage quota charge, and the original hard lease expires_at. Bound to exact cell_id, generation, and a fresh 32-character lowercase hex request_id. Never replay an uncertain suspend; reconcile via cell_suspend_status.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn suspend_cell(
        &self,
        Parameters(args): Parameters<Args<SuspendInput>>,
    ) -> Result<Json<Record>, String> {
        let input = args.0;
        let req = input.request()?;
        let runner = self.suspend_runner()?;
        let _lock = runner.lock().await.map_err(|_| RECOVER)?;
        let before = self.fetch_suspend_status(runner, &input.cell_id).await?;
        if !input.can_apply(&before, &runner.runner, now_secs()) {
            return Err(CONFLICT.into());
        }
        runner.record_suspend_claim(
            "suspend",
            &input.cell_id,
            input.generation,
            &input.request_id,
        )?;
        let bytes = self
            .controller
            .send_exact(req, 15, 8192)
            .await
            .map_err(|_| RECOVER)?;
        verify_status(&bytes, &runner.runner, &input.cell_id)
            .filter(|after| input.confirms(&before, after))
            .map(Json)
            .ok_or_else(|| RECOVER.into())
    }

    #[tool(
        description = "Wake an owned suspended Cell on its original host, incrementing boot generation by 1 (fencing delayed commands from prior generations) while preserving the original hard lease expires_at. Requires an unexpired lease, available host/runner capacity, no revocation/deletion, exact cell_id + prior generation match, and a fresh 32-character lowercase hex request_id. Never replay an uncertain wake; reconcile via cell_suspend_status.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn wake_cell(
        &self,
        Parameters(args): Parameters<Args<WakeInput>>,
    ) -> Result<Json<Record>, String> {
        let input = args.0;
        let req = input.request()?;
        let runner = self.suspend_runner()?;
        let _lock = runner.lock().await.map_err(|_| RECOVER)?;
        let before = self.fetch_suspend_status(runner, &input.cell_id).await?;
        if !input.can_apply(&before, &runner.runner, now_secs()) {
            return Err(CONFLICT.into());
        }
        runner.record_suspend_claim("wake", &input.cell_id, input.generation, &input.request_id)?;
        let bytes = self
            .controller
            .send_exact(req, 15, 8192)
            .await
            .map_err(|_| RECOVER)?;
        verify_status(&bytes, &runner.runner, &input.cell_id)
            .filter(|after| input.confirms(&before, after))
            .map(Json)
            .ok_or_else(|| RECOVER.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cells_core::{
        Resources,
        suspend::{Identity, IdlePolicy},
    };
    use http_body_util::BodyExt;

    const CELL: &str = "c-0123456789abcdef0123456789abcdef";
    const OTHER_CELL: &str = "c-fedcba9876543210fedcba9876543210";
    const REQ1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REQ2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const REQ3: &str = "cccccccccccccccccccccccccccccccc";
    const NOW: u64 = 2000;

    fn session(scope: Scope) -> Session {
        Session {
            dir: PathBuf::from("/unused"),
            runner: "builder".into(),
            scope,
        }
    }

    fn resources() -> Resources {
        Resources {
            vcpu: 1,
            memory_mib: 1024,
            scratch_gib: 4,
        }
    }

    fn active_record() -> Record {
        Record::active(
            CELL,
            1,
            "worker-01",
            "builder",
            "alice",
            5000,
            resources(),
            Some(IdlePolicy::new(60).unwrap()),
            1900,
        )
        .unwrap()
    }

    fn suspended_record() -> Record {
        let mut rec = active_record();
        let id = Identity {
            cell_id: CELL,
            generation: 1,
            host: "worker-01",
            runner: "builder",
            owner: "alice",
        };
        rec.begin_suspend(id, REQ1, Trigger::Explicit, 1950)
            .unwrap();
        rec.confirm_suspend(REQ1, Trigger::Explicit, 1951).unwrap();
        rec
    }

    fn woken_record() -> Record {
        let mut rec = suspended_record();
        let id = Identity {
            cell_id: CELL,
            generation: 1,
            host: "worker-01",
            runner: "builder",
            owner: "alice",
        };
        rec.begin_wake(id, REQ2, resources(), 2000).unwrap();
        rec.confirm_wake(REQ2, 2001).unwrap();
        rec
    }

    fn source() -> Source {
        Source::parse("builder", true, Some(OsString::from("1")))
            .unwrap()
            .unwrap()
    }

    #[test]
    fn suspend_tools_are_multi_cell_only_with_closed_schemas() {
        assert!(Source::parse("builder", true, None).unwrap().is_none());
        assert!(Source::parse("builder", false, Some("1".into())).is_err());
        assert!(Source::parse("operator", true, Some("1".into())).is_err());
        assert!(Source::parse("builder", true, Some("true".into())).is_err());

        let names = ["cell_suspend_status", "suspend_cell", "wake_cell"];
        let mut wrong_runner = session(Scope::Runner);
        wrong_runner.runner = "other".into();
        for launcher in [
            Tools::default(),
            Tools {
                sandbox: Some(session(Scope::Runner)),
                ..Default::default()
            },
            Tools {
                sandbox: Some(wrong_runner),
                suspend: Some(source()),
                ..Default::default()
            },
            Tools {
                sandbox: Some(session(Scope::Single)),
                suspend: Some(source()),
                ..Default::default()
            },
            Tools {
                sandbox: Some(session(Scope::Cell {
                    id: CELL.into(),
                    name: "sandbox-0123456789ab".into(),
                    network: RunnerNetwork::None,
                })),
                suspend: Some(source()),
                ..Default::default()
            },
        ] {
            let listed = launcher.router().list_all();
            assert!(!listed.iter().any(|t| names.contains(&t.name.as_ref())));
        }

        assert_eq!(Cells::suspend_tools().list_all().len(), 3);
        let listed = Tools {
            sandbox: Some(session(Scope::Runner)),
            suspend: Some(source()),
            ..Default::default()
        }
        .router()
        .list_all();

        for (name, fields, read_only) in [
            ("cell_suspend_status", &["cell_id"][..], true),
            (
                "suspend_cell",
                &["cell_id", "generation", "trigger", "request_id"][..],
                false,
            ),
            (
                "wake_cell",
                &["cell_id", "generation", "request_id"][..],
                false,
            ),
        ] {
            let tool = listed.iter().find(|t| t.name == name).unwrap();
            let hints = tool.annotations.as_ref().unwrap();
            assert_eq!(hints.read_only_hint, Some(read_only));
            assert_eq!(hints.idempotent_hint, Some(read_only));
            assert_eq!(hints.open_world_hint, Some(false));
            let schema = json!(tool.input_schema);
            assert_eq!(schema["additionalProperties"], false);
            assert_eq!(
                schema["properties"].as_object().unwrap().len(),
                fields.len()
            );
            for &field in fields {
                assert!(schema["properties"].get(field).is_some(), "{name}.{field}");
                assert!(
                    schema["required"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(field))
                );
            }
        }
    }

    #[tokio::test]
    async fn requests_keep_request_ids_in_headers_and_reject_invalid_inputs() {
        let get = status_request(CELL).unwrap();
        assert_eq!(get.method(), "GET");
        assert_eq!(get.uri().to_string(), format!("/v1/compute/suspend/{CELL}"));
        assert_eq!(get.headers().len(), 1);
        assert!(
            get.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );

        let sus = SuspendInput {
            cell_id: CELL.into(),
            generation: 1,
            trigger: TriggerChoice::Idle,
            request_id: REQ1.into(),
        };
        let req = sus.request().unwrap();
        assert_eq!(req.method(), "POST");
        assert_eq!(req.uri(), "/v1/compute/suspend");
        assert_eq!(req.headers()["idempotency-key"], REQ1);
        let body = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"cell_id": CELL, "generation": 1, "trigger": "idle"})
        );

        let wake = WakeInput {
            cell_id: CELL.into(),
            generation: 1,
            request_id: REQ2.into(),
        };
        let req = wake.request().unwrap();
        assert_eq!(req.method(), "POST");
        assert_eq!(req.uri(), "/v1/compute/wake");
        assert_eq!(req.headers()["idempotency-key"], REQ2);
        let body = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"cell_id": CELL, "generation": 1})
        );

        // Reject positional arrays, duplicate keys, unknown fields, and object enums.
        assert!(
            serde_json::from_value::<Args<SuspendInput>>(json!([CELL, 1, "explicit", REQ1]))
                .is_err()
        );
        assert!(
            serde_json::from_value::<Args<SuspendInput>>(json!({
                "cell_id": CELL, "generation": 1, "trigger": {"explicit": null}, "request_id": REQ1
            }))
            .is_err()
        );
        let dup = format!(
            r#"{{"cell_id":"{CELL}","generation":1,"request_id":"{REQ2}","request_id":"{REQ3}"}}"#
        );
        assert!(serde_json::from_str::<Args<WakeInput>>(&dup).is_err());
        assert!(
            serde_json::from_value::<Args<WakeInput>>(json!({
                "cell_id": CELL, "generation": 1, "request_id": REQ2, "host": "worker-02"
            }))
            .is_err()
        );
    }

    #[test]
    fn preflight_and_receipt_checks_enforce_idle_generation_expiry_deletion_and_cross_runner() {
        let active = active_record();
        let sus_explicit = SuspendInput {
            cell_id: CELL.into(),
            generation: 1,
            trigger: TriggerChoice::Explicit,
            request_id: REQ1.into(),
        };
        let sus_idle = SuspendInput {
            trigger: TriggerChoice::Idle,
            ..SuspendInput {
                cell_id: CELL.into(),
                generation: 1,
                trigger: TriggerChoice::Explicit,
                request_id: REQ1.into(),
            }
        };
        // Explicit allowed before idle timeout; idle only once >= 60s elapsed since 1900.
        assert!(sus_explicit.can_apply(&active, "builder", 1910));
        assert!(!sus_idle.can_apply(&active, "builder", 1959));
        assert!(sus_idle.can_apply(&active, "builder", 1960));
        // Cross-runner denied.
        assert!(!sus_explicit.can_apply(&active, "other-runner", 1960));
        // Stale generation denied.
        let stale_sus = SuspendInput {
            generation: 2,
            ..sus_explicit
        };
        assert!(!stale_sus.can_apply(&active, "builder", 1960));

        // Confirm suspend requires compute freed + storage retained + unchanged expiry.
        let suspended = suspended_record();
        let sus_check = SuspendInput {
            cell_id: CELL.into(),
            generation: 1,
            trigger: TriggerChoice::Explicit,
            request_id: REQ1.into(),
        };
        assert!(sus_check.confirms(&active, &suspended));
        let mut extended = suspended.clone();
        extended.expires_at = 5001;
        assert!(!sus_check.confirms(&active, &extended));

        // Wake preflight checks: exact runner, generation, unexpired lease, not deleted/revoked.
        let wake_ok = WakeInput {
            cell_id: CELL.into(),
            generation: 1,
            request_id: REQ2.into(),
        };
        assert!(wake_ok.can_apply(&suspended, "builder", NOW));
        assert!(!wake_ok.can_apply(&suspended, "other-runner", NOW));
        assert!(!wake_ok.can_apply(&suspended, "builder", 5000)); // expired!
        assert!(!wake_ok.can_apply(&suspended, "builder", 5001));

        let mut revoked = suspended.clone();
        revoked.revoke();
        assert!(!wake_ok.can_apply(&revoked, "builder", NOW));

        let mut deleted = suspended.clone();
        deleted.mark_deleted().unwrap();
        assert!(!wake_ok.can_apply(&deleted, "builder", NOW));

        // Stale generation wake rejected.
        let stale_wake = WakeInput {
            cell_id: CELL.into(),
            generation: 2,
            request_id: REQ2.into(),
        };
        assert!(!stale_wake.can_apply(&suspended, "builder", NOW));

        // Reusing suspend request_id rejected.
        let reused_wake = WakeInput {
            cell_id: CELL.into(),
            generation: 1,
            request_id: REQ1.into(),
        };
        assert!(!reused_wake.can_apply(&suspended, "builder", NOW));

        // Confirm wake requires generation + 1 and unchanged expires_at.
        let woken = woken_record();
        assert!(wake_ok.confirms(&suspended, &woken));
        let mut wrong_expiry = woken.clone();
        wrong_expiry.expires_at = 6000;
        assert!(!wake_ok.confirms(&suspended, &wrong_expiry));

        // Cross-runner status reply rejected.
        let raw = serde_json::to_vec(&woken).unwrap();
        assert!(verify_status(&raw, "builder", CELL).is_some());
        assert!(verify_status(&raw, "other-runner", CELL).is_none());
        assert!(verify_status(&raw, "builder", OTHER_CELL).is_none());
    }

    #[test]
    fn durable_claims_prevent_replay_on_lost_reply_even_with_fresh_request_id() {
        let dir = env::temp_dir().join(format!("suspend-test-{}", job::key().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let runner = Session {
            dir: dir.clone(),
            ..session(Scope::Runner)
        };
        let _lock = runner.try_lock_now().unwrap();

        // First suspend claim succeeds.
        runner
            .record_suspend_claim("suspend", CELL, 1, REQ1)
            .unwrap();
        // Same request_id rejected.
        assert_eq!(
            runner
                .record_suspend_claim("suspend", CELL, 1, REQ1)
                .unwrap_err(),
            RECOVER
        );
        // Replay for same Cell+generation even with a fresh request_id is rejected!
        assert_eq!(
            runner
                .record_suspend_claim("suspend", CELL, 1, REQ2)
                .unwrap_err(),
            RECOVER
        );
        // Reusing REQ1 for wake is also rejected!
        assert_eq!(
            runner
                .record_suspend_claim("wake", CELL, 1, REQ1)
                .unwrap_err(),
            RECOVER
        );
        // Fresh wake claim for generation 1 succeeds once; replay blocked.
        runner.record_suspend_claim("wake", CELL, 1, REQ2).unwrap();
        assert_eq!(
            runner
                .record_suspend_claim("wake", CELL, 1, REQ3)
                .unwrap_err(),
            RECOVER
        );
        // After generation advances to 2, fresh suspend claim for generation 2 succeeds.
        runner
            .record_suspend_claim("suspend", CELL, 2, REQ3)
            .unwrap();

        fs::remove_dir_all(dir).unwrap();
    }
}
