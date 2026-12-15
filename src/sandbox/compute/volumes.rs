//! One operator-reserved volume per named compute runner. Only fresh controller
//! reads authorize a change. The journal prevents replay after a lost reply.
use super::*;
use cells_core::volume::{self, Action, Change, Volume};
use std::ffi::OsString;

const PATH: &str = "/v1/compute/volume";
const DISABLED: &str =
    "CELLS_VOLUME_ID requires a named compute runner and v- followed by 32 lowercase hex digits.";
const INVALID: &str = "Expected the configured volume_id, current revision, cell_id and generation, and a fresh 32-character lowercase hex request_id.";
const TARGET: &str = "Use create_cell with arch arm64, image ubuntu and network isolated. Stop the Cell and check sandbox_status for the current generation, live lease and network none.";
const CHANGED: &str = "Volume state or request_id conflict. Check the revision, clean state, attachment and last_request_id with cell_volume. Never replay an uncertain change.";
const RECOVER: &str = "Volume change unconfirmed. Never replay it, even with another key. Call cell_volume. Confirm only the original last_request_id, revision increased by one, clean true and the requested attachment (null for detach). Otherwise preserve the journal for operator review.";
const CLAIMED: &str = "Volume journal unavailable or request_id already recorded. Never replay it. Check last_request_id with cell_volume.";

pub(crate) struct Source {
    runner: String,
    volume_id: String,
}

impl Source {
    pub(crate) fn configured(runner: &str, multi: bool) -> Result<Option<Self>, String> {
        Self::parse(runner, multi, env::var_os("CELLS_VOLUME_ID"))
    }

    fn parse(runner: &str, multi: bool, id: Option<OsString>) -> Result<Option<Self>, String> {
        let Some(id) = id else {
            return Ok(None);
        };
        let volume_id = id.into_string().map_err(|_| DISABLED)?;
        if !multi || !label(runner) || runner == "operator" || !volume::valid_id(&volume_id) {
            return Err(DISABLED.into());
        }
        Ok(Some(Self {
            runner: runner.into(),
            volume_id,
        }))
    }

    pub(crate) fn allowed(&self, session: &Session) -> bool {
        matches!(session.scope, Scope::Runner) && session.runner == self.runner
    }

    pub(crate) async fn current(&self, remote: &Remote) -> Result<Volume, String> {
        let value = read(remote, PATH)
            .await
            .map_err(|_| "Cannot read the configured volume")?;
        Volume::checked(&value, &self.volume_id)
            .ok_or_else(|| "Cannot verify the configured volume".into())
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Input {
    /// Exact configured ID from cell_volume.
    #[schemars(regex(pattern = "^v-[a-f0-9]{32}$"))]
    volume_id: String,
    /// Current revision from cell_volume.
    #[schemars(range(min = 1, max = 9007199254740990_u64))]
    revision: u64,
    /// Owned, stopped ARM64 Ubuntu 24.04 Cell with network "none".
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    /// Current boot generation from sandbox_status.
    #[schemars(range(min = 1, max = 9007199254740990_u64))]
    generation: u64,
    /// Save a fresh random lowercase hex ID before calling.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

// Serde also accepts positional arrays for structs. Require named fields and
// keep untrusted field names and values out of diagnostics.
#[derive(schemars::JsonSchema)]
#[schemars(transparent)]
struct Args(Input);

impl<'de> Deserialize<'de> for Args {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Value::deserialize(d)
            .ok()
            .filter(Value::is_object)
            .and_then(|v| serde_json::from_value::<Input>(v).ok())
            .filter(|i| {
                volume::valid_id(&i.volume_id)
                    && job::valid_id(&i.cell_id)
                    && (1..volume::MAX).contains(&i.revision)
                    && (1..volume::MAX).contains(&i.generation)
                    && volume::key(&i.request_id)
            })
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom(INVALID))
    }
}

impl Input {
    fn change(&self, bound: &Session, cell: &Cell) -> Result<Change, String> {
        if !matches!(&bound.scope, Scope::Cell { id, .. } if id == &self.cell_id)
            || cell.id != self.cell_id
            || cell.generation != self.generation
            || cell.state != "stopped"
            || cell.image != "ubuntu:24.04"
            || cell.network != "none"
        {
            return Err(TARGET.into());
        }
        Ok(Change {
            volume_id: self.volume_id.clone(),
            revision: self.revision,
            cell_id: cell.id.clone(),
            generation: cell.generation,
            expires_at: cell.expires_at,
        })
    }
}

fn require_live_lease(change: &Change) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| TARGET)?
        .as_secs();
    if now == 0 || now >= change.expires_at {
        return Err(TARGET.into());
    }
    Ok(())
}

fn record_intent(
    runner: &Session,
    current: &Volume,
    action: Action,
    change: &Change,
    request_id: &str,
) -> Result<(), String> {
    if !matches!(runner.scope, Scope::Runner) || !volume::key(request_id) {
        return Err(INVALID.into());
    }
    if !current.permits(action, change) || current.last_request_id.as_deref() == Some(request_id) {
        return Err(CHANGED.into());
    }
    require_live_lease(change)?;
    // Both operations and all Cells share one create-only request namespace.
    runner
        .record(
            &format!("volume-{request_id}.json"),
            &json!({
                "runner": runner.runner, "action": action.name(),
                "request_id": request_id, "change": change
            }),
        )
        .map_err(|_| CLAIMED.into())
}

fn confirmed(
    reply: Value,
    action: Action,
    change: &Change,
    request_id: &str,
) -> Result<Volume, String> {
    let volume = Volume::checked(&reply["volume"], &change.volume_id).ok_or(RECOVER)?;
    if reply != json!({"request_id": request_id, "volume": volume})
        || !volume.confirms(action, change, request_id)
    {
        return Err(RECOVER.into());
    }
    Ok(volume)
}

impl Cells {
    fn volume_source(&self) -> Result<(&Session, &Source), String> {
        let runner = self.sandbox()?;
        let source = self
            .tools
            .volume
            .as_ref()
            .filter(|s| s.allowed(runner))
            .ok_or(DISABLED)?;
        Ok((runner, source))
    }

    async fn change_volume(&self, action: Action, input: Input) -> Result<Json<Volume>, String> {
        let (runner, source) = self.volume_source()?;
        if input.volume_id != source.volume_id {
            return Err(INVALID.into());
        }
        let bound = runner.bind(&self.controller, &input.cell_id).await?;
        let _cell_lock = bound.lock().await?;
        let cell = bound
            .current_compute_on(&self.controller, Some("arm64"))
            .await?;
        let change = input.change(&bound, &cell)?;
        let _runner_lock = runner.lock().await?;
        let current = source.current(&self.controller).await?;
        let key = input.request_id.as_str();
        record_intent(runner, &current, action, &change, key)?;
        // Journal sync can outlast a short Cell lease.
        require_live_lease(&change).map_err(|_| {
            "Cannot verify the lease after journaling. No change sent. The request_id is reserved."
        })?;
        let reply = job::mutate(
            &self.controller,
            Request::post(format!("{PATH}/{}", action.name())),
            key,
            json!(change),
        )
        .await
        .map_err(|_| RECOVER)?;
        confirmed(reply, action, &change, key).map(Json)
    }
}

#[tool_router(router = volume_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        description = "Read the reserved disk. To confirm a lost reply, require the original volume_id and last_request_id, exactly one revision increase, clean true and attached_to equal to the requested Cell or null after detach. A different ID or later revision is inconclusive. Never replay an uncertain change.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn cell_volume(&self, Parameters(_): Parameters<Empty>) -> Result<Json<Volume>, String> {
        let (runner, source) = self.volume_source()?;
        let _lock = runner.lock().await?;
        runner.authorize(&self.controller).await?;
        source.current(&self.controller).await.map(Json)
    }

    #[tool(
        description = "Attach the clean, free disk to your stopped Cell. Launch with arch arm64, image ubuntu and network isolated on the assigned worker. Use the revision from cell_volume and generation from sandbox_status. Save a fresh request_id. Start the Cell to mount /volume. On uncertainty check cell_volume and never replay.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn attach_volume(
        &self,
        Parameters(args): Parameters<Args>,
    ) -> Result<Json<Volume>, String> {
        self.change_volume(Action::Attach, args.0).await
    }

    #[tool(
        description = "Detach the clean disk from its stopped, isolated ARM64 Ubuntu Cell. Detaching retains the files. Use the exact revision from cell_volume and generation from sandbox_status. Save a fresh request_id. On uncertainty check cell_volume and never replay.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn detach_volume(
        &self,
        Parameters(args): Parameters<Args>,
    ) -> Result<Json<Volume>, String> {
        self.change_volume(Action::Detach, args.0).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::{ffi::OsStringExt, fs::DirBuilderExt};

    const ID: &str = "v-0123456789abcdef0123456789abcdef";
    const CELL: &str = "c-0123456789abcdef0123456789abcdef";
    const OTHER: &str = "c-fedcba9876543210fedcba9876543210";
    const KEY: &str = "abcd0123456789efabcd0123456789ef";
    const PRIOR: &str = "00000000000000000000000000000001";

    fn session(scope: Scope) -> Session {
        Session {
            dir: "/unused".into(),
            runner: "builder".into(),
            scope,
        }
    }

    fn bound(id: &str) -> Session {
        session(Scope::Cell {
            id: id.into(),
            name: "sandbox-0123456789ab".into(),
            network: RunnerNetwork::None,
        })
    }

    fn args() -> Value {
        json!({
            "volume_id": ID, "revision": 3, "cell_id": CELL,
            "generation": 2, "request_id": KEY
        })
    }

    fn cell() -> Cell {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Cell {
            id: CELL.into(),
            name: None,
            generation: 2,
            state: "stopped".into(),
            image: "ubuntu:24.04".into(),
            network: "none".into(),
            expires_at: now + 300,
            max_run_seconds: 300,
            resources: None,
            #[cfg(feature = "containers")]
            isolation: None,
            #[cfg(feature = "containers")]
            limits: None,
        }
    }

    fn change() -> Change {
        let Args(input) = serde_json::from_value(args()).unwrap();
        input.change(&bound(CELL), &cell()).unwrap()
    }

    #[test]
    fn absent_disables_and_invalid_configuration_fails_closed() {
        for multi in [false, true] {
            assert!(Source::parse("builder", multi, None).unwrap().is_none());
        }
        for (runner, multi) in [("builder", false), ("operator", true), ("", true)] {
            assert!(Source::parse(runner, multi, Some(ID.into())).is_err());
        }
        for id in [
            OsString::new(),
            CELL.into(),
            OsString::from(&ID[..33]),
            format!("{ID} ").into(),
            format!("v-{}", "A".repeat(32)).into(),
            OsString::from_vec(vec![0xff]),
        ] {
            assert!(Source::parse("builder", true, Some(id)).is_err());
        }
    }

    #[test]
    fn only_the_configured_runner_discovers_closed_volume_tools() {
        let source = || Source::parse("builder", true, Some(ID.into())).unwrap();
        let tools = |sandbox, volume| {
            Tools {
                sandbox,
                volume,
                ..Default::default()
            }
            .router()
            .list_all()
        };
        let mut other = session(Scope::Runner);
        other.runner = "another".into();
        for routes in [
            tools(None, source()),
            tools(Some(session(Scope::Runner)), None),
            tools(Some(other), source()),
            tools(Some(session(Scope::Single)), source()),
            tools(Some(bound(CELL)), source()),
        ] {
            assert!(routes.iter().all(|t| !t.name.contains("volume")));
        }
        let routes = tools(Some(session(Scope::Runner)), source());
        for name in ["cell_volume", "attach_volume", "detach_volume"] {
            let tool = routes.iter().find(|t| t.name == name).unwrap();
            let read = name == "cell_volume";
            let hints = tool.annotations.as_ref().unwrap();
            assert_eq!(hints.read_only_hint, Some(read));
            assert_eq!(hints.idempotent_hint, Some(read));
            assert_eq!(hints.destructive_hint, Some(!read));
            assert_eq!(hints.open_world_hint, Some(false));
            let schema = json!(tool.input_schema);
            assert_eq!(schema["additionalProperties"], false);
            let count = schema["properties"].as_object().map_or(0, |p| p.len());
            assert_eq!(count, if read { 0 } else { 5 });
            if !read {
                let required = schema["required"].as_array().unwrap();
                for field in args().as_object().unwrap().keys() {
                    assert!(required.contains(&json!(field)));
                    assert!(schema["properties"].get(field).is_some());
                }
            }
            let output = json!(tool.output_schema);
            assert_eq!(output["additionalProperties"], false);
            assert_eq!(output["properties"].as_object().unwrap().len(), 6);
            assert!(output["properties"].get("last_request_id").is_some());
        }
    }

    #[test]
    fn inputs_require_named_fields_and_cannot_supply_authority_or_expiry() {
        let parse = serde_json::from_value::<Args>;
        assert!(parse(args()).is_ok());
        assert!(parse(json!([ID, 3, CELL, 2, KEY])).is_err());
        for field in args().as_object().unwrap().keys() {
            let mut missing = args();
            missing.as_object_mut().unwrap().remove(field);
            assert!(parse(missing).is_err());
        }
        for (field, value) in [
            ("volume_id", json!(CELL)),
            ("cell_id", json!("../bad")),
            ("revision", json!(0)),
            ("revision", json!(volume::MAX)),
            ("generation", json!(volume::MAX)),
            ("generation", json!(2.0)),
            ("request_id", json!(KEY.to_uppercase())),
            ("request_id", json!("../bad")),
            ("host", json!("worker")),
            ("owner", json!("other")),
            ("mount_path", json!("/work")),
            ("expires_at", json!(123)),
        ] {
            let mut bad = args();
            bad[field] = value;
            assert!(parse(bad).is_err(), "{field}");
        }
    }

    #[test]
    fn change_uses_only_the_bound_stopped_boot_and_its_trusted_expiry() {
        let Args(input) = serde_json::from_value(args()).unwrap();
        let status = cell();
        let owner = bound(CELL);
        let body = input.change(&owner, &status).unwrap();
        assert_eq!(
            json!(body),
            json!({
                "volume_id": ID, "revision": 3, "cell_id": CELL,
                "generation": 2, "expires_at": status.expires_at
            })
        );
        for wrong in [session(Scope::Single), session(Scope::Runner), bound(OTHER)] {
            assert!(input.change(&wrong, &status).is_err());
        }
        for (field, value) in [
            ("id", json!(OTHER)),
            ("generation", json!(3)),
            ("state", json!("running")),
            ("image", json!("busybox")),
            ("network", json!("internet")),
            ("network", json!("project")),
        ] {
            let mut bad = json!(status);
            bad[field] = value;
            let changed = serde_json::from_value(bad).unwrap();
            assert!(input.change(&owner, &changed).is_err(), "{field}");
        }
    }

    #[test]
    fn only_permitted_live_changes_claim_one_runner_key_across_actions_and_restarts() {
        let dir = env::temp_dir().join(format!("volume-test-{}", job::key().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let open = || Session {
            dir: dir.clone(),
            ..session(Scope::Runner)
        };
        let runner = open();
        let change = change();
        let current = Volume {
            volume_id: ID.into(),
            size_mib: volume::MIB,
            revision: change.revision,
            attached_to: None,
            clean: true,
            last_request_id: Some(PRIOR.into()),
        };
        let attach = |v, c, key| record_intent(&runner, v, Action::Attach, c, key);
        let mut dirty = current.clone();
        dirty.clean = false;
        let mut stale = change.clone();
        stale.revision -= 1;
        let mut expired = change.clone();
        expired.expires_at = 1;
        assert!(attach(&dirty, &change, KEY).is_err());
        assert!(attach(&current, &stale, KEY).is_err());
        assert!(attach(&current, &expired, KEY).is_err());
        assert!(attach(&current, &change, PRIOR).is_err());
        assert!(attach(&current, &change, "../bad").is_err());
        assert!(record_intent(&runner, &current, Action::Detach, &change, KEY).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);

        attach(&current, &change, KEY).unwrap();
        let attached = Volume {
            attached_to: Some(CELL.into()),
            ..current
        };
        assert_eq!(
            record_intent(&open(), &attached, Action::Detach, &change, KEY).unwrap_err(),
            CLAIMED
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let raw = fs::read(dir.join(format!("volume-{KEY}.json"))).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&raw).unwrap(),
            json!({"runner":"builder", "action":"attach", "request_id":KEY, "change":change})
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn receipts_require_the_exact_envelope_and_confirmed_next_revision() {
        let change = change();
        for (action, attached) in [(Action::Attach, Some(CELL)), (Action::Detach, None)] {
            let reply = json!({
                "request_id": KEY,
                "volume": {
                    "volume_id": ID, "size_mib": volume::MIB, "revision": 4,
                    "attached_to": attached, "clean": true, "last_request_id": KEY
                }
            });
            let verify = |value| confirmed(value, action, &change, KEY);
            assert_eq!(json!(verify(reply.clone()).unwrap()), reply["volume"]);
            for (field, wrong) in [
                ("request_id", json!(PRIOR)),
                ("owner", json!("private")),
                ("volume", json!([ID, volume::MIB, 4, attached, true, KEY])),
            ] {
                let mut bad = reply.clone();
                bad[field] = wrong;
                assert_eq!(verify(bad).unwrap_err(), RECOVER);
            }
            for (field, wrong) in [
                ("volume_id", json!(format!("v-{PRIOR}"))),
                ("size_mib", json!(128)),
                ("revision", json!(3)),
                ("revision", json!(5)),
                ("attached_to", json!(OTHER)),
                ("clean", json!(false)),
                ("last_request_id", json!(PRIOR)),
                ("host", json!("private")),
            ] {
                let mut bad = reply.clone();
                bad["volume"][field] = wrong;
                assert_eq!(verify(bad).unwrap_err(), RECOVER, "{field}");
            }
            let mut missing = reply.clone();
            missing["volume"]
                .as_object_mut()
                .unwrap()
                .remove("attached_to");
            assert_eq!(verify(missing).unwrap_err(), RECOVER);
            assert_eq!(verify(reply["volume"].clone()).unwrap_err(), RECOVER);
        }
    }
}
