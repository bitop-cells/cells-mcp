//! One-use lifecycle approvals. The controller binds the exact linked owner
//! and requires their explicit confirmation before changing the Cell.
use super::grant::{
    MAX_SAFE_INT, ObjectArgs, decode_object, expiry_valid, now_secs,
    post_error as grant_post_error, post_request, revoked_schema,
};
use super::*;
use hyper::StatusCode;

const APPROVE_INPUT: &str = "Expected a valid cell_id, positive generation, action \"stop\", \"start\" or \"delete\", ttl_seconds 15-120 and a fresh 32-character lowercase hex request_id.";
const REVOKE_INPUT: &str = "Expected the original approval_id and a distinct fresh request_id, both 32-character lowercase hex.";
const ISOLATED: &str =
    "Lifecycle approval requires an isolated Ubuntu 24.04 Cell with network none.";
const LIFECYCLE_JOURNAL: &str = "Lifecycle journal unavailable or request_id already recorded. Never replay a request. If an approval reply is missing, call revoke_cell_action with the original approval request_id as approval_id and a fresh request_id.";
const APPROVE_UNCERTAIN: &str = "Cell action approval unconfirmed. Never retry the approval. Call revoke_cell_action with the original approval request_id as approval_id and a fresh request_id.";
const REVOKE_UNCERTAIN: &str = "Cell action revocation unconfirmed. Never replay the request. Treat the approval as active until expiry and check sandbox_status for any action already confirmed.";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(inline)]
enum CellAction {
    Stop,
    Start,
    Delete,
}

// Derived enum deserialization also accepts objects such as {"stop": null}.
// Both the caller and the controller must use canonical strings.
impl<'de> Deserialize<'de> for CellAction {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match String::deserialize(d)?.as_str() {
            "stop" => Ok(Self::Stop),
            "start" => Ok(Self::Start),
            "delete" => Ok(Self::Delete),
            _ => Err(serde::de::Error::custom("Invalid Cell action")),
        }
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ApproveCellAction {
    /// Owned, isolated Ubuntu 24.04 Cell with network "none".
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    /// Exact current generation from sandbox_status, including for a stopped Cell.
    #[schemars(range(min = 1, max = 9007199254740990_u64))]
    generation: u64,
    /// "stop" requires a running Cell. "start" and "delete" require a stopped Cell.
    action: CellAction,
    /// Confirmation window in seconds, bounded by the Cell lease.
    #[schemars(range(min = 15, max = 120))]
    ttl_seconds: u64,
    /// Fresh random 32-character lowercase hex ID. Save it as approval_id before calling.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RevokeCellAction {
    /// Original approve_cell_action request_id, even if its reply was lost.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    approval_id: String,
    /// Fresh random 32-character lowercase hex ID distinct from approval_id.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ApprovedCellAction {
    /// Identical to the original approval request_id.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    approval_id: String,
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    #[schemars(range(min = 1, max = 9007199254740990_u64))]
    generation: u64,
    /// Pending human confirmation. Approval alone never changes the Cell.
    action: CellAction,
    /// Absolute Unix expiry in seconds, no later than the Cell lease.
    #[schemars(range(min = 1))]
    expires_at: u64,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RevokedCellAction {
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    approval_id: String,
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
    #[schemars(schema_with = "revoked_schema")]
    revoked: bool,
}

fn post_error(status: StatusCode, uncertain: &'static str) -> String {
    grant_post_error("cell action", "Cell action", status, uncertain)
}

impl ApproveCellAction {
    fn request(&self) -> Result<Request<Full<Bytes>>, String> {
        if !job::valid_id(&self.cell_id)
            || !(1..MAX_SAFE_INT).contains(&self.generation)
            || !(15..=120).contains(&self.ttl_seconds)
            || !key_valid(&self.request_id)
        {
            return Err(APPROVE_INPUT.into());
        }
        post_request(
            "/v1/compute/lifecycle",
            &self.request_id,
            json!({
                "cell_id": self.cell_id,
                "generation": self.generation,
                "action": self.action,
                "ttl_seconds": self.ttl_seconds,
            }),
            "Invalid Cell action approval request",
        )
    }

    fn verify_reply(
        &self,
        value: Value,
        lease_expiry: u64,
        now: u64,
    ) -> Result<ApprovedCellAction, String> {
        let reply: ApprovedCellAction = decode_object(value).ok_or(APPROVE_UNCERTAIN)?;
        if reply.approval_id != self.request_id
            || reply.request_id != self.request_id
            || reply.cell_id != self.cell_id
            || reply.generation != self.generation
            || reply.action != self.action
            || !expiry_valid(reply.expires_at, self.ttl_seconds, lease_expiry, now)
        {
            return Err(APPROVE_UNCERTAIN.into());
        }
        Ok(reply)
    }
}

impl RevokeCellAction {
    fn request(&self) -> Result<Request<Full<Bytes>>, String> {
        if !key_valid(&self.approval_id)
            || !key_valid(&self.request_id)
            || self.request_id == self.approval_id
        {
            return Err(REVOKE_INPUT.into());
        }
        post_request(
            "/v1/compute/lifecycle/revoke",
            &self.request_id,
            json!({"approval_id": self.approval_id}),
            "Invalid Cell action revocation request",
        )
    }

    fn verify_reply(&self, value: Value) -> Result<RevokedCellAction, String> {
        let reply: RevokedCellAction = decode_object(value).ok_or(REVOKE_UNCERTAIN)?;
        if reply.approval_id != self.approval_id
            || reply.request_id != self.request_id
            || !reply.revoked
        {
            return Err(REVOKE_UNCERTAIN.into());
        }
        Ok(reply)
    }
}

impl Session {
    // A Cell-bound session verifies status but cannot issue or revoke approvals.
    pub(crate) fn is_lifecycle_runner(&self) -> bool {
        matches!(self.scope, Scope::Runner)
    }

    fn verify_lifecycle_cell(
        &self,
        cell: &Cell,
        input: &ApproveCellAction,
        now: u64,
    ) -> Result<(), String> {
        let required_state = match input.action {
            CellAction::Stop => "running",
            CellAction::Start | CellAction::Delete => "stopped",
        };
        if cell.state != required_state {
            return Err(MISMATCH.into());
        }
        self.verify_isolated_ubuntu_lease(cell, &input.cell_id, input.generation, now, ISOLATED)
    }

    fn record_lifecycle_intent(&self, approval_id: &str, request_id: &str) -> Result<(), String> {
        if !self.is_lifecycle_runner() {
            return Err(LIFECYCLE_JOURNAL.into());
        }
        self.record_grant_operation(
            "lifecycle",
            "approval_id",
            "approve",
            approval_id,
            request_id,
            LIFECYCLE_JOURNAL,
        )
    }
}

impl Cells {
    fn lifecycle_runner(&self) -> Result<&Session, String> {
        let runner = self.sandbox()?;
        if !runner.is_lifecycle_runner() {
            return Err(MISMATCH.into());
        }
        Ok(runner)
    }
}

#[tool_router(router = lifecycle_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        name = "approve_cell_action",
        description = "Create a one-use approval for the exact linked owner selected by the controller. This tool does not change Cell state. The signed-in human must explicitly confirm once before expiry. Use sandbox_status to verify an owned, isolated Ubuntu 24.04 Cell with network none and its exact current generation. Use \"stop\" only for a running Cell and \"start\" or \"delete\" only for a stopped Cell. Deletion permanently removes the disk. The approval lasts 15-120 seconds, limited by the Cell lease. Save a fresh 32-character lowercase hex request_id as approval_id before calling. Never retry an approval. If the reply is missing, call revoke_cell_action with the original approval request_id as approval_id and a fresh request_id.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn approve_cell_action(
        &self,
        Parameters(args): Parameters<ObjectArgs<ApproveCellAction>>,
    ) -> Result<Json<ApprovedCellAction>, String> {
        let input = args.0;
        let req = input.request()?;
        let runner = self.lifecycle_runner()?;
        let bound = runner.bind(&self.controller, &input.cell_id).await?;
        let _cell_lock = bound.lock().await?;
        let cell = bound.current_compute(&self.controller).await?;
        let _lock = runner.lock().await?;
        bound.verify_lifecycle_cell(&cell, &input, now_secs().ok_or(MISMATCH)?)?;
        runner.record_lifecycle_intent(&input.request_id, &input.request_id)?;
        let reply = self
            .controller
            .send(req, 15)
            .await
            .map_err(|status| post_error(status, APPROVE_UNCERTAIN))?;
        input
            .verify_reply(reply, cell.expires_at, now_secs().ok_or(APPROVE_UNCERTAIN)?)
            .map(Json)
    }

    #[tool(
        name = "revoke_cell_action",
        description = "Revoke a pending one-use approval using the original approve_cell_action request_id as approval_id, even if the approval reply is missing. Use the same authorized compute runner. No Cell arguments, inventory lookup or local approval receipt are needed. Revocation cannot undo an action already confirmed by the linked owner. Supply a fresh request_id distinct from approval_id. Both IDs must be 32-character lowercase hex. Never replay a lost request.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn revoke_cell_action(
        &self,
        Parameters(args): Parameters<ObjectArgs<RevokeCellAction>>,
    ) -> Result<Json<RevokedCellAction>, String> {
        let input = args.0;
        let req = input.request()?;
        let runner = self.lifecycle_runner()?;
        let _lock = runner.lock().await?;
        runner.authorize(&self.controller).await?;
        runner.record_lifecycle_intent(&input.approval_id, &input.request_id)?;
        let reply = self
            .controller
            .send(req, 15)
            .await
            .map_err(|status| post_error(status, REVOKE_UNCERTAIN))?;
        input.verify_reply(reply).map(Json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use serde::de::DeserializeOwned;
    use std::os::unix::fs::DirBuilderExt;

    const CELL: &str = "c-0123456789abcdef0123456789abcdef";
    const OTHER: &str = "c-fedcba9876543210fedcba9876543210";
    const APPROVAL: &str = "abcdef0123456789abcdef0123456789";
    const REVOKE: &str = "0123456789abcdef0123456789abcdef";
    const NOW: u64 = 1_765_650_000;

    fn session(scope: Scope) -> Session {
        Session {
            dir: PathBuf::from("/unused"),
            runner: "builder".into(),
            scope,
        }
    }

    fn bound(id: &str) -> Scope {
        Scope::Cell {
            id: id.into(),
            name: "sandbox-0123456789ab".into(),
            network: RunnerNetwork::Internet,
        }
    }

    fn approve_args(action: &str) -> Value {
        json!({
            "cell_id": CELL, "generation": 2, "action": action,
            "ttl_seconds": 60, "request_id": APPROVAL
        })
    }

    fn revoke_args() -> Value {
        json!({"approval_id": APPROVAL, "request_id": REVOKE})
    }

    fn parse<T: DeserializeOwned>(value: Value) -> Result<T, String> {
        serde_json::from_value::<ObjectArgs<T>>(value)
            .map(|args| args.0)
            .map_err(|error| error.to_string())
    }

    fn approve_request(value: Value) -> Result<Request<Full<Bytes>>, String> {
        parse::<ApproveCellAction>(value)?.request()
    }

    fn revoke_request(value: Value) -> Result<Request<Full<Bytes>>, String> {
        parse::<RevokeCellAction>(value)?.request()
    }

    #[tokio::test]
    async fn exact_posts_keep_request_ids_only_in_headers() {
        async fn check(req: Request<Full<Bytes>>, path: &str, key: &str, expected: Value) {
            assert_eq!(req.method(), "POST");
            assert_eq!(req.uri(), path);
            assert_eq!(req.headers().len(), 3);
            assert_eq!(req.headers()["host"], NAME);
            assert_eq!(req.headers()["content-type"], "application/json");
            assert_eq!(req.headers()["idempotency-key"], key);
            let body = req.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
        }
        for (action, generation, ttl) in [
            ("stop", 1, 15),
            ("start", 2, 60),
            ("delete", MAX_SAFE_INT - 1, 120),
        ] {
            let mut args = approve_args(action);
            args["generation"] = json!(generation);
            args["ttl_seconds"] = json!(ttl);
            check(
                approve_request(args).unwrap(),
                "/v1/compute/lifecycle",
                APPROVAL,
                json!({
                    "cell_id": CELL, "generation": generation,
                    "action": action, "ttl_seconds": ttl
                }),
            )
            .await;
        }
        check(
            revoke_request(revoke_args()).unwrap(),
            "/v1/compute/lifecycle/revoke",
            REVOKE,
            json!({"approval_id": APPROVAL}),
        )
        .await;
    }

    #[test]
    fn only_canonical_objects_with_no_owner_or_extra_authority() {
        type Build = fn(Value) -> Result<Request<Full<Bytes>>, String>;
        for (args, build) in [
            (approve_args("stop"), approve_request as Build),
            (revoke_args(), revoke_request),
        ] {
            for field in args.as_object().unwrap().keys() {
                let mut missing = args.clone();
                missing.as_object_mut().unwrap().remove(field);
                assert!(build(missing).is_err(), "{field}");
                let mut bad = args.clone();
                bad[field] = Value::Null;
                assert!(build(bad).is_err(), "{field}");
            }
            for field in ["owner", "principal", "confirm", "url", "token", "headers"] {
                let mut extra = args.clone();
                extra[field] = json!("untrusted-owner");
                assert!(!build(extra).unwrap_err().contains("untrusted-owner"));
            }
        }
        assert!(approve_request(json!([CELL, 2, "stop", 60, APPROVAL])).is_err());
        assert!(revoke_request(json!([APPROVAL, REVOKE])).is_err());
        for (field, value) in [
            ("cell_id", json!(CELL.to_uppercase())),
            ("cell_id", json!(APPROVAL)),
            ("cell_id", json!("../cells")),
            ("generation", json!(0)),
            ("generation", json!(MAX_SAFE_INT)),
            ("generation", json!(2.0)),
            ("generation", json!("2")),
            ("action", json!("Stop")),
            ("action", json!("start ")),
            ("action", json!("restart")),
            ("action", json!({"stop": null})),
            ("action", json!(["stop"])),
            ("ttl_seconds", json!(14)),
            ("ttl_seconds", json!(121)),
            ("ttl_seconds", json!(60.0)),
            ("ttl_seconds", json!("60")),
            ("approval_id", json!(APPROVAL)),
        ] {
            let mut args = approve_args("stop");
            args[field] = value;
            assert!(approve_request(args).is_err(), "{field}");
        }
        for key in [
            "a".repeat(31),
            "a".repeat(33),
            "F".repeat(32),
            "g".repeat(32),
        ] {
            let mut args = approve_args("stop");
            args["request_id"] = json!(key);
            assert!(approve_request(args).is_err());
            for field in ["approval_id", "request_id"] {
                let mut args = revoke_args();
                args[field] = json!(key);
                assert!(revoke_request(args).is_err());
            }
        }
        assert!(revoke_request(json!({"approval_id": APPROVAL, "request_id": APPROVAL})).is_err());
        let mut args = revoke_args();
        args["cell_id"] = json!(CELL);
        assert!(revoke_request(args).is_err());
    }

    #[test]
    fn approval_requires_the_bound_isolated_boot_lease_and_exact_action_state() {
        let owner = session(bound(CELL));
        let cell = Cell {
            id: CELL.into(),
            name: None,
            generation: 2,
            state: "stopped".into(),
            image: "ubuntu:24.04".into(),
            network: "none".into(),
            expires_at: NOW + 120,
            max_run_seconds: 300,
            resources: None,
            #[cfg(feature = "containers")]
            isolation: None,
            #[cfg(feature = "containers")]
            limits: None,
        };
        for (action, required) in [
            ("stop", "running"),
            ("start", "stopped"),
            ("delete", "stopped"),
        ] {
            let input = parse::<ApproveCellAction>(approve_args(action)).unwrap();
            for state in ["running", "stopped", "stopping", "deleted"] {
                let mut observed = cell.clone();
                observed.state = state.into();
                assert_eq!(
                    owner.verify_lifecycle_cell(&observed, &input, NOW).is_ok(),
                    state == required,
                    "{action} from {state}"
                );
            }
        }
        let input = parse::<ApproveCellAction>(approve_args("delete")).unwrap();
        for scope in [Scope::Single, Scope::Runner, bound(OTHER)] {
            assert!(
                session(scope)
                    .verify_lifecycle_cell(&cell, &input, NOW)
                    .is_err()
            );
        }
        for now in [0, cell.expires_at, cell.expires_at + 1] {
            assert!(owner.verify_lifecycle_cell(&cell, &input, now).is_err());
        }
        for (field, bad) in [
            ("id", json!(OTHER)),
            ("generation", json!(0)),
            ("generation", json!(1)),
            ("generation", json!(3)),
            ("image", json!("ubuntu")),
            ("image", json!("busybox")),
            ("network", json!("internet")),
            ("network", json!("project")),
            ("network", json!("isolated")),
        ] {
            let mut observed = json!(cell);
            observed[field] = bad;
            let changed = serde_json::from_value(observed).unwrap();
            assert!(owner.verify_lifecycle_cell(&changed, &input, NOW).is_err());
        }
    }

    #[test]
    fn approval_reply_binds_both_ids_target_action_and_bounded_expiry() {
        let input = parse::<ApproveCellAction>(approve_args("stop")).unwrap();
        let reply = |expiry: u64| {
            json!({
                "approval_id": APPROVAL, "request_id": APPROVAL, "cell_id": CELL,
                "generation": 2, "action": "stop", "expires_at": expiry
            })
        };
        // The lease may shorten the window. Clock skew never extends the lease.
        for expiry in [NOW + 1, NOW + 60, NOW + 65] {
            let valid = input.verify_reply(reply(expiry), expiry, NOW).unwrap();
            assert_eq!(json!(valid), reply(expiry));
        }
        for (expiry, lease, now) in [
            (NOW, NOW + 120, NOW),
            (NOW + 66, NOW + 120, NOW),
            (NOW + 60, NOW + 59, NOW),
            (1, 120, 0),
            (u64::MAX, u64::MAX, u64::MAX - 61),
        ] {
            assert_eq!(
                input.verify_reply(reply(expiry), lease, now).unwrap_err(),
                APPROVE_UNCERTAIN
            );
        }
        let reject = |value| {
            assert_eq!(
                input.verify_reply(value, NOW + 120, NOW).unwrap_err(),
                APPROVE_UNCERTAIN
            );
        };
        let ok = reply(NOW + 60);
        for (field, bad) in [
            ("approval_id", json!(REVOKE)),
            ("request_id", json!(REVOKE)),
            ("cell_id", json!(OTHER)),
            ("generation", json!(3)),
            ("generation", json!(2.0)),
            ("action", json!("delete")),
            ("action", json!({"stop": null})),
            ("expires_at", json!("1765650060")),
            ("owner", json!("untrusted")),
            ("token", json!("untrusted")),
            ("executed", json!(true)),
        ] {
            let mut wrong = ok.clone();
            wrong[field] = bad;
            reject(wrong);
        }
        for field in ok.as_object().unwrap().keys() {
            let mut missing = ok.clone();
            missing.as_object_mut().unwrap().remove(field);
            reject(missing);
        }
        reject(json!([APPROVAL, APPROVAL, CELL, 2, "stop", NOW + 60]));
    }

    #[test]
    fn revoke_requires_both_echoed_ids_and_explicit_true() {
        let input = parse::<RevokeCellAction>(revoke_args()).unwrap();
        let ok = json!({"approval_id": APPROVAL, "request_id": REVOKE, "revoked": true});
        assert_eq!(json!(input.verify_reply(ok.clone()).unwrap()), ok);
        let reject = |value| assert_eq!(input.verify_reply(value).unwrap_err(), REVOKE_UNCERTAIN);
        for (field, bad) in [
            ("approval_id", json!(REVOKE)),
            ("request_id", json!(APPROVAL)),
            ("revoked", json!(false)),
            ("revoked", json!("true")),
            ("revoked", json!(1)),
            ("owner", json!("untrusted")),
            ("action", json!("stop")),
        ] {
            let mut wrong = ok.clone();
            wrong[field] = bad;
            reject(wrong);
        }
        for field in ok.as_object().unwrap().keys() {
            let mut missing = ok.clone();
            missing.as_object_mut().unwrap().remove(field);
            reject(missing);
        }
        reject(json!([APPROVAL, REVOKE, true]));
    }

    #[test]
    fn uncertain_posts_never_recommend_resending() {
        for status in [StatusCode::BAD_GATEWAY, StatusCode::GATEWAY_TIMEOUT] {
            assert_eq!(post_error(status, APPROVE_UNCERTAIN), APPROVE_UNCERTAIN);
            assert_eq!(post_error(status, REVOKE_UNCERTAIN), REVOKE_UNCERTAIN);
        }
        assert!(APPROVE_UNCERTAIN.contains("revoke_cell_action"));
        assert!(APPROVE_UNCERTAIN.contains("original approval request_id as approval_id"));
        assert!(REVOKE_UNCERTAIN.contains("active until expiry"));
        assert!(post_error(StatusCode::CONFLICT, APPROVE_UNCERTAIN).contains("Never replay"));
        assert!(post_error(StatusCode::FORBIDDEN, REVOKE_UNCERTAIN).contains("denied"));
    }

    #[test]
    fn one_runner_journal_rejects_reuse_and_allows_revoke_without_an_approval_receipt() {
        let dir = env::temp_dir().join(format!("lifecycle-test-{}", job::key().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let open = |scope| Session {
            dir: dir.clone(),
            ..session(scope)
        };
        for scope in [Scope::Single, bound(CELL)] {
            assert!(
                open(scope)
                    .record_lifecycle_intent(APPROVAL, APPROVAL)
                    .is_err()
            );
        }
        let runner = open(Scope::Runner);
        assert!(runner.record_lifecycle_intent(APPROVAL, "../bad").is_err());
        assert!(runner.record_lifecycle_intent("../bad", REVOKE).is_err());
        // No inventory, Cell directory or prior approval is needed to revoke.
        for (action, key) in [("revoke", REVOKE), ("approve", APPROVAL)] {
            runner.record_lifecycle_intent(APPROVAL, key).unwrap();
            let reopened = open(Scope::Runner);
            assert_eq!(
                reopened.record_lifecycle_intent(APPROVAL, key).unwrap_err(),
                LIFECYCLE_JOURNAL
            );
            assert!(reopened.record_lifecycle_intent(REVOKE, key).is_err());
            let raw = fs::read(dir.join(format!("lifecycle-{key}.json"))).unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&raw).unwrap(),
                json!({
                    "runner": "builder", "action": action,
                    "approval_id": APPROVAL, "request_id": key
                })
            );
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    fn assert_fields(schema: &Value, expected: &[&str]) {
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        let required = schema["required"].as_array().unwrap();
        let fields = schema["properties"].as_object().unwrap();
        assert_eq!(required.len(), expected.len());
        assert_eq!(fields.len(), expected.len());
        for &name in expected {
            assert!(required.contains(&json!(name)));
            assert!(fields.contains_key(name));
        }
        for name in ["request_id", "approval_id"] {
            if let Some(id) = fields.get(name) {
                assert_eq!(id["pattern"], "^[a-f0-9]{32}$");
            }
        }
    }

    #[test]
    fn lifecycle_tools_are_multi_cell_only_with_closed_schemas() {
        let names = ["approve_cell_action", "revoke_cell_action"];
        for launcher in [
            Tools::default(),
            Tools {
                sandbox: Some(session(Scope::Single)),
                ..Default::default()
            },
            Tools {
                sandbox: Some(session(bound(CELL))),
                ..Default::default()
            },
            Tools {
                workspace_dir: Some("/unused".into()),
                ..Default::default()
            },
        ] {
            let tools = launcher.router().list_all();
            assert!(!tools.iter().any(|t| names.contains(&t.name.as_ref())));
        }
        let tools = Tools {
            sandbox: Some(session(Scope::Runner)),
            ..Default::default()
        }
        .router()
        .list_all();
        for name in names {
            let tool = tools.iter().find(|t| t.name == name).unwrap();
            let ann = tool.annotations.as_ref().unwrap();
            assert_eq!(ann.read_only_hint, Some(false));
            assert_eq!(ann.destructive_hint, Some(true));
            assert_eq!(ann.idempotent_hint, Some(false));
            assert_eq!(ann.open_world_hint, Some(false));
            let input = json!(tool.input_schema);
            let output = json!(tool.output_schema);
            let desc = tool.description.as_deref().unwrap();
            if name == "approve_cell_action" {
                assert_fields(
                    &input,
                    &[
                        "cell_id",
                        "generation",
                        "action",
                        "ttl_seconds",
                        "request_id",
                    ],
                );
                assert_fields(
                    &output,
                    &[
                        "approval_id",
                        "request_id",
                        "cell_id",
                        "generation",
                        "action",
                        "expires_at",
                    ],
                );
                for schema in [&input, &output] {
                    let fields = &schema["properties"];
                    assert_eq!(fields["cell_id"]["pattern"], "^c-[a-f0-9]{32}$");
                    assert_eq!(fields["generation"]["minimum"], 1);
                    assert_eq!(fields["generation"]["maximum"], MAX_SAFE_INT - 1);
                    assert_eq!(fields["action"]["type"], "string");
                    assert_eq!(fields["action"]["enum"], json!(["stop", "start", "delete"]));
                }
                let ttl = &input["properties"]["ttl_seconds"];
                assert_eq!(ttl["minimum"], 15);
                assert_eq!(ttl["maximum"], 120);
                assert!(desc.contains("exact linked owner"));
                assert!(desc.contains("human must explicitly confirm once"));
                assert!(desc.contains("does not change Cell state"));
                assert!(desc.contains("revoke_cell_action"));
            } else {
                assert_fields(&input, &["approval_id", "request_id"]);
                assert_fields(&output, &["approval_id", "request_id", "revoked"]);
                assert_eq!(output["properties"]["revoked"]["const"], true);
                assert!(desc.contains("original approve_cell_action request_id as approval_id"));
                assert!(desc.contains("distinct from approval_id"));
            }
        }
    }
}
