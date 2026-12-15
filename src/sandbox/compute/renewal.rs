//! Bounded lease renewal tools for one named compute runner under an
//! explicit policy. Checking status and revoking a grant survive loss of Cell
//! access. Renewing requires a live running Cell on the exact generation, a
//! fresh request_id, and durable local claim recording before dispatch.

use super::*;
use cells_core::renewal::{
    MAX_WIRE_BYTES, ReceiptState, RenewalRequest, State, Status, cell_id, key,
};
use std::{ffi::OsString, marker::PhantomData};

const PATH: &str = "/v1/compute/renewal";
const DISABLED: &str =
    "CELLS_RENEWAL_POLICY_ID requires a named compute runner and a valid renewal policy ID.";
const INVALID: &str = "Expected the configured renewal policy, exact named fields and a fresh 32-character lowercase hex request_id distinct from the policy and grant IDs.";
const UNAVAILABLE: &str = "Cannot verify the configured renewal policy. Preserve the original IDs and use cell_renewal_status to reconcile. Never replay an uncertain renewal.";
const CHANGED: &str = "Cannot confirm the renewal policy, active grant, generation, expiry or bounds. Call cell_renewal_status and check the state and IDs. Never replay an uncertain renewal.";
const TARGET: &str = "Cannot confirm the runner's assignment, running Cell, generation or current expiry. Review cell_renewal_status before renewing.";
const RECOVER: &str = "Lease renewal change unconfirmed. Preserve the policy_id, grant_id and request_id. Call cell_renewal_status and compare the receipts. Never replay the change, even with a new request_id.";

pub(crate) struct Source {
    runner: String,
    policy_id: String,
}

impl Source {
    pub(crate) fn configured(runner: &str, multi: bool) -> Result<Option<Self>, String> {
        Self::parse(runner, multi, env::var_os("CELLS_RENEWAL_POLICY_ID"))
    }

    fn parse(runner: &str, multi: bool, id: Option<OsString>) -> Result<Option<Self>, String> {
        let Some(id) = id else {
            return Ok(None);
        };
        let policy_id = id.into_string().map_err(|_| DISABLED)?;
        if !multi || !label(runner) || runner == "operator" || !key(&policy_id) {
            return Err(DISABLED.into());
        }
        Ok(Some(Self {
            runner: runner.into(),
            policy_id,
        }))
    }

    pub(crate) fn allowed(&self, session: &Session) -> bool {
        matches!(session.scope, Scope::Runner) && session.runner == self.runner
    }

    fn from_tools(tools: &Tools) -> Result<(&Self, &Session), String> {
        let runner = tools.sandbox.as_ref().ok_or(DISABLED)?;
        let source = tools
            .renewal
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
        Status::parse(bytes).filter(|s| {
            s.policy.policy_id == self.policy_id && s.policy.runner == self.runner && s.valid()
        })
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
            .get_exact(req, 15, MAX_WIRE_BYTES)
            .await
            .map_err(|_| UNAVAILABLE)?;
        self.status(&bytes).ok_or_else(|| UNAVAILABLE.into())
    }
}

// Require named object maps at every level without echoing caller input.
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
struct Renew {
    /// Configured renewal policy ID from cell_renewal_status.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    policy_id: String,
    /// Active grant ID from cell_renewal_status.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    grant_id: String,
    /// Exact Cell ID bound to the renewal policy.
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    /// Exact live Cell generation; stale generations are refused.
    #[schemars(range(min = 1))]
    generation: u64,
    /// Exact last-confirmed expiry timestamp from cell_renewal_status.
    #[schemars(range(min = 1))]
    current_expires_at: u64,
    /// Bounded lease extension in seconds (must fit within policy step and max_end_at).
    #[schemars(range(min = 1, max = 86400))]
    step_seconds: u64,
    /// Fresh 32-character lowercase hex request ID, distinct from policy, grant and prior receipts.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Revoke {
    /// Configured renewal policy ID from cell_renewal_status.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    policy_id: String,
    /// Active grant ID from cell_renewal_status.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    grant_id: String,
    /// Fresh 32-character lowercase hex request ID, distinct from policy, grant and prior receipts.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

enum Change {
    Renew(Renew),
    Revoke(Revoke),
}

impl Change {
    fn action(&self) -> &'static str {
        match self {
            Self::Renew(_) => "renew",
            Self::Revoke(_) => "revoke",
        }
    }

    fn request_id(&self) -> &str {
        match self {
            Self::Renew(input) => &input.request_id,
            Self::Revoke(input) => &input.request_id,
        }
    }

    fn as_renewal_request(&self) -> Option<RenewalRequest> {
        let Self::Renew(input) = self else {
            return None;
        };
        Some(RenewalRequest {
            request_id: input.request_id.clone(),
            policy_id: input.policy_id.clone(),
            grant_id: input.grant_id.clone(),
            cell_id: input.cell_id.clone(),
            generation: input.generation,
            current_expires_at: input.current_expires_at,
            step_seconds: input.step_seconds,
        })
    }

    fn valid_for(&self, source: &Source) -> bool {
        let id = self.request_id();
        key(id)
            && id != source.policy_id
            && match self {
                Self::Renew(input) => {
                    input.policy_id == source.policy_id
                        && key(&input.grant_id)
                        && input.grant_id != input.policy_id
                        && input.grant_id != id
                        && cell_id(&input.cell_id)
                        && self.as_renewal_request().is_some_and(|r| r.valid())
                }
                Self::Revoke(input) => {
                    input.policy_id == source.policy_id
                        && key(&input.grant_id)
                        && input.grant_id != input.policy_id
                        && input.grant_id != id
                }
            }
    }

    fn reviewed(&self, current: &Status, at: u64) -> bool {
        match self {
            Self::Renew(_) => self
                .as_renewal_request()
                .is_some_and(|req| current.can_renew(&req, at).is_ok()),
            Self::Revoke(input) => {
                current.policy.policy_id == input.policy_id
                    && current.grant.grant_id == input.grant_id
                    && current.can_revoke()
                    && !current
                        .receipts
                        .iter()
                        .any(|r| r.request_id == input.request_id)
            }
        }
    }

    fn request(&self) -> Result<Request<Full<Bytes>>, String> {
        let body = match self {
            Self::Renew(input) => json!({
                "policy_id": input.policy_id,
                "grant_id": input.grant_id,
                "cell_id": input.cell_id,
                "generation": input.generation,
                "current_expires_at": input.current_expires_at,
                "step_seconds": input.step_seconds,
            }),
            Self::Revoke(input) => json!({
                "policy_id": input.policy_id,
                "grant_id": input.grant_id,
            }),
        };
        Request::post(format!("{PATH}/{}", self.action()))
            .header("host", NAME)
            .header("content-type", "application/json")
            .header("idempotency-key", self.request_id())
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(|_| INVALID.into())
    }

    // Reserve both the request_id globally and the specific sequence slot (or
    // revocation) under the runner lock before POST. Neither claim is cleared
    // on an ambiguous reply, preventing replays even with a fresh request_id.
    fn record(&self, runner: &Session, current: &Status) -> Result<(), String> {
        let action = self.action();
        let request_id = self.request_id();
        if !matches!(runner.scope, Scope::Runner)
            || !key(request_id)
            || !key(&current.policy.policy_id)
        {
            return Err(INVALID.into());
        }
        let slot_claim = match self {
            Self::Renew(_) => {
                let next_seq = (current.receipts.len() as u64) + 1;
                format!("renewal-seq-{next_seq}-{}.json", current.policy.policy_id)
            }
            Self::Revoke(_) => format!("renewal-revoke-{}.json", current.policy.policy_id),
        };
        if !matches!(runner.dir.join(&slot_claim).try_exists(), Ok(false)) {
            return Err(RECOVER.into());
        }
        runner
            .record(
                &format!("renewal-{request_id}.json"),
                &json!({
                    "runner": runner.runner,
                    "action": action,
                    "policy_id": current.policy.policy_id,
                    "grant_id": current.grant.grant_id,
                    "cell_id": current.policy.cell_id,
                    "generation": current.policy.generation,
                    "current_expires_at": current.current_expires_at,
                    "request_id": request_id
                }),
            )
            .map_err(|_| RECOVER)?;
        runner
            .record(&slot_claim, &json!({"request_id": request_id}))
            .map_err(|_| RECOVER.into())
    }

    fn confirms(&self, before: &Status, after: &Status) -> bool {
        if !before.same_policy(after) {
            return false;
        }
        match self {
            Self::Renew(input) => {
                let Some(expected_expiry) =
                    input.current_expires_at.checked_add(input.step_seconds)
                else {
                    return false;
                };
                if after.receipts.len() != before.receipts.len() + 1
                    || after.receipts[..before.receipts.len()] != before.receipts[..]
                {
                    return false;
                }
                let Some(last) = after.receipts.last() else {
                    return false;
                };
                let expected_state = if expected_expiry == before.policy.max_end_at
                    || before.renewals_used + 1 == before.policy.max_renewals
                {
                    State::Completed
                } else {
                    State::Active
                };
                after.state == expected_state
                    && after.current_expires_at == expected_expiry
                    && after.renewals_used == before.renewals_used + 1
                    && !after.grant.revoked
                    && last.request_id == input.request_id
                    && last.state == ReceiptState::Confirmed
                    && last.generation == input.generation
                    && last.previous_expires_at == before.current_expires_at
                    && last.requested_expires_at == expected_expiry
                    && last.committed_expires_at == Some(expected_expiry)
            }
            Self::Revoke(input) => {
                after.state == State::Revoked
                    && after.grant.revoked
                    && after.revocation_request_id.as_deref() == Some(input.request_id.as_str())
                    && after.current_expires_at == before.current_expires_at
                    && after.renewals_used == before.renewals_used
            }
        }
    }
}

fn matches_live_cell(
    source: &Source,
    status: &Status,
    bound: &Session,
    live: &Value,
    at: u64,
) -> bool {
    let Scope::Cell { id, name, network } = &bound.scope else {
        return false;
    };
    bound.runner == source.runner
        && *id == status.policy.cell_id
        && matches!(network, RunnerNetwork::None)
        && job::target(live, name)
            == Some((status.policy.cell_id.as_str(), status.policy.generation))
        && live["state"] == "running"
        && live["image"] == "ubuntu:24.04"
        && live["network"] == "none"
        && live["expires_at"].as_u64() == Some(status.current_expires_at)
        && status.current_expires_at > at
        && status.current_expires_at <= status.policy.max_end_at
        && live.get("error").is_none()
}

impl Cells {
    async fn change_renewal(&self, change: Change) -> Result<Json<Status>, String> {
        let (source, runner) = Source::from_tools(&self.tools)?;
        if !change.valid_for(source) {
            return Err(INVALID.into());
        }
        let remote = &self.controller;
        let _runner_lock = runner.lock().await.map_err(|_| RECOVER)?;
        let before = source.current(runner, remote).await?;
        let at = now();
        if !change.reviewed(&before, at) {
            return Err(CHANGED.into());
        }
        let _cell_lock = if matches!(change, Change::Renew(_)) {
            let bound = runner
                .bind(remote, &before.policy.cell_id)
                .await
                .map_err(|_| TARGET)?;
            let lock = bound.lock().await.map_err(|_| TARGET)?;
            let live = super::read(remote, &format!("/v1/cells/{}", before.policy.cell_id))
                .await
                .map_err(|_| TARGET)?;
            let checked_at = now();
            if !matches_live_cell(source, &before, &bound, &live, checked_at)
                || !change.reviewed(&before, checked_at)
            {
                return Err(TARGET.into());
            }
            Some(lock)
        } else {
            None
        };
        let req = change.request()?;
        change.record(runner, &before)?;
        let bytes = remote
            .send_exact(req, 20, MAX_WIRE_BYTES)
            .await
            .map_err(|_| RECOVER)?;
        source
            .status(&bytes)
            .filter(|after| change.confirms(&before, after))
            .map(Json)
            .ok_or_else(|| RECOVER.into())
    }
}

#[tool_router(router = renewal_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        description = "Read the configured lease renewal policy, active grant, current expiry, hard ceiling and receipt history. Survives Cell loss so uncertain renewals can be reconciled without replay.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn cell_renewal_status(
        &self,
        Parameters(_): Parameters<Args<Empty>>,
    ) -> Result<Json<Status>, String> {
        let (source, runner) = Source::from_tools(&self.tools)?;
        let _lock = runner.lock().await.map_err(|_| UNAVAILABLE)?;
        source.current(runner, &self.controller).await.map(Json)
    }

    #[tool(
        description = "Request one bounded lease renewal under the configured policy for the live running Cell. Supply the exact policy_id, grant_id, cell_id, generation, current_expires_at, bounded step_seconds and a fresh random request_id. Never replay an uncertain renewal.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn renew_cell_lease(
        &self,
        Parameters(args): Parameters<Args<Renew>>,
    ) -> Result<Json<Status>, String> {
        self.change_renewal(Change::Renew(args.0)).await
    }

    #[tool(
        description = "Revoke the active lease renewal grant permanently, even after losing Cell access. Supply policy_id, grant_id and a fresh random request_id. Never replay an uncertain revocation.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn revoke_cell_renewal(
        &self,
        Parameters(args): Parameters<Args<Revoke>>,
    ) -> Result<Json<Status>, String> {
        self.change_renewal(Change::Revoke(args.0)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cells_core::renewal::{Grant, Policy};
    use http_body_util::BodyExt;
    use std::os::unix::{ffi::OsStringExt, fs::DirBuilderExt};

    const POLICY_ID: &str = "0123456789abcdef0123456789abcdef";
    const GRANT_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REQ1: &str = "11111111111111111111111111111111";
    const REQ2: &str = "22222222222222222222222222222222";
    const REVOKE_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const OTHER: &str = "cccccccccccccccccccccccccccccccc";
    const CELL: &str = "c-dddddddddddddddddddddddddddddddd";

    fn source() -> Source {
        Source::parse("builder", true, Some(POLICY_ID.into()))
            .unwrap()
            .unwrap()
    }

    fn session(scope: Scope) -> Session {
        Session {
            dir: "/unused".into(),
            runner: "builder".into(),
            scope,
        }
    }

    fn bound() -> Session {
        session(Scope::Cell {
            id: CELL.into(),
            name: "sandbox-0123456789ab".into(),
            network: RunnerNetwork::None,
        })
    }

    fn policy() -> Policy {
        Policy {
            policy_id: POLICY_ID.into(),
            runner: "builder".into(),
            owner: "alice".into(),
            host: "worker-01".into(),
            cell_id: CELL.into(),
            generation: 1,
            initial_expires_at: 2_000,
            step_seconds: 1_800,
            max_end_at: 5_000,
            max_renewals: 3,
        }
    }

    fn grant() -> Grant {
        Grant {
            grant_id: GRANT_ID.into(),
            policy_id: POLICY_ID.into(),
            runner: "builder".into(),
            owner: "alice".into(),
            host: "worker-01".into(),
            cell_id: CELL.into(),
            generation: 1,
            issued_at: 1_000,
            expires_at: 5_000,
            revoked: false,
        }
    }

    fn active_status() -> Status {
        Status::initial(policy(), grant()).unwrap()
    }

    fn renew_change(request_id: &str, current_expires_at: u64, step_seconds: u64) -> Change {
        Change::Renew(Renew {
            policy_id: POLICY_ID.into(),
            grant_id: GRANT_ID.into(),
            cell_id: CELL.into(),
            generation: 1,
            current_expires_at,
            step_seconds,
            request_id: request_id.into(),
        })
    }

    fn revoke_change(request_id: &str) -> Change {
        Change::Revoke(Revoke {
            policy_id: POLICY_ID.into(),
            grant_id: GRANT_ID.into(),
            request_id: request_id.into(),
        })
    }

    #[test]
    fn configuration_and_dispatch_require_the_same_named_runner() {
        for multi in [false, true] {
            assert!(Source::parse("builder", multi, None).unwrap().is_none());
        }
        for (name, multi) in [("builder", false), ("operator", true), ("bad/name", true)] {
            assert!(Source::parse(name, multi, Some(POLICY_ID.into())).is_err());
        }
        for id in [
            OsString::new(),
            POLICY_ID.to_uppercase().into(),
            format!("{POLICY_ID} ").into(),
            OsString::from(&POLICY_ID[..31]),
            OsString::from_vec(vec![0xff]),
        ] {
            assert!(Source::parse("builder", true, Some(id)).is_err());
        }
        let mut other = session(Scope::Runner);
        other.runner = "other".into();
        for (sandbox, renewal) in [
            (None, Some(source())),
            (Some(session(Scope::Runner)), None),
            (Some(other), Some(source())),
            (Some(session(Scope::Single)), Some(source())),
            (Some(bound()), Some(source())),
        ] {
            let tools = Tools {
                sandbox,
                renewal,
                ..Default::default()
            };
            assert_eq!(Source::from_tools(&tools).err().as_deref(), Some(DISABLED));
            assert!(
                tools
                    .router()
                    .list_all()
                    .iter()
                    .all(|t| !t.name.contains("renew"))
            );
        }
    }

    #[test]
    fn advertises_three_closed_tools_with_only_the_required_arguments() {
        let tools = Tools {
            sandbox: Some(session(Scope::Runner)),
            renewal: Some(source()),
            ..Default::default()
        };
        assert!(Source::from_tools(&tools).is_ok());
        assert_eq!(Cells::renewal_tools().list_all().len(), 3);
        let routes = tools.router().list_all();
        for (name, fields) in [
            ("cell_renewal_status", &[][..]),
            (
                "renew_cell_lease",
                &[
                    "policy_id",
                    "grant_id",
                    "cell_id",
                    "generation",
                    "current_expires_at",
                    "step_seconds",
                    "request_id",
                ][..],
            ),
            (
                "revoke_cell_renewal",
                &["policy_id", "grant_id", "request_id"][..],
            ),
        ] {
            let tool = routes.iter().find(|t| t.name == name).unwrap();
            let read = fields.is_empty();
            let hints = tool.annotations.as_ref().unwrap();
            assert_eq!(hints.read_only_hint, Some(read));
            assert_eq!(hints.idempotent_hint, Some(read));
            assert_eq!(hints.destructive_hint, Some(!read));
            assert_eq!(hints.open_world_hint, Some(false));
            let schema = json!(tool.input_schema);
            assert_eq!(schema["additionalProperties"], false);
            assert_eq!(
                schema["properties"].as_object().map_or(0, |p| p.len()),
                fields.len()
            );
            for &field in fields {
                assert!(schema["properties"].get(field).is_some(), "{name}.{field}");
                assert!(
                    schema["required"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(field)),
                    "{name}.{field}"
                );
            }
            let output = json!(tool.output_schema);
            assert_eq!(output["properties"].as_object().unwrap().len(), 7);
            assert!(output["properties"].get("receipts").is_some());
        }
    }

    #[test]
    fn strict_named_inputs_reject_positional_unknown_and_duplicate_fields() {
        let read = serde_json::from_value::<Args<Empty>>;
        assert!(read(json!({})).is_ok());
        for bad in [json!([]), Value::Null, json!({"policy_id": POLICY_ID})] {
            assert_eq!(read(bad).err().unwrap().to_string(), INVALID);
        }

        let renew_args = json!({
            "policy_id": POLICY_ID,
            "grant_id": GRANT_ID,
            "cell_id": CELL,
            "generation": 1,
            "current_expires_at": 2_000,
            "step_seconds": 1_800,
            "request_id": REQ1
        });
        assert!(serde_json::from_value::<Args<Renew>>(renew_args.clone()).is_ok());
        for bad in [
            json!([POLICY_ID, GRANT_ID, CELL, 1, 2_000, 1_800, REQ1]),
            json!({"policy_id": POLICY_ID}),
        ] {
            assert_eq!(
                serde_json::from_value::<Args<Renew>>(bad)
                    .err()
                    .unwrap()
                    .to_string(),
                INVALID
            );
        }
        for field in ["runner", "owner", "host", "max_end_at", "force"] {
            let mut extra = renew_args.clone();
            extra[field] = json!("tampered");
            assert_eq!(
                serde_json::from_value::<Args<Renew>>(extra)
                    .err()
                    .unwrap()
                    .to_string(),
                INVALID
            );
        }
        let dup = renew_args.to_string().replace(
            r#""step_seconds":1800"#,
            r#""step_seconds":1800,"step_seconds":60"#,
        );
        assert!(serde_json::from_str::<Args<Renew>>(&dup).is_err());

        for bad in [
            json!([POLICY_ID, GRANT_ID, REVOKE_ID]),
            json!({"policy_id": POLICY_ID, "grant_id": GRANT_ID, "request_id": REVOKE_ID, "extra": 1}),
        ] {
            assert_eq!(
                serde_json::from_value::<Args<Revoke>>(bad)
                    .err()
                    .unwrap()
                    .to_string(),
                INVALID
            );
        }
    }

    #[test]
    fn renewal_preflight_enforces_bounds_generation_and_state() {
        let s = source();
        let current = active_status();
        let valid = renew_change(REQ1, 2_000, 1_800);
        assert!(valid.valid_for(&s));
        assert!(valid.reviewed(&current, 1_500));

        // Past hard ceiling (2000 + 3001 > 5000) or over step (1801 > 1800).
        assert!(!renew_change(REQ1, 2_000, 1_801).reviewed(&current, 1_500));

        // Expired lease.
        assert!(!valid.reviewed(&current, 2_000));

        // Stale generation.
        let stale_gen = Change::Renew(Renew {
            policy_id: POLICY_ID.into(),
            grant_id: GRANT_ID.into(),
            cell_id: CELL.into(),
            generation: 2,
            current_expires_at: 2_000,
            step_seconds: 600,
            request_id: REQ1.into(),
        });
        assert!(!stale_gen.reviewed(&current, 1_500));

        // Stale expiry.
        assert!(!renew_change(REQ1, 1_999, 600).reviewed(&current, 1_500));

        // Reused policy/grant IDs.
        assert!(!renew_change(POLICY_ID, 2_000, 600).valid_for(&s));
        assert!(!renew_change(GRANT_ID, 2_000, 600).valid_for(&s));

        // Terminal states refuse renewal.
        for state in [
            State::Stopped,
            State::Deleted,
            State::Blocked,
            State::Expired,
        ] {
            let mut terminal = active_status();
            terminal.mark_terminal(state, 1_500).unwrap();
            assert!(!valid.reviewed(&terminal, 1_500));
        }

        let mut revoked = active_status();
        revoked.revoke(Some(REVOKE_ID), 1_500).unwrap();
        assert!(!valid.reviewed(&revoked, 1_500));
        assert!(!revoke_change(REQ2).reviewed(&revoked, 1_500));
    }

    #[tokio::test]
    async fn fixed_routes_send_reviewed_body_and_idempotency_key_header() {
        let get = Source::request().unwrap();
        assert_eq!(get.method(), "GET");
        assert_eq!(get.uri().to_string(), "/v1/compute/renewal");
        assert_eq!(get.headers().len(), 1);
        assert_eq!(get.headers()["host"], NAME);
        assert!(
            get.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );

        for (change, suffix, key_id, expected) in [
            (
                renew_change(REQ1, 2_000, 1_800),
                "renew",
                REQ1,
                json!({
                    "policy_id": POLICY_ID,
                    "grant_id": GRANT_ID,
                    "cell_id": CELL,
                    "generation": 1,
                    "current_expires_at": 2_000,
                    "step_seconds": 1_800
                }),
            ),
            (
                revoke_change(REVOKE_ID),
                "revoke",
                REVOKE_ID,
                json!({"policy_id": POLICY_ID, "grant_id": GRANT_ID}),
            ),
        ] {
            let req = change.request().unwrap();
            assert_eq!(req.method(), "POST");
            assert_eq!(
                req.uri().to_string(),
                format!("/v1/compute/renewal/{suffix}")
            );
            assert_eq!(req.headers().len(), 3);
            assert_eq!(req.headers()["host"], NAME);
            assert_eq!(req.headers()["content-type"], "application/json");
            assert_eq!(req.headers()["idempotency-key"], key_id);
            let bytes = req.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
        }
    }

    #[test]
    fn live_cell_verification_supports_extended_expiry_and_rejects_mismatches() {
        let mut s = active_status();
        // Simulate a previously confirmed multi-hour renewal beyond standard 3600s TTL.
        s.policy.initial_expires_at = 5_000;
        s.policy.max_end_at = 20_000;
        s.grant.expires_at = 20_000;
        s.current_expires_at = 10_000;
        let live = json!({
            "id": CELL,
            "name": "sandbox-0123456789ab",
            "generation": 1,
            "state": "running",
            "image": "ubuntu:24.04",
            "network": "none",
            "expires_at": 10_000,
            "max_run_seconds": 3600
        });
        assert!(matches_live_cell(&source(), &s, &bound(), &live, 1_500));
        assert!(!matches_live_cell(&source(), &s, &bound(), &live, 10_000));

        let mut wrong_runner = bound();
        wrong_runner.runner = "other".into();
        assert!(!matches_live_cell(
            &source(),
            &s,
            &wrong_runner,
            &live,
            1_500
        ));

        for (field, bad) in [
            ("id", json!(format!("c-{OTHER}"))),
            ("name", json!("sandbox-other")),
            ("generation", json!(2)),
            ("state", json!("stopped")),
            ("image", json!("busybox")),
            ("network", json!("internet")),
            ("expires_at", json!(9_999)),
            ("error", json!("lost")),
        ] {
            let mut altered = live.clone();
            altered[field] = bad;
            assert!(
                !matches_live_cell(&source(), &s, &bound(), &altered, 1_500),
                "{field}"
            );
        }
    }

    #[test]
    fn receipt_confirmation_requires_confirmed_worker_extension_and_monotonic_history() {
        let before = active_status();
        let change = renew_change(REQ1, 2_000, 1_800);

        let mut after = before.clone();
        after
            .begin_renewal(&change.as_renewal_request().unwrap(), 1_500)
            .unwrap();
        // Pending or Blocked reply never confirms.
        assert!(!change.confirms(&before, &after));

        let mut blocked = after.clone();
        blocked.settle_renewal(REQ1, None, 1_501).unwrap();
        assert!(!change.confirms(&before, &blocked));

        // Exact confirmed reply succeeds.
        after.settle_renewal(REQ1, Some(3_800), 1_501).unwrap();
        assert!(change.confirms(&before, &after));

        // Revocation confirmation.
        let mut revoked = after.clone();
        revoked.revoke(Some(REVOKE_ID), 1_600).unwrap();
        assert!(revoke_change(REVOKE_ID).confirms(&after, &revoked));
        assert!(!revoke_change(OTHER).confirms(&after, &revoked));
    }

    #[test]
    fn durable_claims_block_reused_keys_and_replays_with_fresh_keys() {
        let dir = env::temp_dir().join(format!("renewal-test-{}", job::key().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let record = |change: Change, current: &Status| {
            let runner = Session {
                dir: dir.clone(),
                ..session(Scope::Runner)
            };
            let _lock = runner.try_lock_now().unwrap();
            change.record(&runner, current)
        };

        let before = active_status();
        record(renew_change(REQ1, 2_000, 1_800), &before).unwrap();
        // Replaying with the same key is blocked.
        assert_eq!(
            record(renew_change(REQ1, 2_000, 1_800), &before).unwrap_err(),
            RECOVER
        );
        // Replaying the same sequence slot with a fresh key is ALSO blocked.
        assert_eq!(
            record(renew_change(REQ2, 2_000, 1_800), &before).unwrap_err(),
            RECOVER
        );

        // Once receipt 1 is confirmed, sequence slot 2 is open with a fresh key,
        // but reusing REQ1 is still blocked.
        let mut after = before.clone();
        after
            .begin_renewal(
                &renew_change(REQ1, 2_000, 1_800)
                    .as_renewal_request()
                    .unwrap(),
                1_500,
            )
            .unwrap();
        after.settle_renewal(REQ1, Some(3_800), 1_501).unwrap();
        assert_eq!(
            record(renew_change(REQ1, 3_800, 1_200), &after).unwrap_err(),
            RECOVER
        );
        record(renew_change(REQ2, 3_800, 1_200), &after).unwrap();

        // Revocation claim blocks replay.
        record(revoke_change(REVOKE_ID), &after).unwrap();
        assert_eq!(record(revoke_change(OTHER), &after).unwrap_err(), RECOVER);

        fs::remove_dir_all(dir).unwrap();
    }
}
