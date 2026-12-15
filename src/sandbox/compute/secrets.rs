//! One synthetic check per approval. Only validated metadata crosses the MCP
//! boundary. Reconciliation needs runner authority, never a live Cell.
use super::*;
use cells_core::secret::{self, Approval, WORKLOAD};
use std::{ffi::OsString, marker::PhantomData};

const PATH: &str = "/v1/compute/secret-check";
const DISABLED: &str =
    "CELLS_SECRET_CHECK requires a named compute runner and verify-synthetic-v1.";
const POLICY: &str = "Cannot verify the configured secret check.";
const INVALID: &str = "Invalid secret check arguments. Never replay a check. Use cell_secret_result with the original approval_id.";
const TARGET: &str = "Cannot confirm the runner, Cell or active approval. Never replay a check. Use cell_secret_result with the original approval_id.";
const RECOVER: &str = "Secret check unconfirmed. Never replay it, even with another request_id. Call cell_secret_result with the original approval_id.";
const UNAVAILABLE: &str = "Cannot confirm the secret check result. Never replay a check.";

pub(crate) struct Source {
    runner: String,
}

impl Source {
    pub(crate) fn configured(runner: &str, multi: bool) -> Result<Option<Self>, String> {
        Self::parse(runner, multi, env::var_os("CELLS_SECRET_CHECK"))
    }

    fn parse(runner: &str, multi: bool, value: Option<OsString>) -> Result<Option<Self>, String> {
        let Some(value) = value else {
            return Ok(None);
        };
        if !multi || !label(runner) || runner == "operator" || value.to_str() != Some(WORKLOAD) {
            return Err(DISABLED.into());
        }
        Ok(Some(Self {
            runner: runner.into(),
        }))
    }

    pub(crate) fn allowed(&self, session: &Session) -> bool {
        matches!(session.scope, Scope::Runner) && session.runner == self.runner
    }

    pub(crate) async fn current(&self, remote: &Remote) -> Result<(), String> {
        let value = read(remote, PATH).await.map_err(|_| POLICY)?;
        self.check_policy(&value)
    }

    fn check_policy(&self, value: &Value) -> Result<(), String> {
        if *value != json!({"runner": self.runner, "workload": WORKLOAD}) {
            return Err(POLICY.into());
        }
        Ok(())
    }

    async fn status(&self, remote: &Remote, id: &str) -> Result<Report, String> {
        if !secret::key(id) {
            return Err(INVALID.into());
        }
        let value = read(remote, &format!("{PATH}/{id}"))
            .await
            .map_err(|_| UNAVAILABLE)?;
        self.check_report(id, &value)
    }

    fn check_report(&self, id: &str, value: &Value) -> Result<Report, String> {
        let report = Report::deserialize(value).map_err(|_| UNAVAILABLE)?;
        let key_matches = match (report.state, report.request_id.as_deref()) {
            (State::Verified | State::Unconfirmed, Some(key)) => request_key(id, key),
            (State::Approved | State::Revoked | State::Expired, None) => true,
            _ => false,
        };
        // Exact equality rejects positional structs and an omitted null key.
        // Historical approvals remain readable after their deadline.
        if !key_matches
            || !report.approval.valid()
            || report.approval.runner != self.runner
            || report.approval.approval_id != id
            || *value != json!(report)
        {
            return Err(UNAVAILABLE.into());
        }
        Ok(report)
    }
}

// Reject invalid identifiers before acquiring locks or issuing any reads.
fn decode_key<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let key = String::deserialize(d)?;
    if !secret::key(&key) {
        return Err(serde::de::Error::custom(INVALID));
    }
    Ok(key)
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct VerifyInput {
    /// ID of the linked member's one-time approval.
    #[serde(deserialize_with = "decode_key")]
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    approval_id: String,
    /// Owned, running, isolated ARM64 Ubuntu 24.04 Cell.
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    /// Only the first boot is eligible.
    #[schemars(range(min = 1, max = 1))]
    generation: u64,
    /// Exact Cell lease expiry from the approval, in Unix seconds.
    #[schemars(range(min = 11, max = 9007199254740991_u64))]
    expires_at: u64,
    /// Approval deadline in Unix seconds, at least ten seconds before expiry.
    #[schemars(range(min = 1, max = 9007199254740981_u64))]
    valid_until: u64,
    /// Save a fresh random ID distinct from approval_id before calling.
    #[serde(deserialize_with = "decode_key")]
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ResultInput {
    /// Original approval ID, even after Cell deletion or expiry.
    #[serde(deserialize_with = "decode_key")]
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    approval_id: String,
}

// Decode only maps, preserving duplicate-field checks and suppressing serde
// errors that could include arbitrary argument names or values.
#[derive(schemars::JsonSchema)]
#[schemars(transparent)]
struct Args<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Args<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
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
            .map(Self)
            .map_err(|_| serde::de::Error::custom(INVALID))
    }
}

// The core Approval owns validation and serialization but has no JsonSchema.
fn approval_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object", "additionalProperties": false,
        "required": [
            "approval_id", "runner", "workload", "cell_id", "generation", "expires_at", "valid_until"
        ],
        "properties": {
            "approval_id": {"type": "string", "pattern": "^[a-f0-9]{32}$"},
            "runner": {"type": "string"},
            "workload": {"type": "string", "const": WORKLOAD},
            "cell_id": {"type": "string", "pattern": "^c-[a-f0-9]{32}$"},
            "generation": {"type": "integer", "const": 1},
            "expires_at": {"type": "integer", "minimum": 11, "maximum": 9007199254740991_u64},
            "valid_until": {"type": "integer", "minimum": 1, "maximum": 9007199254740981_u64}
        }
    })
}

fn request_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": ["string", "null"], "pattern": "^[a-f0-9]{32}$"})
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(inline)]
enum State {
    Approved,
    Revoked,
    Expired,
    Unconfirmed,
    Verified,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Report {
    #[schemars(schema_with = "approval_schema")]
    approval: Approval,
    state: State,
    #[schemars(required, schema_with = "request_schema")]
    request_id: Option<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Verified {
    #[schemars(schema_with = "approval_schema")]
    approval: Approval,
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
    #[schemars(regex(pattern = "^verified$"))]
    outcome: &'static str,
}

fn request_key(id: &str, key: &str) -> bool {
    secret::key(key) && key != id
}

fn now() -> u64 {
    // Approval::active fails closed at zero.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Serialize)]
struct Intent {
    approval: Approval,
    request_id: String,
}

impl Intent {
    fn new(source: &Source, input: VerifyInput, at: u64) -> Result<Self, String> {
        let approval = Approval {
            approval_id: input.approval_id,
            runner: source.runner.clone(),
            workload: WORKLOAD.into(),
            cell_id: input.cell_id,
            generation: input.generation,
            expires_at: input.expires_at,
            valid_until: input.valid_until,
        };
        if !approval.active(at) || !request_key(&approval.approval_id, &input.request_id) {
            return Err(INVALID.into());
        }
        Ok(Self {
            approval,
            request_id: input.request_id,
        })
    }

    fn check_cell(&self, bound: &Session, cell: &Cell) -> Result<(), String> {
        let a = &self.approval;
        if bound.runner != a.runner
            || !matches!(&bound.scope, Scope::Cell { id, .. } if id == &a.cell_id)
            || cell.id != a.cell_id
            || cell.generation != a.generation
            || cell.expires_at != a.expires_at
            || cell.state != "running"
            || cell.network != "none"
            || cell.image != "ubuntu:24.04"
        {
            return Err(TARGET.into());
        }
        Ok(())
    }

    fn record(&self, runner: &Session, report: &Report, at: u64) -> Result<(), String> {
        if !matches!(runner.scope, Scope::Runner)
            || runner.runner != self.approval.runner
            || !self.approval.active(at)
            || !request_key(&self.approval.approval_id, &self.request_id)
            || report.approval != self.approval
            || report.state != State::Approved
            || report.request_id.is_some()
        {
            return Err(TARGET.into());
        }
        // Hold the runner lock across both create-only, synced claims. A lost
        // reply must fence both a reused key and a new key for this approval.
        let claim = format!("secret-approval-{}.json", self.approval.approval_id);
        if !matches!(runner.dir.join(&claim).try_exists(), Ok(false)) {
            return Err(RECOVER.into());
        }
        runner
            .record(&format!("secret-{}.json", self.request_id), self)
            .map_err(|_| RECOVER)?;
        runner
            .record(&claim, &json!({"request_id": self.request_id}))
            .map_err(|_| RECOVER.into())
    }

    fn post_body(&self, sent: u64) -> Result<Value, String> {
        // Journal sync may outlast the approval. Never release either claim.
        if !self.approval.active(sent) {
            return Err(RECOVER.into());
        }
        Ok(json!(self.approval))
    }

    fn confirmed(self, reply: &Value, sent: u64, received: u64) -> Result<Verified, String> {
        if received < sent
            || !self.approval.active(received)
            || !self.approval.result(&self.request_id, reply)
        {
            return Err(RECOVER.into());
        }
        Ok(Verified {
            approval: self.approval,
            request_id: self.request_id,
            outcome: "verified",
        })
    }
}

impl Cells {
    fn secret_source(&self) -> Result<(&Session, &Source), String> {
        let runner = self.sandbox().map_err(|_| DISABLED)?;
        let source = self
            .tools
            .secrets
            .as_ref()
            .filter(|s| s.allowed(runner))
            .ok_or(DISABLED)?;
        Ok((runner, source))
    }
}

#[tool_router(router = secret_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        description = "Run a member-approved synthetic check once on a dedicated offline ARM64 Ubuntu Cell at generation 1. Use the exact approval metadata and a fresh request_id. Leave more than five seconds for delivery. Save both IDs. Never replay a check. Use cell_secret_result to reconcile.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn verify_cell_secret(
        &self,
        Parameters(args): Parameters<Args<VerifyInput>>,
    ) -> Result<Json<Verified>, String> {
        let (runner, source) = self.secret_source()?;
        let intent = Intent::new(source, args.0, now())?;
        let remote = &self.controller;
        // bind refreshes /me and verifies the current inventory assignment.
        let bound = runner
            .bind(remote, &intent.approval.cell_id)
            .await
            .map_err(|_| TARGET)?;
        let _cell_lock = bound.lock().await.map_err(|_| TARGET)?;
        let cell = bound
            .current_compute_on(remote, Some("arm64"))
            .await
            .map_err(|_| TARGET)?;
        intent.check_cell(&bound, &cell)?;
        let _runner_lock = runner.lock().await.map_err(|_| TARGET)?;
        source.current(remote).await.map_err(|_| TARGET)?;
        let report = source
            .status(remote, &intent.approval.approval_id)
            .await
            .map_err(|_| TARGET)?;
        intent.record(runner, &report, now())?;
        let sent = now();
        let body = intent.post_body(sent)?;
        let reply = job::mutate(remote, Request::post(PATH), &intent.request_id, body)
            .await
            .map_err(|_| RECOVER)?;
        intent.confirmed(&reply, sent, now()).map(Json)
    }

    #[tool(
        description = "Read synthetic check metadata by approval_id, including after expiry or Cell deletion. Confirm success only for state verified with the original approval and request_id. Never replay a check.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn cell_secret_result(
        &self,
        Parameters(args): Parameters<Args<ResultInput>>,
    ) -> Result<Json<Report>, String> {
        let (runner, source) = self.secret_source()?;
        let _lock = runner.lock().await.map_err(|_| UNAVAILABLE)?;
        runner
            .authorize(&self.controller)
            .await
            .map_err(|_| UNAVAILABLE)?;
        source
            .status(&self.controller, &args.0.approval_id)
            .await
            .map(Json)
    }
}

#[cfg(test)]
mod tests;
